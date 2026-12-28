package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/drag-team/netvex-go/internal/config"
	"github.com/drag-team/netvex-go/internal/engine"
	inputpkg "github.com/drag-team/netvex-go/internal/input"
	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/probe"
	"github.com/drag-team/netvex-go/internal/ui"
)

// sourceFlags describe where proxies come from. Every toolbox command accepts
// files, "-" for standard input, and proxies written directly as arguments.
type sourceFlags struct {
	protocol, inputFormat string
	maxEntries            int
}

func (s *sourceFlags) register(fs *flag.FlagSet, protocol string) {
	fs.StringVar(&s.protocol, "protocol", protocol, "protocol of entries without a scheme: http, https, socks4, socks4a, socks5")
	fs.StringVar(&s.inputFormat, "input-format", "auto", "input: auto, text, csv, json, jsonl")
	fs.IntVar(&s.maxEntries, "max-entries", 1_000_000, "maximum input records")
}

// networkFlags are the connection settings shared by every command that contacts a
// proxy. Unset flags keep the value from the configuration file or environment.
type networkFlags struct {
	configPath, caBundle, proxyCABundle           string
	connectTimeout, timeout                       time.Duration
	allowPrivateProxies, allowPrivate, protectAll bool
	set                                           *flag.FlagSet
}

func (n *networkFlags) register(fs *flag.FlagSet, timeout time.Duration) {
	n.set = fs
	fs.StringVar(&n.configPath, "config", "", "JSON configuration file")
	fs.StringVar(&n.caBundle, "ca-bundle", "", "additional PEM CA bundle for HTTPS destinations")
	fs.StringVar(&n.proxyCABundle, "proxy-ca-bundle", "", "additional PEM CA bundle for TLS-encrypted proxies")
	fs.DurationVar(&n.connectTimeout, "connect-timeout", 0, "TCP connect timeout (default from configuration)")
	fs.DurationVar(&n.timeout, "timeout", timeout, "time limit for one operation")
	fs.BoolVar(&n.allowPrivateProxies, "allow-private-proxies", false, "allow proxies on loopback, private, or reserved addresses")
	fs.BoolVar(&n.allowPrivate, "allow-private-targets", false, "allow private or reserved destinations")
	fs.BoolVar(&n.protectAll, "no-cleartext-credentials", false, "refuse to send proxy passwords unencrypted")
}

// load builds the validated configuration. Targets replace the configured ones, and
// only their hosts are allowed as destinations.
func (n *networkFlags) load(targets ...string) (config.Config, error) {
	cfg, err := config.Load(n.configPath)
	if err != nil {
		return cfg, err
	}
	explicit := map[string]bool{}
	n.set.Visit(func(option *flag.Flag) { explicit[option.Name] = true })
	override(&cfg.CABundle, n.caBundle, explicit["ca-bundle"])
	override(&cfg.ProxyCABundle, n.proxyCABundle, explicit["proxy-ca-bundle"])
	override(&cfg.ConnectTimeoutRaw, n.connectTimeout.String(), explicit["connect-timeout"])
	override(&cfg.AllowPrivateProxy, n.allowPrivateProxies, explicit["allow-private-proxies"])
	override(&cfg.AllowPrivate, n.allowPrivate, explicit["allow-private-targets"])
	override(&cfg.NoCleartextCredentials, n.protectAll, explicit["no-cleartext-credentials"])
	if n.timeout <= 0 {
		return cfg, errors.New("timeout must be positive")
	}
	if len(targets) > 0 {
		cfg.Targets, cfg.TargetRules, cfg.TargetLabels, cfg.AllowedHosts = nil, nil, nil, nil
		origins := map[string]struct{}{}
		for _, target := range targets {
			parsed, err := url.Parse(target)
			if err != nil || parsed.Hostname() == "" {
				return cfg, fmt.Errorf("invalid target URL %q", target)
			}
			// One service often provides several URLs, and targets are named by origin.
			origin := strings.ToLower(parsed.Scheme + "://" + parsed.Host)
			if _, duplicate := origins[origin]; duplicate {
				continue
			}
			origins[origin] = struct{}{}
			cfg.Targets = append(cfg.Targets, target)
			cfg.AllowedHosts = append(cfg.AllowedHosts, strings.ToLower(strings.TrimSuffix(parsed.Hostname(), ".")))
		}
	}
	if err := cfg.ParseDurations(); err != nil {
		return cfg, err
	}
	return cfg, cfg.Validate()
}

// newToolChecker applies cfg to the same engine that list validation uses, so gateway
// guards, TLS trust, and destination policy behave identically everywhere.
func newToolChecker(cfg config.Config) (*engine.Checker, error) {
	checker := engine.NewChecker(cfg)
	return checker, checker.ConfigureCABundles(cfg.CABundle, cfg.ProxyCABundle)
}

func newProbe(checker *engine.Checker) probe.Client {
	return probe.Client{Connector: checker.Connector, Policy: checker.Policy, TLSConfig: checker.TLSConfig}
}

// interruptible returns a context ended by Ctrl-C or SIGTERM. A second signal gets
// the default behavior, so a stuck shutdown can always be ended.
func interruptible() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), interruptSignals()...)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

// eachProxy streams proxies from args, reading standard input when there are none.
func (c CLI) eachProxy(args []string, source sourceFlags, emit func(model.Proxy) error) (model.InputStats, error) {
	protocol, err := model.ParseProtocol(source.protocol)
	if err != nil {
		return model.InputStats{}, err
	}
	format, err := inputpkg.ParseFormat(source.inputFormat)
	if err != nil {
		return model.InputStats{}, err
	}
	if source.maxEntries < 1 || source.maxEntries > 50_000_000 {
		return model.InputStats{}, errors.New("max-entries must be between 1 and 50000000")
	}
	if len(args) == 0 {
		if c.InputTerminal {
			return model.InputStats{}, errors.New("no proxies given: pass a proxy, a file, or - for standard input")
		}
		args = []string{"-"}
	}
	parser := inputpkg.New(inputpkg.Options{Format: format, DefaultProtocol: protocol, Source: "input", MaxBytes: 256 << 20, MaxEntries: source.maxEntries, Deduplicate: true})
	reject := func(rejection inputpkg.Rejection) {
		if rejection.Source == "argument" {
			err = fmt.Errorf("argument is neither a readable file nor a valid proxy: %s", rejection.Reason)
			return
		}
		fmt.Fprintf(c.Stderr, "skipped %q:%d (%s)\n", rejection.Source, rejection.Line, rejection.Reason)
	}
	stdin := false
	for _, arg := range args {
		if arg == "-" {
			if stdin {
				return parser.Stats, errors.New("standard input may be specified only once")
			}
			stdin = true
			if e := emitInputSource(parser, c.Stdin, format, "stdin", emit, reject); e != nil {
				return parser.Stats, e
			}
			continue
		}
		if e := c.emitArgument(parser, arg, format, emit, reject); e != nil {
			return parser.Stats, e
		}
		if err != nil {
			return parser.Stats, err
		}
	}
	return parser.Stats, nil
}

func (c CLI) emitArgument(parser *inputpkg.Parser, arg string, format inputpkg.Format, emit func(model.Proxy) error, reject func(inputpkg.Rejection)) error {
	if !strings.Contains(arg, "://") {
		file, err := os.Open(arg)
		if err == nil {
			defer file.Close()
			return emitInputSource(parser, file, format, arg, emit, reject)
		}
		if !errors.Is(err, os.ErrNotExist) || !strings.Contains(arg, ":") {
			return err
		}
	}
	return parser.EmitSource(strings.NewReader(arg), inputpkg.FormatText, "argument", emit, reject)
}

var errNoProxies = errors.New("no valid proxies in the input")

func (c CLI) loadProxies(args []string, source sourceFlags) ([]model.Proxy, error) {
	var proxies []model.Proxy
	_, err := c.eachProxy(args, source, func(proxy model.Proxy) error {
		proxies = append(proxies, proxy)
		return nil
	})
	if err == nil && len(proxies) == 0 {
		err = errNoProxies
	}
	return proxies, err
}

// loadChain keeps order and repeated entries, which a deduplicated list would lose.
func (c CLI) loadChain(args []string, source sourceFlags) ([]model.Proxy, error) {
	var hops []model.Proxy
	for _, arg := range args {
		proxies, err := c.loadProxies([]string{strings.TrimSpace(arg)}, source)
		if err != nil {
			return nil, err
		}
		hops = append(hops, proxies...)
	}
	if len(hops) > maxChainHops {
		return nil, fmt.Errorf("a chain may have at most %d proxies", maxChainHops)
	}
	return hops, concrete(hops)
}

const maxChainHops = 8

// concrete refuses "auto", which only the validation engine can resolve.
func concrete(proxies []model.Proxy) error {
	for _, proxy := range proxies {
		if proxy.Protocol == model.ProtocolAuto {
			return errors.New("this command needs a concrete protocol; use --protocol or a scheme such as socks5://")
		}
	}
	return nil
}

func (c CLI) usageError(err error) int {
	fmt.Fprintln(c.Stderr, "netvex:", err)
	if errors.Is(err, errNoProxies) {
		return ExitNoValidInput
	}
	return ExitUsage
}

func (c CLI) operationalError(err error) int {
	if errors.Is(err, syscall.EPIPE) {
		return ExitOK
	}
	fmt.Fprintln(c.Stderr, "netvex:", err)
	return ExitOperational
}

func (c CLI) style(terminal bool) ui.Style {
	return ui.Style{Enabled: terminal && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"}
}

// writeOutput sends rendered data to standard output, or to a private file that
// appears only when complete.
func (c CLI) writeOutput(path string, force bool, write func(io.Writer) error) error {
	if path == "" || path == "-" {
		buffer := bufio.NewWriterSize(c.Stdout, 64<<10)
		if err := write(buffer); err != nil {
			return err
		}
		return buffer.Flush()
	}
	file, err := openSecureOutput(path, force)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%q already exists; use --force to replace it", path)
	}
	if err != nil {
		return err
	}
	defer file.Abort()
	if err := write(file); err != nil {
		return err
	}
	return file.Commit()
}

// notAnInput refuses an output path that is also being read.
func notAnInput(output string, inputs []string) error {
	if output == "" || output == "-" {
		return nil
	}
	for _, input := range inputs {
		if input == "-" || strings.Contains(input, "://") {
			continue
		}
		same, err := samePath(input, output)
		if err != nil {
			return err
		}
		if same {
			return errors.New("output must not overwrite an input file")
		}
	}
	return nil
}

func writeJSONLine(out io.Writer, value any) error {
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(value)
}

// forEach runs work with bounded concurrency and emits results in input order.
func forEach[T any](ctx context.Context, proxies []model.Proxy, concurrency int, work func(context.Context, model.Proxy) T, emit func(T) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pending := make(chan chan T, concurrency)
	go func() {
		defer close(pending)
		for _, proxy := range proxies {
			result := make(chan T, 1)
			select {
			case pending <- result:
			case <-ctx.Done():
				return
			}
			go func() { result <- work(ctx, proxy) }()
		}
	}()
	for result := range pending {
		value := <-result
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emit(value); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// finishEach maps the outcome of forEach to an exit code.
func (c CLI) finishEach(err error, succeeded bool) int {
	switch {
	case errors.Is(err, context.Canceled):
		return ExitInterrupted
	case err != nil:
		return c.operationalError(err)
	case !succeeded:
		return ExitNoSuccess
	default:
		return ExitOK
	}
}
