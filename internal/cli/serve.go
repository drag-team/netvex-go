package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/drag-team/netvex-go/internal/config"
	"github.com/drag-team/netvex-go/internal/convert"
	"github.com/drag-team/netvex-go/internal/engine"
	"github.com/drag-team/netvex-go/internal/gateway"
	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/netx"
	"github.com/drag-team/netvex-go/internal/pool"
)

const (
	gatewayAuthVariable = "NETVEX_GATEWAY_AUTH"
	drainTimeout        = 10 * time.Second
)

// reloadInterval is how often proxy files are checked for edits.
var reloadInterval = 2 * time.Second

// gatewayFlags are shared by serve and exec.
type gatewayFlags struct {
	source                sourceFlags
	network               networkFlags
	strategy, via, target string
	attempts              int
	cooldown, idle        time.Duration
	checkInterval         time.Duration
	stickyHost, check     bool
}

func (g *gatewayFlags) register(fs *flag.FlagSet) {
	g.source.register(fs, "http")
	g.network.register(fs, 15*time.Second)
	fs.StringVar(&g.strategy, "strategy", string(pool.RoundRobin), "upstream selection: "+pool.Strategies)
	fs.StringVar(&g.via, "via", "", "comma-separated proxies crossed before every upstream")
	fs.IntVar(&g.attempts, "attempts", 3, "upstreams tried for each request (1..20)")
	fs.DurationVar(&g.cooldown, "cooldown", 5*time.Second, "pause after an upstream fails; doubles up to 5m")
	fs.DurationVar(&g.idle, "idle-timeout", 5*time.Minute, "close tunnels without traffic after this time")
	fs.BoolVar(&g.stickyHost, "sticky-host", false, "keep each destination host on one upstream")
	fs.BoolVar(&g.check, "check", false, "validate every upstream in the background at startup")
	fs.DurationVar(&g.checkInterval, "check-interval", 0, "repeat the validation at this interval (implies --check)")
	fs.StringVar(&g.target, "target", "https://example.com/", "URL used by --check")
}

// gatewayRuntime is a configured gateway that is ready to serve.
type gatewayRuntime struct {
	server  *gateway.Server
	pool    *pool.Pool
	checker *engine.Checker
	config  config.Config
	flags   *gatewayFlags
}

func (c CLI) newGateway(flags *gatewayFlags, args []string, auth *model.Credentials, maxConnections int, observe func(gateway.Event)) (*gatewayRuntime, error) {
	strategy, err := pool.ParseStrategy(flags.strategy)
	if err != nil {
		return nil, err
	}
	if flags.attempts < 1 || flags.attempts > 20 {
		return nil, errors.New("attempts must be between 1 and 20")
	}
	if flags.cooldown <= 0 || flags.idle <= 0 || flags.checkInterval < 0 {
		return nil, errors.New("cooldown and idle-timeout must be positive, and check-interval must not be negative")
	}
	cfg, err := flags.network.load(flags.target)
	if err != nil {
		return nil, err
	}
	checker, err := newToolChecker(cfg)
	if err != nil {
		return nil, err
	}
	var via []model.Proxy
	if flags.via != "" {
		if via, err = c.loadChain(strings.Split(flags.via, ","), flags.source); err != nil {
			return nil, fmt.Errorf("via: %w", err)
		}
	}
	proxies, err := c.loadProxies(args, flags.source)
	if err != nil {
		return nil, err
	}
	if err := concrete(append(slices.Clone(via), proxies...)); err != nil {
		return nil, err
	}
	if len(via) > 0 && (flags.check || flags.checkInterval > 0) {
		return nil, errors.New("check cannot be combined with via, because it contacts upstreams directly")
	}
	upstreams := pool.New(proxies, pool.Options{Strategy: strategy, Cooldown: flags.cooldown, MaxCooldown: 5 * time.Minute})
	server := gateway.New(gateway.Options{Pool: upstreams, Connector: checker.Connector, Via: via, Auth: auth, Attempts: flags.attempts, DialTimeout: flags.network.timeout,
		IdleTimeout: flags.idle, MaxConnections: maxConnections, DrainTimeout: drainTimeout, StickyHost: flags.stickyHost, AllowPrivate: cfg.AllowPrivate, Observe: observe})
	return &gatewayRuntime{server: server, pool: upstreams, checker: checker, config: cfg, flags: flags}, nil
}

// checkPool validates upstreams until ctx ends. Requests are served meanwhile, and
// the verdicts only steer selection.
func (g *gatewayRuntime) checkPool(ctx context.Context, report func(ok, total int)) {
	if !g.flags.check && g.flags.checkInterval == 0 {
		return
	}
	for {
		entries := g.pool.Entries()
		slots, healthy := make(chan struct{}, max(g.config.Concurrency, 1)), 0
		var group sync.WaitGroup
		var mu sync.Mutex
		var undecided []*pool.Entry
		for _, entry := range entries {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				group.Wait()
				return
			}
			group.Go(func() {
				defer func() { <-slots }()
				status := g.checker.Check(ctx, entry.Proxy).Status
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				switch status {
				case model.StatusInconclusive:
					undecided = append(undecided, entry)
				case model.StatusOK:
					healthy++
					g.pool.SetHealthy(entry, true)
				default:
					g.pool.SetHealthy(entry, false)
				}
			})
		}
		group.Wait()
		if ctx.Err() != nil {
			return
		}
		// Such failures look like an outage of the target, unless another upstream
		// reached it in the same round.
		if healthy > 0 {
			for _, entry := range undecided {
				g.pool.SetHealthy(entry, false)
			}
		}
		report(healthy, len(entries))
		if g.flags.checkInterval == 0 || !sleep(ctx, g.flags.checkInterval) {
			return
		}
	}
}

func sleep(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (c CLI) serve(args []string) int {
	fs, buf := c.newFlagSet("serve")
	var flags gatewayFlags
	flags.register(fs)
	listen := fs.String("listen", "127.0.0.1:8118", "address to listen on")
	authFile := fs.String("auth-file", "", "file with user:password required from clients (or set "+gatewayAuthVariable+")")
	maxConnections := fs.Int("max-connections", 1024, "clients served at once (1..65536)")
	reload := fs.Bool("reload", true, "reload proxy files when they change")
	logMode := fs.String("log", "error", "request log on stderr: off, error, access, json")
	fs.Usage = usage(fs, "serve [options] PROXY|FILE|- ...", "Run a local rotating proxy in front of a pool. One port accepts HTTP, SOCKS4, SOCKS4a, and SOCKS5.",
		"Clients keep one upstream by adding -session-NAME to their username.\nGET /healthz and /metrics on the same port report aggregate state.\nListening beyond loopback requires client credentials.\n",
		"netvex serve working.txt", "curl -x http://127.0.0.1:8118 https://example.com/", "curl -x http://any-session-alice:x@127.0.0.1:8118 https://example.com/")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	auth, err := c.gatewayAuth(*authFile)
	if err != nil {
		return c.usageError(err)
	}
	if auth == nil && !netx.IsLoopback(*listen) {
		return c.usageError(errors.New("listening beyond loopback without credentials would create an open proxy; use --auth-file or " + gatewayAuthVariable))
	}
	if *maxConnections < 1 || *maxConnections > 65536 {
		return c.usageError(errors.New("max-connections must be between 1 and 65536"))
	}
	log := &lineLogger{out: c.Stderr}
	observe, err := log.observer(*logMode)
	if err != nil {
		return c.usageError(err)
	}
	runtime, err := c.newGateway(&flags, fs.Args(), auth, *maxConnections, observe)
	if err != nil {
		return c.usageError(err)
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return c.operationalError(err)
	}
	ctx, stop := interruptible()
	defer stop()
	log.printf("netvex gateway on %s  upstreams=%d strategy=%s protocols=http,socks4,socks5", listener.Addr(), runtime.pool.Stats().Size, flags.strategy)
	var background sync.WaitGroup
	background.Go(func() {
		runtime.checkPool(ctx, func(ok, total int) { log.printf("checked upstreams: %d of %d work", ok, total) })
	})
	if *reload {
		background.Go(func() { c.reloadPool(ctx, runtime, fs.Args(), log) })
	}
	err = runtime.server.Serve(ctx, listener)
	stop()
	background.Wait()
	stats := runtime.server.Stats()
	log.printf("netvex gateway stopped  requests=%d failed=%d sent=%d received=%d", stats.Requests, stats.Failed, stats.UpBytes, stats.DownBytes)
	if err != nil {
		return c.operationalError(err)
	}
	return ExitOK
}

// gatewayAuth reads client credentials from a file or the environment. There is no
// flag for them because process arguments are visible to every local user.
func (c CLI) gatewayAuth(path string) (*model.Credentials, error) {
	value, origin := os.Getenv(gatewayAuthVariable), gatewayAuthVariable
	if path != "" {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		if info, err := file.Stat(); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 != 0 {
			fmt.Fprintf(c.Stderr, "security warning: credential file %q has mode %04o; use chmod 600\n", path, info.Mode().Perm())
		}
		raw, err := io.ReadAll(io.LimitReader(file, 4096))
		if err != nil {
			return nil, err
		}
		value, _, _ = strings.Cut(string(raw), "\n")
		value, origin = strings.TrimSuffix(value, "\r"), "auth-file"
	} else if value == "" {
		return nil, nil
	}
	user, password, ok := strings.Cut(value, ":")
	if !ok || user == "" || password == "" || len(user) > 128 || len(password) > 255 || strings.Contains(user, "-session-") {
		return nil, fmt.Errorf("%s must contain user:password, and the user must not contain -session-", origin)
	}
	return &model.Credentials{Username: user, Password: password}, nil
}

// reloadPool applies edits to the proxy files. A list that is empty or unreadable
// keeps the previous pool, because that is usually a half-finished edit.
func (c CLI) reloadPool(ctx context.Context, runtime *gatewayRuntime, args []string, log *lineLogger) {
	files := slices.DeleteFunc(slices.Clone(args), func(arg string) bool {
		_, err := os.Stat(arg)
		return err != nil
	})
	if len(files) == 0 || slices.Contains(args, "-") {
		return
	}
	quiet := c
	quiet.Stderr = io.Discard
	last := fingerprint(files)
	for sleep(ctx, reloadInterval) {
		current := fingerprint(files)
		if current == last {
			continue
		}
		last = current
		proxies, err := quiet.loadProxies(args, runtime.flags.source)
		if err == nil {
			err = concrete(proxies)
		}
		if err != nil {
			log.printf("reload skipped, keeping the current upstreams: %v", err)
			continue
		}
		added, removed := runtime.server.Reload(proxies)
		log.printf("reloaded upstreams: %d total, %d added, %d removed", len(proxies), added, removed)
	}
}

func fingerprint(files []string) string {
	var state strings.Builder
	for _, file := range files {
		if info, err := os.Stat(file); err == nil {
			fmt.Fprintf(&state, "%d:%d;", info.Size(), info.ModTime().UnixNano())
		} else {
			state.WriteString("missing;")
		}
	}
	return state.String()
}

// lineLogger writes whole lines from many goroutines.
type lineLogger struct {
	mu  sync.Mutex
	out io.Writer
}

func (l *lineLogger) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.out, format+"\n", args...)
}

func (l *lineLogger) observer(mode string) (func(gateway.Event), error) {
	text := func(event gateway.Event) {
		result := "ok"
		if event.Code != "" {
			result = event.Code
		}
		if event.Status != 0 {
			result += " status=" + strconv.Itoa(event.Status)
		}
		l.printf("%s %s %q via %s attempts=%d up=%d down=%d setup=%.0fms total=%.0fms %s", event.Time.Local().Format(time.TimeOnly), event.Protocol, event.Target,
			dash(event.Upstream), event.Attempts, event.UpBytes, event.DownBytes, event.SetupMS, event.DurationMS, result)
	}
	switch mode {
	case "off":
		return nil, nil
	case "error":
		return func(event gateway.Event) {
			if event.Code != "" && event.Code != "client_closed" {
				text(event)
			}
		}, nil
	case "access":
		return text, nil
	case "json":
		return func(event gateway.Event) {
			l.mu.Lock()
			defer l.mu.Unlock()
			_ = writeJSONLine(l.out, event)
		}, nil
	default:
		return nil, errors.New("log must be off, error, access, or json")
	}
}

// execCmd runs a program whose traffic goes through a private gateway.
func (c CLI) execCmd(args []string) int {
	separator := slices.Index(args, "--")
	command := []string{}
	if separator >= 0 {
		args, command = args[:separator], args[separator+1:]
	}
	fs, buf := c.newFlagSet("exec")
	var flags gatewayFlags
	flags.register(fs)
	noAuth := fs.Bool("no-auth", false, "omit gateway credentials, for programs that cannot use them")
	verbose := fs.Bool("verbose", false, "log every request on stderr")
	fs.Usage = usage(fs, "exec [options] PROXY|FILE ... -- COMMAND [ARG ...]", "Run a command with its traffic sent through a proxy pool, using a temporary local gateway.",
		"The command receives HTTP_PROXY, HTTPS_PROXY, and ALL_PROXY. Programs that ignore them are not affected.\nThe exit code is the one of the command.\n",
		"netvex exec working.txt -- curl https://example.com/", "netvex exec --sticky-host socks5://192.0.2.1:1080 -- pip download requests")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	if len(command) == 0 {
		return c.usageError(errors.New("exec needs a command after --"))
	}
	if fs.NArg() == 0 || slices.Contains(fs.Args(), "-") {
		return c.usageError(errors.New("exec needs a proxy or file, because standard input belongs to the command"))
	}
	log := &lineLogger{out: c.Stderr}
	mode := "error"
	if *verbose {
		mode = "access"
	}
	observe, _ := log.observer(mode)
	var auth *model.Credentials
	if !*noAuth {
		// Loopback is shared by every local user, so the gateway gets a secret.
		auth = &model.Credentials{Username: "netvex", Password: rand.Text()}
	}
	runtime, err := c.newGateway(&flags, fs.Args(), auth, 1024, observe)
	if err != nil {
		return c.usageError(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return c.operationalError(err)
	}
	serving, cancel := context.WithCancel(context.Background())
	var background sync.WaitGroup
	background.Go(func() { _ = runtime.server.Serve(serving, listener) })
	background.Go(func() { runtime.checkPool(serving, func(int, int) {}) })
	address := listener.Addr().(*net.TCPAddr)
	uri := model.Proxy{Protocol: model.ProtocolHTTP, Host: "127.0.0.1", Port: uint16(address.Port), Credentials: auth}.FullURI()
	code := c.runChild(command, uri)
	cancel()
	background.Wait()
	return code
}

// runChild runs command to its end. Signals are for the command to handle: an
// interactive program may treat Ctrl-C as input, so they never end the gateway first.
func (c CLI) runChild(command []string, proxyURI string) int {
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, interruptSignals()...)
	defer signal.Stop(signals)
	child := exec.Command(command[0], command[1:]...)
	child.Stdin, child.Stdout, child.Stderr = c.Stdin, c.Stdout, c.Stderr
	child.Env = childEnvironment(os.Environ(), proxyURI)
	if err := child.Start(); err != nil {
		return c.operationalError(err)
	}
	finished := make(chan struct{})
	go func() {
		for {
			select {
			case received := <-signals:
				// A terminal already delivered Ctrl-C to the whole foreground group.
				if received == os.Interrupt && c.InputTerminal {
					continue
				}
				if child.Process.Signal(received) != nil {
					_ = child.Process.Kill()
				}
			case <-finished:
				return
			}
		}
	}()
	err := child.Wait()
	close(finished)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return ExitOK
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		return exit.ExitCode()
	case errors.As(err, &exit):
		return ExitInterrupted
	default:
		return c.operationalError(err)
	}
}

func childEnvironment(current []string, proxyURI string) []string {
	environment := make([]string, 0, len(current)+len(convert.EnvironmentNames)+1)
	bypass := false
	for _, variable := range current {
		name, _, _ := strings.Cut(variable, "=")
		// The child must not inherit the secrets of the gateway itself.
		if strings.EqualFold(name, gatewayAuthVariable) || slices.ContainsFunc(convert.EnvironmentNames, func(known string) bool { return strings.EqualFold(known, name) }) {
			continue
		}
		bypass = bypass || strings.EqualFold(name, "NO_PROXY")
		environment = append(environment, variable)
	}
	for _, name := range convert.EnvironmentNames {
		environment = append(environment, name+"="+proxyURI)
	}
	if !bypass {
		environment = append(environment, "NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1")
	}
	return environment
}
