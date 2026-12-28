package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/drag-team/netvex-go/internal/diagnose"
	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/probe"
	"github.com/drag-team/netvex-go/internal/protocol"
	"github.com/drag-team/netvex-go/internal/ui"
)

const (
	defaultEchoURL     = "http://httpbin.org/get"
	defaultSecureURL   = "https://example.com/"
	defaultDownloadURL = "https://speed.cloudflare.com/__down?bytes={bytes}"
	defaultUploadURL   = "https://speed.cloudflare.com/__up"
)

func (c CLI) speed(args []string) int {
	fs, buf := c.newFlagSet("speed")
	var source sourceFlags
	var network networkFlags
	source.register(fs, "http")
	network.register(fs, 15*time.Second)
	options := probe.SpeedOptions{}
	fs.StringVar(&options.Download, "download-url", defaultDownloadURL, "URL to download; {bytes} is replaced by the size")
	fs.StringVar(&options.Upload, "upload-url", "", "URL that accepts a POST (default Cloudflare unless --download-url is set)")
	noUpload := fs.Bool("no-upload", false, "skip the upload measurement")
	megabytes := fs.Float64("size", 10, "megabytes to transfer in each direction")
	fs.IntVar(&options.Pings, "pings", 10, "latency samples (1..1000)")
	fs.IntVar(&options.Streams, "streams", 1, "parallel connections per transfer (1..32)")
	fs.DurationVar(&options.Duration, "duration", 10*time.Second, "time limit for each transfer")
	direct := fs.Bool("direct", false, "also measure this host without a proxy")
	concurrency := fs.Int("concurrency", 1, "proxies measured at once; more than one shares your bandwidth")
	jsonOut := fs.Bool("json", false, "emit one JSON object per proxy")
	fs.Usage = usage(fs, "speed [options] PROXY|FILE|- ...", "Measure latency, jitter, download, and upload through each proxy.", "",
		"netvex speed socks5://192.0.2.1:1080", "netvex speed --direct --size 25 --streams 4 proxies.txt")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	if options.Pings < 1 || options.Pings > 1000 || options.Streams < 1 || options.Streams > 32 || *concurrency < 1 || *concurrency > 256 {
		return c.usageError(errors.New("pings, streams, or concurrency is outside its limits"))
	}
	if !(*megabytes >= 0.01 && *megabytes <= 10_000) || options.Duration <= 0 {
		return c.usageError(errors.New("size must be between 0.01 and 10000 and duration must be positive"))
	}
	options.Bytes, options.Timeout = int64(*megabytes*1e6), network.timeout
	targets := []string{strings.ReplaceAll(options.Download, "{bytes}", "0")}
	if options.Upload == "" && options.Download == defaultDownloadURL {
		options.Upload = defaultUploadURL
	}
	if *noUpload {
		options.Upload = ""
	}
	if options.Upload != "" {
		targets = append(targets, options.Upload)
	}
	client, proxies, code := c.prepareProbe(&network, source, fs.Args(), targets...)
	if code != ExitOK {
		return code
	}
	ctx, stop := interruptible()
	defer stop()
	var reports []probe.SpeedReport
	succeeded := false
	emit := func(report probe.SpeedReport) error {
		succeeded = succeeded || report.Status == "ok" && report.Proxy != "direct"
		if *jsonOut {
			return writeJSONLine(c.Stdout, report)
		}
		reports = append(reports, report)
		c.progress("measured %d of %d", len(reports), len(proxies))
		return nil
	}
	if *direct {
		if err := emit(client.Speed(ctx, nil, options)); err != nil {
			return c.operationalError(err)
		}
	}
	err := forEach(ctx, proxies, *concurrency, func(ctx context.Context, proxy model.Proxy) probe.SpeedReport {
		return client.Speed(ctx, &proxy, options)
	}, emit)
	c.clearProgress()
	if !*jsonOut && len(reports) > 0 {
		if writeErr := writeSpeed(c.Stdout, reports, c.style(c.IsTerminal)); writeErr != nil {
			return c.operationalError(writeErr)
		}
	}
	return c.finishEach(err, succeeded)
}

// prepareProbe validates settings before reading any proxy, so a mistake is reported
// without consuming standard input.
func (c CLI) prepareProbe(network *networkFlags, source sourceFlags, args []string, targets ...string) (probe.Client, []model.Proxy, int) {
	cfg, err := network.load(targets...)
	if err != nil {
		return probe.Client{}, nil, c.usageError(err)
	}
	checker, err := newToolChecker(cfg)
	if err != nil {
		return probe.Client{}, nil, c.usageError(err)
	}
	proxies, err := c.loadProxies(args, source)
	if err == nil {
		err = concrete(proxies)
	}
	if err != nil {
		return probe.Client{}, nil, c.usageError(err)
	}
	return newProbe(checker), proxies, ExitOK
}

func (c CLI) progress(format string, args ...any) {
	if c.ErrorTerminal {
		fmt.Fprintf(c.Stderr, clearLine+format, args...)
	}
}

func (c CLI) clearProgress() {
	if c.ErrorTerminal {
		fmt.Fprint(c.Stderr, clearLine)
	}
}

func writeSpeed(out io.Writer, reports []probe.SpeedReport, style ui.Style) error {
	table := ui.NewTable("PROXY", "LATENCY", "JITTER", "DOWN", "UP", "SETUP", "RESULT").AlignRight(1, 2, 3, 4, 5)
	number := func(format string, value float64) string {
		if value == 0 {
			return "-"
		}
		return fmt.Sprintf(format, value)
	}
	for _, report := range reports {
		result := ui.Cell{Text: "ok", Paint: style.Green}
		if report.Status != "ok" {
			result = ui.Cell{Text: report.Code, Paint: style.Red}
		}
		table.Add(ui.Cell{Text: report.Proxy}, ui.Cell{Text: number("%.1f ms", report.LatencyMS)}, ui.Cell{Text: number("%.1f ms", report.JitterMS)},
			ui.Cell{Text: number("%.1f Mbps", report.DownloadMbps)}, ui.Cell{Text: number("%.1f Mbps", report.UploadMbps)}, ui.Cell{Text: number("%.0f ms", report.SetupMS)}, result)
	}
	return table.Write(out, style)
}

func (c CLI) leak(args []string) int {
	fs, buf := c.newFlagSet("leak")
	var source sourceFlags
	var network networkFlags
	source.register(fs, "http")
	network.register(fs, 30*time.Second)
	echo := fs.String("echo-url", defaultEchoURL, "plain HTTP URL that returns the request headers and address as JSON")
	secure := fs.String("tls-url", defaultSecureURL, "HTTPS URL used to detect TLS interception (empty skips it)")
	baseline := fs.String("baseline-ip", "", "public IP of this host; otherwise the echo service is asked directly")
	concurrency := fs.Int("concurrency", 8, "proxies tested at once")
	jsonOut := fs.Bool("json", false, "emit one JSON object per proxy")
	fs.Usage = usage(fs, "leak [options] PROXY|FILE|- ...", "Check whether proxies expose your address, identify themselves, change requests, or intercept TLS.",
		"Exit code 5 means that a proxy leaks or that none could be tested.\n", "netvex leak http://192.0.2.1:8080", "netvex leak --echo-url http://echo.example/ --json proxies.txt")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	if *concurrency < 1 || *concurrency > 256 {
		return c.usageError(errors.New("concurrency must be between 1 and 256"))
	}
	if parsed, err := url.Parse(*echo); err != nil || parsed.Scheme != "http" {
		return c.usageError(errors.New("echo-url must use http, because proxies cannot alter https requests"))
	}
	options := probe.LeakOptions{Echo: *echo, Secure: *secure}
	targets := []string{*echo}
	if *secure != "" {
		if !strings.HasPrefix(*secure, "https://") {
			return c.usageError(errors.New("tls-url must use https"))
		}
		targets = append(targets, *secure)
	}
	if *baseline != "" {
		address, err := netip.ParseAddr(*baseline)
		if err != nil {
			return c.usageError(errors.New("baseline-ip must be an IP address"))
		}
		options.Baseline = address
	}
	client, proxies, code := c.prepareProbe(&network, source, fs.Args(), targets...)
	if code != ExitOK {
		return code
	}
	ctx, stop := interruptible()
	defer stop()
	c.measureBaseline(ctx, client, network.timeout, &options)
	style, clean, leaking := c.style(c.IsTerminal), false, false
	err := forEach(ctx, proxies, *concurrency, func(ctx context.Context, proxy model.Proxy) probe.LeakReport {
		ctx, cancel := context.WithTimeout(ctx, network.timeout)
		defer cancel()
		return client.Leak(ctx, proxy, options)
	}, func(report probe.LeakReport) error {
		clean = clean || report.Verdict != probe.VerdictError
		leaking = leaking || report.Verdict == probe.VerdictLeaking
		if *jsonOut {
			return writeJSONLine(c.Stdout, report)
		}
		return writeLeak(c.Stdout, report, style)
	})
	return c.finishEach(err, clean && !leaking)
}

func (c CLI) measureBaseline(ctx context.Context, client probe.Client, timeout time.Duration, options *probe.LeakOptions) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if !options.Baseline.IsValid() {
		address, err := client.Baseline(ctx, options.Echo)
		if err != nil {
			fmt.Fprintln(c.Stderr, "warning: the public address of this host could not be determined, so exposure of it cannot be checked; pass --baseline-ip")
		}
		options.Baseline = address
	}
	if options.Secure != "" {
		certificate, err := client.Certificate(ctx, options.Secure)
		if err != nil {
			fmt.Fprintln(c.Stderr, "warning: no direct TLS connection to compare certificates with")
		}
		options.DirectCertificate = certificate
	}
}

func writeLeak(out io.Writer, report probe.LeakReport, style ui.Style) error {
	var text strings.Builder
	verdict := map[string]func(string) string{probe.VerdictClean: style.Green, probe.VerdictWarning: style.Yellow}[report.Verdict]
	if verdict == nil {
		verdict = style.Red
	}
	fmt.Fprintf(&text, "%s  %s", style.Bold(report.Proxy), verdict(report.Verdict))
	if report.ExitIP != "" {
		fmt.Fprintf(&text, "  exit %s", report.ExitIP)
	}
	fmt.Fprintln(&text)
	for _, finding := range report.Findings {
		mark := map[probe.Severity]string{probe.SeverityPass: style.Green("✓"), probe.SeverityWarn: style.Yellow("!"), probe.SeverityLeak: style.Red("✗")}[finding.Severity]
		if mark == "" {
			mark = style.Dim("-")
		}
		fmt.Fprintf(&text, "  %s %-18s %s\n", mark, finding.Check, finding.Detail)
	}
	writeFailure(&text, report.Code, report.Message, style)
	_, err := fmt.Fprintln(out, text.String())
	return err
}

// writeFailure adds the explanation of a failure code to a text report.
func writeFailure(out io.Writer, code, message string, style ui.Style) {
	if code == "" {
		return
	}
	if explanation, ok := diagnose.Explain(code); ok {
		fmt.Fprintf(out, "  %s  %s\n  try: %s\n", style.Red(code), explanation.Meaning, explanation.Advice)
		return
	}
	fmt.Fprintf(out, "  %s  %s\n", style.Red(code), message)
}

func (c CLI) udp(args []string) int {
	fs, buf := c.newFlagSet("udp")
	var source sourceFlags
	var network networkFlags
	source.register(fs, "socks5")
	network.register(fs, 3*time.Second)
	resolver := fs.String("resolver", "1.1.1.1:53", "DNS server queried through the proxy, as IP:port")
	name := fs.String("name", "example.com", "name to look up")
	count := fs.Int("count", 5, "queries per proxy (1..1000)")
	concurrency := fs.Int("concurrency", 8, "proxies tested at once")
	jsonOut := fs.Bool("json", false, "emit one JSON object per proxy")
	fs.Usage = usage(fs, "udp [options] PROXY|FILE|- ...", "Prove that SOCKS5 proxies relay UDP by sending real DNS queries, and measure loss.", "",
		"netvex udp socks5://user:pass@192.0.2.1:1080", "netvex udp --count 20 --resolver 9.9.9.9:53 proxies.txt")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	if *count < 1 || *count > 1000 || *concurrency < 1 || *concurrency > 256 {
		return c.usageError(errors.New("count or concurrency is outside its limits"))
	}
	server, err := netip.ParseAddrPort(*resolver)
	if err != nil || server.Port() == 0 {
		return c.usageError(errors.New("resolver must be an IP address and port such as 1.1.1.1:53"))
	}
	if !probe.ValidDNSName(*name) {
		return c.usageError(errors.New("name is not a valid DNS name"))
	}
	// The resolver goes through the destination policy like any other target.
	client, proxies, code := c.prepareProbe(&network, source, fs.Args(), "http://"+server.String()+"/")
	if code != ExitOK {
		return code
	}
	ctx, stop := interruptible()
	defer stop()
	if _, err := client.Policy.Resolve(ctx, "http://"+server.String()+"/"); err != nil {
		return c.usageError(err)
	}
	options := probe.UDPOptions{Resolver: server, Name: *name, Count: *count, Timeout: network.timeout}
	style, succeeded := c.style(c.IsTerminal), false
	table := ui.NewTable("PROXY", "UDP", "LOSS", "RTT", "JITTER", "DETAIL").AlignRight(2, 3, 4)
	err = forEach(ctx, proxies, *concurrency, func(ctx context.Context, proxy model.Proxy) probe.UDPReport {
		return client.UDP(ctx, proxy, options)
	}, func(report probe.UDPReport) error {
		succeeded = succeeded || report.Status == "relayed"
		if *jsonOut {
			return writeJSONLine(c.Stdout, report)
		}
		status := ui.Cell{Text: report.Status, Paint: style.Green}
		loss, rtt, jitter := "-", "-", "-"
		if report.Status != "relayed" {
			status.Paint = style.Red
		} else {
			loss, rtt, jitter = fmt.Sprintf("%.0f%%", report.LossPercent), fmt.Sprintf("%.0f ms", report.RTTMS), fmt.Sprintf("%.1f ms", report.JitterMS)
		}
		table.Add(ui.Cell{Text: report.Proxy}, status, ui.Cell{Text: loss}, ui.Cell{Text: rtt}, ui.Cell{Text: jitter}, ui.Cell{Text: report.Code})
		return nil
	})
	if !*jsonOut {
		if writeErr := table.Write(c.Stdout, style); writeErr != nil {
			return c.operationalError(writeErr)
		}
	}
	return c.finishEach(err, succeeded)
}

type chainHop struct {
	Proxy       string  `json:"proxy"`
	Status      string  `json:"status"`
	ConnectMS   float64 `json:"connect_ms,omitempty"`
	NegotiateMS float64 `json:"negotiate_ms,omitempty"`
	Auth        string  `json:"authentication,omitempty"`
	Code        string  `json:"code,omitempty"`
}

type chainReport struct {
	Target     string     `json:"target"`
	Status     string     `json:"status"`
	Hops       []chainHop `json:"hops"`
	HTTPStatus int        `json:"http_status,omitempty"`
	TotalMS    float64    `json:"total_ms"`
	Code       string     `json:"code,omitempty"`
	Message    string     `json:"message,omitempty"`
}

func (c CLI) chain(args []string) int {
	fs, buf := c.newFlagSet("chain")
	var source sourceFlags
	var network networkFlags
	source.register(fs, "http")
	network.register(fs, 30*time.Second)
	target := fs.String("target", "https://example.com/", "URL requested through the complete chain")
	remoteDNS := fs.Bool("allow-remote-dns", false, "let the last proxy resolve the target")
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Usage = usage(fs, "chain [options] FIRST SECOND ...", "Connect through several proxies in order and report which hop fails.",
		"Each hop sees only its neighbors. Use netvex serve --via to run traffic through a chain.\n", "netvex chain socks5://192.0.2.1:1080 http://198.51.100.7:8080")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	cfg, err := network.load(*target)
	if err != nil {
		return c.usageError(err)
	}
	checker, err := newToolChecker(cfg)
	if err != nil {
		return c.usageError(err)
	}
	if fs.NArg() == 0 {
		return c.usageError(errors.New("chain needs proxies as arguments, in the order they are crossed"))
	}
	hops, err := c.loadChain(fs.Args(), source)
	if err != nil {
		return c.usageError(err)
	}
	client := newProbe(checker)
	client.Hops, client.RemoteDNS = hops, *remoteDNS
	ctx, stop := interruptible()
	defer stop()
	report := runChain(ctx, client, *target, network.timeout)
	if *jsonOut {
		if err := writeJSONLine(c.Stdout, report); err != nil {
			return c.operationalError(err)
		}
	} else if err := writeChain(c.Stdout, report, c.style(c.IsTerminal)); err != nil {
		return c.operationalError(err)
	}
	return c.finishEach(ctx.Err(), report.Status == "ok")
}

func runChain(ctx context.Context, client probe.Client, target string, timeout time.Duration) (report chainReport) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	report = chainReport{Target: target, Status: "ok"}
	start := time.Now()
	defer func() { report.TotalMS = float64(time.Since(start).Microseconds()) / 1000 }()
	var hops []protocol.Hop
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: client.TLSConfig, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		conn, reported, err := client.Dial(ctx, address)
		hops = reported
		return conn, err
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err == nil {
		var response *http.Response
		if response, err = transport.RoundTrip(request); err == nil {
			report.HTTPStatus = response.StatusCode
			_ = response.Body.Close()
		}
	}
	if err != nil {
		report.Status = "failed"
		report.Code, report.Message = probe.Describe(err)
	}
	for index, hop := range hops {
		item := chainHop{Proxy: hop.Proxy, Status: "ok", NegotiateMS: float64((hop.ProxyTLS + hop.Negotiate).Microseconds()) / 1000, Auth: hop.AuthMethod}
		if index == 0 {
			item.ConnectMS = float64(hop.Connect.Microseconds()) / 1000
		}
		switch {
		case hop.Err != nil:
			item.Status = "failed"
			item.Code, _ = probe.Describe(hop.Err)
		case !hop.Reached:
			item.Status = "not reached"
		}
		report.Hops = append(report.Hops, item)
	}
	return report
}

func writeChain(out io.Writer, report chainReport, style ui.Style) error {
	var text strings.Builder
	fmt.Fprintln(&text, "this host")
	for _, hop := range report.Hops {
		mark := style.Green("✓")
		detail := fmt.Sprintf("%.0f ms", hop.ConnectMS+hop.NegotiateMS)
		switch hop.Status {
		case "failed":
			mark, detail = style.Red("✗"), hop.Code
		case "not reached":
			mark, detail = style.Dim("-"), "not reached"
		}
		fmt.Fprintf(&text, "  %s %s  %s\n", mark, hop.Proxy, detail)
	}
	if report.Status == "ok" {
		fmt.Fprintf(&text, "  %s %s  HTTP %d\n%s in %.0f ms\n", style.Green("✓"), report.Target, report.HTTPStatus, style.Green("works"), report.TotalMS)
	} else {
		fmt.Fprintf(&text, "  %s %s\n", style.Dim("-"), report.Target)
		writeFailure(&text, report.Code, report.Message, style)
	}
	_, err := io.WriteString(out, text.String())
	return err
}
