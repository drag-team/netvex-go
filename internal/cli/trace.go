package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/drag-team/netvex-go/internal/diagnose"
	"github.com/drag-team/netvex-go/internal/engine"
	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/ui"
)

type traceStep struct {
	Name   string  `json:"name"`
	Status string  `json:"status"`
	MS     float64 `json:"ms,omitempty"`
	Detail string  `json:"detail,omitempty"`
}

type traceReport struct {
	Proxy     string                `json:"proxy"`
	Protocol  model.Protocol        `json:"protocol"`
	Target    string                `json:"target"`
	Status    model.Status          `json:"status"`
	ExitIP    string                `json:"exit_ip,omitempty"`
	TotalMS   float64               `json:"total_ms"`
	Steps     []traceStep           `json:"steps"`
	Code      string                `json:"code,omitempty"`
	Message   string                `json:"message,omitempty"`
	Diagnosis *diagnose.Explanation `json:"diagnosis,omitempty"`
}

func (c CLI) trace(args []string) int {
	fs, buf := c.newFlagSet("trace")
	var source sourceFlags
	var network networkFlags
	source.register(fs, "auto")
	network.register(fs, 20*time.Second)
	target := fs.String("target", "https://example.com/", "destination URL requested through the proxy")
	remoteDNS := fs.Bool("allow-remote-dns", false, "send hostnames to the proxy instead of approved addresses")
	concurrency := fs.Int("concurrency", 4, "proxies traced at once")
	jsonOut := fs.Bool("json", false, "emit one JSON object per proxy")
	fs.Usage = usage(fs, "trace [options] PROXY|FILE|- ...", "Follow one request through a proxy step by step and explain where it fails.", "",
		"netvex trace socks5://192.0.2.1:1080", "netvex trace --target https://api.example/health 192.0.2.1:8080")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	if *concurrency < 1 || *concurrency > 256 {
		return c.usageError(errors.New("concurrency must be between 1 and 256"))
	}
	cfg, err := network.load(*target)
	if err != nil {
		return c.usageError(err)
	}
	override(&cfg.AllowRemoteDNS, *remoteDNS, *remoteDNS)
	cfg.Repeat, cfg.MinSuccessRate, cfg.RotationSamples, cfg.TargetMatrix = 1, 1, 0, false
	cfg.RequestTimeout = network.timeout
	cfg.ConnectTimeout = min(cfg.ConnectTimeout, cfg.RequestTimeout)
	checker, err := newToolChecker(cfg)
	if err != nil {
		return c.usageError(err)
	}
	proxies, err := c.loadProxies(fs.Args(), source)
	if err != nil {
		return c.usageError(err)
	}
	ctx, stop := interruptible()
	defer stop()
	style, succeeded := c.style(c.IsTerminal), false
	err = forEach(ctx, proxies, *concurrency, func(ctx context.Context, proxy model.Proxy) traceReport {
		return traceProxy(ctx, checker, proxy)
	}, func(report traceReport) error {
		succeeded = succeeded || report.Status == model.StatusOK
		if *jsonOut {
			return writeJSONLine(c.Stdout, report)
		}
		return writeTrace(c.Stdout, report, style)
	})
	return c.finishEach(err, succeeded)
}

func traceProxy(ctx context.Context, checker *engine.Checker, proxy model.Proxy) traceReport {
	lookup := traceLookup(ctx, proxy.Host)
	result := checker.Check(ctx, proxy)
	report := traceReport{Proxy: result.Proxy, Protocol: result.Protocol, Status: result.Status}
	if lookup != nil {
		report.Steps = append(report.Steps, *lookup)
	}
	if len(result.Observations) == 0 {
		return report
	}
	observation := result.Observations[len(result.Observations)-1]
	if proxy.Protocol = observation.Protocol; proxy.Protocol != "" && proxy.Protocol != model.ProtocolAuto {
		report.Proxy = proxy.SafeURI()
	}
	report.Protocol, report.Target, report.Status = observation.Protocol, observation.Target, observation.Status
	report.ExitIP, report.TotalMS = observation.ExitIP, observation.Timings.TotalMS
	report.Steps = append(report.Steps, observedSteps(observation)...)
	if observation.Status != model.StatusOK {
		report.Code, report.Message = observation.Code, observation.Message
		if explanation, ok := diagnose.Explain(observation.Code); ok {
			report.Diagnosis = &explanation
		}
	}
	return report
}

// traceLookup resolves a proxy hostname separately, because providers often publish
// several gateways under one name and the engine reports only the final dial.
func traceLookup(ctx context.Context, host string) *traceStep {
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	step := &traceStep{Name: "proxy lookup", Status: "ok", MS: float64(time.Since(start).Microseconds()) / 1000}
	if err != nil {
		step.Status, step.Detail = "failed", "name not resolved"
		return step
	}
	names := make([]string, 0, 4)
	for index, address := range addresses {
		if index == 3 {
			names = append(names, fmt.Sprintf("and %d more", len(addresses)-3))
			break
		}
		names = append(names, address.Unmap().String())
	}
	step.Detail = strings.Join(names, ", ")
	return step
}

func observedSteps(o model.Observation) []traceStep {
	type stage struct {
		at      model.Stage
		name    string
		ms      float64
		detail  string
		applies bool
	}
	tunnelDetail := ""
	if o.ProxyAuthentication != "" && o.ProxyAuthentication != "none" {
		tunnelDetail = "authenticated with " + o.ProxyAuthentication
	}
	response := ""
	if o.HTTPStatus != 0 {
		response = fmt.Sprintf("HTTP %d", o.HTTPStatus)
	}
	body := ""
	if o.BodyBytes > 0 {
		body = ui.Bytes(o.BodyBytes)
	}
	secureTarget := strings.HasPrefix(o.Target, "https://")
	stages := []stage{
		{model.StagePolicy, "policy", 0, "", o.Stage == model.StagePolicy},
		{model.StageResolve, "target lookup", o.Timings.DNSMS, o.ResolvedIP, true},
		{model.StageConnect, "tcp connect", o.Timings.ConnectMS, "", true},
		{model.StageProxyTLS, "proxy tls", o.Timings.ProxyTLSMS, tlsDetail(o.ProxyTLS), o.Protocol == model.ProtocolHTTPS},
		{model.StageNegotiate, "login", 0, "", o.Stage == model.StageNegotiate},
		{model.StageTunnel, "tunnel", o.Timings.TunnelMS, tunnelDetail, true},
		{model.StageTLS, "target tls", o.Timings.TLSMS, tlsDetail(o.DestinationTLS), secureTarget},
		{model.StageRequest, "request", 0, "", o.Stage == model.StageRequest},
		{model.StageResponse, "first byte", o.Timings.TTFBMS, response, true},
		{model.StageComplete, "body", o.Timings.BodyMS, body, true},
	}
	var steps []traceStep
	for _, current := range stages {
		if !current.applies {
			continue
		}
		if current.at == o.Stage && o.Status != model.StatusOK {
			return append(steps, traceStep{Name: current.name, Status: "failed", MS: current.ms, Detail: current.detail})
		}
		steps = append(steps, traceStep{Name: current.name, Status: "ok", MS: current.ms, Detail: current.detail})
	}
	return steps
}

func tlsDetail(info *model.TLSInfo) string {
	if info == nil {
		return ""
	}
	detail := info.Version
	if !info.CertificateExpiry.IsZero() {
		detail += ", certificate until " + info.CertificateExpiry.Format(time.DateOnly)
	}
	return detail
}

func writeTrace(out io.Writer, report traceReport, style ui.Style) error {
	var text strings.Builder
	fmt.Fprintf(&text, "%s  %s\n", style.Bold(report.Proxy), style.Dim("to "+report.Target))
	longest := 0.0
	for _, step := range report.Steps {
		longest = max(longest, step.MS)
	}
	for _, step := range report.Steps {
		mark, timing := style.Green("✓"), "       -"
		if step.Status != "ok" {
			mark = style.Red("✗")
		}
		if step.MS > 0 {
			timing = fmt.Sprintf("%5.0f ms", step.MS)
		}
		bar := ui.Bar(step.MS, longest, 24)
		line := fmt.Sprintf("  %s %-14s %s  %s%s  %s", mark, step.Name, timing, style.Cyan(bar), strings.Repeat(" ", 24-len([]rune(bar))), step.Detail)
		fmt.Fprintln(&text, strings.TrimRight(line, " "))
	}
	switch {
	case report.Status == model.StatusOK:
		fmt.Fprintf(&text, "  %s in %.0f ms over %s", style.Green("works"), report.TotalMS, report.Protocol)
		if report.ExitIP != "" {
			fmt.Fprintf(&text, ", exit %s", report.ExitIP)
		}
		fmt.Fprintln(&text)
	case report.Diagnosis != nil:
		fmt.Fprintf(&text, "  %s  %s\n", style.Red(report.Code), report.Diagnosis.Meaning)
		fmt.Fprintf(&text, "  cause: %s\n  try:   %s\n", report.Diagnosis.Origin, report.Diagnosis.Advice)
	default:
		fmt.Fprintf(&text, "  %s  %s\n", style.Red(string(report.Status)), report.Message)
	}
	_, err := fmt.Fprintln(out, text.String())
	return err
}

func (c CLI) explain(args []string) int {
	fs, buf := c.newFlagSet("explain")
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Usage = usage(fs, "explain [CODE ...]", "Explain failure codes and what to do about them. Without a code it lists all of them.", "", "netvex explain connect_rejected")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	entries := diagnose.All()
	if fs.NArg() > 0 {
		entries = entries[:0]
		for _, code := range fs.Args() {
			entry, ok := diagnose.Explain(code)
			if !ok {
				return c.usageError(fmt.Errorf("unknown code %q; run netvex explain for the list", code))
			}
			entries = append(entries, entry)
		}
	}
	if *jsonOut {
		encoder := json.NewEncoder(c.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(entries); err != nil {
			return c.operationalError(err)
		}
		return ExitOK
	}
	style := c.style(c.IsTerminal)
	if fs.NArg() == 0 {
		table := ui.NewTable("CODE", "CAUSE", "MEANING")
		for _, entry := range entries {
			table.Add(ui.Cell{Text: entry.Code, Paint: style.Cyan}, ui.Cell{Text: string(entry.Origin)}, ui.Cell{Text: entry.Meaning})
		}
		if err := table.Write(c.Stdout, style); err != nil {
			return c.operationalError(err)
		}
		return ExitOK
	}
	for _, entry := range entries {
		if _, err := fmt.Fprintf(c.Stdout, "%s\n  %s\n  cause: %s\n  try:   %s\n", style.Bold(entry.Code), entry.Meaning, entry.Origin, entry.Advice); err != nil {
			return c.operationalError(err)
		}
	}
	return ExitOK
}
