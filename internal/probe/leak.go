package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/drag-team/netvex-go/internal/buildinfo"
	"github.com/drag-team/netvex-go/internal/engine"
	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/protocol"
)

type Severity string

const (
	SeverityPass Severity = "pass"
	SeverityInfo Severity = "info"
	SeverityWarn Severity = "warn"
	SeverityLeak Severity = "leak"
	SeveritySkip Severity = "skip"
)

const (
	VerdictClean   = "clean"
	VerdictWarning = "warning"
	VerdictLeaking = "leaking"
	VerdictError   = "error"

	markerHeader = "X-Netvex-Marker"
	maxEchoBytes = 256 << 10
)

// Finding is the outcome of one check.
type Finding struct {
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Detail   string   `json:"detail"`
}

type LeakReport struct {
	Proxy    string    `json:"proxy"`
	Verdict  string    `json:"verdict"`
	ExitIP   string    `json:"exit_ip,omitempty"`
	Code     string    `json:"code,omitempty"`
	Message  string    `json:"message,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

type LeakOptions struct {
	// Echo is a plain HTTP URL that answers with the headers and address it saw.
	// Only plain HTTP lets a proxy alter a request, so only it can reveal that.
	Echo string
	// Secure is an HTTPS URL whose certificate is compared with a direct connection.
	Secure string
	// Baseline is this host's public address.
	Baseline netip.Addr
	// DirectCertificate is the fingerprint and issuer seen without a proxy.
	DirectCertificate Certificate
}

type Certificate struct {
	Fingerprint string
	Issuer      string
}

type echoResponse struct {
	ip      string
	headers map[string]string
}

// Baseline asks the echo service for this host's own address.
func (c Client) Baseline(ctx context.Context, echo string) (netip.Addr, error) {
	client, closeIdle := c.through().HTTP()
	defer closeIdle()
	response, err := fetchEcho(ctx, client, echo, false)
	if err != nil {
		return netip.Addr{}, err
	}
	address, err := netip.ParseAddr(response.ip)
	if err != nil {
		return netip.Addr{}, errors.New("echo service did not report an address")
	}
	return address, nil
}

// Certificate returns the verified leaf certificate that target presents.
func (c Client) Certificate(ctx context.Context, target string) (Certificate, error) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "https" {
		return Certificate{}, errors.New("certificate check requires an https URL")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	conn, _, err := c.Dial(ctx, net.JoinHostPort(parsed.Hostname(), port))
	if err != nil {
		return Certificate{}, err
	}
	defer conn.Close()
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.TLSConfig != nil {
		config = c.TLSConfig.Clone()
	}
	config.ServerName = parsed.Hostname()
	secure := tls.Client(conn, config)
	if err := secure.HandshakeContext(ctx); err != nil {
		return Certificate{}, err
	}
	leaf := secure.ConnectionState().PeerCertificates[0]
	digest := sha256.Sum256(leaf.Raw)
	return Certificate{Fingerprint: hex.EncodeToString(digest[:]), Issuer: model.BoundedMessage(leaf.Issuer.String())}, nil
}

// Leak checks what a proxy reveals about its user and whether it alters traffic.
func (c Client) Leak(ctx context.Context, proxy model.Proxy, options LeakOptions) LeakReport {
	report := LeakReport{Proxy: proxy.SafeURI(), Verdict: VerdictClean}
	c = c.through(proxy)
	add := func(check string, severity Severity, format string, args ...any) {
		report.Findings = append(report.Findings, Finding{Check: check, Severity: severity, Detail: model.BoundedMessage(fmt.Sprintf(format, args...))})
	}
	response, err := c.echo(ctx, proxy, options.Echo)
	if err != nil {
		report.Verdict = VerdictError
		report.Code, report.Message = Describe(err)
		return report
	}
	report.ExitIP = response.ip
	checkAddress(add, response, options.Baseline)
	checkHeaders(add, response)
	c.checkDNS(ctx, add, options.Echo)
	c.checkCertificate(ctx, add, options)
	for _, finding := range report.Findings {
		switch {
		case finding.Severity == SeverityLeak:
			report.Verdict = VerdictLeaking
		case finding.Severity == SeverityWarn && report.Verdict == VerdictClean:
			report.Verdict = VerdictWarning
		}
	}
	return report
}

type addFinding func(check string, severity Severity, format string, args ...any)

// echo uses absolute-form requests with HTTP proxies. Tunneled requests would hide
// exactly the header changes this check exists to find.
func (c Client) echo(ctx context.Context, proxy model.Proxy, target string) (echoResponse, error) {
	if proxy.Protocol != model.ProtocolHTTP && proxy.Protocol != model.ProtocolHTTPS {
		client, closeIdle := c.HTTP()
		defer closeIdle()
		return fetchEcho(ctx, client, target, false)
	}
	if _, err := c.Policy.Resolve(ctx, target); err != nil {
		return echoResponse{}, &protocol.Error{Stage: model.StagePolicy, Status: model.StatusPolicyBlock, Code: "destination_blocked", Detail: err.Error(), Err: err}
	}
	transport, err := c.Connector.ForwardTransport(proxy)
	if err != nil {
		return echoResponse{}, err
	}
	defer transport.CloseIdleConnections()
	return fetchEcho(ctx, withoutRedirects(transport), target, proxy.Credentials != nil)
}

func fetchEcho(ctx context.Context, client *http.Client, target string, authenticated bool) (echoResponse, error) {
	request, err := newRequest(ctx, http.MethodGet, target)
	if err != nil {
		return echoResponse{}, err
	}
	request.Header.Set(markerHeader, "intact")
	response, err := client.Do(request)
	if err != nil {
		return echoResponse{}, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusProxyAuthRequired {
		return echoResponse{}, protocol.HTTPProxyAuthError(response, authenticated)
	}
	if response.StatusCode != http.StatusOK {
		return echoResponse{}, &protocol.Error{Stage: model.StageResponse, Status: model.StatusInconclusive, Code: "http_status", Detail: fmt.Sprintf("echo service returned HTTP status %d", response.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxEchoBytes))
	if err != nil {
		return echoResponse{}, err
	}
	var document struct {
		IP      string         `json:"ip"`
		Origin  string         `json:"origin"`
		Headers map[string]any `json:"headers"`
	}
	if json.Unmarshal(body, &document) != nil || document.Headers == nil {
		return echoResponse{}, &protocol.Error{Stage: model.StageResponse, Status: model.StatusInconclusive, Code: "echo_invalid", Detail: "echo service did not return JSON with request headers"}
	}
	result := echoResponse{headers: make(map[string]string, len(document.Headers))}
	for name, value := range document.Headers {
		result.headers[http.CanonicalHeaderKey(name)] = fmt.Sprint(value)
	}
	// Services that trust forwarding headers list the claimed client first and the
	// connecting address last. The connection cannot be forged, so the last one wins.
	addresses := strings.Split(document.IP+","+document.Origin, ",")
	for index := len(addresses) - 1; index >= 0 && result.ip == ""; index-- {
		result.ip = validIP(strings.TrimSpace(addresses[index]))
	}
	return result, nil
}

func checkAddress(add addFinding, response echoResponse, baseline netip.Addr) {
	if !baseline.IsValid() {
		add("real_ip", SeveritySkip, "your public address is unknown; pass --baseline-ip")
		return
	}
	if response.ip == baseline.Unmap().String() {
		add("real_ip", SeverityLeak, "the destination sees your own address")
		return
	}
	var exposing []string
	for name, value := range response.headers {
		// Host names the destination, which may be this host in a lab.
		if name != "Host" && engine.ContainsIP(value, baseline) {
			exposing = append(exposing, name)
		}
	}
	if len(exposing) > 0 {
		sort.Strings(exposing)
		add("real_ip", SeverityLeak, "your address is sent in %s", strings.Join(exposing, ", "))
		return
	}
	add("real_ip", SeverityPass, "your address is not visible to the destination")
}

func checkHeaders(add addFinding, response echoResponse) {
	if evidence := engine.ForwardingEvidence(response.headers); len(evidence) > 0 {
		add("proxy_headers", SeverityWarn, "the request is identifiable as proxied through %s", strings.Join(evidence, ", "))
	} else {
		add("proxy_headers", SeverityPass, "no header reveals a proxy")
	}
	var changed []string
	for name, want := range map[string]string{markerHeader: "intact", "User-Agent": buildinfo.UserAgent()} {
		if response.headers[name] != want {
			changed = append(changed, name)
		}
	}
	if len(changed) > 0 {
		sort.Strings(changed)
		add("request_integrity", SeverityWarn, "the proxy changed or removed %s", strings.Join(changed, ", "))
	} else {
		add("request_integrity", SeverityPass, "request headers arrived unchanged")
	}
}

// checkDNS verifies that the proxy resolves names itself. If it cannot, clients must
// resolve locally and every destination name reaches the local DNS server.
func (c Client) checkDNS(ctx context.Context, add addFinding, echo string) {
	parsed, err := url.Parse(echo)
	if err != nil {
		return
	}
	if _, err := netip.ParseAddr(parsed.Hostname()); err == nil {
		add("remote_dns", SeveritySkip, "the echo URL uses an address instead of a name")
		return
	}
	port := parsed.Port()
	if port == "" {
		port = "80"
	}
	c.RemoteDNS = true
	conn, _, err := c.Dial(ctx, net.JoinHostPort(parsed.Hostname(), port))
	if err != nil {
		code, _ := Describe(err)
		add("remote_dns", SeverityWarn, "the proxy did not accept a hostname (%s); clients must resolve names locally", code)
		return
	}
	_ = conn.Close()
	add("remote_dns", SeverityPass, "the proxy resolves hostnames, so lookups need not leave this host")
}

func (c Client) checkCertificate(ctx context.Context, add addFinding, options LeakOptions) {
	if options.Secure == "" {
		return
	}
	seen, err := c.Certificate(ctx, options.Secure)
	var untrusted *tls.CertificateVerificationError
	switch {
	case errors.As(err, &untrusted):
		add("tls_interception", SeverityLeak, "the proxy presented a certificate that is not trusted for this destination")
	case err != nil:
		code, _ := Describe(err)
		add("tls_interception", SeveritySkip, "no TLS connection could be made through the proxy (%s)", code)
	case options.DirectCertificate.Fingerprint == "":
		add("tls_interception", SeverityInfo, "the certificate is trusted, but no direct connection was available to compare it")
	case seen.Fingerprint == options.DirectCertificate.Fingerprint:
		add("tls_interception", SeverityPass, "the certificate matches a direct connection")
	case seen.Issuer == options.DirectCertificate.Issuer:
		add("tls_interception", SeverityInfo, "a different certificate from the same issuer was served, which is normal for large sites")
	default:
		add("tls_interception", SeverityWarn, "the certificate was issued by %q, but by %q on a direct connection", seen.Issuer, options.DirectCertificate.Issuer)
	}
}
