package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/drag-team/netvex-go/internal/mock"
	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/policy"
	"github.com/drag-team/netvex-go/internal/protocol"
)

func start(t *testing.T, options mock.Options) (model.Proxy, *mock.Server) {
	t.Helper()
	server, err := mock.New(options)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(ctx, listener) }()
	t.Cleanup(func() { cancel(); <-done })
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	number, _ := strconv.Atoi(port)
	return model.Proxy{Protocol: model.Protocol(options.Kind), Host: "127.0.0.1", Port: uint16(number), Credentials: options.Auth}, server
}

func client(trusted ...*mock.Server) Client {
	roots := x509.NewCertPool()
	for _, server := range trusted {
		roots.AppendCertsFromPEM(server.CertificatePEM())
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	return Client{Connector: protocol.Connector{ConnectTimeout: time.Second, TLSConfig: config}, Policy: policy.New(true, []string{"127.0.0.1"}), TLSConfig: config}
}

func bounded(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func severities(report LeakReport) map[string]Severity {
	found := map[string]Severity{}
	for _, finding := range report.Findings {
		found[finding.Check] = finding.Severity
	}
	return found
}

func TestLeakDistinguishesCleanAndTransparentProxies(t *testing.T) {
	home := netip.MustParseAddr("127.0.0.1")
	for _, kind := range []mock.Kind{mock.KindHTTP, mock.KindSOCKS5} {
		proxy, server := start(t, mock.Options{Kind: kind, Auth: &model.Credentials{Username: "u", Password: "secret"}})
		probe := client(server)
		direct, err := probe.through(proxy).Certificate(bounded(t), "https://127.0.0.1/")
		if err != nil {
			t.Fatal(err)
		}
		report := probe.Leak(bounded(t), proxy, LeakOptions{Echo: "http://127.0.0.1/", Secure: "https://127.0.0.1/", Baseline: home, DirectCertificate: direct})
		if report.Verdict != VerdictClean || report.ExitIP != "203.0.113.10" || severities(report)["tls_interception"] != SeverityPass {
			t.Fatalf("%s: %+v", kind, report)
		}
		if encoded, _ := json.Marshal(report); strings.Contains(string(encoded), "secret") {
			t.Fatalf("credentials leaked: %s", encoded)
		}
	}
	proxy, server := start(t, mock.Options{Kind: mock.KindHTTP, Transparent: true})
	report := client(server).Leak(bounded(t), proxy, LeakOptions{Echo: "http://127.0.0.1/", Baseline: home})
	found := severities(report)
	if report.Verdict != VerdictLeaking || found["real_ip"] != SeverityLeak || found["proxy_headers"] != SeverityWarn {
		t.Fatalf("%+v", report)
	}
}

func TestLeakDetectsInterceptionAndOwnAddress(t *testing.T) {
	proxy, _ := start(t, mock.Options{Kind: mock.KindHTTP, ExitIP: "198.51.100.4"})
	_, stranger := start(t, mock.Options{Kind: mock.KindHTTP})
	report := client(stranger).Leak(bounded(t), proxy, LeakOptions{Echo: "http://127.0.0.1/", Secure: "https://127.0.0.1/", Baseline: netip.MustParseAddr("198.51.100.4")})
	found := severities(report)
	if found["tls_interception"] != SeverityLeak || found["real_ip"] != SeverityLeak {
		t.Fatalf("%+v", report)
	}
}

func TestLeakReportsFailuresByCause(t *testing.T) {
	account := &model.Credentials{Username: "u", Password: "p"}
	proxy, server := start(t, mock.Options{Kind: mock.KindHTTP, Auth: account})
	proxy.Credentials = nil
	if report := client(server).Leak(bounded(t), proxy, LeakOptions{Echo: "http://127.0.0.1/"}); report.Verdict != VerdictError || report.Code != "proxy_auth_required" {
		t.Fatalf("%+v", report)
	}
	if report := client(server).Leak(bounded(t), proxy, LeakOptions{Echo: "http://10.0.0.1/"}); report.Code != "destination_blocked" {
		t.Fatalf("a host outside the policy was contacted: %+v", report)
	}
	proxy.Credentials = account
	if report := client(server).Leak(bounded(t), proxy, LeakOptions{Echo: "http://127.0.0.1/bytes/5"}); report.Code != "echo_invalid" {
		t.Fatalf("%+v", report)
	}
	if report := client(server).Leak(bounded(t), proxy, LeakOptions{Echo: "http://127.0.0.1/status/503"}); report.Code != "http_status" {
		t.Fatalf("%+v", report)
	}
}

func TestLastEchoedAddressWins(t *testing.T) {
	// A forged forwarding header is listed first by services that trust it.
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"origin":"192.0.2.1, 198.51.100.9","headers":{}}`)
	}))
	defer echo.Close()
	address, err := client().Baseline(bounded(t), echo.URL)
	if err != nil || address.String() != "198.51.100.9" {
		t.Fatalf("address=%s err=%v", address, err)
	}
}

func TestSpeedMeasuresBothDirections(t *testing.T) {
	proxy, server := start(t, mock.Options{Kind: mock.KindSOCKS5})
	options := SpeedOptions{Download: "http://127.0.0.1/bytes/{bytes}", Upload: "http://127.0.0.1/upload", Bytes: 1 << 20, Pings: 4, Streams: 2, Duration: 5 * time.Second, Timeout: 5 * time.Second}
	report := client(server).Speed(bounded(t), &proxy, options)
	if report.Status != "ok" || report.DownBytes != 1<<20 || report.UpBytes != 1<<20 || report.DownloadMbps <= 0 || report.UploadMbps <= 0 {
		t.Fatalf("%+v", report)
	}
}

func TestLatencyIsMeasuredPerRequest(t *testing.T) {
	// The delay is far above the resolution of coarse system clocks.
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(50 * time.Millisecond) }))
	defer target.Close()
	var report SpeedReport
	options := SpeedOptions{Download: target.URL + "/{bytes}", Pings: 3, Timeout: 5 * time.Second}
	if err := measureLatency(bounded(t), target.Client(), options, &report); err != nil {
		t.Fatal(err)
	}
	if report.LatencyMinMS < 30 || report.LatencyMS < report.LatencyMinMS || report.LatencyMaxMS < report.LatencyMS || report.SetupMS < 30 {
		t.Fatalf("%+v", report)
	}
}

func TestSpeedRespectsTheTimeBudget(t *testing.T) {
	proxy, server := start(t, mock.Options{Kind: mock.KindHTTP, Bandwidth: 200_000})
	options := SpeedOptions{Download: "http://127.0.0.1/bytes/{bytes}", Bytes: 1 << 30, Pings: 1, Streams: 1, Duration: 400 * time.Millisecond, Timeout: 5 * time.Second}
	begin := time.Now()
	report := client(server).Speed(bounded(t), &proxy, options)
	if report.Status != "ok" || report.DownloadMbps < 0.3 || report.DownloadMbps > 4 {
		t.Fatalf("%+v", report)
	}
	if elapsed := time.Since(begin); elapsed > 4*time.Second {
		t.Fatalf("took %s", elapsed)
	}
}

func TestSpeedFailsOnErrorsAndTruncation(t *testing.T) {
	options := SpeedOptions{Download: "http://127.0.0.1/status/500", Bytes: 1000, Pings: 1, Streams: 1, Duration: time.Second, Timeout: 2 * time.Second}
	proxy, server := start(t, mock.Options{Kind: mock.KindHTTP})
	if report := client(server).Speed(bounded(t), &proxy, options); report.Status != "failed" || report.Code != "http_status" {
		t.Fatalf("%+v", report)
	}
	proxy, server = start(t, mock.Options{Kind: mock.KindHTTP, DropAfter: 20_000})
	options.Download, options.Bytes = "http://127.0.0.1/bytes/{bytes}", 1<<20
	if report := client(server).Speed(bounded(t), &proxy, options); report.Status != "failed" {
		t.Fatalf("a cut transfer looked complete: %+v", report)
	}
}

func TestUDPProvesDeliveryBothWays(t *testing.T) {
	proxy, server := start(t, mock.Options{Kind: mock.KindSOCKS5, Auth: &model.Credentials{Username: "u", Password: "p"}})
	options := UDPOptions{Resolver: netip.MustParseAddrPort("192.0.2.53:53"), Name: "example.com", Count: 3, Timeout: 2 * time.Second}
	report := client(server).UDP(bounded(t), proxy, options)
	if report.Status != "relayed" || report.Received != 3 || report.LossPercent != 0 {
		t.Fatalf("%+v", report)
	}
	proxy.Protocol = model.ProtocolHTTP
	if report := client(server).UDP(bounded(t), proxy, options); report.Status != "failed" || report.Code != "udp_requires_socks5" {
		t.Fatalf("%+v", report)
	}
}

// TestUDPAcceptedButNotRelayed covers the common proxy that allows the command and
// then discards every datagram.
func TestUDPAcceptedButNotRelayed(t *testing.T) {
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer sink.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.ReadFull(conn, make([]byte, 3))
		_, _ = conn.Write([]byte{5, 0})
		_, _ = io.ReadFull(conn, make([]byte, 10))
		port := sink.LocalAddr().(*net.UDPAddr).Port
		_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
		_, _ = io.Copy(io.Discard, conn)
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	report := client().UDP(bounded(t), model.Proxy{Protocol: model.ProtocolSOCKS5, Host: "127.0.0.1", Port: uint16(port)}, UDPOptions{Resolver: netip.MustParseAddrPort("192.0.2.53:53"), Name: "example.com", Count: 2, Timeout: 100 * time.Millisecond})
	if report.Status != "blocked" || report.Code != "udp_no_reply" || report.Sent != 2 || report.LossPercent != 100 {
		t.Fatalf("%+v", report)
	}
}

func TestSummarizeLatency(t *testing.T) {
	var report SpeedReport
	summarizeLatency([]float64{10, 30, 20, 40}, &report)
	if report.LatencyMS != 25 || report.LatencyMinMS != 10 || report.LatencyMaxMS != 40 || report.JitterMS < 16.6 || report.JitterMS > 16.7 {
		t.Fatalf("%+v", report)
	}
}

func TestValidDNSName(t *testing.T) {
	for name, want := range map[string]bool{"example.com": true, "example.com.": true, "": false, ".": false, "a..b": false, strings.Repeat("a", 64) + ".com": false, strings.Repeat("a.", 130): false} {
		if ValidDNSName(name) != want {
			t.Errorf("ValidDNSName(%q)=%v", name, !want)
		}
	}
}
