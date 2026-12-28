package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drag-team/netvex-go/internal/mock"
	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/pool"
	"github.com/drag-team/netvex-go/internal/protocol"
)

type upstream struct {
	proxy  model.Proxy
	server *mock.Server
}

func startMock(t *testing.T, options mock.Options) upstream {
	t.Helper()
	server, err := mock.New(options)
	if err != nil {
		t.Fatal(err)
	}
	listener := listen(t)
	serve(t, func(ctx context.Context) { _ = server.Serve(ctx, listener) })
	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	kind := model.Protocol(options.Kind)
	if options.Kind == mock.KindMixed {
		kind = model.ProtocolHTTP
	}
	return upstream{proxy: model.Proxy{Protocol: kind, Host: host, Port: uint16(port), Credentials: options.Auth}, server: server}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func serve(t *testing.T, run func(context.Context)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("server did not stop")
		}
	})
}

type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) add(event Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recorder) wait(t *testing.T, count int) []Event {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		r.mu.Lock()
		events := append([]Event(nil), r.events...)
		r.mu.Unlock()
		if len(events) >= count {
			return events
		}
	}
	t.Fatalf("never saw %d events", count)
	return nil
}

func startGateway(t *testing.T, options Options, proxies ...model.Proxy) (string, *Server, *recorder) {
	t.Helper()
	events := &recorder{}
	if options.Pool == nil {
		options.Pool = pool.New(proxies, pool.Options{Cooldown: time.Minute, MaxCooldown: time.Minute})
	}
	options.Observe = events.add
	if options.DialTimeout == 0 {
		options.DialTimeout = 2 * time.Second
	}
	server := New(options)
	listener := listen(t)
	serve(t, func(ctx context.Context) {
		if err := server.Serve(ctx, listener); err != nil {
			t.Error(err)
		}
	})
	return listener.Addr().String(), server, events
}

func clientVia(t *testing.T, proxyURL string, authority []byte) *http.Client {
	t.Helper()
	parsed, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(authority)
	transport := &http.Transport{Proxy: http.ProxyURL(parsed), TLSClientConfig: &tls.Config{RootCAs: roots}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

func fetch(t *testing.T, client *http.Client, target string) (int, string) {
	t.Helper()
	response, err := client.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(body)
}

func TestEveryClientProtocolReachesEveryUpstream(t *testing.T) {
	for _, kind := range []mock.Kind{mock.KindHTTP, mock.KindSOCKS4, mock.KindSOCKS5} {
		up := startMock(t, mock.Options{Kind: kind})
		address, _, events := startGateway(t, Options{}, up.proxy)
		for _, scheme := range []string{"http", "socks5"} {
			client := clientVia(t, scheme+"://"+address, up.server.CertificatePEM())
			for _, target := range []string{"https://secure.example/get", "http://plain.example/get"} {
				t.Run(fmt.Sprintf("%s to %s for %s", scheme, kind, target[:5]), func(t *testing.T) {
					status, body := fetch(t, client, target)
					if status != http.StatusOK || !strings.Contains(body, "203.0.113.10") {
						t.Fatalf("status=%d body=%s", status, body)
					}
				})
			}
			client.CloseIdleConnections()
		}
		for _, event := range events.wait(t, 4) {
			if event.Code != "" || event.Attempts != 1 || event.DownBytes == 0 {
				t.Fatalf("event=%+v", event)
			}
		}
	}
}

func TestSecureUpstreamWithCredentials(t *testing.T) {
	up := startMock(t, mock.Options{Kind: mock.KindHTTPS, Auth: &model.Credentials{Username: "user", Password: "p@ss"}})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(up.server.CertificatePEM())
	address, _, events := startGateway(t, Options{Connector: protocol.Connector{TLSConfig: &tls.Config{RootCAs: roots}}}, up.proxy)
	client := clientVia(t, "http://"+address, up.server.CertificatePEM())
	for _, target := range []string{"https://secure.example/get", "http://plain.example/get"} {
		if status, body := fetch(t, client, target); status != http.StatusOK || strings.Contains(body, "Proxy-Authorization") {
			t.Fatalf("status=%d body=%s", status, body)
		}
	}
	client.CloseIdleConnections()
	for _, event := range events.wait(t, 2) {
		if encoded, _ := json.Marshal(event); strings.Contains(string(encoded), "p@ss") || strings.Contains(string(encoded), "p%40ss") {
			t.Fatalf("event leaks the password: %s", encoded)
		}
	}
}

func TestSOCKS4Client(t *testing.T) {
	up := startMock(t, mock.Options{Kind: mock.KindSOCKS5})
	address, _, _ := startGateway(t, Options{}, up.proxy)
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	request := append([]byte{4, 1, 0, 80, 0, 0, 0, 1, 0}, "plain.example\x00"...)
	request = append(request, "GET /ip HTTP/1.1\r\nHost: plain.example\r\nConnection: close\r\n\r\n"...)
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 8)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 90 {
		t.Fatalf("reply=%v err=%v", reply, err)
	}
	body, _ := io.ReadAll(conn)
	if !strings.Contains(string(body), "203.0.113.10") {
		t.Fatalf("body=%s", body)
	}
}

func TestFailoverSkipsBrokenUpstreams(t *testing.T) {
	closed := listen(t)
	dead := model.Proxy{Protocol: model.ProtocolHTTP, Host: "127.0.0.1", Port: uint16(closed.Addr().(*net.TCPAddr).Port)}
	_ = closed.Close()
	rejecting := startMock(t, mock.Options{Kind: mock.KindHTTP, RejectStatus: http.StatusForbidden})
	good := startMock(t, mock.Options{Kind: mock.KindHTTP})
	address, server, events := startGateway(t, Options{Attempts: 3}, dead, rejecting.proxy, good.proxy)
	client := clientVia(t, "http://"+address, good.server.CertificatePEM())
	if status, _ := fetch(t, client, "https://secure.example/get"); status != http.StatusOK {
		t.Fatalf("status=%d", status)
	}
	client.CloseIdleConnections()
	event := events.wait(t, 1)[0]
	if event.Attempts != 3 || len(event.Failures) != 2 || event.Failures[0].Code != "connection_refused" || event.Failures[1].Code != "connect_rejected" {
		t.Fatalf("event=%+v", event)
	}
	if stats := server.Stats(); stats.Pool.Available != 1 || stats.Failed != 0 {
		t.Fatalf("stats=%+v", stats)
	}
}

func TestUnreachableDestinationDoesNotDisableProxies(t *testing.T) {
	up := startMock(t, mock.Options{Kind: mock.KindHTTP, RejectStatus: http.StatusBadGateway})
	address, server, events := startGateway(t, Options{Attempts: 2}, up.proxy)
	client := clientVia(t, "http://"+address, nil)
	if _, err := client.Get("https://down.example/"); err == nil {
		t.Fatal("request through a failing upstream succeeded")
	}
	if event := events.wait(t, 1)[0]; event.Code != "connect_upstream_error" {
		t.Fatalf("event=%+v", event)
	}
	if server.Stats().Pool.Available != 1 {
		t.Fatal("a destination failure disabled the proxy")
	}
}

func TestStateChangingRequestsAreNeverRepeated(t *testing.T) {
	var received int
	var mu sync.Mutex
	broken := listen(t)
	go func() {
		for {
			conn, err := broken.Accept()
			if err != nil {
				return
			}
			request, err := http.ReadRequest(bufio.NewReader(conn))
			if err == nil {
				_, _ = io.Copy(io.Discard, request.Body)
				mu.Lock()
				received++
				mu.Unlock()
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = broken.Close() })
	good := startMock(t, mock.Options{Kind: mock.KindHTTP})
	bad := model.Proxy{Protocol: model.ProtocolHTTP, Host: "127.0.0.1", Port: uint16(broken.Addr().(*net.TCPAddr).Port)}
	address, _, _ := startGateway(t, Options{Attempts: 3}, bad, good.proxy)
	client := clientVia(t, "http://"+address, nil)
	response, err := client.Post("http://plain.example/upload", "text/plain", strings.NewReader("order"))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if response.StatusCode != http.StatusBadGateway || received != 1 || good.server.Accepted.Load() != 0 {
		t.Fatalf("status=%d received=%d other=%d", response.StatusCode, received, good.server.Accepted.Load())
	}
}

func TestSessionsStayOnOneUpstream(t *testing.T) {
	var proxies []model.Proxy
	for index := range 6 {
		proxies = append(proxies, startMock(t, mock.Options{Kind: mock.KindHTTP, ExitIP: fmt.Sprintf("203.0.113.%d", index+1)}).proxy)
	}
	address, _, _ := startGateway(t, Options{Auth: &model.Credentials{Username: "team", Password: "secret"}}, proxies...)
	exits := func(user string) map[string]bool {
		seen := map[string]bool{}
		for range 6 {
			client := clientVia(t, "http://"+user+":secret@"+address, nil)
			_, body := fetch(t, client, "http://plain.example/ip")
			seen[body] = true
		}
		return seen
	}
	if got := exits("team-session-alice"); len(got) != 1 {
		t.Fatalf("session used %d exits", len(got))
	}
	if got := exits("team"); len(got) != 6 {
		t.Fatalf("rotation used %d exits", len(got))
	}
}

func TestAuthenticationIsRequiredOnEveryProtocol(t *testing.T) {
	up := startMock(t, mock.Options{Kind: mock.KindMixed})
	address, _, _ := startGateway(t, Options{Auth: &model.Credentials{Username: "team", Password: "secret"}}, up.proxy)
	for _, credentials := range []string{"", "team:wrong@", "other:secret@"} {
		client := clientVia(t, "http://"+credentials+address, nil)
		if status, _ := fetch(t, client, "http://plain.example/"); status != http.StatusProxyAuthRequired {
			t.Fatalf("http %q status=%d", credentials, status)
		}
		client = clientVia(t, "socks5://"+credentials+address, nil)
		if _, err := client.Get("http://plain.example/"); err == nil {
			t.Fatalf("socks5 %q was accepted", credentials)
		}
	}
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte{4, 1, 0, 80, 1, 1, 1, 1, 't', 'e', 'a', 'm', 0})
	if reply, _ := io.ReadAll(conn); len(reply) != 8 || reply[1] != 91 {
		t.Fatalf("socks4 reply=%v", reply)
	}
	if up.server.Accepted.Load() != 0 {
		t.Fatal("an unauthenticated client reached the upstream")
	}
	response, err := http.Get("http://" + address + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("metrics status=%d", response.StatusCode)
	}
}

func TestPrivateDestinationsAreRefused(t *testing.T) {
	up := startMock(t, mock.Options{Kind: mock.KindHTTP})
	address, _, _ := startGateway(t, Options{}, up.proxy)
	client := clientVia(t, "http://"+address, nil)
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "[::1]", "[::ffff:127.0.0.1]", "localhost", "a.localhost"} {
		if status, body := fetch(t, client, "http://"+host+"/"); status != http.StatusForbidden || !strings.Contains(body, blockedTargetCode) {
			t.Fatalf("%s status=%d body=%s", host, status, body)
		}
	}
	if up.server.Accepted.Load() != 0 {
		t.Fatal("a blocked destination reached the upstream")
	}
}

func TestRequestsArriveUnmodified(t *testing.T) {
	up := startMock(t, mock.Options{Kind: mock.KindHTTP})
	address, _, _ := startGateway(t, Options{}, up.proxy)
	client := clientVia(t, "http://"+address, nil)
	request, _ := http.NewRequest(http.MethodGet, "http://plain.example/get?a=1;b=2", nil)
	request.Header.Set("X-Forwarded-For", "chosen-by-client")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var echo struct{ Headers map[string]string }
	if err := json.NewDecoder(response.Body).Decode(&echo); err != nil {
		t.Fatal(err)
	}
	if echo.Headers["X-Forwarded-For"] != "chosen-by-client" || echo.Headers["Via"] != "" {
		t.Fatalf("headers=%v", echo.Headers)
	}
}

func TestViaCrossesTheFixedHopFirst(t *testing.T) {
	entry := startMock(t, mock.Options{Kind: mock.KindSOCKS5})
	// The mock never dials out, so the origin behind the first hop plays the second.
	second := model.Proxy{Protocol: model.ProtocolHTTP, Host: "second.example", Port: 80}
	address, _, events := startGateway(t, Options{Via: []model.Proxy{entry.proxy}}, second)
	client := clientVia(t, "http://"+address, nil)
	if status, _ := fetch(t, client, "http://plain.example/get"); status != http.StatusOK {
		t.Fatalf("status=%d", status)
	}
	if entry.server.Accepted.Load() != 1 || !strings.Contains(events.wait(t, 1)[0].Upstream, "second.example") {
		t.Fatal("the fixed hop was not used")
	}
}

func TestStatusEndpoints(t *testing.T) {
	up := startMock(t, mock.Options{Kind: mock.KindHTTP})
	address, server, _ := startGateway(t, Options{}, up.proxy)
	if status, body := fetch(t, http.DefaultClient, "http://"+address+"/healthz"); status != http.StatusOK || !strings.Contains(body, `"available":1`) {
		t.Fatalf("status=%d body=%s", status, body)
	}
	if _, body := fetch(t, http.DefaultClient, "http://"+address+"/metrics"); !strings.Contains(body, "netvex_gateway_pool_size 1\n") || strings.Contains(body, up.proxy.Address()) {
		t.Fatalf("metrics=%s", body)
	}
	if added, removed := server.Reload(nil); added != 0 || removed != 1 {
		t.Fatalf("added=%d removed=%d", added, removed)
	}
	if status, _ := fetch(t, http.DefaultClient, "http://"+address+"/healthz"); status != http.StatusServiceUnavailable {
		t.Fatalf("empty pool status=%d", status)
	}
}

func TestShutdownDrainsTunnels(t *testing.T) {
	up := startMock(t, mock.Options{Kind: mock.KindSOCKS5})
	server := New(Options{Pool: pool.New([]model.Proxy{up.proxy}, pool.Options{}), DrainTimeout: 5 * time.Second})
	listener := listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	client := clientVia(t, "socks5://"+listener.Addr().String(), nil)
	response, err := client.Get("http://plain.example/delay/300ms")
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := io.ReadAll(response.Body); err != nil {
		t.Fatalf("open tunnel was cut during the drain: %v", err)
	}
	_ = response.Body.Close()
	client.CloseIdleConnections()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("shutdown waited although every tunnel had finished")
	}
	if clients := server.Stats().Clients; clients != 0 {
		t.Fatalf("clients=%d", clients)
	}
}

func FuzzSOCKSClients(f *testing.F) {
	f.Add([]byte{5, 1, 0, 5, 1, 0, 3, 1, 'a', 0, 80})
	f.Add([]byte{5, 2, 0, 2, 1, 1, 'u', 1, 'p', 5, 1, 0, 1, 1, 1, 1, 1, 0, 80})
	f.Add([]byte{4, 1, 0, 80, 0, 0, 0, 1, 0, 'a', 0})
	server := New(Options{Pool: pool.New(nil, pool.Options{})})
	f.Fuzz(func(t *testing.T, data []byte) {
		client, remote := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if len(data) > 0 && data[0] == 4 {
				server.serveSOCKS4(context.Background(), remote)
			} else {
				server.serveSOCKS5(context.Background(), remote)
			}
		}()
		go func() { _, _ = io.Copy(io.Discard, client) }()
		_ = client.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = client.Write(data)
		_ = client.Close()
		<-done
	})
}

// TestForwardedBodySurvivesADeadUpstream covers the case where repeating a POST is
// safe: the first upstream never accepted a connection, so nothing was sent.
func TestForwardedBodySurvivesADeadUpstream(t *testing.T) {
	closed := listen(t)
	port := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	for _, kind := range []model.Protocol{model.ProtocolHTTP, model.ProtocolSOCKS5} {
		dead := model.Proxy{Protocol: kind, Host: "127.0.0.1", Port: uint16(port)}
		working := startMock(t, mock.Options{Kind: mock.KindHTTP})
		address, _, events := startGateway(t, Options{Attempts: 2, AllowPrivate: true, Connector: protocol.Connector{ConnectTimeout: time.Second}}, dead, working.proxy)
		response, err := clientVia(t, "http://"+address, nil).Post("http://origin.test/upload", "text/plain", strings.NewReader("payload"))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"bytes":7`) {
			t.Fatalf("%s: status=%d body=%s", kind, response.StatusCode, body)
		}
		if event := events.wait(t, 1)[0]; event.Attempts != 2 || event.Code != "" {
			t.Fatalf("event=%+v", event)
		}
	}
}

func TestHungViaHopIsBounded(t *testing.T) {
	stuck := startMock(t, mock.Options{Kind: mock.KindHTTP, Hang: true})
	exit := model.Proxy{Protocol: model.ProtocolHTTP, Host: "exit.test", Port: 80}
	address, _, _ := startGateway(t, Options{Via: []model.Proxy{stuck.proxy}, DialTimeout: 200 * time.Millisecond, AllowPrivate: true}, exit)
	begin := time.Now()
	status, _ := fetch(t, clientVia(t, "http://"+address, nil), "http://origin.test/")
	if elapsed := time.Since(begin); status < 500 || elapsed > 3*time.Second {
		t.Fatalf("status=%d after %s", status, elapsed)
	}
}

func TestForwardedGatewayErrorTriesAnotherUpstream(t *testing.T) {
	refusing := startMock(t, mock.Options{Kind: mock.KindHTTP, RejectStatus: http.StatusBadGateway})
	working := startMock(t, mock.Options{Kind: mock.KindHTTP})
	address, server, events := startGateway(t, Options{Attempts: 2, AllowPrivate: true}, refusing.proxy, working.proxy)
	client := clientVia(t, "http://"+address, nil)
	if status, _ := fetch(t, client, "http://origin.test/"); status != http.StatusOK {
		t.Fatalf("status=%d", status)
	}
	event := events.wait(t, 1)[0]
	if event.Attempts != 2 || event.Status != http.StatusOK || event.Code != "" || len(event.Failures) != 1 {
		t.Fatalf("event=%+v", event)
	}
	if stats := server.Stats(); stats.Pool.Failures != 0 || stats.Pool.Available != 2 || stats.Pool.Active != 0 {
		t.Fatalf("an ambiguous answer penalized the proxy: %+v", stats.Pool)
	}
}

// TestForwardedGatewayErrorIsDelivered covers a destination that is itself down: the
// client must see the real answer, including after a later upstream fails outright.
func TestForwardedGatewayErrorIsDelivered(t *testing.T) {
	first := startMock(t, mock.Options{Kind: mock.KindHTTP})
	closed := listen(t)
	port := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	dead := model.Proxy{Protocol: model.ProtocolHTTP, Host: "127.0.0.1", Port: uint16(port)}
	address, _, events := startGateway(t, Options{Attempts: 2, AllowPrivate: true}, first.proxy, dead)
	response, err := clientVia(t, "http://"+address, nil).Get("http://origin.test/status/503")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("X-Netvex-Error") != "" {
		t.Fatalf("status=%d header=%v", response.StatusCode, response.Header)
	}
	if event := events.wait(t, 1)[0]; event.Upstream != first.proxy.SafeURI() || event.Attempts != 2 {
		t.Fatalf("event=%+v", event)
	}
}

func TestCredentialComparison(t *testing.T) {
	long := strings.Repeat("a", maxCredentialBytes)
	for _, tc := range []struct {
		given, wanted string
		want          int
	}{
		{"secret", "secret", 1}, {"", "", 1}, {long, long, 1},
		{"secret", "Secret", 0}, {"secre", "secret", 0}, {"secret\x00", "secret", 0}, {"", "secret", 0}, {long + "a", long + "a", 0},
	} {
		if got := equal(tc.given, tc.wanted); got != tc.want {
			t.Errorf("equal(%.10q, %.10q)=%d, want %d", tc.given, tc.wanted, got, tc.want)
		}
	}
}
