// Package gateway serves a local HTTP and SOCKS proxy backed by a pool of upstreams.
package gateway

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/netx"
	"github.com/drag-team/netvex-go/internal/policy"
	"github.com/drag-team/netvex-go/internal/pool"
	"github.com/drag-team/netvex-go/internal/protocol"
)

const (
	handshakeTimeout = 15 * time.Second
	maxHeaderBytes   = 64 << 10
	sessionSeparator = "-session-"
	maxSessionBytes  = 64
	// maxCredentialBytes is also the longest field that SOCKS5 can carry.
	maxCredentialBytes = 255
	authFailureCode    = "gateway_auth_failed"
	blockedTargetCode  = "destination_blocked"
)

type Options struct {
	Pool      *pool.Pool
	Connector protocol.Connector
	// Via lists proxies crossed before the selected upstream.
	Via []model.Proxy
	// Auth, when set, is required from every client. Fields are limited to 255 bytes.
	Auth *model.Credentials
	// Attempts is how many upstreams one request may try.
	Attempts    int
	DialTimeout time.Duration
	IdleTimeout time.Duration
	// MaxConnections bounds clients served at once. Further clients wait.
	MaxConnections int
	// DrainTimeout is how long open tunnels may continue after shutdown starts.
	DrainTimeout time.Duration
	// StickyHost keeps each destination host on one upstream.
	StickyHost   bool
	AllowPrivate bool
	// Observe receives every finished request. It must not block.
	Observe func(Event)
}

// Event describes one finished request. It never contains credentials or paths.
type Event struct {
	Time       time.Time      `json:"time"`
	Protocol   string         `json:"protocol"`
	Target     string         `json:"target"`
	Upstream   string         `json:"upstream,omitempty"`
	Session    string         `json:"session,omitempty"`
	Attempts   int            `json:"attempts"`
	Code       string         `json:"code,omitempty"`
	UpBytes    int64          `json:"up_bytes"`
	DownBytes  int64          `json:"down_bytes"`
	SetupMS    float64        `json:"setup_ms"`
	DurationMS float64        `json:"duration_ms"`
	Status     int            `json:"http_status,omitempty"`
	Failures   []AttemptError `json:"failures,omitempty"`
}

// AttemptError records an upstream that was tried and skipped.
type AttemptError struct {
	Upstream string `json:"upstream"`
	Code     string `json:"code"`
}

// Stats is the aggregate view served by /healthz and /metrics.
type Stats struct {
	Pool      pool.Stats `json:"pool"`
	Clients   int64      `json:"clients"`
	Requests  int64      `json:"requests"`
	Failed    int64      `json:"failed_requests"`
	UpBytes   int64      `json:"up_bytes"`
	DownBytes int64      `json:"down_bytes"`
	UptimeSec float64    `json:"uptime_seconds"`
}

type Server struct {
	options    Options
	started    time.Time
	transports sync.Map
	conns      sync.Map
	clients    atomic.Int64
	requests   atomic.Int64
	failed     atomic.Int64
	upBytes    atomic.Int64
	downBytes  atomic.Int64
}

func New(options Options) *Server {
	options.Attempts = max(options.Attempts, 1)
	if options.DialTimeout <= 0 {
		options.DialTimeout = 15 * time.Second
	}
	if options.IdleTimeout <= 0 {
		options.IdleTimeout = 5 * time.Minute
	}
	if options.MaxConnections <= 0 {
		options.MaxConnections = 1024
	}
	return &Server{options: options, started: time.Now()}
}

func (s *Server) Stats() Stats {
	return Stats{Pool: s.options.Pool.Stats(), Clients: s.clients.Load(), Requests: s.requests.Load(), Failed: s.failed.Load(), UpBytes: s.upBytes.Load(), DownBytes: s.downBytes.Load(), UptimeSec: time.Since(s.started).Seconds()}
}

// Reload replaces the pool contents and drops idle connections to removed proxies.
func (s *Server) Reload(proxies []model.Proxy) (added, removed int) {
	added, removed = s.options.Pool.Replace(proxies)
	current := make(map[*pool.Entry]struct{})
	for _, entry := range s.options.Pool.Entries() {
		current[entry] = struct{}{}
	}
	s.transports.Range(func(key, value any) bool {
		if _, kept := current[key.(*pool.Entry)]; !kept {
			s.transports.Delete(key)
			value.(*http.Transport).CloseIdleConnections()
		}
		return true
	})
	return added, removed
}

// Serve accepts HTTP, SOCKS4, SOCKS4a, and SOCKS5 clients on one listener until ctx
// ends, then lets open tunnels finish within the drain timeout.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	web := netx.NewListener(listener.Addr())
	server := &http.Server{
		Handler:           http.HandlerFunc(s.serveHTTP),
		ReadHeaderTimeout: handshakeTimeout,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          discardLogger,
	}
	// Tunnels outlive the accept loop while draining, so they get their own context.
	tunnels, cancelTunnels := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelTunnels()
	server.BaseContext = func(net.Listener) context.Context { return tunnels }
	webDone := make(chan struct{})
	go func() {
		defer close(webDone)
		_ = server.Serve(web)
	}()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()

	slots := make(chan struct{}, s.options.MaxConnections)
	var active sync.WaitGroup
	err := netx.AcceptLoop(listener, func(conn net.Conn) {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			_ = conn.Close()
			return
		}
		active.Add(1)
		s.clients.Add(1)
		tracked := &trackedConn{Conn: conn}
		tracked.release = func() {
			s.conns.Delete(tracked)
			s.clients.Add(-1)
			<-slots
			active.Done()
		}
		s.conns.Store(tracked, struct{}{})
		go s.dispatch(tunnels, tracked, web)
	})
	drained := make(chan struct{})
	go func() {
		active.Wait()
		close(drained)
	}()
	shutdown, cancelShutdown := context.WithTimeout(context.Background(), s.options.DrainTimeout)
	defer cancelShutdown()
	_ = server.Shutdown(shutdown)
	select {
	case <-drained:
	case <-shutdown.Done():
		cancelTunnels()
		s.conns.Range(func(key, _ any) bool {
			_ = key.(*trackedConn).Close()
			return true
		})
		<-drained
	}
	_ = web.Close()
	<-webDone
	s.transports.Range(func(_, value any) bool {
		value.(*http.Transport).CloseIdleConnections()
		return true
	})
	return err
}

// trackedConn runs release exactly once, whoever closes the client connection.
type trackedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func (c *trackedConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Conn.Close()
}

// ReadFrom and WriteTo keep the kernel's zero-copy path, which io.Copy would
// otherwise miss because the client connection is wrapped.
func (c *trackedConn) ReadFrom(source reader) (int64, error) { return copyTo(c.Conn, source) }

func (c *trackedConn) WriteTo(destination writer) (int64, error) { return copyTo(destination, c.Conn) }

func (s *Server) dispatch(ctx context.Context, conn *trackedConn, web *netx.Listener) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	first, client, err := netx.Peek(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	switch first {
	case 5:
		s.serveSOCKS5(ctx, client)
	case 4:
		s.serveSOCKS4(ctx, client)
	default:
		_ = conn.SetReadDeadline(time.Time{})
		web.Push(client)
	}
}

// request is one client request while an upstream is being chosen for it.
type request struct {
	event   Event
	key     string
	start   time.Time
	tried   []*pool.Entry
	lastErr error
}

func (s *Server) begin(protocolName, target, session string) *request {
	s.requests.Add(1)
	now := time.Now()
	r := &request{start: now, event: Event{Time: now.UTC(), Protocol: protocolName, Target: target, Session: session}}
	if session != "" {
		r.key = "session\x00" + session
	} else if s.options.StickyHost {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			host = target
		}
		r.key = "host\x00" + strings.ToLower(host)
	}
	return r
}

func (s *Server) finish(r *request) {
	r.event.DurationMS = milliseconds(time.Since(r.start))
	s.upBytes.Add(r.event.UpBytes)
	s.downBytes.Add(r.event.DownBytes)
	if r.event.Code != "" {
		s.failed.Add(1)
	}
	if s.options.Observe != nil {
		s.options.Observe(r.event)
	}
}

// checkTarget keeps clients from using an upstream to reach its internal network.
// Names are resolved by the upstream, so only literal addresses can be judged here.
func (s *Server) checkTarget(address string) error {
	host, _, err := protocol.ParseAddress(address)
	if err != nil {
		return err
	}
	if s.options.AllowPrivate {
		return nil
	}
	blocked := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		blocked = policy.IsUnsafe(ip)
	}
	if blocked {
		return &protocol.Error{Stage: model.StagePolicy, Status: model.StatusPolicyBlock, Code: blockedTargetCode, Detail: "destination is a private or special-purpose address; authorize it with --allow-private-targets"}
	}
	return nil
}

// next selects an upstream, or reports false when the attempts are used up.
func (s *Server) next(ctx context.Context, r *request) (*pool.Entry, bool) {
	if len(r.tried) >= s.options.Attempts || ctx.Err() != nil {
		return nil, false
	}
	entry, err := s.options.Pool.Pick(r.key, r.tried)
	if err != nil {
		if r.lastErr == nil {
			r.lastErr = &protocol.Error{Stage: model.StageConnect, Status: model.StatusFailed, Code: "pool_empty", Detail: "no upstream proxy is configured", Err: err}
		}
		return nil, false
	}
	r.tried = append(r.tried, entry)
	r.event.Attempts = len(r.tried)
	r.event.Upstream = entry.Proxy.SafeURI()
	return entry, true
}

func (s *Server) succeeded(r *request, entry *pool.Entry, began time.Time) {
	s.options.Pool.Succeeded(entry, time.Since(began))
	r.event.SetupMS = milliseconds(time.Since(r.start))
}

func (s *Server) attemptFailed(ctx context.Context, r *request, entry *pool.Entry, err error) {
	r.lastErr = err
	r.event.Failures = append(r.event.Failures, AttemptError{Upstream: entry.Proxy.SafeURI(), Code: errorCode(err)})
	if ctx.Err() == nil && proxyFault(err) {
		s.options.Pool.Failed(entry)
	}
}

// proxyFault separates a broken upstream from an unreachable destination. Blaming
// the proxy for the latter would let one dead website disable the whole pool.
func proxyFault(err error) bool {
	var classified *protocol.Error
	if !errors.As(err, &classified) {
		return true
	}
	switch classified.Status {
	case model.StatusInconclusive, model.StatusInterrupted, model.StatusInvalid, model.StatusPolicyBlock:
		return false
	default:
		return true
	}
}

func errorCode(err error) string {
	var classified *protocol.Error
	if errors.As(err, &classified) && classified.Code != "" {
		return classified.Code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline_exceeded"
	}
	if errors.Is(err, context.Canceled) {
		return "client_closed"
	}
	return "upstream_failed"
}

// open returns a tunnel to the request target through the first upstream that works.
func (s *Server) open(ctx context.Context, r *request) (net.Conn, func(), error) {
	if err := s.checkTarget(r.event.Target); err != nil {
		r.event.Code = errorCode(err)
		return nil, nil, err
	}
	for {
		entry, ok := s.next(ctx, r)
		if !ok {
			break
		}
		release, began := entry.Acquire(), time.Now()
		conn, err := s.dial(ctx, entry, r.event.Target)
		if err == nil {
			s.succeeded(r, entry, began)
			return conn, release, nil
		}
		release()
		s.attemptFailed(ctx, r, entry, err)
	}
	if r.lastErr == nil {
		r.lastErr = context.Cause(ctx)
	}
	r.event.Code = errorCode(r.lastErr)
	return nil, nil, r.lastErr
}

func (s *Server) hops(entry *pool.Entry) []model.Proxy {
	return append(append(make([]model.Proxy, 0, len(s.options.Via)+1), s.options.Via...), entry.Proxy)
}

func (s *Server) dial(ctx context.Context, entry *pool.Entry, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, s.options.DialTimeout)
	defer cancel()
	conn, _, err := s.options.Connector.Tunnel(ctx, s.hops(entry), address)
	return conn, err
}

// authorize checks client credentials and extracts the sticky session. The session
// travels in the username, as in NAME-session-ID, because every client supports it.
func (s *Server) authorize(username, password string) (session string, ok bool) {
	if index := strings.LastIndex(username, sessionSeparator); index >= 0 {
		username, session = username[:index], username[index+len(sessionSeparator):]
		if len(session) > maxSessionBytes {
			return "", false
		}
		session = model.BoundedMessage(session)
	}
	if s.options.Auth == nil {
		return session, true
	}
	return session, equal(username, s.options.Auth.Username)&equal(password, s.options.Auth.Password) == 1
}

// equal always compares maxCredentialBytes, so neither the content nor the length of
// a configured credential affects timing. Longer values never match.
func equal(given, wanted string) int {
	if len(given) > maxCredentialBytes || len(wanted) > maxCredentialBytes {
		return 0
	}
	var a, b [maxCredentialBytes]byte
	copy(a[:], given)
	copy(b[:], wanted)
	return subtle.ConstantTimeCompare(a[:], b[:]) & subtle.ConstantTimeEq(int32(len(given)), int32(len(wanted)))
}

func milliseconds(value time.Duration) float64 { return float64(value.Microseconds()) / 1000 }

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	username, password, _ := proxyBasicAuth(r.Header.Get("Proxy-Authorization"))
	proxied := r.Method == http.MethodConnect || r.URL.IsAbs()
	if !proxied {
		// Requests addressed to the gateway itself may use ordinary credentials.
		if user, pass, ok := r.BasicAuth(); ok {
			username, password = user, pass
		}
	}
	session, ok := s.authorize(username, password)
	if !ok {
		s.rejectAuth(w, proxied)
		return
	}
	switch {
	case r.Method == http.MethodConnect:
		s.serveConnect(w, r, session)
	case proxied:
		s.serveForward(w, r, session)
	default:
		s.serveStatus(w, r)
	}
}

func (s *Server) rejectAuth(w http.ResponseWriter, proxied bool) {
	w.Header().Set("X-Netvex-Error", authFailureCode)
	if proxied {
		w.Header().Set("Proxy-Authenticate", `Basic realm="netvex"`)
		http.Error(w, "netvex: proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="netvex"`)
	http.Error(w, "netvex: authentication required", http.StatusUnauthorized)
}

func (s *Server) serveConnect(w http.ResponseWriter, r *http.Request, session string) {
	current := s.begin("connect", r.Host, session)
	defer s.finish(current)
	upstream, release, err := s.open(r.Context(), current)
	if err != nil {
		writeFailure(w, err)
		return
	}
	defer release()
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = upstream.Close()
		current.event.Code = "client_closed"
		return
	}
	_ = client.SetDeadline(time.Time{})
	early, _ := buffered.Reader.Peek(buffered.Reader.Buffered())
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err == nil && len(early) > 0 {
		// A dead upstream also ends the relay below, so its error needs no handling.
		_, _ = upstream.Write(early)
		current.event.UpBytes += int64(len(early))
	}
	s.relay(current, client, upstream)
}

func (s *Server) relay(r *request, client, upstream net.Conn) {
	up, down := netx.Relay(netx.Unwrap(client), upstream, s.options.IdleTimeout)
	r.event.UpBytes += up
	r.event.DownBytes += down
}

// serveForward handles plain HTTP requests. HTTP upstreams receive them in absolute
// form; for SOCKS upstreams the gateway opens a tunnel and talks to the origin.
func (s *Server) serveForward(w http.ResponseWriter, r *http.Request, session string) {
	target := r.URL.Host
	if r.URL.Port() == "" {
		target = net.JoinHostPort(r.URL.Hostname(), "80")
	}
	current := s.begin("http", target, session)
	defer s.finish(current)
	if r.URL.Scheme != "http" {
		err := &protocol.Error{Stage: model.StagePolicy, Status: model.StatusInvalid, Code: "invalid_destination", Detail: "absolute requests must use http; use CONNECT for https"}
		current.event.Code = err.Code
		writeFailure(w, err)
		return
	}
	if err := s.checkTarget(target); err != nil {
		current.event.Code = errorCode(err)
		writeFailure(w, err)
		return
	}
	counted := &countingWriter{ResponseWriter: w}
	proxy := httputil.ReverseProxy{
		Rewrite:       preserveRequest,
		Transport:     &failover{server: s, request: current},
		FlushInterval: -1,
		ErrorLog:      discardLogger,
		BufferPool:    copyBuffers,
		ModifyResponse: func(response *http.Response) error {
			current.event.Status = response.StatusCode
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			current.event.Code = errorCode(err)
			writeFailure(w, err)
		},
	}
	current.event.UpBytes = max(r.ContentLength, 0)
	defer func() { current.event.DownBytes = counted.written }()
	proxy.ServeHTTP(counted, r)
}

// preserveRequest undoes the edits ReverseProxy makes for reverse proxies. A forward
// proxy must deliver exactly the query and headers its client chose.
func preserveRequest(r *httputil.ProxyRequest) {
	r.Out.URL.RawQuery = r.In.URL.RawQuery
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if values := r.In.Header.Values(name); len(values) > 0 {
			r.Out.Header[name] = values
		}
	}
}

// failover retries a forwarded request on other upstreams while doing so is safe.
type failover struct {
	server  *Server
	request *request
}

func (f *failover) RoundTrip(r *http.Request) (*http.Response, error) {
	s, current := f.server, f.request
	// Once sent, a request that has a body or changes state may have taken effect at
	// the destination, so it is not repeated.
	repeatable := r.Body == nil && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions)
	var held heldResponse
	defer func() { held.discard() }()
	for {
		entry, ok := s.next(r.Context(), current)
		if !ok {
			break
		}
		release, began := entry.Acquire(), time.Now()
		response, sent, err := s.roundTrip(r, entry)
		if err == nil {
			s.succeeded(current, entry, began)
			response.Body = &releasingBody{ReadCloser: response.Body, release: release}
			if !repeatable || !gatewayError(entry.Proxy.Protocol, response.StatusCode) {
				return response, nil
			}
			held.discard()
			held = heldResponse{response: response, upstream: current.event.Upstream}
			current.event.Failures = append(current.event.Failures, AttemptError{Upstream: held.upstream, Code: "connect_upstream_error"})
			continue
		}
		release()
		s.attemptFailed(r.Context(), current, entry, err)
		if sent && !repeatable {
			break
		}
	}
	if response := held.take(); response != nil {
		current.event.Upstream = held.upstream
		return response, nil
	}
	if current.lastErr == nil {
		current.lastErr = context.Cause(r.Context())
	}
	return nil, current.lastErr
}

// gatewayError reports a status that an HTTP proxy uses when it cannot reach the
// destination. The destination may also have sent it, so another upstream is worth
// trying, but the proxy is not blamed.
func gatewayError(kind model.Protocol, status int) bool {
	if kind != model.ProtocolHTTP && kind != model.ProtocolHTTPS {
		return false
	}
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// heldResponse keeps the latest gateway error, which is delivered unchanged when no
// other upstream does better.
type heldResponse struct {
	response *http.Response
	upstream string
}

func (h *heldResponse) take() *http.Response {
	response := h.response
	h.response = nil
	return response
}

func (h *heldResponse) discard() {
	if response := h.take(); response != nil {
		_ = response.Body.Close()
	}
}

// roundTrip makes one attempt. On failure, sent reports whether any part of the
// request may have left the gateway.
func (s *Server) roundTrip(r *http.Request, entry *pool.Entry) (response *http.Response, sent bool, err error) {
	transport, err := s.transport(entry)
	if err != nil {
		return nil, false, err
	}
	if r.Body != nil {
		// Transports close the body even when they never connected, which would
		// leave nothing to send to the next upstream.
		r = r.WithContext(r.Context())
		r.Body = io.NopCloser(r.Body)
	}
	response, err = transport.RoundTrip(r)
	if err != nil {
		// Only the dial functions return classified errors, before anything is sent.
		var classified *protocol.Error
		return nil, !errors.As(err, &classified), err
	}
	if response.StatusCode == http.StatusProxyAuthRequired {
		_ = response.Body.Close()
		return nil, true, protocol.HTTPProxyAuthError(response, entry.Proxy.Credentials != nil)
	}
	return response, true, nil
}

func (s *Server) transport(entry *pool.Entry) (*http.Transport, error) {
	if cached, ok := s.transports.Load(entry); ok {
		return cached.(*http.Transport), nil
	}
	var created *http.Transport
	if entry.Proxy.Protocol == model.ProtocolHTTP || entry.Proxy.Protocol == model.ProtocolHTTPS {
		connector := s.options.Connector
		if len(s.options.Via) > 0 {
			connector.ProxyDNS, connector.GatewayCache = nil, nil
			connector.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(ctx, s.options.DialTimeout)
				defer cancel()
				conn, _, err := s.options.Connector.Tunnel(ctx, s.options.Via, address)
				return conn, err
			}
		}
		var err error
		if created, err = connector.ForwardTransport(entry.Proxy); err != nil {
			return nil, err
		}
	} else {
		created = &http.Transport{
			DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
				return s.dial(ctx, entry, address)
			},
			DisableCompression:     true,
			MaxResponseHeaderBytes: maxHeaderBytes,
			MaxIdleConnsPerHost:    4,
			IdleConnTimeout:        30 * time.Second,
		}
	}
	created.ResponseHeaderTimeout = s.options.IdleTimeout
	actual, _ := s.transports.LoadOrStore(entry, created)
	return actual.(*http.Transport), nil
}

func writeFailure(w http.ResponseWriter, err error) {
	status := http.StatusBadGateway
	var classified *protocol.Error
	if errors.As(err, &classified) {
		switch classified.Status {
		case model.StatusPolicyBlock:
			status = http.StatusForbidden
		case model.StatusInvalid:
			status = http.StatusBadRequest
		case model.StatusTimeout:
			status = http.StatusGatewayTimeout
		}
	}
	code := errorCode(err)
	w.Header().Set("X-Netvex-Error", code)
	http.Error(w, "netvex: "+code, status)
}

func (s *Server) serveStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "netvex: method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/healthz":
		writeHealth(w, s.Stats())
	case "/metrics":
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		writeMetrics(w, s.Stats())
	default:
		http.Error(w, "netvex: this is a proxy; see /healthz and /metrics on port "+portOf(r.Host), http.StatusNotFound)
	}
}

func portOf(host string) string {
	if _, port, err := net.SplitHostPort(host); err == nil {
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			return port
		}
	}
	return "80"
}
