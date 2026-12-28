// Package mock runs proxies with programmable faults for testing clients. They never
// open outbound connections: every destination is answered by a built-in origin.
package mock

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/netx"
)

type Kind string

const (
	KindHTTP   Kind = "http"
	KindHTTPS  Kind = "https"
	KindSOCKS4 Kind = "socks4"
	KindSOCKS5 Kind = "socks5"
	KindMixed  Kind = "mixed"
	KindOrigin Kind = "origin"
)

// Kinds lists every accepted value for help and errors.
const Kinds = "http, https, socks4, socks5, mixed, origin"

func ParseKind(value string) (Kind, error) {
	switch kind := Kind(strings.ToLower(value)); kind {
	case KindHTTP, KindHTTPS, KindSOCKS4, KindSOCKS5, KindMixed, KindOrigin:
		return kind, nil
	default:
		return "", fmt.Errorf("mock kind must be one of %s", Kinds)
	}
}

type Options struct {
	Kind Kind
	Auth *model.Credentials
	// ExitIP is the client address the origin reports for proxied requests.
	ExitIP string
	// Latency and Jitter delay every connection before the proxy answers.
	Latency time.Duration
	Jitter  time.Duration
	// FailRate is the fraction of connections closed before any reply.
	FailRate float64
	// RejectStatus makes HTTP proxies answer every request with this status.
	RejectStatus int
	// Hang accepts connections and never answers.
	Hang bool
	// DropAfter closes a tunnel once this many bytes were sent to the client.
	DropAfter int64
	// Bandwidth limits bytes per second sent to each client.
	Bandwidth int64
	// Transparent adds the forwarding headers a leaking proxy would.
	Transparent bool
	Seed        uint64
}

type Server struct {
	options   Options
	authority *authority
	origin    http.Handler
	mu        sync.Mutex
	random    *rand.Rand
	Accepted  atomic.Int64
	Faults    atomic.Int64
}

func New(options Options) (*Server, error) {
	authority, err := newAuthority()
	if err != nil {
		return nil, err
	}
	if options.ExitIP == "" {
		options.ExitIP = "203.0.113.10"
	}
	return &Server{options: options, authority: authority, origin: Origin(), random: rand.New(rand.NewPCG(options.Seed, options.Seed^0x9e3779b97f4a7c15))}, nil
}

// CertificatePEM is the CA that signs the certificates of the mock origin and of
// HTTPS mock proxies. It is created for each server and expires in days.
func (s *Server) CertificatePEM() []byte { return s.authority.pem }

// proxiedConn marks connections that crossed the mock proxy.
type proxiedConn struct {
	net.Conn
	exitIP string
}

func exitAddress(conn net.Conn) string {
	for {
		switch current := conn.(type) {
		case *proxiedConn:
			return current.exitIP
		case *tls.Conn:
			conn = current.NetConn()
		case *netx.PrefixConn:
			conn = current.Conn
		default:
			return ""
		}
	}
}

// Serve runs until ctx ends.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	quiet := log.New(io.Discard, "", 0)
	tagged := func(ctx context.Context, conn net.Conn) context.Context {
		return context.WithValue(ctx, contextKey(headerExitIP), exitAddress(conn))
	}
	originSide, proxySide := netx.NewListener(listener.Addr()), netx.NewListener(listener.Addr())
	originServer := &http.Server{Handler: s.originHandler(originSide), ConnContext: tagged, ErrorLog: quiet, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: time.Minute}
	proxyServer := &http.Server{Handler: s.proxyHandler(originSide), ErrorLog: quiet, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: time.Minute}
	var group sync.WaitGroup
	group.Go(func() { _ = originServer.Serve(originSide) })
	group.Go(func() { _ = proxyServer.Serve(proxySide) })
	var open sync.Map
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	err := netx.AcceptLoop(listener, func(conn net.Conn) {
		s.Accepted.Add(1)
		open.Store(conn, struct{}{})
		group.Go(func() {
			defer open.Delete(conn)
			// The handlers below hand the connection to a server and return, so its
			// lifetime is tracked by the close notification instead.
			closed := make(chan struct{})
			s.serve(ctx, &notifyingConn{Conn: conn, closed: closed}, originSide, proxySide)
			<-closed
		})
	})
	open.Range(func(key, _ any) bool {
		_ = key.(net.Conn).Close()
		return true
	})
	_ = originServer.Close()
	_ = proxyServer.Close()
	_ = originSide.Close()
	_ = proxySide.Close()
	open.Range(func(key, _ any) bool {
		_ = key.(net.Conn).Close()
		return true
	})
	group.Wait()
	return err
}

type notifyingConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *notifyingConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func (s *Server) chance(probability float64) bool {
	if probability <= 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.random.Float64() < probability
}

func (s *Server) delay() time.Duration {
	delay := s.options.Latency
	if s.options.Jitter > 0 {
		s.mu.Lock()
		delay += time.Duration(s.random.Int64N(int64(s.options.Jitter)))
		s.mu.Unlock()
	}
	return delay
}

func pause(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) serve(ctx context.Context, conn net.Conn, originSide, proxySide *netx.Listener) {
	if !pause(ctx, s.delay()) || s.chance(s.options.FailRate) {
		s.Faults.Add(1)
		_ = conn.Close()
		return
	}
	if s.options.Hang {
		s.Faults.Add(1)
		// Reading until the client gives up models a proxy that is up but stuck.
		_, _ = io.Copy(io.Discard, conn)
		_ = conn.Close()
		return
	}
	if s.options.DropAfter > 0 || s.options.Bandwidth > 0 {
		conn = &shapedConn{Conn: conn, server: s, remaining: s.options.DropAfter}
	}
	kind := s.options.Kind
	if kind == KindOrigin {
		s.toOrigin(conn, originSide)
		return
	}
	if kind == KindHTTPS {
		conn = tls.Server(conn, s.authority.config())
	}
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	first, client, err := netx.Peek(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	switch {
	case first == 5 && (kind == KindSOCKS5 || kind == KindMixed):
		s.serveSOCKS5(ctx, client, originSide)
	case first == 4 && (kind == KindSOCKS4 || kind == KindMixed):
		s.serveSOCKS4(client, originSide)
	case first != 4 && first != 5 && (kind == KindHTTP || kind == KindHTTPS || kind == KindMixed):
		_ = conn.SetReadDeadline(time.Time{})
		proxySide.Push(client)
	default:
		_ = conn.Close()
	}
}

// toOrigin connects a finished tunnel to the origin, terminating TLS if the client
// starts it.
func (s *Server) toOrigin(conn net.Conn, originSide *netx.Listener) {
	_ = conn.SetReadDeadline(time.Now().Add(time.Minute))
	first, client, err := netx.Peek(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if first == 0x16 {
		originSide.Push(tls.Server(client, s.authority.config()))
		return
	}
	if first < 'A' || first > 'Z' {
		// Web servers drop anything that cannot start an HTTP method.
		_ = conn.Close()
		return
	}
	originSide.Push(client)
}

func (s *Server) proxied(conn net.Conn) net.Conn {
	return &proxiedConn{Conn: conn, exitIP: s.options.ExitIP}
}

func (s *Server) proxyHandler(originSide *netx.Listener) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.options.Auth != nil && !s.httpAuthorized(r.Header.Get("Proxy-Authorization")) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="netvex-mock"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		if s.options.RejectStatus != 0 {
			s.Faults.Add(1)
			w.WriteHeader(s.options.RejectStatus)
			return
		}
		if r.Method == http.MethodConnect {
			conn, buffered, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Time{})
			early, _ := buffered.Reader.Peek(buffered.Reader.Buffered())
			if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				_ = conn.Close()
				return
			}
			s.toOrigin(s.proxied(netx.WithPrefix(conn, early)), originSide)
			return
		}
		if !r.URL.IsAbs() {
			http.Error(w, "netvex mock: this is a proxy", http.StatusBadRequest)
			return
		}
		r.Header.Del("Proxy-Authorization")
		if s.options.Transparent {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			r.Header.Set("X-Forwarded-For", host)
			r.Header.Set("Via", "1.1 netvex-mock")
		}
		s.origin.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey(headerExitIP), s.options.ExitIP)))
	})
}

// originHandler lets every destination double as a working HTTP proxy. A chain can
// then be tested with a single mock, whatever address its later hops name.
func (s *Server) originHandler(originSide *netx.Listener) http.Handler {
	hop := &Server{options: Options{ExitIP: s.options.ExitIP}, authority: s.authority, origin: s.origin}
	asProxy := hop.proxyHandler(originSide)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || r.URL.IsAbs() {
			asProxy.ServeHTTP(w, r)
			return
		}
		s.origin.ServeHTTP(w, r)
	})
}

func (s *Server) httpAuthorized(header string) bool {
	want := base64.StdEncoding.EncodeToString([]byte(s.options.Auth.Username + ":" + s.options.Auth.Password))
	scheme, token, _ := strings.Cut(header, " ")
	return strings.EqualFold(scheme, "basic") && token == want
}

var errRefused = errors.New("mock refused the request")

func (s *Server) serveSOCKS5(ctx context.Context, conn net.Conn, originSide *netx.Listener) {
	command, err := s.handshakeSOCKS5(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	if command == 3 {
		s.serveUDP(ctx, conn)
		return
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = conn.Close()
		return
	}
	s.toOrigin(s.proxied(netx.Unwrap(conn)), originSide)
}

func (s *Server) handshakeSOCKS5(conn net.Conn) (byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return 0, err
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return 0, err
	}
	wanted := byte(0)
	if s.options.Auth != nil {
		wanted = 2
	}
	if bytes.IndexByte(methods, wanted) < 0 {
		_, _ = conn.Write([]byte{5, 0xff})
		return 0, errRefused
	}
	if _, err := conn.Write([]byte{5, wanted}); err != nil {
		return 0, err
	}
	if wanted == 2 {
		if err := s.passwordSOCKS5(conn); err != nil {
			return 0, err
		}
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil {
		return 0, err
	}
	length := 0
	switch request[3] {
	case 1:
		length = 4
	case 4:
		length = 16
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return 0, err
		}
		length = int(size[0])
	}
	if length == 0 {
		return 0, errRefused
	}
	if _, err := io.CopyN(io.Discard, conn, int64(length+2)); err != nil {
		return 0, err
	}
	if request[1] != 1 && request[1] != 3 {
		_, _ = conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return 0, errRefused
	}
	return request[1], nil
}

func (s *Server) passwordSOCKS5(conn net.Conn) error {
	var fields [2]string
	var version [1]byte
	if _, err := io.ReadFull(conn, version[:]); err != nil {
		return err
	}
	for index := range fields {
		var size [1]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return err
		}
		value := make([]byte, size[0])
		if _, err := io.ReadFull(conn, value); err != nil {
			return err
		}
		fields[index] = string(value)
	}
	if fields[0] != s.options.Auth.Username || fields[1] != s.options.Auth.Password {
		_, _ = conn.Write([]byte{1, 1})
		return errRefused
	}
	_, err := conn.Write([]byte{1, 0})
	return err
}

func (s *Server) serveSOCKS4(conn net.Conn, originSide *netx.Listener) {
	head := make([]byte, 8)
	if _, err := io.ReadFull(conn, head); err != nil {
		_ = conn.Close()
		return
	}
	user, err := readField(conn)
	if err == nil && head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] != 0 {
		_, err = readField(conn)
	}
	if err != nil {
		_ = conn.Close()
		return
	}
	if head[1] != 1 || s.options.Auth != nil && user != s.options.Auth.Username {
		_, _ = conn.Write([]byte{0, 93, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}
	if _, err := conn.Write([]byte{0, 90, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = conn.Close()
		return
	}
	s.toOrigin(s.proxied(netx.Unwrap(conn)), originSide)
}

func readField(conn net.Conn) (string, error) {
	var value []byte
	var next [1]byte
	for len(value) < 256 {
		if _, err := io.ReadFull(conn, next[:]); err != nil {
			return "", err
		}
		if next[0] == 0 {
			return string(value), nil
		}
		value = append(value, next[0])
	}
	return "", errRefused
}

// serveUDP answers DNS queries sent through a UDP association with the exit IP, so
// UDP support can be tested without a resolver.
func (s *Server) serveUDP(ctx context.Context, control net.Conn) {
	defer control.Close()
	_ = control.SetReadDeadline(time.Time{})
	host, _, err := net.SplitHostPort(control.LocalAddr().String())
	if err != nil {
		return
	}
	packets, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		_, _ = control.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer packets.Close()
	bound, err := netip.ParseAddrPort(packets.LocalAddr().String())
	if err != nil {
		return
	}
	reply := []byte{5, 0, 0, 1}
	if !bound.Addr().Unmap().Is4() {
		reply[3] = 4
	}
	reply = append(reply, bound.Addr().Unmap().AsSlice()...)
	if _, err := control.Write(binary.BigEndian.AppendUint16(reply, bound.Port())); err != nil {
		return
	}
	go s.answerDNS(ctx, packets)
	// The association lives exactly as long as its control connection.
	_, _ = io.Copy(io.Discard, control)
}

func (s *Server) answerDNS(ctx context.Context, packets net.PacketConn) {
	buffer := make([]byte, 4096)
	for {
		n, client, err := packets.ReadFrom(buffer)
		if err != nil {
			return
		}
		// Only IPv4 and IPv6 destinations carry a fixed-size header.
		header := 0
		if n > 4 && buffer[3] == 1 {
			header = 10
		} else if n > 4 && buffer[3] == 4 {
			header = 22
		}
		if header == 0 || n < header+12 || s.chance(s.options.FailRate) || !pause(ctx, s.delay()) {
			continue
		}
		answer := append([]byte(nil), buffer[:n]...)
		query := answer[header:]
		query[2], query[3] = 0x81, 0x80
		if address, err := netip.ParseAddr(s.options.ExitIP); err == nil && address.Is4() {
			query[7] = 1
			answer = append(answer, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			answer = append(answer, address.AsSlice()...)
		}
		_, _ = packets.WriteTo(answer, client)
	}
}

// shapedConn limits the bytes and rate a client receives.
type shapedConn struct {
	net.Conn
	server    *Server
	remaining int64
}

func (c *shapedConn) Write(data []byte) (int, error) {
	total := 0
	for len(data) > 0 {
		chunk := data
		if rate := c.server.options.Bandwidth; rate > 0 {
			// Twenty slices per second keep the stream smooth at any rate.
			size := max(rate/20, 1)
			if int64(len(chunk)) > size {
				chunk = chunk[:size]
			}
			time.Sleep(time.Duration(float64(len(chunk)) / float64(rate) * float64(time.Second)))
		}
		drop := false
		if c.server.options.DropAfter > 0 && int64(len(chunk)) >= c.remaining {
			chunk, drop = chunk[:c.remaining], true
		}
		n, err := c.Conn.Write(chunk)
		total += n
		c.remaining -= int64(n)
		if err != nil {
			return total, err
		}
		if drop {
			c.server.Faults.Add(1)
			_ = c.Conn.Close()
			return total, net.ErrClosed
		}
		data = data[n:]
	}
	return total, nil
}

// ProxyURI renders the address a client should use for this server.
func (s *Server) ProxyURI(address string) string {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	port, _ := strconv.ParseUint(portText, 10, 16)
	protocolName := model.ProtocolHTTP
	switch s.options.Kind {
	case KindHTTPS:
		protocolName = model.ProtocolHTTPS
	case KindSOCKS4:
		protocolName = model.ProtocolSOCKS4
	case KindSOCKS5:
		protocolName = model.ProtocolSOCKS5
	}
	return model.Proxy{Protocol: protocolName, Host: host, Port: uint16(port), Credentials: s.options.Auth}.FullURI()
}
