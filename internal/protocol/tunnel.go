package protocol

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/policy"
)

// Hop records how one proxy of a tunnel behaved. Connect is only the TCP dial for
// the first hop; later hops are reached through the tunnel of the previous ones.
type Hop struct {
	Proxy        string
	Protocol     model.Protocol
	Connect      time.Duration
	ProxyTLS     time.Duration
	Negotiate    time.Duration
	AuthMethod   string
	ProxyTLSInfo *model.TLSInfo
	Reached      bool
	Err          error
}

// ParseAddress validates a tunnel destination. The host reaches proxies inside a
// request line, so anything that is not a plain hostname or address is refused.
func ParseAddress(address string) (host string, port uint16, err error) {
	invalid := &Error{Stage: model.StagePolicy, Status: model.StatusInvalid, Code: "invalid_destination", Detail: "destination must be a valid host:port"}
	rawHost, rawPort, splitErr := net.SplitHostPort(address)
	if splitErr != nil {
		return "", 0, invalid
	}
	number, parseErr := strconv.ParseUint(rawPort, 10, 16)
	if parseErr != nil || number == 0 {
		return "", 0, invalid
	}
	if ip, ipErr := netip.ParseAddr(rawHost); ipErr == nil {
		if ip.Zone() != "" {
			return "", 0, invalid
		}
		return ip.Unmap().String(), uint16(number), nil
	}
	host = strings.ToLower(strings.TrimSuffix(rawHost, "."))
	if host == "" || len(host) > 253 {
		return "", 0, invalid
	}
	for index := range len(host) {
		value := host[index]
		if !(value >= 'a' && value <= 'z' || value >= '0' && value <= '9' || value == '-' || value == '.' || value == '_') {
			return "", 0, invalid
		}
	}
	if endsInNumber(host) {
		return "", 0, invalid
	}
	return host, uint16(number), nil
}

// endsInNumber applies the WHATWG rule for hosts that many resolvers read as IPv4,
// such as 2130706433, 0x7f.1, and 127.1. As names they would slip past the checks for
// private addresses, and no public name ends this way.
func endsInNumber(host string) bool {
	label := host[strings.LastIndexByte(host, '.')+1:]
	if digits, hex := strings.CutPrefix(label, "0x"); hex {
		return strings.Trim(digits, "0123456789abcdef") == ""
	}
	return label != "" && strings.Trim(label, "0123456789") == ""
}

// Tunnel opens a connection to address through hops, in order. Unlike Open, the
// returned connection outlives ctx: the caller owns it and must close it.
//
// Addresses are sent as addresses. Hostnames are sent unresolved, so the last proxy
// performs the lookup and nothing about the destination reaches the local resolver.
func (c Connector) Tunnel(ctx context.Context, hops []model.Proxy, address string) (net.Conn, []Hop, error) {
	if len(hops) == 0 {
		return nil, nil, errors.New("tunnel requires at least one proxy")
	}
	reports := make([]Hop, len(hops))
	for index, hop := range hops {
		reports[index] = Hop{Proxy: hop.SafeURI(), Protocol: hop.Protocol}
	}
	conn, err := c.tunnel(ctx, hops, address, reports)
	if err != nil {
		// Each outer hop reports the inner failure as its own dial error, so the
		// first hop that failed carries the real cause.
		for _, report := range reports {
			if report.Err != nil {
				return nil, reports, report.Err
			}
		}
		return nil, reports, err
	}
	return conn, reports, nil
}

func (c Connector) tunnel(ctx context.Context, hops []model.Proxy, address string, reports []Hop) (net.Conn, error) {
	last := len(hops) - 1
	proxy, report := hops[last], &reports[last]
	report.Err = nil
	host, port, err := ParseAddress(address)
	if err != nil {
		report.Err = err
		return nil, err
	}
	dest := policy.Destination{URL: &url.URL{Scheme: "https", Host: address}, Host: host, Port: strconv.Itoa(int(port))}
	connector := c
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		dest.IP, connector.AllowRemoteDNS = ip, false
	} else {
		connector.AllowRemoteDNS = true
	}
	// SOCKS4 and SOCKS4a differ only in who resolves the name, so the destination
	// decides which one is spoken.
	switch {
	case proxy.Protocol == model.ProtocolSOCKS4 && connector.AllowRemoteDNS:
		proxy.Protocol = model.ProtocolSOCKS4A
	case proxy.Protocol == model.ProtocolSOCKS4A && !connector.AllowRemoteDNS:
		proxy.Protocol = model.ProtocolSOCKS4
	}
	if last > 0 {
		// A dial function, rather than one prepared socket, keeps authentication
		// retries inside the chain instead of contacting this hop directly.
		connector.ProxyDNS, connector.GatewayCache, connector.ConnectTimeout = nil, nil, 0
		connector.DialContext = func(dialCtx context.Context, _, next string) (net.Conn, error) {
			return c.tunnel(dialCtx, hops[:last], next, reports[:last])
		}
	}
	timed, err := connector.Open(ctx, proxy, dest)
	if err != nil {
		if last == 0 || reports[last-1].Reached {
			report.Err = err
		}
		return nil, err
	}
	if !timed.detach() {
		_ = timed.Conn.Close()
		report.Err = classifyNet(model.StageTunnel, "deadline_exceeded", context.Cause(ctx))
		return nil, report.Err
	}
	_ = timed.Conn.SetDeadline(time.Time{})
	report.Connect, report.ProxyTLS, report.Negotiate = timed.Connect, timed.ProxyTLS, timed.Negotiate
	report.AuthMethod, report.ProxyTLSInfo, report.Reached = timed.AuthMethod, timed.ProxyTLSInfo, true
	return plainConn(timed.Conn), nil
}

// plainConn drops the context wrapper once it has nothing left to watch. The bare
// TCP connection lets the runtime relay tunnels without copying through user space.
func plainConn(conn net.Conn) net.Conn {
	if watched, ok := conn.(*watchedConn); ok {
		return watched.Conn
	}
	return conn
}

// ForwardTransport sends plain HTTP requests to an HTTP proxy in absolute form,
// which is how such proxies expect them and the only mode where they can alter a
// request. Destinations are resolved by the proxy.
func (c Connector) ForwardTransport(proxy model.Proxy) (*http.Transport, error) {
	if proxy.Protocol != model.ProtocolHTTP && proxy.Protocol != model.ProtocolHTTPS {
		return nil, errors.New("only HTTP proxies forward requests")
	}
	if c.ProtectCredentials && proxy.Credentials != nil && proxy.Protocol == model.ProtocolHTTP {
		return nil, CleartextRefused()
	}
	upstream := &url.URL{Scheme: string(proxy.Protocol), Host: proxy.Address()}
	if proxy.Credentials != nil {
		upstream.User = url.UserPassword(proxy.Credentials.Username, proxy.Credentials.Password)
	}
	transport := &http.Transport{
		Proxy: http.ProxyURL(upstream),
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dialed, err := c.Dial(ctx, proxy)
			return dialed.Conn, err
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConnsPerHost:    8,
		IdleConnTimeout:        30 * time.Second,
	}
	if c.TLSConfig != nil {
		transport.TLSClientConfig = c.TLSConfig.Clone()
	}
	return transport, nil
}
