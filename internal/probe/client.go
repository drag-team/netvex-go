// Package probe measures single proxies in more depth than list validation does.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/drag-team/netvex-go/internal/buildinfo"
	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/policy"
	"github.com/drag-team/netvex-go/internal/protocol"
)

// Client issues HTTP requests through a chain of proxies, or directly when Hops is
// empty. Destinations go through the same policy as list validation.
type Client struct {
	Connector protocol.Connector
	Policy    *policy.Policy
	TLSConfig *tls.Config
	Hops      []model.Proxy
	// RemoteDNS sends hostnames to the proxy instead of a locally approved address.
	RemoteDNS bool
}

func (c Client) through(hops ...model.Proxy) Client {
	c.Hops = hops
	return c
}

// Dial opens a connection to address, enforcing the destination policy first.
func (c Client) Dial(ctx context.Context, address string) (net.Conn, []protocol.Hop, error) {
	pinned, err := c.approve(ctx, address)
	if err != nil {
		return nil, nil, err
	}
	if len(c.Hops) == 0 {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", pinned)
		return conn, nil, err
	}
	if c.RemoteDNS {
		pinned = address
	}
	return c.Connector.Tunnel(ctx, c.Hops, pinned)
}

func (c Client) approve(ctx context.Context, address string) (string, error) {
	destination, err := c.Policy.Resolve(ctx, "https://"+address)
	if err != nil {
		if errors.Is(err, policy.ErrBlocked) {
			return "", &protocol.Error{Stage: model.StagePolicy, Status: model.StatusPolicyBlock, Code: "destination_blocked", Detail: err.Error(), Err: err}
		}
		return "", &protocol.Error{Stage: model.StageResolve, Status: model.StatusInconclusive, Code: "destination_dns", Detail: "destination DNS resolution failed", Err: err}
	}
	chosen := destination.IP
	if len(c.Hops) > 0 && c.Hops[len(c.Hops)-1].Protocol == model.ProtocolSOCKS4 {
		for _, ip := range destination.Resolved {
			if ip.Is4() {
				chosen = ip
				break
			}
		}
	}
	return net.JoinHostPort(chosen.String(), destination.Port), nil
}

// HTTP returns a client that never follows redirects, so a measurement always
// describes the URL the operator chose.
func (c Client) HTTP() (*http.Client, func()) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			conn, _, err := c.Dial(ctx, address)
			return conn, err
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if c.TLSConfig != nil {
		transport.TLSClientConfig = c.TLSConfig.Clone()
	}
	return withoutRedirects(transport), transport.CloseIdleConnections
}

func withoutRedirects(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func newRequest(ctx context.Context, method, target string) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", buildinfo.UserAgent())
	return request, nil
}

// Describe extracts the stable code and readable message of a failure.
func Describe(err error) (code, message string) {
	var classified *protocol.Error
	switch {
	case err == nil:
		return "", ""
	case errors.As(err, &classified):
		return classified.Code, model.BoundedMessage(classified.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded", "operation timed out"
	case errors.Is(err, context.Canceled):
		return "interrupted", "operation interrupted"
	}
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return "tls_handshake", "TLS certificate validation failed"
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return "network_timeout", "network operation timed out"
	}
	return "request_failed", "request failed"
}

func validIP(value string) string {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return ""
	}
	return address.Unmap().String()
}

func milliseconds(value time.Duration) float64 { return float64(value.Microseconds()) / 1000 }
