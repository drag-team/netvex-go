package protocol

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/drag-team/netvex-go/internal/mock"
	"github.com/drag-team/netvex-go/internal/model"
)

func mockProxy(t *testing.T, options mock.Options) (model.Proxy, *mock.Server) {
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

func requestOver(t *testing.T, conn net.Conn) string {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET /ip HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return strings.TrimSpace(string(body))
}

func TestTunnelProtocolsAndDestinations(t *testing.T) {
	account := &model.Credentials{Username: "user", Password: "pass"}
	for _, test := range []struct {
		kind mock.Kind
		as   model.Protocol
		auth *model.Credentials
	}{
		{mock.KindHTTP, model.ProtocolHTTP, account},
		{mock.KindHTTPS, model.ProtocolHTTPS, account},
		{mock.KindSOCKS5, model.ProtocolSOCKS5, account},
		{mock.KindSOCKS4, model.ProtocolSOCKS4, nil},
		{mock.KindSOCKS4, model.ProtocolSOCKS4A, nil},
	} {
		for _, address := range []string{"origin.test:80", "192.0.2.7:80"} {
			t.Run(string(test.as)+"/"+address, func(t *testing.T) {
				proxy, server := mockProxy(t, mock.Options{Kind: test.kind, Auth: test.auth, ExitIP: "203.0.113.5"})
				proxy.Protocol = test.as
				roots := x509.NewCertPool()
				roots.AppendCertsFromPEM(server.CertificatePEM())
				connector := Connector{ConnectTimeout: time.Second, TLSConfig: &tls.Config{RootCAs: roots}}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				conn, hops, err := connector.Tunnel(ctx, []model.Proxy{proxy}, address)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				// The tunnel belongs to the caller and must survive its setup context.
				cancel()
				if got := requestOver(t, conn); got != "203.0.113.5" {
					t.Fatalf("exit=%q", got)
				}
				if len(hops) != 1 || !hops[0].Reached || hops[0].Err != nil || strings.Contains(hops[0].Proxy, "pass") {
					t.Fatalf("hops=%+v", hops)
				}
			})
		}
	}
}

func TestTunnelChainCrossesEveryHopAndNamesTheOneThatFails(t *testing.T) {
	first, _ := mockProxy(t, mock.Options{Kind: mock.KindSOCKS5})
	hop := func(host string) model.Proxy {
		return model.Proxy{Protocol: model.ProtocolHTTP, Host: host, Port: 80}
	}
	connector := Connector{ConnectTimeout: time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, hops, err := connector.Tunnel(ctx, []model.Proxy{first, hop("second.test"), hop("third.test")}, "origin.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := requestOver(t, conn); got == "" {
		t.Fatal("no answer through the chain")
	}
	for _, hop := range hops {
		if !hop.Reached {
			t.Fatalf("hops=%+v", hops)
		}
	}

	// The second hop speaks HTTP, so asking it for SOCKS5 must fail there.
	broken := hop("second.test")
	broken.Protocol = model.ProtocolSOCKS5
	_, hops, err = connector.Tunnel(ctx, []model.Proxy{first, broken, hop("third.test")}, "origin.test:80")
	if err == nil || !hops[0].Reached || hops[0].Err != nil || hops[1].Err == nil || hops[1].Reached || hops[2].Reached || hops[2].Err != nil {
		t.Fatalf("err=%v hops=%+v", err, hops)
	}
	if !errors.Is(err, hops[1].Err) {
		t.Fatalf("err=%v, want the cause from the failing hop", err)
	}
}

func TestTunnelRejectsDestinationsThatCouldInjectHeaders(t *testing.T) {
	proxy := model.Proxy{Protocol: model.ProtocolHTTP, Host: "127.0.0.1", Port: 1}
	for _, address := range []string{"", "host", "host:0", "host:70000", "a b:80", "a\r\nX: y:80", "[fe80::1%eth0]:80", "user@host:80", strings.Repeat("a", 254) + ":80"} {
		_, _, err := Connector{}.Tunnel(context.Background(), []model.Proxy{proxy}, address)
		var classified *Error
		if !errors.As(err, &classified) || classified.Code != "invalid_destination" {
			t.Errorf("%q: err=%v", address, err)
		}
	}
}

func TestParseAddressRefusesDisguisedAddresses(t *testing.T) {
	for _, host := range []string{"2130706433", "0x7f000001", "0x7f.1", "127.1", "0177.0.0.1", "0x", "127.0.0.0x1", "2130706433."} {
		if parsed, _, err := ParseAddress(host + ":80"); err == nil {
			t.Errorf("%q was accepted as the name %q", host, parsed)
		}
	}
	for _, host := range []string{"example.com", "1.example", "0xy.test", "3com", "a.0x1g", "8.8.8.8", "xn--p1ai"} {
		if _, _, err := ParseAddress(host + ":80"); err != nil {
			t.Errorf("%q: %v", host, err)
		}
	}
}

func TestTunnelHonorsItsDeadline(t *testing.T) {
	proxy, _ := mockProxy(t, mock.Options{Kind: mock.KindHTTP, Hang: true})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, _, err := (Connector{ConnectTimeout: time.Second}).Tunnel(ctx, []model.Proxy{proxy}, "origin.test:80"); err == nil {
		t.Fatal("a proxy that never answers must time out")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("took %s", elapsed)
	}
}

func TestForwardTransportProtectsCredentials(t *testing.T) {
	proxy := model.Proxy{Protocol: model.ProtocolHTTP, Host: "127.0.0.1", Port: 1, Credentials: &model.Credentials{Username: "u", Password: "p"}}
	if _, err := (Connector{ProtectCredentials: true}).ForwardTransport(proxy); err == nil {
		t.Fatal("credentials would have been sent in clear text")
	}
	proxy.Protocol = model.ProtocolSOCKS5
	if _, err := (Connector{}).ForwardTransport(proxy); err == nil {
		t.Fatal("SOCKS proxies cannot forward HTTP requests")
	}
	if _, err := (Connector{ProtectCredentials: true}).OpenUDP(context.Background(), proxy); err == nil {
		t.Fatal("credentials would have been sent in clear text")
	}
}

func TestRelayAddressNeverAimsAtTheLocalNetwork(t *testing.T) {
	peer := netip.MustParseAddr("198.51.99.7")
	for bound, want := range map[string]string{
		"0.0.0.0:4000":   "198.51.99.7:4000",
		"10.0.0.8:4000":  "198.51.99.7:4000",
		"127.0.0.1:4000": "198.51.99.7:4000",
		"8.8.4.4:4000":   "8.8.4.4:4000",
		"[::]:4000":      "198.51.99.7:4000",
		"[fd00::1]:4000": "198.51.99.7:4000",
	} {
		if got := relayAddress(netip.MustParseAddrPort(bound), peer).String(); got != want {
			t.Errorf("bound %s: got %s, want %s", bound, got, want)
		}
	}
}

func FuzzUnwrapDatagram(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 'x'})
	f.Add([]byte{0, 0, 0, 3, 255, 'a'})
	f.Add([]byte{0, 0, 1, 1})
	f.Fuzz(func(t *testing.T, packet []byte) {
		payload, err := unwrapDatagram(packet)
		if err == nil && len(payload) > len(packet)-7 {
			t.Fatalf("payload of %d bytes from a packet of %d", len(payload), len(packet))
		}
	})
}
