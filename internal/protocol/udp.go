package protocol

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/policy"
)

const maxUDPPacket = 64 << 10

// UDPRelay is one SOCKS5 UDP association. The proxy keeps it open only while the
// TCP control connection lives, so both close together.
type UDPRelay struct {
	control net.Conn
	packets net.Conn
	// Address is where datagrams are sent.
	Address netip.AddrPort
	buffer  []byte
}

// OpenUDP negotiates a UDP association and prepares its relay socket.
func (c Connector) OpenUDP(ctx context.Context, proxy model.Proxy) (*UDPRelay, error) {
	if proxy.Protocol != model.ProtocolSOCKS5 {
		return nil, &Error{Stage: model.StageNegotiate, Status: model.StatusInvalid, Code: "udp_requires_socks5", Detail: "only SOCKS5 proxies can relay UDP"}
	}
	if c.ProtectCredentials && proxy.Credentials != nil {
		return nil, CleartextRefused()
	}
	dialed, err := c.Dial(ctx, proxy)
	if err != nil {
		return nil, err
	}
	control := watchContext(ctx, dialed.Conn)
	if deadline, ok := ctx.Deadline(); ok {
		_ = control.SetDeadline(deadline)
	}
	relay, err := associate(ctx, control, proxy)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	return relay, nil
}

func associate(ctx context.Context, control net.Conn, proxy model.Proxy) (*UDPRelay, error) {
	if _, err := socks5Negotiate(control, proxy); err != nil {
		return nil, err
	}
	if err := writeFull(control, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, classifyNet(model.StageTunnel, "socks5_udp_write", err)
	}
	bound, err := socks5ReadBound(control)
	if err != nil {
		return nil, err
	}
	peer, err := netip.ParseAddrPort(control.RemoteAddr().String())
	if err != nil {
		return nil, &Error{Stage: model.StageTunnel, Status: model.StatusFailed, Code: "socks5_bad_address", Detail: "SOCKS5 control connection has no usable address", Err: err}
	}
	address := relayAddress(bound, peer.Addr())
	if address.Port() == 0 {
		return nil, &Error{Stage: model.StageTunnel, Status: model.StatusFailed, Code: "socks5_bad_address", Detail: "SOCKS5 proxy returned no UDP relay port"}
	}
	packets, err := (&net.Dialer{}).DialContext(ctx, "udp", address.String())
	if err != nil {
		return nil, classifyNet(model.StageTunnel, "socks5_udp_dial", err)
	}
	return &UDPRelay{control: control, packets: packets, Address: address, buffer: make([]byte, maxUDPPacket)}, nil
}

// relayAddress prefers the address the proxy announced, except when it is unusable
// from here. Proxies behind NAT often announce a private or unspecified address, and
// honoring one from a public proxy would aim datagrams at the local network.
func relayAddress(bound netip.AddrPort, peer netip.Addr) netip.AddrPort {
	peer = peer.Unmap()
	announced := bound.Addr().Unmap()
	if !announced.IsValid() || announced.IsUnspecified() || policy.IsUnsafe(announced) {
		return netip.AddrPortFrom(peer, bound.Port())
	}
	return netip.AddrPortFrom(announced, bound.Port())
}

func (r *UDPRelay) SetDeadline(deadline time.Time) error { return r.packets.SetDeadline(deadline) }

// Send wraps one datagram in the RFC 1928 header for destination.
func (r *UDPRelay) Send(payload []byte, destination netip.AddrPort) error {
	address := destination.Addr().Unmap()
	packet := make([]byte, 0, len(payload)+22)
	if address.Is4() {
		packet = append(packet, 0, 0, 0, 1)
	} else {
		packet = append(packet, 0, 0, 0, 4)
	}
	packet = append(packet, address.AsSlice()...)
	packet = append(packet, byte(destination.Port()>>8), byte(destination.Port()))
	_, err := r.packets.Write(append(packet, payload...))
	return err
}

var errMalformedDatagram = errors.New("malformed SOCKS5 datagram")

// Receive returns the payload of the next datagram. It stays valid until the next call.
func (r *UDPRelay) Receive() ([]byte, error) {
	n, err := r.packets.Read(r.buffer)
	if err != nil {
		return nil, err
	}
	return unwrapDatagram(r.buffer[:n])
}

func unwrapDatagram(packet []byte) ([]byte, error) {
	if len(packet) < 5 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		// A non-zero third byte marks a fragment, which nothing here requests.
		return nil, errMalformedDatagram
	}
	header := 0
	switch packet[3] {
	case 1:
		header = 4 + 4 + 2
	case 3:
		header = 4 + 1 + int(packet[4]) + 2
	case 4:
		header = 4 + 16 + 2
	default:
		return nil, errMalformedDatagram
	}
	if len(packet) < header {
		return nil, errMalformedDatagram
	}
	return packet[header:], nil
}

func (r *UDPRelay) Close() error {
	_ = r.packets.Close()
	return r.control.Close()
}
