package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/protocol"
)

const maxSOCKS4Field = 255

func (s *Server) serveSOCKS5(ctx context.Context, client net.Conn) {
	session, err := s.acceptSOCKS5(client)
	if err != nil {
		_ = client.Close()
		return
	}
	target, reply, err := readSOCKS5Request(client)
	if err != nil {
		if reply != 0 {
			_, _ = client.Write(socks5Response(reply))
		}
		_ = client.Close()
		return
	}
	s.serveSOCKS(ctx, client, "socks5", target, session, func(err error) []byte { return socks5Response(socks5Code(err)) })
}

func (s *Server) serveSOCKS(ctx context.Context, client net.Conn, name, target, session string, reply func(error) []byte) {
	current := s.begin(name, target, session)
	defer s.finish(current)
	upstream, release, err := s.open(ctx, current)
	if err != nil {
		_, _ = client.Write(reply(err))
		_ = client.Close()
		return
	}
	defer release()
	_ = client.SetDeadline(time.Time{})
	if _, err := client.Write(reply(nil)); err != nil {
		current.event.Code = "client_closed"
	}
	s.relay(current, client, upstream)
}

var errSOCKS = errors.New("invalid SOCKS request")

// acceptSOCKS5 negotiates authentication. Without configured credentials it still
// accepts a username, because that is how a client names a sticky session.
func (s *Server) acceptSOCKS5(client net.Conn) (string, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(client, head); err != nil {
		return "", err
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return "", err
	}
	open, password := false, false
	for _, method := range methods {
		open = open || method == 0
		password = password || method == 2
	}
	switch {
	case password && (s.options.Auth != nil || !open):
	case open && s.options.Auth == nil:
		_, err := client.Write([]byte{5, 0})
		return "", err
	default:
		_, _ = client.Write([]byte{5, 0xff})
		return "", errSOCKS
	}
	if _, err := client.Write([]byte{5, 2}); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(client, head); err != nil {
		return "", err
	}
	if head[0] != 1 {
		return "", errSOCKS
	}
	username := make([]byte, int(head[1])+1)
	if _, err := io.ReadFull(client, username); err != nil {
		return "", err
	}
	secret := make([]byte, username[len(username)-1])
	if _, err := io.ReadFull(client, secret); err != nil {
		return "", err
	}
	session, ok := s.authorize(string(username[:len(username)-1]), string(secret))
	if !ok {
		_, _ = client.Write([]byte{1, 1})
		return "", errSOCKS
	}
	_, err := client.Write([]byte{1, 0})
	return session, err
}

// readSOCKS5Request returns the CONNECT target, or the reply code for a refusal.
func readSOCKS5Request(client net.Conn) (string, byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(client, head); err != nil {
		return "", 0, err
	}
	if head[0] != 5 {
		return "", 0, errSOCKS
	}
	var host string
	switch head[3] {
	case 1, 4:
		raw := make([]byte, 4)
		if head[3] == 4 {
			raw = make([]byte, 16)
		}
		if _, err := io.ReadFull(client, raw); err != nil {
			return "", 0, err
		}
		address, _ := netip.AddrFromSlice(raw)
		host = address.Unmap().String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(client, length[:]); err != nil {
			return "", 0, err
		}
		raw := make([]byte, length[0])
		if _, err := io.ReadFull(client, raw); err != nil {
			return "", 0, err
		}
		host = string(raw)
	default:
		return "", 8, errSOCKS
	}
	var port [2]byte
	if _, err := io.ReadFull(client, port[:]); err != nil {
		return "", 0, err
	}
	if head[1] != 1 {
		return "", 7, errSOCKS
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port[0])<<8|int(port[1]))), 0, nil
}

func socks5Response(code byte) []byte { return []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0} }

func socks5Code(err error) byte {
	if err == nil {
		return 0
	}
	var classified *protocol.Error
	if errors.As(err, &classified) {
		switch {
		case classified.Status == model.StatusPolicyBlock:
			return 2
		case classified.Code == "socks5_connection_refused":
			return 5
		case classified.Status == model.StatusTimeout, classified.Status == model.StatusInconclusive:
			return 4
		}
	}
	return 1
}

func (s *Server) serveSOCKS4(ctx context.Context, client net.Conn) {
	target, session, err := s.acceptSOCKS4(client)
	if err != nil {
		_, _ = client.Write(socks4Response(false))
		_ = client.Close()
		return
	}
	s.serveSOCKS(ctx, client, "socks4", target, session, func(err error) []byte { return socks4Response(err == nil) })
}

// acceptSOCKS4 reads a SOCKS4 or SOCKS4a request. The protocol has no password, so
// it is refused whenever the gateway requires credentials.
func (s *Server) acceptSOCKS4(client net.Conn) (target, session string, err error) {
	head := make([]byte, 8)
	if _, err := io.ReadFull(client, head); err != nil {
		return "", "", err
	}
	user, err := readTerminated(client)
	if err != nil {
		return "", "", err
	}
	host := netip.AddrFrom4([4]byte(head[4:8])).String()
	if head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] != 0 {
		if host, err = readTerminated(client); err != nil {
			return "", "", err
		}
	}
	session, ok := s.authorize(user, "")
	if head[1] != 1 || !ok || s.options.Auth != nil {
		return "", "", errSOCKS
	}
	return net.JoinHostPort(host, strconv.Itoa(int(head[2])<<8|int(head[3]))), session, nil
}

func readTerminated(client net.Conn) (string, error) {
	value := make([]byte, 0, 32)
	var next [1]byte
	for {
		if _, err := io.ReadFull(client, next[:]); err != nil {
			return "", err
		}
		if next[0] == 0 {
			return string(value), nil
		}
		if len(value) == maxSOCKS4Field {
			return "", errSOCKS
		}
		value = append(value, next[0])
	}
}

func socks4Response(granted bool) []byte {
	if granted {
		return []byte{0, 90, 0, 0, 0, 0, 0, 0}
	}
	return []byte{0, 91, 0, 0, 0, 0, 0, 0}
}
