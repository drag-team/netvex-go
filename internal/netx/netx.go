// Package netx holds the connection plumbing shared by the local servers.
package netx

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// PrefixConn replays bytes that were read while identifying a protocol.
type PrefixConn struct {
	net.Conn
	prefix []byte
}

// Peek reads the first byte of conn and returns a connection that still has it.
func Peek(conn net.Conn) (byte, *PrefixConn, error) {
	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		return 0, nil, err
	}
	return first[0], &PrefixConn{Conn: conn, prefix: first[:]}, nil
}

// WithPrefix returns conn preceded by data already read from it.
func WithPrefix(conn net.Conn, data []byte) net.Conn {
	if len(data) == 0 {
		return conn
	}
	return &PrefixConn{Conn: conn, prefix: append([]byte(nil), data...)}
}

func (c *PrefixConn) Read(data []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(data, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(data)
}

// Unwrap returns the underlying connection once the prefix has been consumed.
func Unwrap(conn net.Conn) net.Conn {
	if prefixed, ok := conn.(*PrefixConn); ok && len(prefixed.prefix) == 0 {
		return prefixed.Conn
	}
	return conn
}

// Listener hands already accepted connections to a server such as http.Server.
type Listener struct {
	conns  chan net.Conn
	done   chan struct{}
	once   sync.Once
	source net.Addr
}

func NewListener(address net.Addr) *Listener {
	return &Listener{conns: make(chan net.Conn), done: make(chan struct{}), source: address}
}

// Push gives conn to the server, or closes it when the listener has shut down.
func (l *Listener) Push(conn net.Conn) {
	select {
	case l.conns <- conn:
	case <-l.done:
		_ = conn.Close()
	}
}

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *Listener) Addr() net.Addr { return l.source }

// AcceptLoop accepts until the listener closes. Descriptor exhaustion and aborted
// handshakes are transient, so they pause the loop instead of ending the server.
func AcceptLoop(listener net.Listener, handle func(net.Conn)) error {
	pause := 5 * time.Millisecond
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			time.Sleep(pause)
			if pause *= 2; pause > time.Second {
				pause = time.Second
			}
			continue
		}
		pause = 5 * time.Millisecond
		handle(conn)
	}
}

// Relay copies both directions until each side finishes, and closes both
// connections. A tunnel idle in both directions for longer than idle is ended.
func Relay(client, upstream net.Conn, idle time.Duration) (up, down int64) {
	defer client.Close()
	defer upstream.Close()
	activity := &activity{idle: idle}
	activity.touch()
	done := make(chan struct{})
	go func() {
		defer close(done)
		up = activity.copy(upstream, client)
	}()
	down = activity.copy(client, upstream)
	<-done
	return up, down
}

type activity struct {
	idle time.Duration
	last atomic.Int64
}

func (a *activity) touch() { a.last.Store(time.Now().UnixNano()) }

// copy relies on io.Copy reporting how much it moved before a read deadline, which
// measures idleness without wrapping the connections. Wrapping them would disable
// the kernel's zero-copy path between two TCP sockets.
func (a *activity) copy(destination, source net.Conn) int64 {
	var total int64
	tick := a.idle / 4
	for {
		if tick > 0 {
			_ = source.SetReadDeadline(time.Now().Add(tick))
		}
		n, err := io.Copy(destination, source)
		total += n
		if n > 0 {
			a.touch()
		}
		var timeout net.Error
		if err != nil && errors.As(err, &timeout) && timeout.Timeout() {
			if time.Since(time.Unix(0, a.last.Load())) < a.idle {
				continue
			}
			_ = destination.Close()
			_ = source.Close()
			return total
		}
		if err != nil {
			_ = destination.Close()
			_ = source.Close()
			return total
		}
		// The source finished cleanly. Half-closing lets the other direction end
		// on its own, because a client may stop sending and still expect data.
		if half, ok := destination.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			_ = destination.Close()
		}
		return total
	}
}

// IsLoopback reports whether a listen address is reachable only from this host.
func IsLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
