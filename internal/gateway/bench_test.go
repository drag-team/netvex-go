package gateway

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/pool"
	"github.com/drag-team/netvex-go/internal/protocol"
)

// benchUpstream accepts CONNECT and echoes one byte, so the gateway dominates.
func benchUpstream(b *testing.B) model.Proxy {
	b.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				if _, err := http.ReadRequest(reader); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
				if value, err := reader.ReadByte(); err == nil {
					_, _ = conn.Write([]byte{value})
				}
			}()
		}
	}()
	return model.Proxy{Protocol: model.ProtocolHTTP, Host: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port)}
}

// BenchmarkTunnel measures one complete tunnel: accept, pick, dial, CONNECT, one
// byte each way, and teardown.
func BenchmarkTunnel(b *testing.B) {
	proxy := benchUpstream(b)
	server := New(Options{Pool: pool.New([]model.Proxy{proxy}, pool.Options{}), Connector: protocol.Connector{ConnectTimeout: time.Second}, AllowPrivate: true, DialTimeout: 5 * time.Second, MaxConnections: 4096})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx, listener) }()
	b.ReportAllocs()
	b.RunParallel(func(loop *testing.PB) {
		reply := make([]byte, 256)
		for loop.Next() {
			conn, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				b.Error(err)
				return
			}
			_, _ = io.WriteString(conn, "CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
			if _, err := conn.Read(reply); err != nil {
				b.Error(err)
			}
			_, _ = conn.Write([]byte("x"))
			if _, err := conn.Read(reply[:1]); err != nil {
				b.Error(err)
			}
			_ = conn.Close()
		}
	})
}
