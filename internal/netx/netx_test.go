package netx

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func tcpPair(t testing.TB) (client, server net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := listener.Accept()
		accepted <- conn
	}()
	client, err = net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-accepted
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

func TestPeekReplaysTheFirstByte(t *testing.T) {
	client, server := tcpPair(t)
	_, _ = client.Write([]byte("hello"))
	first, conn, err := Peek(server)
	if err != nil || first != 'h' {
		t.Fatalf("first=%q err=%v", first, err)
	}
	if Unwrap(conn) != net.Conn(conn) {
		t.Fatal("a pending byte must not be lost by unwrapping")
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "hello" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if Unwrap(conn) != server {
		t.Fatal("a consumed prefix should expose the bare connection")
	}
}

func TestRelayHalfCloseStillDeliversTheReply(t *testing.T) {
	client, clientSide := tcpPair(t)
	upstreamSide, upstream := tcpPair(t)
	type totals struct{ up, down int64 }
	done := make(chan totals, 1)
	go func() {
		up, down := Relay(clientSide, upstreamSide, time.Minute)
		done <- totals{up, down}
	}()
	_, _ = client.Write([]byte("request"))
	_ = client.(*net.TCPConn).CloseWrite()
	request, err := io.ReadAll(upstream)
	if err != nil || string(request) != "request" {
		t.Fatalf("request=%q err=%v", request, err)
	}
	reply := bytes.Repeat([]byte("x"), 1<<20)
	go func() { _, _ = upstream.Write(reply); _ = upstream.Close() }()
	got, err := io.ReadAll(client)
	if err != nil || !bytes.Equal(got, reply) {
		t.Fatalf("got %d bytes err=%v", len(got), err)
	}
	if total := <-done; total.up != 7 || total.down != 1<<20 {
		t.Fatalf("totals=%+v", total)
	}
}

func TestRelayIdleTimeoutIgnoresOneQuietDirection(t *testing.T) {
	client, clientSide := tcpPair(t)
	upstreamSide, upstream := tcpPair(t)
	const idle = 200 * time.Millisecond
	done := make(chan struct{})
	go func() { defer close(done); Relay(clientSide, upstreamSide, idle) }()
	go func() { _, _ = io.Copy(io.Discard, client) }()
	// Only the download is active, for longer than the idle limit.
	for range 10 {
		if _, err := upstream.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
			t.Fatal("an active tunnel was closed as idle")
		case <-time.After(idle / 4):
		}
	}
	select {
	case <-done:
	case <-time.After(10 * idle):
		t.Fatal("an idle tunnel stayed open")
	}
}

func TestListenerClosesPushedConnectionsAfterShutdown(t *testing.T) {
	client, server := tcpPair(t)
	listener := NewListener(server.LocalAddr())
	_ = listener.Close()
	_ = listener.Close()
	listener.Push(server)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("err=%v", err)
	}
	if _, err := listener.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("err=%v", err)
	}
}

func TestIsLoopback(t *testing.T) {
	for address, want := range map[string]bool{"127.0.0.1:80": true, "127.8.0.1:80": true, "[::1]:80": true, "localhost:80": true, ":80": false, "0.0.0.0:80": false, "[::]:80": false, "192.0.2.1:80": false, "example.com:80": false, "bad": false} {
		if got := IsLoopback(address); got != want {
			t.Errorf("IsLoopback(%q)=%v", address, got)
		}
	}
}

func BenchmarkRelay(b *testing.B) {
	client, clientSide := tcpPair(b)
	upstreamSide, upstream := tcpPair(b)
	go Relay(clientSide, upstreamSide, time.Minute)
	go func() {
		chunk := make([]byte, 256<<10)
		for {
			if _, err := upstream.Write(chunk); err != nil {
				return
			}
		}
	}()
	buffer := make([]byte, 256<<10)
	b.SetBytes(int64(len(buffer)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := io.ReadFull(client, buffer); err != nil {
			b.Fatal(err)
		}
	}
}
