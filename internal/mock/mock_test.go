package mock

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
)

func startServer(t *testing.T, options Options) (string, *Server) {
	t.Helper()
	server, err := New(options)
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
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("mock did not stop")
		}
	})
	return listener.Addr().String(), server
}

func through(t *testing.T, address, user string) *http.Client {
	t.Helper()
	proxy, err := url.Parse("http://" + user + address)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func get(t *testing.T, client *http.Client, target string) (int, string) {
	t.Helper()
	response, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body)
}

func TestOriginEndpoints(t *testing.T) {
	address, _ := startServer(t, Options{Kind: KindOrigin})
	client := &http.Client{Timeout: 5 * time.Second}
	for path, want := range map[string]int{"/ip": 200, "/bytes/70000": 200, "/bytes/-1": 400, "/bytes/99999999999": 400, "/status/418": 418, "/status/100": 400, "/delay/1ms": 200, "/delay/2h": 400, "/anything": 200} {
		if status, body := get(t, client, "http://"+address+path); status != want || path == "/bytes/70000" && len(body) != 70000 {
			t.Errorf("%s: status=%d size=%d", path, status, len(body))
		}
	}
	response, err := client.Post("http://"+address+"/upload", "text/plain", strings.NewReader("12345"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, _ := io.ReadAll(response.Body); !strings.Contains(string(body), `"bytes":5`) {
		t.Fatalf("body=%s", body)
	}
}

func TestProxyNeverConnectsOut(t *testing.T) {
	trap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer trap.Close()
	touched := make(chan struct{}, 1)
	go func() {
		if _, err := trap.Accept(); err == nil {
			touched <- struct{}{}
		}
	}()
	address, _ := startServer(t, Options{Kind: KindHTTP, ExitIP: "198.51.100.1"})
	if status, body := get(t, through(t, address, ""), "http://"+trap.Addr().String()+"/ip"); status != 200 || strings.TrimSpace(body) != "198.51.100.1" {
		t.Fatalf("status=%d body=%q", status, body)
	}
	select {
	case <-touched:
		t.Fatal("the mock opened an outbound connection")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestProgrammedFaults(t *testing.T) {
	t.Run("reject", func(t *testing.T) {
		address, server := startServer(t, Options{Kind: KindHTTP, RejectStatus: 403})
		if status, _ := get(t, through(t, address, ""), "http://a.test/"); status != 403 || server.Faults.Load() != 1 {
			t.Fatalf("status=%d faults=%d", status, server.Faults.Load())
		}
	})
	t.Run("authentication", func(t *testing.T) {
		address, _ := startServer(t, Options{Kind: KindHTTP, Auth: &model.Credentials{Username: "u", Password: "p"}})
		for user, want := range map[string]int{"": 407, "u:x@": 407, "u:p@": 200} {
			if status, _ := get(t, through(t, address, user), "http://a.test/"); status != want {
				t.Errorf("%q: status=%d", user, status)
			}
		}
	})
	t.Run("fail rate is repeatable", func(t *testing.T) {
		outcome := func() string {
			address, _ := startServer(t, Options{Kind: KindHTTP, FailRate: 0.5, Seed: 7})
			client, pattern := through(t, address, ""), ""
			for range 12 {
				response, err := client.Get("http://a.test/")
				if err != nil {
					pattern += "x"
					continue
				}
				_ = response.Body.Close()
				pattern += "."
			}
			return pattern
		}
		first := outcome()
		if !strings.Contains(first, "x") || !strings.Contains(first, ".") || first != outcome() {
			t.Fatalf("pattern=%s", first)
		}
	})
	t.Run("latency", func(t *testing.T) {
		address, _ := startServer(t, Options{Kind: KindHTTP, Latency: 80 * time.Millisecond})
		begin := time.Now()
		get(t, through(t, address, ""), "http://a.test/")
		if elapsed := time.Since(begin); elapsed < 80*time.Millisecond {
			t.Fatalf("elapsed=%s", elapsed)
		}
	})
}

func TestKindsRefuseOtherProtocols(t *testing.T) {
	for kind, greeting := range map[Kind]string{KindHTTP: "\x05\x01\x00", KindSOCKS5: "GET / HTTP/1.1\r\n\r\n", KindSOCKS4: "\x05\x01\x00"} {
		address, _ := startServer(t, Options{Kind: kind})
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, greeting)
		if reply, _ := bufio.NewReader(conn).ReadByte(); reply != 0 {
			t.Errorf("%s answered another protocol", kind)
		}
		_ = conn.Close()
	}
	if _, err := ParseKind("ftp"); err == nil {
		t.Fatal("unknown kind accepted")
	}
}
