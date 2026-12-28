package gateway

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
)

type (
	reader = io.Reader
	writer = io.Writer
)

func copyTo(destination io.Writer, source io.Reader) (int64, error) {
	return io.Copy(destination, source)
}

// discardLogger silences net/http, whose messages can quote client input. Every
// failure that matters is reported through Options.Observe.
var discardLogger = log.New(io.Discard, "", 0)

type bufferPool struct{ sync.Pool }

func (p *bufferPool) Get() []byte { return *p.Pool.Get().(*[]byte) }

func (p *bufferPool) Put(buffer []byte) { p.Pool.Put(&buffer) }

var copyBuffers = &bufferPool{sync.Pool{New: func() any {
	buffer := make([]byte, 32<<10)
	return &buffer
}}}

type countingWriter struct {
	http.ResponseWriter
	written int64
}

func (w *countingWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	w.written += int64(n)
	return n, err
}

func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type releasingBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *releasingBody) Close() error {
	b.once.Do(b.release)
	return b.ReadCloser.Close()
}

// Write supports protocol upgrades, whose response body is also the connection.
func (b *releasingBody) Write(data []byte) (int, error) {
	if w, ok := b.ReadCloser.(io.Writer); ok {
		return w.Write(data)
	}
	return 0, io.ErrClosedPipe
}

func proxyBasicAuth(header string) (username, password string, ok bool) {
	scheme, encoded, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "basic") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	return strings.Cut(string(decoded), ":")
}

func writeHealth(w http.ResponseWriter, stats Stats) {
	w.Header().Set("Content-Type", "application/json")
	status := "ok"
	if stats.Pool.Available == 0 {
		status = "degraded"
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(struct {
		Status string `json:"status"`
		Stats
	}{status, stats})
}

func writeMetrics(w io.Writer, stats Stats) {
	for _, metric := range []struct {
		name, kind, help string
		value            float64
	}{
		{"netvex_gateway_pool_size", "gauge", "Configured upstream proxies.", float64(stats.Pool.Size)},
		{"netvex_gateway_pool_available", "gauge", "Upstream proxies that are neither cooling down nor failing checks.", float64(stats.Pool.Available)},
		{"netvex_gateway_upstream_connections", "gauge", "Upstream connections in use.", float64(stats.Pool.Active)},
		{"netvex_gateway_upstream_successes_total", "counter", "Upstream attempts that succeeded.", float64(stats.Pool.Successes)},
		{"netvex_gateway_upstream_failures_total", "counter", "Upstream attempts that failed because of the proxy.", float64(stats.Pool.Failures)},
		{"netvex_gateway_clients", "gauge", "Connected clients.", float64(stats.Clients)},
		{"netvex_gateway_requests_total", "counter", "Client requests received.", float64(stats.Requests)},
		{"netvex_gateway_failed_requests_total", "counter", "Client requests that failed.", float64(stats.Failed)},
		{"netvex_gateway_up_bytes_total", "counter", "Bytes relayed from clients.", float64(stats.UpBytes)},
		{"netvex_gateway_down_bytes_total", "counter", "Bytes relayed to clients.", float64(stats.DownBytes)},
		{"netvex_gateway_uptime_seconds", "gauge", "Seconds since the gateway started.", stats.UptimeSec},
	} {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %g\n", metric.name, metric.help, metric.name, metric.kind, metric.name, metric.value)
	}
}
