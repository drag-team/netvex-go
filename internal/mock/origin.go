package mock

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	maxPayloadBytes = 1 << 30
	maxDelay        = time.Minute
	headerExitIP    = "exit-ip"
)

type contextKey string

// Origin is the destination every mock proxy leads to. It echoes requests in the
// shape public echo services use, so the same assertions work against both.
func Origin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ip", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, clientIP(r)+"\n")
	})
	mux.HandleFunc("/bytes/{count}", servePayload)
	mux.HandleFunc("/status/{code}", func(w http.ResponseWriter, r *http.Request) {
		code, err := strconv.Atoi(r.PathValue("code"))
		if err != nil || code < 200 || code > 599 {
			http.Error(w, "status must be between 200 and 599", http.StatusBadRequest)
			return
		}
		w.WriteHeader(code)
	})
	mux.HandleFunc("/delay/{duration}", func(w http.ResponseWriter, r *http.Request) {
		delay, err := time.ParseDuration(r.PathValue("duration"))
		if err != nil || delay < 0 || delay > maxDelay {
			http.Error(w, "delay must be a duration up to 1m", http.StatusBadRequest)
			return
		}
		select {
		case <-time.After(delay):
			serveEcho(w, r)
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		count, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, maxPayloadBytes))
		if err != nil {
			http.Error(w, "upload failed", http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]any{"bytes": count})
	})
	mux.HandleFunc("/", serveEcho)
	return mux
}

func serveEcho(w http.ResponseWriter, r *http.Request) {
	headers := map[string]string{"Host": r.Host}
	for name, values := range r.Header {
		headers[name] = strings.Join(values, ", ")
	}
	address := clientIP(r)
	writeJSON(w, map[string]any{"ip": address, "origin": address, "method": r.Method, "host": r.Host, "path": r.URL.Path, "headers": headers})
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func clientIP(r *http.Request) string {
	if address, ok := r.Context().Value(contextKey(headerExitIP)).(string); ok && address != "" {
		return address
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

var payload = make([]byte, 64<<10)

func servePayload(w http.ResponseWriter, r *http.Request) {
	remaining, err := strconv.ParseInt(r.PathValue("count"), 10, 64)
	if err != nil || remaining < 0 || remaining > maxPayloadBytes {
		http.Error(w, "count must be between 0 and 1073741824", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(remaining, 10))
	for remaining > 0 && r.Method != http.MethodHead {
		n, err := w.Write(payload[:min(remaining, int64(len(payload)))])
		if err != nil {
			return
		}
		remaining -= int64(n)
	}
}
