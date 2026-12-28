package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/protocol"
)

type SpeedOptions struct {
	// Download may contain {bytes}, replaced by the transfer size.
	Download string
	// Upload receives a POST. Empty skips the upload measurement.
	Upload   string
	Bytes    int64
	Pings    int
	Streams  int
	Duration time.Duration
	// Timeout bounds connection setup and each latency sample.
	Timeout time.Duration
}

type SpeedReport struct {
	Proxy        string  `json:"proxy"`
	Status       string  `json:"status"`
	Code         string  `json:"code,omitempty"`
	Message      string  `json:"message,omitempty"`
	SetupMS      float64 `json:"setup_ms,omitempty"`
	LatencyMS    float64 `json:"latency_ms,omitempty"`
	LatencyMinMS float64 `json:"latency_min_ms,omitempty"`
	LatencyMaxMS float64 `json:"latency_max_ms,omitempty"`
	JitterMS     float64 `json:"jitter_ms,omitempty"`
	DownloadMbps float64 `json:"download_mbps,omitempty"`
	UploadMbps   float64 `json:"upload_mbps,omitempty"`
	DownBytes    int64   `json:"down_bytes,omitempty"`
	UpBytes      int64   `json:"up_bytes,omitempty"`
}

// Speed measures latency, jitter, and throughput through proxy. An empty proxy
// measures the direct connection for comparison.
func (c Client) Speed(ctx context.Context, proxy *model.Proxy, options SpeedOptions) SpeedReport {
	report := SpeedReport{Proxy: "direct", Status: "ok"}
	c = c.through()
	if proxy != nil {
		report.Proxy = proxy.SafeURI()
		c = c.through(*proxy)
	}
	client, closeIdle := c.HTTP()
	defer closeIdle()
	if transport, ok := client.Transport.(*http.Transport); ok {
		transport.MaxIdleConnsPerHost = options.Streams
	}
	fail := func(err error) SpeedReport {
		report.Status = "failed"
		report.Code, report.Message = Describe(err)
		return report
	}
	if err := measureLatency(ctx, client, options, &report); err != nil {
		return fail(err)
	}
	var err error
	if report.DownBytes, report.DownloadMbps, err = transfer(ctx, options, func(ctx context.Context, moved *atomic.Int64) error {
		return download(ctx, client, options, moved)
	}); err != nil {
		return fail(err)
	}
	if options.Upload == "" {
		return report
	}
	if report.UpBytes, report.UploadMbps, err = transfer(ctx, options, func(ctx context.Context, moved *atomic.Int64) error {
		return upload(ctx, client, options, moved)
	}); err != nil {
		return fail(err)
	}
	return report
}

func sizedURL(target string, size int64) string {
	return strings.ReplaceAll(target, "{bytes}", strconv.FormatInt(size, 10))
}

// measureLatency times small requests on one warm connection, so the samples
// describe the path rather than repeated handshakes.
func measureLatency(ctx context.Context, client *http.Client, options SpeedOptions, report *SpeedReport) error {
	method, target := http.MethodGet, sizedURL(options.Download, 0)
	if !strings.Contains(options.Download, "{bytes}") {
		method = http.MethodHead
	}
	samples := make([]float64, 0, options.Pings)
	for index := range options.Pings + 1 {
		elapsed, err := ping(ctx, client, method, target, options.Timeout)
		if err != nil {
			return err
		}
		if index == 0 {
			// The first request also pays for connecting, tunneling, and TLS.
			report.SetupMS = milliseconds(elapsed)
			continue
		}
		samples = append(samples, milliseconds(elapsed))
	}
	summarizeLatency(samples, report)
	return nil
}

func summarizeLatency(samples []float64, report *SpeedReport) {
	if len(samples) == 0 {
		return
	}
	// Jitter follows RFC 3550: the mean change between consecutive samples.
	for index := 1; index < len(samples); index++ {
		report.JitterMS += math.Abs(samples[index]-samples[index-1]) / float64(len(samples)-1)
	}
	slices.Sort(samples)
	middle := len(samples) / 2
	report.LatencyMS = samples[middle]
	if len(samples)%2 == 0 {
		report.LatencyMS = (samples[middle-1] + samples[middle]) / 2
	}
	report.LatencyMinMS, report.LatencyMaxMS = samples[0], samples[len(samples)-1]
}

func ping(ctx context.Context, client *http.Client, method, target string, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var firstByte time.Time
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotFirstResponseByte: func() { firstByte = time.Now() }})
	request, err := newRequest(ctx, method, target)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if err := expectSuccess(response); err != nil {
		return 0, err
	}
	// Draining keeps the connection reusable for the next sample.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	return firstByte.Sub(start), nil
}

func expectSuccess(response *http.Response) error {
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return &protocol.Error{Stage: model.StageResponse, Status: model.StatusInconclusive, Code: "http_status", Detail: fmt.Sprintf("speed target returned HTTP status %d", response.StatusCode)}
	}
	return nil
}

// transfer runs parallel streams until they finish or the time budget ends. Running
// out of time is a normal way to finish, because the rate is already known.
func transfer(parent context.Context, options SpeedOptions, stream func(context.Context, *atomic.Int64) error) (int64, float64, error) {
	ctx, cancel := context.WithTimeout(parent, options.Timeout+options.Duration)
	defer cancel()
	var moved atomic.Int64
	var group sync.WaitGroup
	failures := make(chan error, options.Streams)
	start := time.Now()
	for range options.Streams {
		group.Go(func() {
			if err := stream(ctx, &moved); err != nil {
				failures <- err
			}
		})
	}
	group.Wait()
	elapsed := time.Since(start)
	close(failures)
	if err := parent.Err(); err != nil {
		return 0, 0, err
	}
	total := moved.Load()
	if err := <-failures; err != nil && (total == 0 || !errors.Is(err, errBudget)) {
		return total, 0, err
	}
	return total, megabits(total, elapsed), nil
}

var errBudget = errors.New("time budget used")

func megabits(bytes int64, elapsed time.Duration) float64 {
	return float64(bytes) * 8 / 1e6 / max(elapsed.Seconds(), 0.001)
}

func download(ctx context.Context, client *http.Client, options SpeedOptions, moved *atomic.Int64) error {
	request, err := newRequest(ctx, http.MethodGet, sizedURL(options.Download, options.Bytes/int64(options.Streams)))
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if err := expectSuccess(response); err != nil {
		return err
	}
	return pump(response.Body, options, moved)
}

func pump(source io.Reader, options SpeedOptions, moved *atomic.Int64) error {
	buffer := make([]byte, 64<<10)
	deadline, remaining := time.Now().Add(options.Duration), options.Bytes/int64(options.Streams)
	for remaining > 0 {
		n, err := source.Read(buffer)
		moved.Add(int64(n))
		remaining -= int64(n)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return errBudget
		}
	}
	return nil
}

func upload(ctx context.Context, client *http.Client, options SpeedOptions, moved *atomic.Int64) error {
	body := &uploadBody{remaining: options.Bytes / int64(options.Streams), deadline: time.Now().Add(options.Duration), moved: moved}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, options.Upload, body)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	return expectSuccess(response)
}

// uploadBody ends early once the time budget is used, which completes the request
// normally instead of aborting it.
type uploadBody struct {
	remaining int64
	deadline  time.Time
	moved     *atomic.Int64
}

func (b *uploadBody) Read(data []byte) (int, error) {
	if b.remaining <= 0 || time.Now().After(b.deadline) {
		return 0, io.EOF
	}
	n := int(min(int64(len(data)), b.remaining))
	clear(data[:n])
	b.remaining -= int64(n)
	b.moved.Add(int64(n))
	return n, nil
}
