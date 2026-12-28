package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/drag-team/netvex-go/internal/buildinfo"
	"github.com/drag-team/netvex-go/internal/config"
	"github.com/drag-team/netvex-go/internal/engine"
	historypkg "github.com/drag-team/netvex-go/internal/history"
	"github.com/drag-team/netvex-go/internal/model"
	"github.com/drag-team/netvex-go/internal/ui"
)

const (
	webhookVariable   = "NETVEX_WEBHOOK_URL"
	maxWebhookEntries = 50
	maxChatEntries    = 20
)

// minWatchInterval keeps a typing mistake from hammering the target. Tests lower it.
var minWatchInterval = 10 * time.Second

type watchOptions struct {
	source        sourceFlags
	network       networkFlags
	files         []string
	interval      time.Duration
	workingOutput string
	filter        map[historypkg.Change]bool
	latencyChange float64
	jsonOut       bool
	webhook       *webhook
}

// watchReport is one line of --json output and the body of a generic webhook.
type watchReport struct {
	Event     string                    `json:"event"`
	Time      time.Time                 `json:"time"`
	Round     int                       `json:"round"`
	Total     int                       `json:"total"`
	Working   int                       `json:"working"`
	Skipped   bool                      `json:"skipped,omitempty"`
	Reason    string                    `json:"reason,omitempty"`
	Counts    map[historypkg.Change]int `json:"counts,omitempty"`
	Changes   []historypkg.DiffEntry    `json:"changes,omitempty"`
	Truncated bool                      `json:"truncated,omitempty"`
}

func (c CLI) watch(args []string) int {
	fs, buf := c.newFlagSet("watch")
	var options watchOptions
	options.source.register(fs, "http")
	options.network.register(fs, 12*time.Second)
	var targets stringsFlag
	fs.Var(&targets, "target", "destination URL (repeatable; default from configuration)")
	fs.DurationVar(&options.interval, "interval", 5*time.Minute, "time between the start of rounds (at least 10s)")
	rounds := fs.Int("rounds", 0, "stop after this many rounds (0 runs until interrupted)")
	concurrency := fs.Int("concurrency", 0, "proxies checked at once (default from configuration)")
	repeat := fs.Int("repeat", 0, "measurements per proxy and round (default from configuration)")
	fs.StringVar(&options.workingOutput, "working-output", "", "keep this file updated with the working proxies, including credentials")
	only := fs.String("on", "died,revived", "changes to report: died, revived, added, removed, slower, faster")
	fs.Float64Var(&options.latencyChange, "latency-change", 100, "median latency change in percent reported as slower or faster")
	webhookURL := fs.String("webhook", "", "URL that receives changes (or set "+webhookVariable+" to keep it private)")
	webhookFormat := fs.String("webhook-format", "auto", "body: auto, json, discord, slack")
	fs.BoolVar(&options.jsonOut, "json", false, "emit one JSON object per round")
	fs.Usage = usage(fs, "watch [options] FILE ...", "Check a pool repeatedly and report what changed. Files are read again every round.",
		"A round is skipped when every target fails directly, so an outage of the target is not\nreported as dead proxies. netvex serve reloads --working-output automatically.\n",
		"netvex watch --interval 5m --working-output live.txt proxies.txt", "netvex serve live.txt")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	options.files = fs.Args()
	if err := options.validate(*rounds); err != nil {
		return c.usageError(err)
	}
	var err error
	if options.filter, err = parseDiffFilter(*only); err != nil {
		return c.usageError(err)
	}
	if *webhookURL == "" {
		*webhookURL = os.Getenv(webhookVariable)
	}
	if options.webhook, err = newWebhook(*webhookURL, *webhookFormat); err != nil {
		return c.usageError(err)
	}
	cfg, err := options.load(fs, targets, *concurrency, *repeat)
	if err != nil {
		return c.usageError(err)
	}
	checker, err := newToolChecker(cfg)
	if err != nil {
		return c.usageError(err)
	}
	checker.IdentityKey = c.identityKey(cfg.DataDir)
	checker.IncludeInputProxy = true
	ctx, stop := interruptible()
	defer stop()
	return c.watchRounds(ctx, checker, options, *rounds)
}

func (o *watchOptions) validate(rounds int) error {
	if len(o.files) == 0 {
		return errors.New("watch needs at least one file or proxy")
	}
	for _, file := range o.files {
		if file == "-" {
			return errors.New("watch reads its input every round, so it cannot use standard input")
		}
	}
	if o.interval < minWatchInterval && rounds != 1 {
		return fmt.Errorf("interval must be at least %s", minWatchInterval)
	}
	if rounds < 0 || !(o.latencyChange > 0) {
		return errors.New("rounds must not be negative and latency-change must be positive")
	}
	return notAnInput(o.workingOutput, o.files)
}

func (o *watchOptions) load(fs *flag.FlagSet, targets []string, concurrency, repeat int) (config.Config, error) {
	cfg, err := o.network.load(targets...)
	if err != nil {
		return cfg, err
	}
	override(&cfg.Concurrency, concurrency, concurrency != 0)
	override(&cfg.PerTarget, min(cfg.PerTarget, cfg.Concurrency), concurrency > 0)
	override(&cfg.Repeat, repeat, repeat != 0)
	fs.Visit(func(option *flag.Flag) {
		if option.Name == "timeout" {
			cfg.RequestTimeout = o.network.timeout
			cfg.ConnectTimeout = min(cfg.ConnectTimeout, cfg.RequestTimeout)
		}
	})
	return cfg, cfg.Validate()
}

func (c CLI) watchRounds(ctx context.Context, checker *engine.Checker, options watchOptions, rounds int) int {
	var previous map[string]historypkg.Snapshot
	style, working := c.style(c.IsTerminal), 0
	for round := 1; ; round++ {
		started := time.Now()
		report := watchReport{Event: "netvex.watch", Time: started.UTC(), Round: round}
		current, live, err := c.watchRound(ctx, checker, options)
		switch {
		case ctx.Err() != nil:
			return ExitInterrupted
		case err != nil:
			// The first round proves that the setup works; later problems may heal.
			if round == 1 && rounds == 1 || errors.Is(err, errNoProxies) && round == 1 {
				return c.usageError(err)
			}
			report.Skipped, report.Reason = true, err.Error()
		default:
			report.Total, report.Working, working = len(current), len(live), len(live)
			if previous != nil {
				report.addChanges(historypkg.Diff(previous, current, options.latencyChange), options.filter)
			}
			previous = current
			if err := c.publishWorking(options.workingOutput, live); err != nil {
				return c.operationalError(err)
			}
		}
		if err := c.writeRound(report, options.jsonOut, style); err != nil {
			return c.operationalError(err)
		}
		if len(report.Changes) > 0 && options.webhook != nil {
			if err := options.webhook.send(ctx, report); err != nil {
				fmt.Fprintln(c.Stderr, "webhook error:", err)
			}
		}
		if rounds > 0 && round >= rounds {
			if working == 0 {
				return ExitNoSuccess
			}
			return ExitOK
		}
		if !sleep(ctx, max(options.interval-time.Since(started), minWatchInterval/10)) {
			return ExitInterrupted
		}
	}
}

func (r *watchReport) addChanges(diff historypkg.DiffReport, filter map[historypkg.Change]bool) {
	r.Counts = map[historypkg.Change]int{}
	for _, entry := range diff.Entries {
		if len(filter) > 0 && !filter[entry.Change] {
			continue
		}
		r.Counts[entry.Change]++
		r.Changes = append(r.Changes, entry)
	}
}

func (c CLI) watchRound(ctx context.Context, checker *engine.Checker, options watchOptions) (map[string]historypkg.Snapshot, []model.Proxy, error) {
	proxies, err := c.loadProxies(options.files, options.source)
	if err != nil {
		return nil, nil, err
	}
	healthy := false
	for _, health := range checker.Preflight(ctx) {
		healthy = healthy || health.Status == "ok"
	}
	if !healthy {
		return nil, nil, errors.New("no target answers a direct request")
	}
	jobs := make(chan model.Proxy)
	go func() {
		defer close(jobs)
		for _, proxy := range proxies {
			select {
			case jobs <- proxy:
			case <-ctx.Done():
				return
			}
		}
	}()
	runner := engine.Engine{Workers: checker.Config.Concurrency, QueueSize: checker.Config.QueueSize, Processor: checker}
	snapshots := make(map[string]historypkg.Snapshot, len(proxies))
	var live []model.Proxy
	for result := range runner.Run(ctx, jobs) {
		snapshots[result.ID] = historypkg.Snapshot{Endpoint: result.Endpoint, Protocol: result.Protocol, Status: result.Status, MedianMS: result.Score.MedianMS}
		if result.Status == model.StatusOK && result.Validated != nil {
			live = append(live, *result.Validated)
		}
		c.progress("checked %d of %d", len(snapshots), len(proxies))
	}
	c.clearProgress()
	// Results arrive as they finish. Input order keeps the published file stable, so
	// a round without changes does not make its readers reload a shuffled pool.
	order := make(map[string]int, len(proxies))
	for index, proxy := range proxies {
		order[accountKey(proxy)] = index
	}
	slices.SortFunc(live, func(left, right model.Proxy) int { return order[accountKey(left)] - order[accountKey(right)] })
	return snapshots, live, ctx.Err()
}

// accountKey ignores the protocol, which auto-detection may have replaced.
func accountKey(proxy model.Proxy) string {
	proxy.Protocol = ""
	return proxy.FullURI()
}

// publishWorking replaces the file atomically, so readers never see a partial list.
func (c CLI) publishWorking(path string, proxies []model.Proxy) error {
	if path == "" {
		return nil
	}
	return c.writeOutput(path, true, func(out io.Writer) error {
		for _, proxy := range proxies {
			if _, err := fmt.Fprintln(out, proxy.FullURI()); err != nil {
				return err
			}
		}
		return nil
	})
}

func (c CLI) writeRound(report watchReport, jsonOut bool, style ui.Style) error {
	if jsonOut {
		return writeJSONLine(c.Stdout, report)
	}
	stamp := style.Dim(report.Time.Local().Format(time.DateTime))
	if report.Skipped {
		_, err := fmt.Fprintf(c.Stdout, "%s  %s %s\n", stamp, style.Yellow("round skipped:"), report.Reason)
		return err
	}
	if _, err := fmt.Fprintf(c.Stdout, "%s  %d of %d work\n", stamp, report.Working, report.Total); err != nil {
		return err
	}
	for _, entry := range report.Changes {
		paint := style.Yellow
		switch entry.Change {
		case historypkg.ChangeDied:
			paint = style.Red
		case historypkg.ChangeRevived, historypkg.ChangeFaster:
			paint = style.Green
		}
		if _, err := fmt.Fprintf(c.Stdout, "  %s %s\n", paint(fmt.Sprintf("%-8s", entry.Change)), describeChange(entry)); err != nil {
			return err
		}
	}
	return nil
}

func describeChange(entry historypkg.DiffEntry) string {
	text := fmt.Sprintf("%s://%s", entry.Protocol, entry.Endpoint)
	switch entry.Change {
	case historypkg.ChangeDied:
		text += " (" + string(entry.CurrentStatus) + ")"
	case historypkg.ChangeSlower, historypkg.ChangeFaster:
		text += fmt.Sprintf(" (%.0f to %.0f ms)", entry.BaseMedianMS, entry.CurrentMedianMS)
	}
	return text
}

// webhook delivers changes. Its URL usually contains a secret token, so no error
// may repeat it.
type webhook struct {
	url, format string
	client      *http.Client
	retryDelay  time.Duration
}

func newWebhook(raw, format string) (*webhook, error) {
	if format != "auto" && format != "json" && format != "discord" && format != "slack" {
		return nil, errors.New("webhook-format must be auto, json, discord, or slack")
	}
	if raw == "" {
		return nil, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, errors.New("webhook must be an http or https URL")
	}
	ip := net.ParseIP(parsed.Hostname())
	if parsed.Scheme == "http" && parsed.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("webhook must use https unless it runs on this host")
	}
	if format == "auto" {
		switch host := strings.ToLower(parsed.Hostname()); {
		case host == "discord.com" || host == "discordapp.com" || strings.HasSuffix(host, ".discord.com"):
			format = "discord"
		case host == "hooks.slack.com":
			format = "slack"
		default:
			format = "json"
		}
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &webhook{url: raw, format: format, client: client, retryDelay: 2 * time.Second}, nil
}

func (w *webhook) body(report watchReport) ([]byte, error) {
	if w.format == "json" {
		if len(report.Changes) > maxWebhookEntries {
			report.Changes, report.Truncated = report.Changes[:maxWebhookEntries], true
		}
		return json.Marshal(report)
	}
	var text strings.Builder
	fmt.Fprintf(&text, "NetVex: %d of %d proxies work", report.Working, report.Total)
	for index, entry := range report.Changes {
		if index == maxChatEntries {
			fmt.Fprintf(&text, "\nand %d more", len(report.Changes)-index)
			break
		}
		// Hostnames are bounded, which keeps the message below the chat limits.
		fmt.Fprintf(&text, "\n%s %.80s", entry.Change, describeChange(entry))
	}
	if w.format == "slack" {
		return json.Marshal(map[string]any{"text": text.String()})
	}
	return json.Marshal(map[string]any{"content": text.String(), "allowed_mentions": map[string]any{"parse": []string{}}})
}

func (w *webhook) send(ctx context.Context, report watchReport) error {
	body, err := w.body(report)
	if err != nil {
		return err
	}
	for attempt := range 3 {
		if attempt > 0 && !sleep(ctx, w.retryDelay*time.Duration(attempt)) {
			return ctx.Err()
		}
		var retry bool
		if retry, err = w.post(ctx, body); err == nil || !retry {
			return err
		}
	}
	return err
}

func (w *webhook) post(ctx context.Context, body []byte) (retry bool, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("request could not be created")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", buildinfo.UserAgent())
	response, err := w.client.Do(request)
	if err != nil {
		return true, errors.New("delivery failed")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode >= 200 && response.StatusCode <= 299 {
		return false, nil
	}
	return response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500, fmt.Errorf("receiver returned HTTP status %d", response.StatusCode)
}
