package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	historypkg "github.com/drag-team/netvex-go/internal/history"
	"github.com/drag-team/netvex-go/internal/mock"
	"github.com/drag-team/netvex-go/internal/model"
)

// lab is a mock proxy plus the CA file that commands need to trust it.
type lab struct {
	address, ca string
	server      *mock.Server
	stop        func()
}

func startLab(t *testing.T, options mock.Options) lab {
	t.Helper()
	server, err := mock.New(options)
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
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, server.CertificatePEM(), 0600); err != nil {
		t.Fatal(err)
	}
	return lab{address: listener.Addr().String(), ca: ca, server: server, stop: stop}
}

func (l lab) args(command string, extra ...string) []string {
	return append([]string{command, "--allow-private-proxies", "--allow-private-targets", "--ca-bundle", l.ca}, extra...)
}

func expect(t *testing.T, want int, args []string, in string) (string, string) {
	t.Helper()
	code, out, diag := run(args, in)
	if code != want {
		t.Fatalf("%v: code=%d want=%d out=%q diag=%q", args, code, want, out, diag)
	}
	return out, diag
}

func TestEveryCommandHasGroupAndHelp(t *testing.T) {
	seen := map[string]bool{}
	for _, entry := range commands() {
		if seen[entry.name] || !slices.Contains(commandGroups, entry.group) || entry.summary == "" || strings.Contains(entry.summary, "'") {
			t.Errorf("command %+v is duplicated or incomplete", entry.name)
		}
		seen[entry.name] = true
		if code, out, diag := run([]string{"help", entry.name}, ""); code != ExitOK || out == "" || diag != "" {
			t.Errorf("help %s: code=%d out=%q diag=%q", entry.name, code, out, diag)
		}
	}
	out, _ := expect(t, ExitOK, nil, "")
	for name := range seen {
		if !strings.Contains(out, "  "+name) {
			t.Errorf("overview omits %s", name)
		}
	}
	_, diag := expect(t, ExitUsage, []string{"help", "convrt"}, "")
	if !strings.Contains(diag, `"convert"`) {
		t.Fatalf("diag=%q", diag)
	}
}

func TestConvertCommand(t *testing.T) {
	input := "socks5://user:p%40ss@gw.test:1080\nhttp://192.0.2.1:8080\n"
	out, _ := expect(t, ExitOK, []string{"convert", "--to", "colon"}, input)
	if out != "gw.test:1080:user:p@ss\n192.0.2.1:8080\n" {
		t.Fatalf("out=%q", out)
	}
	out, _ = expect(t, ExitOK, []string{"convert", "--template", "{protocol}|{host}", "http://192.0.2.1:8080"}, "")
	if out != "http|192.0.2.1\n" {
		t.Fatalf("out=%q", out)
	}
	list := writeProxies(t, "192.0.2.1:8080")
	target := filepath.Join(t.TempDir(), "out.json")
	expect(t, ExitOK, []string{"convert", "--to", "json", "--output", target, list}, "")
	assertPrivateMode(t, target)
	_, diag := expect(t, ExitOperational, []string{"convert", "--to", "json", "--output", target, list}, "")
	if !strings.Contains(diag, "--force") {
		t.Fatalf("diag=%q", diag)
	}
	expect(t, ExitOK, []string{"convert", "--force", "--output", target, list}, "")
	expect(t, ExitUsage, []string{"convert", "--force", "--output", list, list}, "")
	expect(t, ExitUsage, []string{"convert", "--to", "nope", list}, "")
	expect(t, ExitNoValidInput, []string{"convert"}, "\n")
	expect(t, ExitOperational, []string{"convert", "missing.txt"}, "")
}

func TestSetCommand(t *testing.T) {
	first := writeProxies(t, "http://u1:p@192.0.2.1:80", "http://u2:p@192.0.2.1:80", "http://192.0.2.2:80", "http://192.0.2.3:80")
	second := writeProxies(t, "192.0.2.1:80", "192.0.2.4:80")
	third := writeProxies(t, "192.0.2.1:9999", "192.0.2.2:80")
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"union", first, second}, "http://u1:p@192.0.2.1:80 http://192.0.2.2:80 http://192.0.2.3:80 http://192.0.2.4:80"},
		{[]string{"intersect", first, second}, "http://u1:p@192.0.2.1:80 http://u2:p@192.0.2.1:80"},
		{[]string{"intersect", "--by", "host", first, second, third}, "http://u1:p@192.0.2.1:80 http://u2:p@192.0.2.1:80"},
		{[]string{"intersect", first, second, third}, ""},
		{[]string{"subtract", first, second}, "http://192.0.2.2:80 http://192.0.2.3:80"},
		{[]string{"subtract", "--by", "host", first, third}, "http://192.0.2.3:80"},
		{[]string{"subtract", "--by", "exact", "--limit", "2", first, second}, "http://u1:p@192.0.2.1:80 http://u2:p@192.0.2.1:80"},
	} {
		out, _ := expect(t, ExitOK, append([]string{"set"}, test.args...), "")
		if got := strings.Join(strings.Fields(out), " "); got != test.want {
			t.Errorf("%v\n got %s\nwant %s", test.args, got, test.want)
		}
	}
	out, _ := expect(t, ExitOK, []string{"set", "union", "--by", "exact", "--shuffle", first, second}, "")
	if len(strings.Fields(out)) != 6 {
		t.Fatalf("out=%q", out)
	}
	expect(t, ExitUsage, []string{"set", "xor", first, second}, "")
	expect(t, ExitUsage, []string{"set", "union"}, "")
	expect(t, ExitUsage, []string{"set", "union", "--by", "color", first}, "")
}

func TestTraceExplainsSuccessAndFailure(t *testing.T) {
	good := startLab(t, mock.Options{Kind: mock.KindSOCKS5, Auth: &model.Credentials{Username: "u", Password: "secret"}})
	out, _ := expect(t, ExitOK, good.args("trace", "--target", "https://127.0.0.1/", "socks5://u:secret@"+good.address), "")
	for _, want := range []string{"tcp connect", "authenticated with username_password", "target tls", "HTTP 200", "exit 203.0.113.10"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "secret") || strings.Contains(out, "\x1b") {
		t.Fatalf("credentials or color in %q", out)
	}
	rejecting := startLab(t, mock.Options{Kind: mock.KindHTTP, RejectStatus: 403})
	out, _ = expect(t, ExitNoSuccess, rejecting.args("trace", "--json", "--target", "https://127.0.0.1/", "http://"+rejecting.address), "")
	var report traceReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	last := report.Steps[len(report.Steps)-1]
	if report.Code != "connect_rejected" || report.Diagnosis == nil || last.Name != "tunnel" || last.Status != "failed" {
		t.Fatalf("report=%+v", report)
	}
}

func TestExplainCommand(t *testing.T) {
	out, _ := expect(t, ExitOK, []string{"explain", "connect_rejected"}, "")
	if !strings.Contains(out, "try:") {
		t.Fatalf("out=%q", out)
	}
	out, _ = expect(t, ExitOK, []string{"explain", "--json"}, "")
	var entries []map[string]any
	if err := json.Unmarshal([]byte(out), &entries); err != nil || len(entries) < 40 {
		t.Fatalf("entries=%d err=%v", len(entries), err)
	}
	expect(t, ExitUsage, []string{"explain", "nope"}, "")
}

func TestMeasurementCommands(t *testing.T) {
	origin := startLab(t, mock.Options{Kind: mock.KindOrigin})
	proxy := startLab(t, mock.Options{Kind: mock.KindMixed})
	uri := "socks5://" + proxy.address
	out, _ := expect(t, ExitOK, proxy.args("speed", "--direct", "--size", "0.1", "--pings", "2", "--download-url", "http://"+origin.address+"/bytes/{bytes}", "--upload-url", "http://"+origin.address+"/upload", uri), "")
	if strings.Count(out, "Mbps") != 4 || !strings.Contains(out, "direct") {
		t.Fatalf("out=%s", out)
	}
	out, _ = expect(t, ExitOK, proxy.args("leak", "--json", "--echo-url", "http://"+origin.address+"/", "--tls-url", "", uri), "")
	if !strings.Contains(out, `"verdict":"clean"`) {
		t.Fatalf("out=%s", out)
	}
	leaking := startLab(t, mock.Options{Kind: mock.KindHTTP, Transparent: true})
	out, _ = expect(t, ExitNoSuccess, leaking.args("leak", "--echo-url", "http://"+origin.address+"/", "--tls-url", "", "http://"+leaking.address), "")
	if !strings.Contains(out, "X-Forwarded-For") {
		t.Fatalf("out=%s", out)
	}
	out, _ = expect(t, ExitOK, proxy.args("udp", "--count", "2", "--resolver", "192.0.2.53:53", proxy.address), "")
	if !strings.Contains(out, "relayed") {
		t.Fatalf("out=%s", out)
	}
	for _, args := range [][]string{{"speed", "--streams", "0", uri}, {"speed", "--size", "NaN", uri}, {"leak", "--echo-url", "https://a.test/", uri}, {"leak", "--baseline-ip", "x", uri}, {"udp", "--resolver", "dns.test:53", uri}, {"udp", "--name", "a..b", uri}, {"speed", "--protocol", "auto", "192.0.2.1:80"}} {
		expect(t, ExitUsage, args, "")
	}
	// A private resolver needs the same permission as any private destination.
	expect(t, ExitUsage, []string{"udp", "--allow-private-proxies", "--resolver", "10.0.0.1:53", uri}, "")
}

func TestChainCommandKeepsRepeatedHops(t *testing.T) {
	first := startLab(t, mock.Options{Kind: mock.KindMixed})
	args := first.args("chain", "--json", "--target", "https://127.0.0.1/", "socks5://"+first.address, "http://192.0.2.9:80", "http://192.0.2.9:80")
	out, _ := expect(t, ExitOK, args, "")
	var report chainReport
	if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Hops) != 3 || report.HTTPStatus != 200 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	out, _ = expect(t, ExitNoSuccess, first.args("chain", "--target", "https://127.0.0.1/", "socks5://"+first.address, "socks5://192.0.2.9:80", "http://192.0.2.9:80"), "")
	if !strings.Contains(out, "✗ socks5://192.0.2.9:80") || !strings.Contains(out, "not reached") {
		t.Fatalf("out=%s", out)
	}
	expect(t, ExitUsage, []string{"chain"}, "")
}

// syncBuffer is a bytes.Buffer safe to read while a command writes to it.
type syncBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *syncBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(data)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

func (b *syncBuffer) wait(t *testing.T, text string) string {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if output := b.String(); strings.Contains(output, text) {
			return output
		}
	}
	t.Fatalf("never saw %q in %q", text, b.String())
	return ""
}

// startCommand runs a long-lived command and returns a function that interrupts it.
func startCommand(t *testing.T, args []string) (out, diag *syncBuffer, interrupt func() int) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("self-delivered interrupts are not available on Windows")
	}
	out, diag = &syncBuffer{}, &syncBuffer{}
	done := make(chan int, 1)
	go func() { done <- CLI{Stdout: out, Stderr: diag, Stdin: strings.NewReader("")}.Run(args) }()
	return out, diag, func() int {
		process, err := os.FindProcess(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		if err := process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		select {
		case code := <-done:
			return code
		case <-time.After(15 * time.Second):
			t.Fatal("command did not stop")
			return -1
		}
	}
}

func proxyGet(t *testing.T, proxy, target string) string {
	t.Helper()
	parsed, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(parsed), DisableKeepAlives: true}}
	response, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return strings.TrimSpace(string(body))
}

func shorten(t *testing.T, setting *time.Duration, value time.Duration) {
	previous := *setting
	*setting = value
	t.Cleanup(func() { *setting = previous })
}

func TestServeRotatesReloadsAndStops(t *testing.T) {
	shorten(t, &reloadInterval, 50*time.Millisecond)
	first := startLab(t, mock.Options{Kind: mock.KindMixed, ExitIP: "203.0.113.1"})
	second := startLab(t, mock.Options{Kind: mock.KindMixed, ExitIP: "203.0.113.2"})
	list := writeProxies(t, "http://"+first.address, "socks5://"+second.address)
	_, diag, interrupt := startCommand(t, first.args("serve", "--listen", "127.0.0.1:0", "--log", "json", list))
	line := diag.wait(t, "upstreams=2")
	address := strings.Fields(strings.TrimPrefix(line, "netvex gateway on "))[0]
	exits := map[string]int{}
	for range 4 {
		exits[proxyGet(t, "http://"+address, "http://origin.test/ip")]++
	}
	if exits["203.0.113.1"] != 2 || exits["203.0.113.2"] != 2 {
		t.Errorf("exits=%v", exits)
	}
	// An empty list is treated as an unfinished edit.
	if err := os.WriteFile(list, nil, 0600); err != nil {
		t.Fatal(err)
	}
	diag.wait(t, "reload skipped")
	if err := os.WriteFile(list, []byte("http://"+second.address+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	diag.wait(t, "reloaded upstreams: 1 total")
	if exit := proxyGet(t, "http://"+address, "http://origin.test/ip"); exit != "203.0.113.2" {
		t.Errorf("exit=%s", exit)
	}
	if code := interrupt(); code != ExitOK {
		t.Fatalf("code=%d diag=%s", code, diag.String())
	}
	diag.wait(t, "gateway stopped  requests=5")
}

func TestServeCheckRemovesDeadUpstreams(t *testing.T) {
	good := startLab(t, mock.Options{Kind: mock.KindMixed, ExitIP: "203.0.113.1"})
	bad := startLab(t, mock.Options{Kind: mock.KindHTTP, RejectStatus: 502})
	list := writeProxies(t, "http://"+good.address, "http://"+bad.address)
	_, diag, interrupt := startCommand(t, good.args("serve", "--check", "--target", "https://127.0.0.1/", "--listen", "127.0.0.1:0", list))
	line := diag.wait(t, "1 of 2 work")
	address := strings.Fields(strings.TrimPrefix(line, "netvex gateway on "))[0]
	for range 4 {
		if exit := proxyGet(t, "http://"+address, "http://origin.test/ip"); exit != "203.0.113.1" {
			t.Errorf("exit=%q", exit)
		}
	}
	interrupt()
}

func TestServeRefusesToBecomeAnOpenProxy(t *testing.T) {
	t.Setenv(gatewayAuthVariable, "")
	for _, address := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.0.2.1:0"} {
		_, diag := expect(t, ExitUsage, []string{"serve", "--listen", address, "http://192.0.2.1:80"}, "")
		if !strings.Contains(diag, "open proxy") {
			t.Errorf("%s: %q", address, diag)
		}
	}
	secret := filepath.Join(t.TempDir(), "auth")
	for content, valid := range map[string]bool{"user:pa:ss\r\n": true, "user": false, ":pass": false, "user:": false, "a-session-b:p": false} {
		if err := os.WriteFile(secret, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		auth, err := (CLI{Stderr: io.Discard}).gatewayAuth(secret)
		if (err == nil) != valid || valid && auth.Password != "pa:ss" {
			t.Errorf("%q: auth=%+v err=%v", content, auth, err)
		}
		if err != nil && strings.Contains(err.Error(), "pass") && content == ":pass" && !strings.Contains(err.Error(), "user:password") {
			t.Errorf("secret repeated in %v", err)
		}
	}
	for _, args := range [][]string{{"--strategy", "x"}, {"--attempts", "0"}, {"--log", "x"}, {"--max-connections", "0"}, {"--cooldown", "0s"}, {"--via", "http://192.0.2.2:80", "--check"}, {"--via", "auto://192.0.2.2:80"}} {
		expect(t, ExitUsage, append(append([]string{"serve", "--listen", "127.0.0.1:0"}, args...), "http://192.0.2.1:80"), "")
	}
}

func TestExecRunsCommandThroughThePool(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell")
	}
	t.Setenv("https_proxy", "http://stale.test:1")
	t.Setenv(gatewayAuthVariable, "top:secret")
	proxy := startLab(t, mock.Options{Kind: mock.KindMixed})
	out, _ := expect(t, 7, proxy.args("exec", "http://"+proxy.address, "--", "sh", "-c", `echo "$HTTPS_PROXY|$https_proxy|$NETVEX_GATEWAY_AUTH|$NO_PROXY"; exit 7`), "")
	fields := strings.Split(strings.TrimSpace(out), "|")
	if len(fields) != 4 || fields[0] != fields[1] || fields[2] != "" || !strings.HasPrefix(fields[0], "http://netvex:") || !strings.Contains(fields[3], "127.0.0.1") {
		t.Fatalf("out=%q", out)
	}
	out, _ = expect(t, ExitOK, proxy.args("exec", "--no-auth", "http://"+proxy.address, "--", "sh", "-c", `echo "$ALL_PROXY"; cat`), "piped input")
	if !strings.HasPrefix(out, "http://127.0.0.1:") || !strings.HasSuffix(out, "piped input") {
		t.Fatalf("out=%q", out)
	}
	expect(t, ExitUsage, []string{"exec", "http://192.0.2.1:80"}, "")
	expect(t, ExitUsage, []string{"exec", "--", "true"}, "")
	expect(t, ExitOperational, []string{"exec", "http://192.0.2.1:80", "--", "netvex-command-that-does-not-exist"}, "")
}

func TestMockCommand(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	_, diag, interrupt := startCommand(t, []string{"mock", "--kind", "http", "--listen", "127.0.0.1:0", "--auth", "u:p", "--ca-output", ca})
	line := diag.wait(t, "testing only")
	uri := strings.Fields(line[strings.Index(line, "http://"):])[0]
	if exit := proxyGet(t, uri, "http://origin.test/ip"); exit != "203.0.113.10" {
		t.Errorf("exit=%q", exit)
	}
	if pem, err := os.ReadFile(ca); err != nil || !bytes.Contains(pem, []byte("BEGIN CERTIFICATE")) {
		t.Errorf("ca=%q err=%v", pem, err)
	}
	if code := interrupt(); code != ExitOK {
		t.Fatalf("code=%d", code)
	}
	for _, args := range [][]string{{"--kind", "ftp"}, {"--fail-rate", "2"}, {"--fail-rate", "NaN"}, {"--reject-status", "200"}, {"--auth", "x"}, {"--exit-ip", "x"}, {"extra"}} {
		expect(t, ExitUsage, append([]string{"mock"}, args...), "")
	}
}

func TestWatchReportsChangesAndPublishesTheLivePool(t *testing.T) {
	shorten(t, &minWatchInterval, 100*time.Millisecond)
	origin := startLab(t, mock.Options{Kind: mock.KindOrigin})
	stable := startLab(t, mock.Options{Kind: mock.KindMixed})
	dying := startLab(t, mock.Options{Kind: mock.KindMixed})
	list := writeProxies(t, "http://u:hidden@"+stable.address, "http://"+dying.address)
	live := filepath.Join(t.TempDir(), "live.txt")
	hooks := make(chan watchReport, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var report watchReport
		_ = json.NewDecoder(r.Body).Decode(&report)
		hooks <- report
	}))
	defer receiver.Close()
	t.Setenv(webhookVariable, receiver.URL)
	args := stable.args("watch", "--rounds", "2", "--interval", "1s", "--repeat", "1", "--target", "http://"+origin.address+"/", "--working-output", live, "--json", list)
	out := &syncBuffer{}
	done := make(chan int, 1)
	go func() { done <- CLI{Stdout: out, Stderr: io.Discard}.Run(args) }()
	out.wait(t, `"working":2`)
	if payload, _ := os.ReadFile(live); string(payload) != "http://u:hidden@"+stable.address+"\nhttp://"+dying.address+"\n" {
		t.Fatalf("live=%q", payload)
	}
	dying.stop()
	if code := <-done; code != ExitOK {
		t.Fatalf("code=%d out=%s", code, out.String())
	}
	report := <-hooks
	if report.Working != 1 || len(report.Changes) != 1 || report.Changes[0].Endpoint != dying.address {
		t.Fatalf("report=%+v", report)
	}
	if payload, _ := os.ReadFile(live); string(payload) != "http://u:hidden@"+stable.address+"\n" {
		t.Fatalf("live=%q", payload)
	}
	assertPrivateMode(t, live)
	if strings.Contains(out.String(), "hidden") {
		t.Fatal("credentials reached the report")
	}
}

func TestWatchSkipsRoundsWhenTheTargetIsDown(t *testing.T) {
	proxy := startLab(t, mock.Options{Kind: mock.KindMixed})
	_, diag := expect(t, ExitUsage, proxy.args("watch", "--rounds", "1", "--target", "http://127.0.0.1:9/", writeProxies(t, "http://"+proxy.address)), "")
	if !strings.Contains(diag, "direct request") {
		t.Fatalf("diag=%q", diag)
	}
	for _, args := range [][]string{{}, {"-"}, {"--interval", "1s", "x.txt"}, {"--on", "nope", "x.txt"}, {"--webhook", "http://example.com/", "x.txt"}, {"--webhook-format", "x", "x.txt"}, {"--working-output", "x.txt", "x.txt"}, {"--latency-change", "NaN", "x.txt"}} {
		expect(t, ExitUsage, append([]string{"watch"}, args...), "")
	}
}

func TestWebhookFormatsRetriesAndSecrecy(t *testing.T) {
	report := watchReport{Working: 1, Total: 2}
	for range 80 {
		report.Changes = append(report.Changes, sampleChange())
	}
	for address, key := range map[string]string{"https://discord.com/api/webhooks/1/x": "content", "https://hooks.slack.com/services/x": "text", "https://hooks.test/x": "event"} {
		hook, err := newWebhook(address, "auto")
		if err != nil {
			t.Fatal(err)
		}
		body, err := hook.body(report)
		var document map[string]any
		if err != nil || json.Unmarshal(body, &document) != nil || document[key] == nil {
			t.Errorf("%s: %s %v", address, body, err)
		}
		if text, _ := document[key].(string); len(text) > 2000 {
			t.Errorf("%s: message of %d characters", address, len(text))
		}
		if changes, _ := document["changes"].([]any); len(changes) > maxWebhookEntries {
			t.Errorf("%d changes", len(changes))
		}
	}
	calls := 0
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls++; calls < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	hook, _ := newWebhook(receiver.URL+"/token-value", "json")
	hook.retryDelay = time.Millisecond
	if err := hook.send(context.Background(), report); err != nil || calls != 3 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	receiver.Close()
	if err := hook.send(context.Background(), report); err == nil || strings.Contains(err.Error(), "token-value") {
		t.Fatalf("err=%v", err)
	}
}

func TestOrderedConcurrency(t *testing.T) {
	proxies := make([]model.Proxy, 50)
	for index := range proxies {
		proxies[index].Port = uint16(index)
	}
	next := uint16(0)
	err := forEach(context.Background(), proxies, 8, func(_ context.Context, proxy model.Proxy) uint16 {
		time.Sleep(time.Duration(proxy.Port%3) * time.Millisecond)
		return proxy.Port
	}, func(port uint16) error {
		if port != next {
			t.Fatalf("port=%d want=%d", port, next)
		}
		next++
		return nil
	})
	if err != nil || next != 50 {
		t.Fatalf("next=%d err=%v", next, err)
	}
}

func sampleChange() historypkg.DiffEntry {
	return historypkg.DiffEntry{Endpoint: strings.Repeat("long-name.", 20) + "test:8080", Protocol: model.ProtocolHTTP, Change: historypkg.ChangeDied, CurrentStatus: model.StatusFailed}
}
