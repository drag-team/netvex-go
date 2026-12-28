package convert

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/drag-team/netvex-go/internal/input"
	"github.com/drag-team/netvex-go/internal/model"
)

func parse(t *testing.T, uri string) model.Proxy {
	t.Helper()
	proxy, err := input.ParseProxy(uri, model.ProtocolHTTP)
	if err != nil {
		t.Fatal(err)
	}
	return proxy
}

func render(t *testing.T, format string, uris ...string) (string, []string) {
	t.Helper()
	var out strings.Builder
	writer, err := New(format, &out)
	if err != nil {
		t.Fatal(err)
	}
	var skipped []string
	for _, uri := range uris {
		var unsupported Unsupported
		if err := writer.Add(parse(t, uri)); errors.As(err, &unsupported) {
			skipped = append(skipped, uri)
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String(), skipped
}

func TestLineFormats(t *testing.T) {
	const proxy = "socks5://us%40er:p%27w@192.0.2.1:1080"
	for format, want := range map[string]string{
		"uri":      "socks5://us%40er:p%27w@192.0.2.1:1080\n",
		"hostport": "192.0.2.1:1080\n",
		"colon":    "192.0.2.1:1080:us@er:p'w\n",
		"at":       "us@er:p'w@192.0.2.1:1080\n",
		"csv":      "protocol,host,port,username,password\nsocks5,192.0.2.1,1080,us@er,p'w\n",
		"jsonl":    `{"protocol":"socks5","host":"192.0.2.1","port":1080,"username":"us@er","password":"p'w"}` + "\n",
	} {
		if got, _ := render(t, format, proxy); got != want {
			t.Errorf("%s: got %q want %q", format, got, want)
		}
	}
}

func TestShellOutputCannotBeEscaped(t *testing.T) {
	proxy := model.Proxy{Protocol: model.ProtocolSOCKS5, Host: "192.0.2.1", Port: 1080, Credentials: &model.Credentials{Username: "u", Password: "'; rm -rf $HOME; '"}}
	for _, format := range []string{"curl", "env"} {
		var out strings.Builder
		writer, _ := New(format, &out)
		if err := writer.Add(proxy); err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(out.String()) {
			// Outside the escaped quote sequence, quotes must stay balanced.
			if strings.Count(strings.ReplaceAll(line, `'\''`, ""), "'") != 2 || !strings.Contains(line, "'socks5h://") {
				t.Fatalf("%s output is not safely quoted: %s", format, line)
			}
		}
	}
}

func TestStructuredFormatsAreValid(t *testing.T) {
	uris := []string{"http://192.0.2.1:8080", "https://user:pa%22ss@proxy.example:8443", "socks4://192.0.2.2:1080"}
	document, skipped := render(t, "sing-box", uris...)
	var parsed struct{ Outbounds []map[string]any }
	if err := json.Unmarshal([]byte(document), &parsed); err != nil || len(parsed.Outbounds) != 4 || len(skipped) != 0 {
		t.Fatalf("err=%v outbounds=%d skipped=%v", err, len(parsed.Outbounds), skipped)
	}
	if parsed.Outbounds[1]["password"] != `pa"ss` || parsed.Outbounds[2]["version"] != "4" {
		t.Fatalf("outbounds=%v", parsed.Outbounds)
	}
	array, _ := render(t, "json", uris...)
	var records []record
	if err := json.Unmarshal([]byte(array), &records); err != nil || len(records) != 3 {
		t.Fatalf("err=%v records=%v", err, records)
	}
	clash, skipped := render(t, "clash", uris...)
	if len(skipped) != 1 || !strings.Contains(clash, `password: "pa\"ss", tls: true}`) || !strings.Contains(clash, `proxies: ["netvex-0001","netvex-0002"]`) {
		t.Fatalf("skipped=%v clash=%s", skipped, clash)
	}
}

func TestFormatsRefuseWhatTheyCannotExpress(t *testing.T) {
	chains, skipped := render(t, "proxychains", "socks5://u:p@192.0.2.1:1080", "socks5://proxy.example:1080", "https://192.0.2.1:443", "http://a%20b:c@192.0.2.1:80")
	if len(skipped) != 3 || !strings.HasSuffix(chains, "[ProxyList]\nsocks5 192.0.2.1 1080 u p\n") {
		t.Fatalf("skipped=%v out=%s", skipped, chains)
	}
	pac, skipped := render(t, "pac", "http://192.0.2.1:80", "http://u:p@192.0.2.1:80")
	if len(skipped) != 1 || !strings.Contains(pac, `["PROXY 192.0.2.1:80"]`) || strings.Contains(pac, "%!") {
		t.Fatalf("skipped=%v pac=%s", skipped, pac)
	}
	if _, skipped := render(t, "env", "http://192.0.2.1:80", "http://192.0.2.2:80"); len(skipped) != 1 {
		t.Fatalf("skipped=%v", skipped)
	}
	if _, err := New("yaml", nil); err == nil || !strings.Contains(err.Error(), "sing-box") {
		t.Fatalf("err=%v", err)
	}
}

func TestEmptyDocumentsAreValid(t *testing.T) {
	for _, format := range []string{"json", "sing-box"} {
		if out, _ := render(t, format); !json.Valid([]byte(out)) {
			t.Errorf("%s: %q", format, out)
		}
	}
}
