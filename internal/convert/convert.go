// Package convert renders proxy lists in the formats other tools read.
package convert

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/drag-team/netvex-go/internal/model"
)

// Writer renders one proxy at a time. Add returns an Unsupported error when the
// target format cannot express a proxy, which callers may skip and count.
type Writer interface {
	Add(model.Proxy) error
	// Close completes the document. It does not close the underlying writer.
	Close() error
}

// Unsupported explains why a proxy cannot be expressed in the chosen format.
type Unsupported struct{ Reason string }

func (u Unsupported) Error() string { return u.Reason }

// Format describes one target for help and lookup.
type Format struct {
	Name        string
	Description string
	open        func(io.Writer) Writer
}

// Formats lists every target in the order help shows them.
var Formats = []Format{
	{"uri", "scheme://user:pass@host:port", lines(model.Proxy.FullURI)},
	{"hostport", "host:port without credentials", lines(model.Proxy.Address)},
	{"colon", "host:port:user:pass", lines(colon)},
	{"at", "user:pass@host:port without a scheme", lines(at)},
	{"csv", "protocol,host,port,username,password", newCSV},
	{"json", "one array of objects", newJSON},
	{"jsonl", "one object per line", newJSONL},
	{"curl", "one curl command per proxy", lines(curl)},
	{"env", "shell exports for one proxy", newEnv},
	{"proxychains", "a proxychains-ng configuration", newProxychains},
	{"clash", "Clash and Mihomo proxies with a url-test group", newClash},
	{"sing-box", "sing-box outbounds with a urltest group", newSingBox},
	{"pac", "a browser proxy auto-configuration script", newPAC},
}

// Names returns the accepted format names.
func Names() []string {
	names := make([]string, len(Formats))
	for index, format := range Formats {
		names[index] = format.Name
	}
	return names
}

// New opens a writer for the named format.
func New(name string, out io.Writer) (Writer, error) {
	for _, format := range Formats {
		if format.Name == strings.ToLower(name) {
			return format.open(out), nil
		}
	}
	return nil, fmt.Errorf("format must be one of %s", strings.Join(Names(), ", "))
}

type lineWriter struct {
	out    io.Writer
	render func(model.Proxy) string
}

func lines(render func(model.Proxy) string) func(io.Writer) Writer {
	return func(out io.Writer) Writer { return NewLines(out, render) }
}

// NewLines writes one rendered line per proxy.
func NewLines(out io.Writer, render func(model.Proxy) string) Writer {
	return lineWriter{out, render}
}

func (w lineWriter) Add(proxy model.Proxy) error {
	_, err := fmt.Fprintln(w.out, w.render(proxy))
	return err
}

func (lineWriter) Close() error { return nil }

func credentials(proxy model.Proxy) (string, string) {
	if proxy.Credentials == nil {
		return "", ""
	}
	return proxy.Credentials.Username, proxy.Credentials.Password
}

func colon(proxy model.Proxy) string {
	if proxy.Credentials == nil {
		return proxy.Address()
	}
	user, pass := credentials(proxy)
	return proxy.Address() + ":" + user + ":" + pass
}

func at(proxy model.Proxy) string {
	if proxy.Credentials == nil {
		return proxy.Address()
	}
	user, pass := credentials(proxy)
	return user + ":" + pass + "@" + proxy.Address()
}

// clientURI uses socks5h, which asks curl and similar clients to resolve names at
// the proxy instead of exposing them to the local DNS server.
func clientURI(proxy model.Proxy) string {
	uri := proxy.FullURI()
	if proxy.Protocol == model.ProtocolSOCKS5 {
		return "socks5h" + strings.TrimPrefix(uri, "socks5")
	}
	return uri
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'" }

func curl(proxy model.Proxy) string {
	return "curl --proxy " + shellQuote(clientURI(proxy)) + " https://example.com/"
}

type csvWriter struct {
	csv    *csv.Writer
	header bool
}

func newCSV(out io.Writer) Writer { return &csvWriter{csv: csv.NewWriter(out)} }

func (w *csvWriter) Add(proxy model.Proxy) error {
	if !w.header {
		w.header = true
		if err := w.csv.Write([]string{"protocol", "host", "port", "username", "password"}); err != nil {
			return err
		}
	}
	user, pass := credentials(proxy)
	return w.csv.Write([]string{string(proxy.Protocol), proxy.Host, strconv.Itoa(int(proxy.Port)), user, pass})
}

func (w *csvWriter) Close() error {
	w.csv.Flush()
	return w.csv.Error()
}

type record struct {
	Protocol model.Protocol `json:"protocol"`
	Host     string         `json:"host"`
	Port     uint16         `json:"port"`
	Username string         `json:"username,omitempty"`
	Password string         `json:"password,omitempty"`
}

func newRecord(proxy model.Proxy) record {
	user, pass := credentials(proxy)
	return record{proxy.Protocol, proxy.Host, proxy.Port, user, pass}
}

type jsonLines struct{ encoder *json.Encoder }

func newJSONL(out io.Writer) Writer {
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	return jsonLines{encoder}
}

func (w jsonLines) Add(proxy model.Proxy) error { return w.encoder.Encode(newRecord(proxy)) }
func (jsonLines) Close() error                  { return nil }

type jsonArray struct {
	out   io.Writer
	count int
}

func newJSON(out io.Writer) Writer { return &jsonArray{out: out} }

func (w *jsonArray) Add(proxy model.Proxy) error {
	separator := ",\n  "
	if w.count == 0 {
		separator = "[\n  "
	}
	w.count++
	_, err := io.WriteString(w.out, separator+encode(newRecord(proxy)))
	return err
}

func (w *jsonArray) Close() error {
	end := "\n]\n"
	if w.count == 0 {
		end = "[]\n"
	}
	_, err := io.WriteString(w.out, end)
	return err
}

func encode(value any) string {
	var out strings.Builder
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic(err) // Only strings and numbers are ever encoded.
	}
	return strings.TrimSuffix(out.String(), "\n")
}

type envWriter struct {
	out  io.Writer
	done bool
}

func newEnv(out io.Writer) Writer { return &envWriter{out: out} }

func (w *envWriter) Add(proxy model.Proxy) error {
	if w.done {
		return Unsupported{"the environment holds a single proxy; only the first was used"}
	}
	w.done = true
	for _, name := range EnvironmentNames {
		if _, err := fmt.Fprintf(w.out, "export %s=%s\n", name, shellQuote(clientURI(proxy))); err != nil {
			return err
		}
	}
	return nil
}

func (*envWriter) Close() error { return nil }

// EnvironmentNames are the variables programs read. Both cases are needed because
// curl ignores HTTP_PROXY and other programs ignore http_proxy.
var EnvironmentNames = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}

type proxychainsWriter struct {
	out    io.Writer
	opened bool
}

func newProxychains(out io.Writer) Writer { return &proxychainsWriter{out: out} }

func (w *proxychainsWriter) open() error {
	if w.opened {
		return nil
	}
	w.opened = true
	_, err := io.WriteString(w.out, "# Generated by NetVex. random_chain with chain_len 1 rotates one proxy per connection.\nrandom_chain\nchain_len = 1\nproxy_dns\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n\n[ProxyList]\n")
	return err
}

func (w *proxychainsWriter) Add(proxy model.Proxy) error {
	kind := string(proxy.Protocol)
	switch proxy.Protocol {
	case model.ProtocolHTTP, model.ProtocolSOCKS5, model.ProtocolSOCKS4:
	case model.ProtocolSOCKS4A:
		kind = "socks4"
	default:
		return Unsupported{"proxychains does not support " + kind + " proxies"}
	}
	if _, err := netip.ParseAddr(proxy.Host); err != nil {
		return Unsupported{"proxychains needs numeric proxy addresses"}
	}
	user, pass := credentials(proxy)
	if strings.ContainsAny(user+pass, " \t") || proxy.Credentials != nil && pass == "" {
		return Unsupported{"proxychains cannot represent these credentials"}
	}
	if err := w.open(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w.out, strings.TrimSpace(fmt.Sprintf("%s %s %d %s %s", kind, proxy.Host, proxy.Port, user, pass)))
	return err
}

func (w *proxychainsWriter) Close() error { return w.open() }

const testURL = "https://www.gstatic.com/generate_204"

type clashWriter struct {
	out   io.Writer
	names []string
}

func newClash(out io.Writer) Writer { return &clashWriter{out: out} }

// Add writes YAML flow mappings, where every JSON string is a valid scalar. That
// avoids quoting mistakes with credentials that YAML would otherwise interpret.
func (w *clashWriter) Add(proxy model.Proxy) error {
	kind := string(proxy.Protocol)
	switch proxy.Protocol {
	case model.ProtocolHTTP, model.ProtocolSOCKS5:
	case model.ProtocolHTTPS:
		kind = "http"
	default:
		return Unsupported{"Clash does not support " + kind + " proxies"}
	}
	if len(w.names) == 0 {
		if _, err := io.WriteString(w.out, "proxies:\n"); err != nil {
			return err
		}
	}
	name := fmt.Sprintf("netvex-%04d", len(w.names)+1)
	w.names = append(w.names, name)
	line := fmt.Sprintf("  - {name: %s, type: %s, server: %s, port: %d", encode(name), kind, encode(proxy.Host), proxy.Port)
	if proxy.Credentials != nil {
		user, pass := credentials(proxy)
		line += fmt.Sprintf(", username: %s, password: %s", encode(user), encode(pass))
	}
	if proxy.Protocol == model.ProtocolHTTPS {
		line += ", tls: true"
	}
	_, err := fmt.Fprintln(w.out, line+"}")
	return err
}

func (w *clashWriter) Close() error {
	if len(w.names) == 0 {
		_, err := io.WriteString(w.out, "proxies: []\n")
		return err
	}
	_, err := fmt.Fprintf(w.out, "proxy-groups:\n  - name: netvex\n    type: url-test\n    url: %s\n    interval: 300\n    proxies: %s\nrules:\n  - MATCH,netvex\n", encode(testURL), encode(w.names))
	return err
}

type singBoxWriter struct {
	out       io.Writer
	outbounds []any
	tags      []string
}

func newSingBox(out io.Writer) Writer { return &singBoxWriter{out: out} }

type singBoxOutbound struct {
	Type       string      `json:"type"`
	Tag        string      `json:"tag"`
	Server     string      `json:"server"`
	ServerPort uint16      `json:"server_port"`
	Version    string      `json:"version,omitempty"`
	Username   string      `json:"username,omitempty"`
	Password   string      `json:"password,omitempty"`
	TLS        *singBoxTLS `json:"tls,omitempty"`
}

type singBoxTLS struct {
	Enabled    bool   `json:"enabled"`
	ServerName string `json:"server_name"`
}

func (w *singBoxWriter) Add(proxy model.Proxy) error {
	user, pass := credentials(proxy)
	outbound := singBoxOutbound{Type: "http", Tag: fmt.Sprintf("netvex-%04d", len(w.tags)+1), Server: proxy.Host, ServerPort: proxy.Port, Username: user, Password: pass}
	switch proxy.Protocol {
	case model.ProtocolHTTP:
	case model.ProtocolHTTPS:
		outbound.TLS = &singBoxTLS{Enabled: true, ServerName: proxy.Host}
	case model.ProtocolSOCKS4, model.ProtocolSOCKS4A, model.ProtocolSOCKS5:
		outbound.Type, outbound.Version = "socks", strings.TrimPrefix(string(proxy.Protocol), "socks")
	default:
		return Unsupported{"sing-box needs a concrete protocol"}
	}
	w.outbounds = append(w.outbounds, outbound)
	w.tags = append(w.tags, outbound.Tag)
	return nil
}

func (w *singBoxWriter) Close() error {
	outbounds := w.outbounds
	if len(w.tags) > 0 {
		outbounds = append(outbounds, map[string]any{"type": "urltest", "tag": "netvex", "outbounds": w.tags, "url": testURL, "interval": "5m"})
	}
	if outbounds == nil {
		outbounds = []any{}
	}
	encoder := json.NewEncoder(w.out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	return encoder.Encode(map[string]any{"outbounds": outbounds})
}

type pacWriter struct {
	out     io.Writer
	entries []string
}

func newPAC(out io.Writer) Writer { return &pacWriter{out: out} }

func (w *pacWriter) Add(proxy model.Proxy) error {
	if proxy.Credentials != nil {
		return Unsupported{"PAC files cannot carry credentials; use netvex serve in front of these proxies"}
	}
	directive := map[model.Protocol]string{model.ProtocolHTTP: "PROXY", model.ProtocolHTTPS: "HTTPS", model.ProtocolSOCKS4: "SOCKS", model.ProtocolSOCKS4A: "SOCKS", model.ProtocolSOCKS5: "SOCKS5"}[proxy.Protocol]
	if directive == "" {
		return Unsupported{"PAC needs a concrete protocol"}
	}
	w.entries = append(w.entries, directive+" "+proxy.Address())
	return nil
}

// Close distributes hosts over the list with a hash. A random choice would switch
// proxies within one page load and break logins.
func (w *pacWriter) Close() error {
	if len(w.entries) == 0 {
		return errors.New("no proxy can be used in a PAC file")
	}
	_, err := fmt.Fprintf(w.out, `// Generated by NetVex. Each host keeps one proxy and falls back to the next two.
var proxies = %s;

function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || host === "127.0.0.1" || host === "[::1]") return "DIRECT";
  var hash = 0;
  for (var i = 0; i < host.length; i++) hash = (hash * 31 + host.charCodeAt(i)) %% 1000003;
  var chosen = [];
  for (var n = 0; n < 3 && n < proxies.length; n++) chosen.push(proxies[(hash + n) %% proxies.length]);
  return chosen.join("; ");
}
`, encode(w.entries))
	return err
}
