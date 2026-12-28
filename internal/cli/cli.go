package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"strings"
	"syscall"

	"github.com/drag-team/netvex-go/internal/buildinfo"
	"github.com/drag-team/netvex-go/internal/convert"
	schemapkg "github.com/drag-team/netvex-go/internal/schema"
)

const (
	ExitOK           = 0
	ExitUsage        = 2
	ExitOperational  = 3
	ExitNoValidInput = 4
	ExitNoSuccess    = 5
	ExitInterrupted  = 130
)

type CLI struct {
	Stdout, Stderr io.Writer
	Stdin          io.Reader
	IsTerminal     bool
	// ErrorTerminal enables the live progress line, which writes to stderr so that
	// redirecting stdout to a file still shows progress.
	ErrorTerminal bool
	// InputTerminal reports that stdin is a person, not a pipe. Reading proxies from
	// it would look like a hang, so commands ask for a file instead.
	InputTerminal bool
}

// command is one entry of the command line. Dispatch, help, suggestions, and shell
// completion all read this table, so they cannot disagree.
type command struct {
	name, group, summary string
	run                  func(CLI, []string) int
	// synopsis describes the arguments of commands without their own help text.
	synopsis string
}

var commandGroups = []string{"Validate", "Diagnose and measure", "Use", "Lists", "Saved runs", "Utilities"}

func commands() []command {
	return []command{
		{"check", "Validate", "validate proxy lists with bounded concurrency", func(c CLI, args []string) int { return c.check(args, false) }, ""},
		{"inspect", "Validate", "show the complete evidence for one proxy", CLI.inspect, ""},
		{"watch", "Validate", "check a pool repeatedly and report changes", CLI.watch, ""},

		{"trace", "Diagnose and measure", "follow one request step by step and explain failures", CLI.trace, ""},
		{"speed", "Diagnose and measure", "measure latency, jitter, download, and upload", CLI.speed, ""},
		{"leak", "Diagnose and measure", "find exposed addresses, added headers, and TLS interception", CLI.leak, ""},
		{"udp", "Diagnose and measure", "prove that SOCKS5 proxies relay UDP", CLI.udp, ""},
		{"chain", "Diagnose and measure", "test several proxies in sequence", CLI.chain, ""},
		{"explain", "Diagnose and measure", "explain a failure code", CLI.explain, ""},

		{"serve", "Use", "run a local rotating proxy in front of a pool", CLI.serve, ""},
		{"exec", "Use", "run a command through a proxy pool", CLI.execCmd, ""},
		{"mock", "Use", "run a fake proxy with programmable faults", CLI.mockCmd, ""},

		{"convert", "Lists", "translate lists for curl, Clash, sing-box, proxychains, PAC", CLI.convertCmd, ""},
		{"set", "Lists", "combine lists: union, intersect, subtract", CLI.setCmd, ""},
		{"import", "Lists", "normalize and redact input without network access", CLI.importCmd, "[options] [FILE|- ...]"},
		{"shard", "Lists", "split lists reproducibly", CLI.shard, "[options] [FILE|- ...]"},

		{"results", "Saved runs", "filter a saved run", CLI.results, ""},
		{"runs", "Saved runs", "list or prune saved runs", CLI.runs, "[prune] [options]"},
		{"export", "Saved runs", "export a saved run as JSON, JSONL, CSV, or TXT", CLI.export, ""},
		{"stats", "Saved runs", "summarize a saved run", CLI.stats, ""},
		{"history", "Saved runs", "analyze stability across runs", CLI.history, ""},
		{"pool", "Saved runs", "analyze exit, subnet, ASN, and country diversity", CLI.pool, ""},
		{"diff", "Saved runs", "show what changed between two runs", CLI.diff, "[options] [BASE CURRENT]"},
		{"merge", "Saved runs", "merge and deduplicate result files", CLI.merge, "[options] RUN|FILE ..."},
		{"explore", "Saved runs", "browse a saved run interactively", CLI.explore, ""},

		{"config", "Utilities", "show, validate, or create configuration", CLI.configCmd, "[show|validate|init] [options]"},
		{"doctor", "Utilities", "diagnose the local runtime", CLI.doctor, ""},
		{"bench", "Utilities", "benchmark the scheduler", CLI.bench, ""},
		{"capabilities", "Utilities", "list protocols, formats, and safeguards", CLI.capabilities, ""},
		{"schema", "Utilities", "print the JSON Schema of results or summaries", CLI.schemaCmd, "result|summary"},
		{"completion", "Utilities", "generate completion for bash, zsh, or fish", CLI.completion, "bash|zsh|fish"},
		{"version", "Utilities", "show build information", CLI.version, ""},
		{"help", "Utilities", "show help for a command", CLI.helpCmd, ""},
	}
}

func findCommand(name string) (command, bool) {
	for _, candidate := range commands() {
		if candidate.name == name {
			return candidate, true
		}
	}
	return command{}, false
}

func commandNames() []string {
	names := make([]string, 0, 40)
	for _, entry := range commands() {
		names = append(names, entry.name)
	}
	return names
}

func (c CLI) Run(args []string) int {
	if len(args) == 0 {
		return c.help()
	}
	name := args[0]
	switch name {
	case "--help", "-h":
		return c.help()
	case "--version", "-v":
		name = "version"
	}
	if entry, ok := findCommand(name); ok {
		return entry.run(c, args[1:])
	}
	return c.unknownCommand(name)
}

func (c CLI) unknownCommand(name string) int {
	if suggestion := closestCommand(name); suggestion != "" {
		fmt.Fprintf(c.Stderr, "netvex: unknown command %q; did you mean %q?\n", name, suggestion)
	} else {
		fmt.Fprintf(c.Stderr, "netvex: unknown command %q; run 'netvex help'\n", name)
	}
	return ExitUsage
}

func (c CLI) version([]string) int {
	fmt.Fprintf(c.Stdout, "netvex %s commit=%s built=%s go=%s\n", buildinfo.Version, buildinfo.Commit, buildinfo.Date, runtime.Version())
	return ExitOK
}

func (c CLI) helpCmd(args []string) int {
	if len(args) == 0 || args[0] == "help" || strings.HasPrefix(args[0], "-") {
		return c.help()
	}
	entry, ok := findCommand(args[0])
	if !ok {
		return c.unknownCommand(args[0])
	}
	switch entry.name {
	case "version", "schema", "completion":
		// These take no options, so running them with --help would be an error.
		fs, buf := c.newFlagSet(entry.name)
		fs.Usage()
		fmt.Fprint(c.Stdout, buf.String())
		return ExitOK
	}
	return entry.run(c, []string{"--help"})
}

// closestCommand suggests a command within two edits, so typos get an answer
// instead of a pointer to the help text.
func closestCommand(input string) string {
	best, bestDistance := "", 3
	for _, name := range commandNames() {
		if distance := editDistance(strings.ToLower(input), name); distance < bestDistance {
			best, bestDistance = name, distance
		}
	}
	return best
}

func editDistance(left, right string) int {
	previous := make([]int, len(right)+1)
	for index := range previous {
		previous[index] = index
	}
	for row := 1; row <= len(left); row++ {
		current := make([]int, len(right)+1)
		current[0] = row
		for column := 1; column <= len(right); column++ {
			cost := 1
			if left[row-1] == right[column-1] {
				cost = 0
			}
			current[column] = min(previous[column]+1, current[column-1]+1, previous[column-1]+cost)
		}
		previous = current
	}
	return previous[len(right)]
}

func (c CLI) schemaCmd(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(c.Stderr, "usage: netvex schema result|summary")
		return ExitUsage
	}
	document, err := schemapkg.Generate(args[0])
	if err != nil {
		fmt.Fprintln(c.Stderr, err)
		return ExitUsage
	}
	fmt.Fprintln(c.Stdout, string(document))
	return ExitOK
}

func (c CLI) help() int {
	style := c.style(c.IsTerminal)
	fmt.Fprintf(c.Stdout, "%s, the proxy toolbox\n\nUsage: netvex <command> [options]\n", style.Bold("NetVex"))
	for _, group := range commandGroups {
		fmt.Fprintf(c.Stdout, "\n%s:\n", style.Bold(group))
		for _, entry := range commands() {
			if entry.group == group {
				fmt.Fprintf(c.Stdout, "  %s %s\n", style.Cyan(fmt.Sprintf("%-13s", entry.name)), entry.summary)
			}
		}
	}
	fmt.Fprint(c.Stdout, `
Run 'netvex help <command>' for options and examples.
Exit codes: 0 completed, 2 usage/config, 3 operational, 4 no valid input,
5 nothing passed or a threshold was not met, 130 interrupted.
`)
	return ExitOK
}

type capabilityDocument struct {
	SchemaVersion    int      `json:"schema_version"`
	Product          string   `json:"product"`
	Version          string   `json:"version"`
	Protocols        []string `json:"protocols"`
	ProxyAuth        []string `json:"proxy_authentication"`
	InputFormats     []string `json:"input_formats"`
	InputCompression []string `json:"input_compression"`
	OutputFormats    []string `json:"output_formats"`
	Reports          []string `json:"reports"`
	ConvertFormats   []string `json:"convert_formats"`
	Commands         []string `json:"commands"`
	Safeguards       []string `json:"safeguards"`
	Platforms        []string `json:"build_platforms"`
}

func currentCapabilities() capabilityDocument {
	return capabilityDocument{
		SchemaVersion:    1,
		Product:          "netvex",
		Version:          buildinfo.Version,
		Protocols:        []string{"http", "https", "socks4", "socks4a", "socks5", "auto"},
		ProxyAuth:        []string{"http_basic", "http_digest", "socks4_userid", "socks5_username_password"},
		InputFormats:     []string{"text", "csv", "json", "jsonl", "auto"},
		InputCompression: []string{"gzip", "bzip2"},
		OutputFormats:    []string{"table", "json", "jsonl", "csv", "txt"},
		Reports:          []string{"summary_json", "prometheus_textfile", "junit_xml"},
		ConvertFormats:   convert.Names(),
		Commands:         commandNames(),
		Safeguards:       []string{"bounded_concurrency", "bounded_input", "bounded_response", "credential_redaction", "destination_allowlist", "dns_pinning", "private_gateway_block", "safe_redirects", "tls_verification"},
		Platforms:        []string{"linux", "darwin", "windows", "freebsd", "openbsd", "netbsd", "dragonfly", "illumos", "solaris", "aix"},
	}
}

func (c CLI) capabilities(args []string) int {
	fs, buf := c.newFlagSet("capabilities")
	jsonOutput := fs.Bool("json", false, "emit a JSON capability document")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	document := currentCapabilities()
	if *jsonOutput {
		encoder := json.NewEncoder(c.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(document); err != nil {
			if errors.Is(err, syscall.EPIPE) {
				return ExitOK
			}
			fmt.Fprintln(c.Stderr, err)
			return ExitOperational
		}
		return ExitOK
	}
	fmt.Fprintf(c.Stdout, "protocols=%s\n", strings.Join(document.Protocols, ","))
	fmt.Fprintf(c.Stdout, "proxy_authentication=%s\n", strings.Join(document.ProxyAuth, ","))
	fmt.Fprintf(c.Stdout, "input_formats=%s compression=%s\n", strings.Join(document.InputFormats, ","), strings.Join(document.InputCompression, ","))
	fmt.Fprintf(c.Stdout, "output_formats=%s reports=%s\n", strings.Join(document.OutputFormats, ","), strings.Join(document.Reports, ","))
	fmt.Fprintf(c.Stdout, "convert_formats=%s\n", strings.Join(document.ConvertFormats, ","))
	fmt.Fprintf(c.Stdout, "safeguards=%s\n", strings.Join(document.Safeguards, ","))
	fmt.Fprintf(c.Stdout, "build_platforms=%s\n", strings.Join(document.Platforms, ","))
	return ExitOK
}

type stringsFlag []string

func (s *stringsFlag) String() string { return strings.Join(*s, ",") }

func (s *stringsFlag) Set(v string) error { *s = append(*s, v); return nil }

func (c CLI) newFlagSet(name string) (*flag.FlagSet, *bytesBuffer) {
	b := &bytesBuffer{}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(b)
	fs.Usage = defaultUsage(fs)
	return fs, b
}

type bytesBuffer struct{ strings.Builder }

// parseArguments accepts flags before and after positional arguments, because
// the standard parser treats everything after the first file name as a file.
func parseArguments(fs *flag.FlagSet, args []string) error {
	positional := make([]string, 0, 4)
	for {
		if err := fs.Parse(args); err != nil {
			return err
		}
		rest := fs.Args()
		consumed := args[:len(args)-len(rest)]
		if len(rest) == 0 || (len(consumed) > 0 && consumed[len(consumed)-1] == "--") {
			positional = append(positional, rest...)
			break
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
	return fs.Parse(append([]string{"--"}, positional...))
}

func (c CLI) parseFlags(fs *flag.FlagSet, buf *bytesBuffer, args []string) (bool, int) {
	err := parseArguments(fs, args)
	if err == nil {
		return true, ExitOK
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(c.Stdout, buf.String())
		return false, ExitOK
	}
	// The complete help would bury the mistake, so only the first line is shown.
	message, _, _ := strings.Cut(buf.String(), "\n")
	fmt.Fprintf(c.Stderr, "netvex: %s\nRun 'netvex help %s' for its options.\n", message, fs.Name())
	return false, ExitUsage
}
