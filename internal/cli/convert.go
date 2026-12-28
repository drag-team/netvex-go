package cli

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"sort"
	"strings"

	"github.com/drag-team/netvex-go/internal/convert"
	"github.com/drag-team/netvex-go/internal/model"
)

// convertCmd translates proxy lists. Unlike import it writes credentials, because a
// converted list without them could not be used.
func (c CLI) convertCmd(args []string) int {
	fs, buf := c.newFlagSet("convert")
	var source sourceFlags
	source.register(fs, "http")
	to := fs.String("to", "uri", "output format: "+strings.Join(convert.Names(), ", "))
	template := fs.String("template", "", "custom line using {protocol} {host} {port} {user} {pass} {hostport} {uri}; replaces --to")
	output := fs.String("output", "-", "output file or -")
	force := fs.Bool("force", false, "replace an existing output file")
	fs.Usage = usage(fs, "convert [options] [PROXY|FILE|- ...]", "Translate a proxy list for another program. Output includes credentials.", describeFormats(),
		"netvex convert --to clash proxies.txt > clash.yaml", "netvex convert --to colon socks5://user:pass@192.0.2.1:1080")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	if err := notAnInput(*output, fs.Args()); err != nil {
		return c.usageError(err)
	}
	line, err := parseWorkingTemplate(*template)
	if err != nil {
		return c.usageError(err)
	}
	if _, err := convert.New(*to, io.Discard); err != nil {
		return c.usageError(err)
	}
	var stats model.InputStats
	written, skipped := 0, map[string]int{}
	err = c.writeOutput(*output, *force, func(out io.Writer) error {
		var writer convert.Writer
		if *template != "" {
			writer = convert.NewLines(out, func(proxy model.Proxy) string { return renderWorking(line, proxy) })
		} else {
			writer, _ = convert.New(*to, out)
		}
		var err error
		stats, err = c.eachProxy(fs.Args(), source, func(proxy model.Proxy) error {
			err := writer.Add(proxy)
			var unsupported convert.Unsupported
			if errors.As(err, &unsupported) {
				skipped[unsupported.Reason]++
				return nil
			}
			if err == nil {
				written++
			}
			return err
		})
		if err == nil && written == 0 && len(skipped) == 0 {
			err = errNoProxies
		}
		if err == nil {
			err = writer.Close()
		}
		return err
	})
	reasons := make([]string, 0, len(skipped))
	for reason := range skipped {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	for _, reason := range reasons {
		fmt.Fprintf(c.Stderr, "skipped %d: %s\n", skipped[reason], reason)
	}
	if errors.Is(err, errNoProxies) {
		return c.usageError(err)
	}
	if err != nil {
		return c.operationalError(err)
	}
	fmt.Fprintf(c.Stderr, "converted=%d duplicates=%d rejected=%d\n", written, stats.Duplicates, stats.Rejected)
	if written == 0 {
		return ExitNoValidInput
	}
	return ExitOK
}

func describeFormats() string {
	var out strings.Builder
	out.WriteString("Formats:\n")
	for _, format := range convert.Formats {
		fmt.Fprintf(&out, "  %-12s %s\n", format.Name, format.Description)
	}
	return out.String()
}

// setCmd combines lists. Inputs after the first are the operands.
func (c CLI) setCmd(args []string) int {
	fs, buf := c.newFlagSet("set")
	var source sourceFlags
	source.register(fs, "http")
	by := fs.String("by", "endpoint", "what makes two entries equal: exact, endpoint (host and port), or host")
	limit := fs.Int("limit", 0, "keep at most this many proxies (0 keeps all)")
	shuffle := fs.Bool("shuffle", false, "return the proxies in random order")
	output := fs.String("output", "-", "output file or -")
	force := fs.Bool("force", false, "replace an existing output file")
	fs.Usage = usage(fs, "set union|intersect|subtract [options] LIST [LIST ...]", "Combine proxy lists. Output includes credentials, taken from the first list that has the proxy.", "",
		"netvex set subtract all.txt blocked.txt", "netvex set union --shuffle --limit 100 a.txt b.txt")
	if ok, code := c.parseFlags(fs, buf, args); !ok {
		return code
	}
	if fs.NArg() < 2 {
		return c.usageError(errors.New("set needs an operation and at least one list; see netvex set --help"))
	}
	operation, lists := fs.Arg(0), fs.Args()[1:]
	key, err := setKey(*by)
	if err != nil {
		return c.usageError(err)
	}
	if operation != "union" && operation != "intersect" && operation != "subtract" {
		return c.usageError(errors.New("operation must be union, intersect, or subtract"))
	}
	if *limit < 0 {
		return c.usageError(errors.New("limit must not be negative"))
	}
	if err := notAnInput(*output, lists); err != nil {
		return c.usageError(err)
	}
	result, err := c.combine(operation, lists, source, key)
	if err != nil {
		return c.usageError(err)
	}
	if *shuffle {
		rand.Shuffle(len(result), func(i, j int) { result[i], result[j] = result[j], result[i] })
	}
	if *limit > 0 && len(result) > *limit {
		result = result[:*limit]
	}
	if err := c.writeOutput(*output, *force, func(out io.Writer) error {
		for _, proxy := range result {
			if _, err := fmt.Fprintln(out, proxy.FullURI()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return c.operationalError(err)
	}
	fmt.Fprintf(c.Stderr, "operation=%s lists=%d result=%d\n", operation, len(lists), len(result))
	return ExitOK
}

func setKey(by string) (func(model.Proxy) string, error) {
	switch by {
	case "exact":
		return model.Proxy.FullURI, nil
	case "endpoint":
		return model.Proxy.Address, nil
	case "host":
		return func(proxy model.Proxy) string { return proxy.Host }, nil
	default:
		return nil, errors.New("by must be exact, endpoint, or host")
	}
}

func (c CLI) combine(operation string, lists []string, source sourceFlags, key func(model.Proxy) string) ([]model.Proxy, error) {
	var ordered []model.Proxy
	// matches counts in how many consecutive lists each key appeared.
	matches := map[string]int{}
	excluded := map[string]struct{}{}
	for index, list := range lists {
		if _, err := c.eachProxy([]string{list}, source, func(proxy model.Proxy) error {
			id := key(proxy)
			switch {
			case operation == "subtract" && index > 0:
				excluded[id] = struct{}{}
			case operation == "union" || index == 0:
				ordered = append(ordered, proxy)
				matches[id] = 1
			case matches[id] == index:
				matches[id] = index + 1
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	result := ordered[:0]
	emitted := map[string]struct{}{}
	for _, proxy := range ordered {
		id := key(proxy)
		if _, blocked := excluded[id]; blocked || operation == "intersect" && matches[id] != len(lists) {
			continue
		}
		// Broad keys select by host or endpoint, but only a union merges entries that
		// share one: subtracting must not drop other accounts on a kept gateway.
		if operation == "union" {
			if _, duplicate := emitted[id]; duplicate {
				continue
			}
			emitted[id] = struct{}{}
		}
		result = append(result, proxy)
	}
	return result, nil
}
