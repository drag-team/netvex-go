package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"
)

// optionColumn is where descriptions start. Longer option names push theirs to the
// next line instead of widening the whole column.
const optionColumn = 30

// usage builds the help of one command: synopsis, purpose, options, and examples.
func usage(fs *flag.FlagSet, synopsis, purpose, extra string, examples ...string) func() {
	return func() {
		out := fs.Output()
		fmt.Fprintf(out, "%s\n\nUsage:\n  netvex %s\n", purpose, synopsis)
		var options strings.Builder
		fs.VisitAll(func(option *flag.Flag) { printOption(&options, option) })
		if options.Len() > 0 {
			fmt.Fprintf(out, "\nOptions:\n%s", options.String())
		}
		if extra != "" {
			fmt.Fprintf(out, "\n%s", extra)
		}
		if len(examples) > 0 {
			fmt.Fprintln(out, "\nExamples:")
			for _, example := range examples {
				fmt.Fprintln(out, "  "+example)
			}
		}
	}
}

// defaultUsage documents commands that need no text beyond their registry entry.
func defaultUsage(fs *flag.FlagSet) func() {
	return func() {
		entry, _ := findCommand(fs.Name())
		synopsis := entry.synopsis
		if synopsis == "" {
			synopsis = "[options]"
		}
		purpose := strings.ToUpper(entry.summary[:1]) + entry.summary[1:] + "."
		usage(fs, entry.name+" "+synopsis, purpose, "")()
	}
}

func printOption(out io.Writer, option *flag.Flag) {
	kind, description := flag.UnquoteUsage(option)
	label := "  --" + option.Name
	if kind != "" {
		label += " " + kind
	}
	separator := "\n" + strings.Repeat(" ", optionColumn)
	if len(label) <= optionColumn-2 {
		separator = strings.Repeat(" ", optionColumn-len(label))
	}
	fmt.Fprintf(out, "%s%s%s%s\n", label, separator, description, defaultNote(option))
}

// defaultNote shows defaults that carry information. Negative numbers mark settings
// inherited from the configuration.
func defaultNote(option *flag.Flag) string {
	switch value := option.DefValue; {
	case value == "" || value == "0" || value == "0s" || value == "false" || value == "[]" || strings.HasPrefix(value, "-") && value != "-":
		return ""
	case strings.Contains(option.Usage, "(default"):
		return ""
	default:
		return " (default " + value + ")"
	}
}
