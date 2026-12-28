package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	documentedCommand = regexp.MustCompile("(?m)(?:^|[ `(|])netvex ([a-z]+)((?: [^\n`]*)?)")
	documentedOption  = regexp.MustCompile(`(?:^|\s)(--[a-z][a-z0-9-]*)`)
	documentLink      = regexp.MustCompile(`\]\(([^)#\s]+)(?:#[^)]*)?\)`)
)

// TestDocumentationMatchesTheCommandLine keeps examples runnable: every command and
// option they mention must exist, and every relative link must lead somewhere.
func TestDocumentationMatchesTheCommandLine(t *testing.T) {
	root := filepath.Join("..", "..")
	files, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil || len(files) == 0 {
		t.Fatalf("files=%v err=%v", files, err)
	}
	files = append(files, filepath.Join(root, "README.md"), filepath.Join(root, "CONTRIBUTING.md"), filepath.Join(root, "ROADMAP.md"))
	help := map[string]string{}
	examples := 0
	for _, file := range files {
		payload, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(payload), "\\\n", " ")
		for _, match := range documentLink.FindAllStringSubmatch(text, -1) {
			if strings.Contains(match[1], "://") {
				continue
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(file), match[1])); err != nil {
				t.Errorf("%s links to missing %s", filepath.Base(file), match[1])
			}
		}
		for _, block := range strings.Split(text, "```")[1:] {
			for _, match := range documentedCommand.FindAllStringSubmatch(block, -1) {
				name, arguments := match[1], match[2]
				if _, ok := findCommand(name); !ok {
					continue
				}
				examples++
				if help[name] == "" {
					_, help[name], _ = run([]string{"help", name}, "")
				}
				// Options after "--" or a pipe belong to another program.
				arguments, _, _ = strings.Cut(arguments, " -- ")
				arguments, _, _ = strings.Cut(arguments, " | ")
				for _, option := range documentedOption.FindAllStringSubmatch(arguments, -1) {
					if option[1] != "--help" && !strings.Contains(help[name], "  "+option[1]+" ") {
						t.Errorf("%s: netvex %s has no option %s", filepath.Base(file), name, option[1])
					}
				}
			}
		}
	}
	if examples < 60 {
		t.Fatalf("only %d examples were checked", examples)
	}
	guide, err := os.ReadFile(filepath.Join(root, "docs", "TOOLBOX.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range commands() {
		if entry.group != "Diagnose and measure" && entry.group != "Use" {
			continue
		}
		if !strings.Contains(string(guide), "\n## "+entry.name+"\n") {
			t.Errorf("the toolbox guide does not describe %s", entry.name)
		}
	}
}
