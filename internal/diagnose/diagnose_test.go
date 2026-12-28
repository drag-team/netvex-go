package diagnose

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Codes are collected from the sources, so adding one without explaining it fails.
var codePatterns = []*regexp.Regexp{
	regexp.MustCompile(`Code: "([a-z0-9_]+)"`),
	regexp.MustCompile(`\.Code = "([a-z0-9_]+)"`),
	regexp.MustCompile(`classifyNet\([^,]+, "([a-z0-9_]+)"`),
	regexp.MustCompile(`(?:Status[A-Za-z]+, |\bcode = )"([a-z0-9_]+)"`),
	regexp.MustCompile(`return "([a-z0-9_]+)", "`),
	regexp.MustCompile(`Code\s+= "([a-z0-9_]+)"`),
}

func TestEveryFailureCodeIsExplained(t *testing.T) {
	seen := 0
	for _, dir := range []string{"protocol", "engine", "gateway", "probe"} {
		err := filepath.WalkDir(filepath.Join("..", dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, pattern := range codePatterns {
				for _, match := range pattern.FindAllStringSubmatch(string(source), -1) {
					code := match[1]
					switch code {
					case "request_rejected", "ident_unreachable", "ident_mismatch", "unknown_reply":
						code = "socks4_" + code
					}
					if strings.HasSuffix(code, "_") {
						continue // A prefix completed with a reply name listed elsewhere.
					}
					seen++
					if _, ok := Explain(code); !ok {
						t.Errorf("%s uses %q, which has no explanation", path, code)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 80 {
		t.Fatalf("only %d codes found; the patterns no longer match the sources", seen)
	}
}

func TestEveryEntryIsActionable(t *testing.T) {
	for _, entry := range All() {
		if entry.Origin == "" || !strings.HasSuffix(entry.Meaning, ".") || entry.Advice == "" {
			t.Errorf("incomplete entry %+v", entry)
		}
	}
	if _, ok := Explain(" Connection_Refused "); !ok {
		t.Error("lookup should ignore case and spaces")
	}
}
