package ui

import (
	"strings"
	"testing"
)

func TestTableAlignsColoredCells(t *testing.T) {
	style := Style{Enabled: true}
	table := NewTable("NAME", "MS").AlignRight(1)
	table.Add(Cell{Text: "a", Paint: style.Green}, Cell{Text: "5"})
	table.Add(Cell{Text: "longer"}, Cell{Text: "1234"})
	var plain, colored strings.Builder
	if err := table.Write(&plain, Style{}); err != nil {
		t.Fatal(err)
	}
	if want := "NAME      MS\na          5\nlonger  1234\n"; plain.String() != want {
		t.Fatalf("got %q want %q", plain.String(), want)
	}
	if err := table.Write(&colored, style); err != nil {
		t.Fatal(err)
	}
	if stripped := strings.NewReplacer("\x1b[1m", "", "\x1b[32m", "", "\x1b[0m", "").Replace(colored.String()); stripped != plain.String() {
		t.Fatalf("color changed the layout: %q", stripped)
	}
}

func TestBarAndBytes(t *testing.T) {
	if Bar(0, 10, 10) != "" || Bar(0.01, 10, 10) != "█" || Bar(20, 10, 4) != "████" {
		t.Fatal("bar is not clamped")
	}
	for value, want := range map[int64]string{999: "999 B", 1500: "1.5 kB", 2_000_000: "2.0 MB"} {
		if got := Bytes(value); got != want {
			t.Errorf("Bytes(%d)=%q want %q", value, got, want)
		}
	}
}
