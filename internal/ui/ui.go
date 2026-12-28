// Package ui renders the human-readable side of commands.
package ui

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Style colors text when enabled and returns it unchanged otherwise.
type Style struct{ Enabled bool }

func (s Style) paint(code, text string) string {
	if !s.Enabled || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s Style) Bold(text string) string   { return s.paint("1", text) }
func (s Style) Dim(text string) string    { return s.paint("2", text) }
func (s Style) Red(text string) string    { return s.paint("31", text) }
func (s Style) Green(text string) string  { return s.paint("32", text) }
func (s Style) Yellow(text string) string { return s.paint("33", text) }
func (s Style) Cyan(text string) string   { return s.paint("36", text) }

// Bar draws value relative to total within width cells. Any non-zero value is
// visible, so a short step is never mistaken for a skipped one.
func Bar(value, total float64, width int) string {
	if value <= 0 || total <= 0 || width <= 0 {
		return ""
	}
	return strings.Repeat("█", min(max(int(value/total*float64(width)+0.5), 1), width))
}

// Table aligns columns for a terminal. Cells are padded before they are colored,
// because escape sequences have no width.
type Table struct {
	header []string
	rows   [][]Cell
	right  map[int]bool
}

// Cell is text with an optional color function.
type Cell struct {
	Text  string
	Paint func(string) string
}

func NewTable(header ...string) *Table { return &Table{header: header, right: map[int]bool{}} }

// AlignRight right-aligns the given columns, which suits numbers.
func (t *Table) AlignRight(columns ...int) *Table {
	for _, column := range columns {
		t.right[column] = true
	}
	return t
}

func (t *Table) Add(cells ...Cell) { t.rows = append(t.rows, cells) }

func (t *Table) Write(out io.Writer, style Style) error {
	widths := make([]int, len(t.header))
	for column, title := range t.header {
		widths[column] = utf8.RuneCountInString(title)
	}
	for _, row := range t.rows {
		for column, cell := range row {
			widths[column] = max(widths[column], utf8.RuneCountInString(cell.Text))
		}
	}
	header := make([]Cell, len(t.header))
	for column, title := range t.header {
		header[column] = Cell{title, style.Bold}
	}
	for _, row := range append([][]Cell{header}, t.rows...) {
		var line strings.Builder
		for column, cell := range row {
			text, padding := cell.Text, strings.Repeat(" ", widths[column]-utf8.RuneCountInString(cell.Text))
			if cell.Paint != nil && style.Enabled {
				text = cell.Paint(text)
			}
			if column > 0 {
				line.WriteString("  ")
			}
			if t.right[column] {
				line.WriteString(padding + text)
			} else if column < len(row)-1 {
				line.WriteString(text + padding)
			} else {
				line.WriteString(text)
			}
		}
		if _, err := fmt.Fprintln(out, line.String()); err != nil {
			return err
		}
	}
	return nil
}

// Bytes formats a size with decimal units.
func Bytes(value int64) string {
	size, unit := float64(value), 0
	units := []string{"B", "kB", "MB", "GB", "TB"}
	for size >= 1000 && unit < len(units)-1 {
		size /= 1000
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", value)
	}
	return fmt.Sprintf("%.1f %s", size, units[unit])
}
