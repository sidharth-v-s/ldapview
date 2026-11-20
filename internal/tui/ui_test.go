package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func TestHeaderAndHintBarsFitWidth(t *testing.T) {
	for _, w := range []int{40, 80, 120} {
		line := headerBar("ldapview  ▸  a rather long connection name", "RO · TLS1.3 · AD", w)
		if got := lipgloss.Width(line); got != w {
			t.Fatalf("header width at %d = %d", w, got)
		}
		hints := hintBar(w-1,
			hint{"enter", "connect"}, hint{"t", "test"}, hint{"n", "new"},
			hint{"e", "edit"}, hint{"d", "delete"}, hint{"q", "quit"})
		if lipgloss.Width(hints) > w-1 {
			t.Fatalf("hints overflow at %d: %d", w, lipgloss.Width(hints))
		}
	}
}

func TestOverlayCardFitsWidth(t *testing.T) {
	for _, w := range []int{40, 80, 120} {
		card := overlayCard("title", "a line of content", w, false)
		for _, line := range strings.Split(card, "\n") {
			if got := lipgloss.Width(line); got > w {
				t.Fatalf("card line at width %d is %d wide: %q", w, got, line)
			}
		}
	}
}

func TestPanelFillsRequestedSize(t *testing.T) {
	for _, tc := range []struct{ w, h int }{{40, 10}, {80, 20}, {120, 30}} {
		p := panel("TITLE", "subtitle", "line one\nline two", tc.w, tc.h, true)
		lines := strings.Split(p, "\n")
		if len(lines) != tc.h {
			t.Fatalf("panel %dx%d height = %d", tc.w, tc.h, len(lines))
		}
		for _, line := range lines {
			if got := lipgloss.Width(line); got != tc.w {
				t.Fatalf("panel %dx%d line width = %d: %q", tc.w, tc.h, got, line)
			}
		}
		if !strings.Contains(p, "╭") || !strings.Contains(p, "╰") {
			t.Fatalf("panel %dx%d has no rounded border", tc.w, tc.h)
		}
	}
}

func TestScrollColumn(t *testing.T) {
	bar := scrollColumn(10, 100, 50, 10)
	if len(bar) != 10 {
		t.Fatalf("bar rows = %d", len(bar))
	}
	thumb := 0
	for _, r := range bar {
		if strings.Contains(r, "┃") {
			thumb++
		}
	}
	if thumb == 0 || thumb == len(bar) {
		t.Fatalf("expected a partial thumb, got %d", thumb)
	}
	for _, r := range scrollColumn(10, 5, 0, 10) {
		if strings.TrimSpace(r) != "" {
			t.Fatalf("non-scrollable column should be blank: %q", r)
		}
	}
}

func TestPaletteFiltersCommands(t *testing.T) {
	p := newPalette(false)
	p.in.Set("sch")
	m := p.matches()
	if len(m) == 0 || m[0].name != "schema" {
		t.Fatalf("expected schema first, got %v", m)
	}
	p.in.Set("readonly")
	if len(p.matches()) == 0 {
		t.Fatal("readonly command should match")
	}
	p.in.Set("zzzz")
	if len(p.matches()) != 0 {
		t.Fatal("no command should match zzzz")
	}
}

func TestPaletteEnterRunsSelectedCommand(t *testing.T) {
	p := newPalette(false)
	p.in.Set("sch")
	_, cmd := p.update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("enter should produce a command")
	}
	msg, ok := cmd().(cmdMsg)
	if !ok || msg.line != "schema" {
		t.Fatalf("expected cmdMsg{schema}, got %#v", msg)
	}
}

func TestPromptIsCenteredCard(t *testing.T) {
	p := newPrompt("go to DN", "", "reveals the entry in the tree", func(string) tea.Cmd { return nil })
	if p.inline() {
		t.Fatal("prompts should be modal, not inline")
	}
	for _, line := range strings.Split(p.view(80, 24), "\n") {
		if lipgloss.Width(line) > 80 {
			t.Fatalf("prompt line is %d wide: %q", lipgloss.Width(line), line)
		}
	}
}

func TestHelpIsCenteredCard(t *testing.T) {
	for _, tc := range []struct{ w, h int }{{40, 15}, {80, 24}, {120, 40}} {
		v := newHelpModel().view(tc.w, tc.h)
		lines := strings.Split(v, "\n")
		if len(lines) != tc.h-1 {
			t.Fatalf("help %dx%d height = %d, want %d", tc.w, tc.h, len(lines), tc.h-1)
		}
		for _, line := range lines {
			if lipgloss.Width(line) > tc.w {
				t.Fatalf("help %dx%d line is %d wide: %q", tc.w, tc.h, lipgloss.Width(line), line)
			}
		}
		if !strings.Contains(v, "Help") {
			t.Fatal("help card title missing")
		}
	}
}
