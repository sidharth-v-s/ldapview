package tui

import (
	"strings"
)

type helpModel struct{ scroll int }

func newHelpModel() helpModel { return helpModel{} }

var helpSections = []struct {
	title string
	rows  [][2]string
}{
	{"Browser — tree", [][2]string{
		{"j/k ↑/↓", "move"}, {"l/→/enter", "expand + load entry"}, {"h/←", "collapse / parent"},
		{"g", "go to DN"}, {"/  n  N", "quick find in tree, next, previous"}, {"r", "refresh node"},
		{"a", "add entry under node"}, {"d / D", "delete entry"}, {"m", "rename / move (ModifyDN)"},
		{"c", "copy DN"}, {"=", "mark entry; press = on another to diff"}, {"Y", "copy entry as LDIF"}, {"x", "export entry (.ldif/.json)"},
		{"tab", "switch tree ↔ entry pane"},
	}},
	{"Browser — entry pane", [][2]string{
		{"v", "cycle view: attributes → LDIF → raw → relationships → schema → security"},
		{"e", "edit value"}, {"a", "add value"}, {"d / x", "delete value"}, {"y", "copy value / line"},
		{"enter", "binary: hex/base64 view; relationship: jump to DN"}, {"A", "load security descriptor (AD)"},
	}},
	{"Screens", [][2]string{
		{"s", "LDAP search"}, {"R", "Root DSE"}, {"S", "schema browser"}, {"L", "operation log"},
		{"P", "raw protocol viewer"}, {":", "command palette"}, {"?", "this help"}, {"q", "back / disconnect"},
	}},
	{"Search form", [][2]string{
		{"enter/ctrl+s", "run"}, {"ctrl+f", "filter builder"}, {"ctrl+p", "presets"}, {"ctrl+h", "history"},
		{"ctrl+b", "bookmarks"}, {"ctrl+k", "save bookmark"}, {"ctrl+e", "preview BER encoding of the request"},
	}},
	{"Search results", [][2]string{
		{"enter", "open in browser"}, {"i", "details"}, {"c / y", "copy DN / LDIF"}, {"a / A", "copy an attribute: this entry / all rows"}, {"x / X", "export page / all pages (.ldif .json .csv .txt)"},
		{"n / p", "next / previous page"}, {"o", "sort by column"}, {"/", "filter results"}, {"b", "use as base"},
		{"e", "edit search"}, {"r", "re-run"}, {"F", "referrals: follow (anonymous, read-only) or open separately"},
	}},
	{"Palette commands", [][2]string{
		{":goto <dn>", ""}, {":search [filter]", ""}, {":import <file.ldif>", ""}, {":export <file>", ""},
		{":readonly on|off", ""}, {":whoami  :tls  :sasl  :controls  :extops  :server  :secinfo", ""}, {":ldif <file>  :ldif edit [file]", ""}, {":schema [name]", ""},
		{":view attrs|ldif|raw|rel|schema|sec", ""}, {":ops  :proto  :clear [history]", ""}, {":sid <sid>  :guid <guid>  (AD lookups)", ""}, {":diff  :unmark  :reconnect", ""},
	}},
	{"Mouse", [][2]string{
		{"wheel", "scroll the focused pane"}, {"click", "select a tree node or value"},
	}},
	{"Safety", [][2]string{
		{"", "TLS verification is on by default; passwords are never stored or logged."},
		{"", "Every write asks for confirmation. Use :readonly on to block all modifications."},
	}},
}

func (m helpModel) lines(w int) []string {
	if w < 16 {
		w = 16
	}
	keyW := min(18, max(w/2, 6))
	var out []string
	for _, s := range helpSections {
		out = append(out, sectionLine(s.title, "", w))
		for _, r := range s.rows {
			if r[0] == "" {
				out = append(out, "  "+dimStyle.Render(truncate(r[1], w-3)))
				continue
			}
			keyText := truncate(r[0], keyW)
			key := keyChipStyle.Render(keyText)
			pad := strings.Repeat(" ", max(keyW-len([]rune(keyText)), 1))
			descW := max(w-3-keyW, 1)
			out = append(out, "  "+key+pad+truncate(r[1], descW))
		}
		out = append(out, "")
	}
	return out
}

func (m helpModel) view(w, h int) string {
	avail := max(h-1, 6)
	inner := cardContent(w)
	textW := max(inner-2, 20)
	rows := max(avail-8, 1)
	ls := m.lines(textW)
	scroll := min(max(m.scroll, 0), max(len(ls)-rows, 0))
	bar := scrollColumn(rows, len(ls), scroll, rows)
	var b strings.Builder
	for i := scroll; i < len(ls) && i < scroll+rows; i++ {
		b.WriteString(padDisplay(ls[i], textW) + " " + bar[i-scroll] + "\n")
	}
	if len(ls) == 0 {
		b.WriteString(emptyStyle.Render("no help available") + "\n")
	}
	b.WriteString("\n" + hintBar(inner, hint{"j/k", "scroll"}, hint{"?/q/esc", "close"}))
	card := overlayCard("Help — key reference", b.String(), w, false)
	return centerOverlay(card, w, avail)
}

// maxScroll is the largest useful scroll offset for the current terminal size.
func (m helpModel) maxScroll(w, h int) int {
	avail := max(h-1, 6)
	textW := max(cardContent(w)-2, 20)
	rows := max(avail-8, 1)
	return max(len(m.lines(textW))-rows, 0)
}
