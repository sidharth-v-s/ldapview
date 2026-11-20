package tui

import (
	"fmt"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// paletteOverlay is a fuzzy command palette: type to filter, arrows to pick,
// enter to run. It replaces the plain ":" prompt while keeping the same
// command language.
type paletteOverlay struct {
	in        lineInput
	connected bool
	cur       int
}

func newPalette(connected bool) *paletteOverlay {
	return &paletteOverlay{connected: connected}
}

func (p *paletteOverlay) inline() bool { return false }

// query returns the command-name part of the input.
func (p *paletteOverlay) query() string {
	q := strings.TrimSpace(strings.ToLower(p.in.String()))
	if i := strings.IndexAny(q, " \t"); i >= 0 {
		q = q[:i]
	}
	return q
}

func (p *paletteOverlay) matches() []cmdDef {
	q := p.query()
	type scored struct {
		def cmdDef
		pos int
	}
	var out []scored
	for _, c := range commandList {
		pos := 0
		switch {
		case q == "":
			pos = 0
		case strings.HasPrefix(c.name, q):
			pos = 0
		case strings.Contains(c.name, q):
			pos = 1
		case strings.Contains(strings.ToLower(c.desc), q):
			pos = 2
		default:
			continue
		}
		out = append(out, scored{def: c, pos: pos})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].pos != out[j].pos {
			return out[i].pos < out[j].pos
		}
		return out[i].def.name < out[j].def.name
	})
	res := make([]cmdDef, len(out))
	for i := range out {
		res[i] = out[i].def
	}
	return res
}

func (p *paletteOverlay) update(msg tea.Msg) (overlay, tea.Cmd) {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return p, nil
	}
	m := p.matches()
	switch k.String() {
	case "esc":
		return nil, nil
	case "up", "ctrl+p":
		if p.cur > 0 {
			p.cur--
		}
	case "down", "ctrl+n":
		if p.cur < len(m)-1 {
			p.cur++
		}
	case "pgup":
		p.cur = max(p.cur-8, 0)
	case "pgdown":
		p.cur = min(p.cur+8, max(len(m)-1, 0))
	case "tab":
		if p.cur < len(m) {
			p.in.Set(m[p.cur].name + " ")
			p.cur = 0
		}
	case "enter":
		line := strings.TrimSpace(p.in.String())
		if line == "" && p.cur < len(m) {
			line = m[p.cur].name
		} else if !strings.ContainsAny(line, " \t") && p.cur < len(m) && p.query() != m[p.cur].name {
			// Arrow-selected command wins over a partial prefix.
			if strings.HasPrefix(m[p.cur].name, p.query()) {
				line = m[p.cur].name
			}
		}
		if line == "" {
			return nil, nil
		}
		return nil, msgCmd(cmdMsg{line: line})
	default:
		if p.in.Handle(k) {
			p.cur = 0
		}
	}
	return p, nil
}

func (p *paletteOverlay) view(w, h int) string {
	inner := cardContent(w)
	var b strings.Builder
	b.WriteString(dimStyle.Render("› ") + p.in.View(true, false, inner-2) + "\n")
	b.WriteString(ruleStyle.Render(strings.Repeat("─", inner)) + "\n")

	m := p.matches()
	rows := min(max(h-10, 5), 10)
	start := 0
	if p.cur >= rows {
		start = p.cur - rows + 1
	}
	for i := start; i < len(m) && i < start+rows; i++ {
		c := m[i]
		needs := c.conn && !p.connected
		desc := c.desc
		if needs {
			desc += "  · needs connection"
		}
		line := fmt.Sprintf("%-14s", c.name)
		descW := inner - 3 - len(line) - 2
		if descW < 4 {
			desc = ""
		}
		if i == p.cur {
			plain := " " + line
			if desc != "" {
				plain += "  " + truncate(desc, descW)
			}
			b.WriteString(paletteSel.Render(padRightWidth(plain, inner-2)) + "\n")
		} else {
			nameStyle := attrNameStyle
			if needs {
				nameStyle = dimStyle
			}
			text := "  " + nameStyle.Render(line)
			if desc != "" {
				text += "  " + paletteDesc.Render(truncate(desc, descW))
			}
			b.WriteString(text + "\n")
		}
	}
	if len(m) == 0 {
		b.WriteString(emptyStyle.Render("  no matching command") + "\n")
	}
	b.WriteString("\n" + dimStyle.Render("↑/↓ select  tab complete  enter run  esc close"))
	return overlayCard("Command palette", b.String(), w, false)
}

// truncateStyledWidth is a conservative helper for strings that may already
// contain ANSI sequences: it only truncates plain text.
func truncateStyledWidth(s string, w int) string {
	if strings.ContainsRune(s, '\x1b') || lipgloss.Width(s) <= w {
		return s
	}
	return truncate(s, w)
}
