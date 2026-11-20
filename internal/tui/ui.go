package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// headerBar renders the one-line application chrome: a left brand and a
// right-aligned context, plain like NtExplorer (no filled background).
func headerBar(left, right string, w int) string {
	if w < 10 {
		w = 10
	}
	brand := headerTitleStyle.Render(truncate(left, max(w-1, 1)))
	meta := ""
	if room := w - lipgloss.Width(brand) - 2; room > 4 {
		meta = headerMetaStyle.Render(truncate(right, room))
	}
	gap := w - lipgloss.Width(brand) - lipgloss.Width(meta)
	if gap < 0 {
		gap = 0
	}
	return brand + strings.Repeat(" ", gap) + meta
}

// hint is one key/description pair in a footer hint bar.
type hint struct{ key, desc string }

// hintBar renders as many key hints as fit, dropping whole hints rather than
// cutting through ANSI escape sequences.
func hintBar(w int, hs ...hint) string {
	if w < 10 {
		w = 10
	}
	var parts []string
	for _, h := range hs {
		p := keyChipStyle.Render(h.key)
		if h.desc != "" {
			p += " " + hintDescStyle.Render(h.desc)
		}
		candidate := strings.Join(append(append([]string{}, parts...), p), "  ")
		if lipgloss.Width(candidate) > w-1 {
			break
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, "  ")
}

// sectionLine renders "TITLE ───── right", used for in-pane section headers.
func sectionLine(title, right string, w int) string {
	t := sectionStyle.Render(title)
	r := treeCountStyle.Render(right)
	fill := w - lipgloss.Width(t) - lipgloss.Width(r) - 2
	if fill < 0 {
		fill = 0
	}
	out := t
	if fill > 0 {
		out += " " + ruleStyle.Render(strings.Repeat("─", fill))
	}
	if r != "" {
		out += " " + r
	}
	return out
}

// padRightWidth pads plain text to n display columns.
func padRightWidth(s string, n int) string {
	s = truncate(s, n)
	if pad := n - lipgloss.Width(s); pad > 0 {
		s += strings.Repeat(" ", pad)
	}
	return s
}

// scrollColumn renders a vertical scrollbar of h rows. It returns blank rows
// when everything fits, so callers can always append the column.
func scrollColumn(h, total, top, visible int) []string {
	out := make([]string, max(h, 0))
	for i := range out {
		out[i] = " "
	}
	if h <= 0 || total <= visible || visible <= 0 {
		return out
	}
	thumb := max(1, h*visible/total)
	if thumb > h {
		thumb = h
	}
	pos := 0
	if total > visible {
		pos = (h - thumb) * top / (total - visible)
	}
	pos = min(max(pos, 0), h-thumb)
	for i := range out {
		if i >= pos && i < pos+thumb {
			out[i] = scrollThumb.Render("┃")
		} else {
			out[i] = scrollTrack.Render("│")
		}
	}
	return out
}

// panel draws content inside a rounded border with a title line, matching
// NtExplorer's panels. w and h are the total size including the border.
func panel(title, subtitle, content string, w, h int, focused bool) string {
	if w < 6 {
		w = 6
	}
	if h < 3 {
		h = 3
	}
	innerW := max(w-4, 1)
	innerH := max(h-2, 1)
	head := panelTitleStyle.Render(truncate(title, innerW))
	if subtitle != "" {
		room := innerW - lipgloss.Width(head) - 2
		if room > 4 {
			head += "  " + panelSubStyle.Render(truncate(subtitle, room))
		}
	}
	body := head
	if content != "" && innerH > 1 {
		lines := strings.Split(content, "\n")
		if len(lines) > innerH-1 {
			lines = lines[:innerH-1]
		}
		body += "\n" + strings.Join(lines, "\n")
	}
	st := paneStyle
	if focused {
		st = activePaneStyle
	}
	return st.Width(max(w-2, 1)).Height(innerH).Render(body)
}

// cardContent returns the text width inside an overlayCard.
func cardContent(w int) int { return max(min(86, max(w-2, 24))-6, 8) }

// overlayCard wraps modal content in a rounded, centered card.
func overlayCard(title, body string, w int, danger bool) string {
	boxW := min(86, max(w-2, 24))
	inner := max(boxW-6, 8)
	box := overlayBox
	head := titleStyle
	if danger {
		box = overlayBoxWarn
		head = dangerTitleStyle
	}
	content := head.Render(truncate(title, inner))
	if body != "" {
		content += "\n\n" + body
	}
	return box.Width(boxW - 2).Render(content)
}

// padDisplay pads s with spaces to n display columns without cutting it.
func padDisplay(s string, n int) string {
	if w := lipgloss.Width(s); w < n {
		return s + strings.Repeat(" ", n-w)
	}
	return s
}

// centerOverlay places a rendered card in the middle of the screen.
func centerOverlay(s string, w, h int) string {
	if w <= 0 || h <= 0 {
		return s
	}
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, s)
}
