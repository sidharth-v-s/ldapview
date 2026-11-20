package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/zoro/ldapview/internal/store"
)

type passwordPromptModel struct {
	conn store.Connection
	in   lineInput
	test bool
}

func newPasswordPromptModel(c store.Connection, test bool) passwordPromptModel {
	return passwordPromptModel{conn: c, test: test}
}

func (m passwordPromptModel) needsPassword() bool {
	return m.conn.BindMethod == store.BindSimple || (m.conn.BindMethod == store.BindSASL && m.conn.SASLMech != "EXTERNAL")
}

func (m passwordPromptModel) update(msg tea.Msg) (passwordPromptModel, tea.Cmd) {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	switch k.Type {
	case tea.KeyEsc:
		return m, msgCmd(cancelPromptMsg{})
	case tea.KeyEnter:
		pw := m.in.String()
		m.in = lineInput{}
		return m, msgCmd(doConnectMsg{conn: m.conn, password: pw, test: m.test})
	}
	m.in.Handle(k)
	return m, nil
}

func (m passwordPromptModel) view(w, h int) string {
	avail := max(h-1, 6)
	inner := cardContent(w)
	title := "Connect — " + m.conn.Name
	if m.test {
		title = "Test connection — " + m.conn.Name
	}
	var b strings.Builder
	field := func(label, val string) {
		b.WriteString(dimStyle.Render(padDisplay(label, 10)) + " " +
			truncate(val, max(inner-11, 8)) + "\n")
	}
	field("Server", m.conn.URL())
	if m.conn.TLSMode == "" || m.conn.TLSMode == store.TLSNone {
		b.WriteString(dimStyle.Render(padDisplay("TLS", 10)) + " " + warnStyle.Render("none (plaintext)") + "\n")
	} else {
		field("TLS", string(m.conn.TLSMode))
		if m.conn.SkipVerify {
			b.WriteString(dimStyle.Render(padDisplay("", 10)) + " " + warnStyle.Render("certificate verification DISABLED") + "\n")
		}
	}
	bind := string(m.conn.BindMethod)
	if bind == "" {
		bind = "anonymous"
	}
	if m.conn.BindMethod == store.BindSASL {
		bind += " (" + m.conn.SASLMech + ")"
	}
	field("Bind", bind)
	if m.conn.BindDN != "" {
		field("User", m.conn.BindDN)
	}
	if m.conn.ReadOnly {
		field("Mode", "read-only")
	}
	if (m.conn.TLSMode == "" || m.conn.TLSMode == store.TLSNone) && m.conn.BindMethod == store.BindSimple {
		b.WriteString("\n" + warnStyle.Render(truncate("simple bind over plaintext sends the password unencrypted", inner)) + "\n")
	}
	b.WriteString("\n")
	switch {
	case m.needsPassword():
		b.WriteString(promptTitleStyle.Render("›") + " " + m.in.View(true, true, max(inner-2, 8)) + "\n")
	case m.conn.BindMethod == store.BindSASL:
		b.WriteString(dimStyle.Render(truncate("SASL EXTERNAL uses the TLS client certificate — press enter", inner)) + "\n")
	default:
		b.WriteString(dimStyle.Render("Anonymous bind — press enter to connect.") + "\n")
	}
	b.WriteString("\n" + hintBar(inner, hint{"enter", "connect"}, hint{"esc", "cancel"}))
	b.WriteString("\n" + dimStyle.Render("password is kept in memory only"))
	return centerOverlay(overlayCard(title, b.String(), w, false), w, avail)
}
