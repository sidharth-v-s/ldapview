package tui

import "github.com/charmbracelet/lipgloss"

// The palette mirrors the NtExplorer project: adaptive true colours with a
// Tokyo-Night feel, so borders and accents stay readable on light and dark
// terminals.
var (
	colAccent   = lipgloss.AdaptiveColor{Light: "#1e66f5", Dark: "#7aa2f7"}
	colAccent2  = lipgloss.AdaptiveColor{Light: "#8839ef", Dark: "#bb9af7"}
	colSelBg    = lipgloss.AdaptiveColor{Light: "#dbe4ff", Dark: "#283457"}
	colText     = lipgloss.AdaptiveColor{Light: "#1f2335", Dark: "#c0caf5"}
	colMuted    = lipgloss.AdaptiveColor{Light: "#5b6178", Dark: "#7f8bb3"}
	colSurface  = lipgloss.AdaptiveColor{Light: "#f4f5fa", Dark: "#1a1b26"}
	colSurface2 = lipgloss.AdaptiveColor{Light: "#e9ebf5", Dark: "#20222f"}
	colBorder   = lipgloss.AdaptiveColor{Light: "#c4c8da", Dark: "#3b4261"}
	colError    = lipgloss.AdaptiveColor{Light: "#b3261e", Dark: "#f7768e"}
	colWarn     = lipgloss.AdaptiveColor{Light: "#8a5a00", Dark: "#e0af68"}
	colOK       = lipgloss.AdaptiveColor{Light: "#407010", Dark: "#9ece6a"}
	colInfo     = lipgloss.AdaptiveColor{Light: "#1e66f5", Dark: "#7aa2f7"}
	colWhite    = lipgloss.AdaptiveColor{Light: "#ffffff", Dark: "#ffffff"}
	colBlack    = lipgloss.AdaptiveColor{Light: "#000000", Dark: "#000000"}
)

var (
	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(colAccent)

	headerStyle = lipgloss.NewStyle().
			Foreground(colText)

	headerTitleStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(colAccent)

	headerMetaStyle = lipgloss.NewStyle().
			Foreground(colMuted)

	paneStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colBorder).
			Padding(0, 1)

	activePaneStyle = paneStyle.Copy().
			BorderForeground(colAccent)

	panelTitleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(colAccent)

	panelSubStyle = lipgloss.NewStyle().
			Foreground(colMuted)

	statusBarStyle = lipgloss.NewStyle().
			Foreground(colMuted)

	statusBarErrStyle = lipgloss.NewStyle().
				Foreground(colError)

	selectedStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(colText).
			Background(colSelBg)

	dimStyle = lipgloss.NewStyle().Foreground(colMuted)

	attrNameStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(colAccent2)

	binaryTagStyle = lipgloss.NewStyle().
			Foreground(colWarn).
			Italic(true)

	warnStyle = lipgloss.NewStyle().Bold(true).Foreground(colError)
)

var (
	cursorStyle      = lipgloss.NewStyle().Reverse(true)
	promptTitleStyle = lipgloss.NewStyle().Bold(true).Foreground(colAccent)
	dangerTitleStyle = lipgloss.NewStyle().Bold(true).Foreground(colError)
	annoStyle        = lipgloss.NewStyle().Foreground(colMuted)
	okStyle          = lipgloss.NewStyle().Foreground(colOK)
	missStyle        = lipgloss.NewStyle().Foreground(colError)
	roBadgeStyle     = lipgloss.NewStyle().Bold(true).Foreground(colBlack).Background(colOK).Padding(0, 1)
	rwBadgeStyle     = lipgloss.NewStyle().Bold(true).Foreground(colBlack).Background(colWarn).Padding(0, 1)
)

// Chrome, tree, table and overlay styles.
var (
	sectionStyle = lipgloss.NewStyle().Bold(true).Foreground(colAccent2)
	ruleStyle    = lipgloss.NewStyle().Foreground(colBorder)

	treeGuideStyle   = lipgloss.NewStyle().Foreground(colBorder)
	treeDirStyle     = lipgloss.NewStyle().Bold(true).Foreground(colAccent2)
	treeLeafStyle    = lipgloss.NewStyle().Foreground(colMuted)
	treeLoadingStyle = lipgloss.NewStyle().Foreground(colWarn)
	treeCountStyle   = lipgloss.NewStyle().Foreground(colMuted)

	tabActiveStyle   = lipgloss.NewStyle().Bold(true).Foreground(colText).Background(colSelBg).Padding(0, 1)
	tabInactiveStyle = lipgloss.NewStyle().Foreground(colMuted).Padding(0, 1)
	valueStyle       = lipgloss.NewStyle().Foreground(colText)
	linkStyle        = lipgloss.NewStyle().Foreground(colAccent2).Underline(true)

	altRowStyle    = lipgloss.NewStyle().Foreground(colText).Background(colSurface)
	cardSelStyle   = lipgloss.NewStyle().Bold(true).Foreground(colText).Background(colSelBg)
	cardSelDim     = lipgloss.NewStyle().Foreground(colText).Background(colSelBg)
	emptyStyle     = lipgloss.NewStyle().Foreground(colMuted).Italic(true)
	scrollTrack    = lipgloss.NewStyle().Foreground(colBorder)
	scrollThumb    = lipgloss.NewStyle().Foreground(colAccent)
	keyChipStyle   = lipgloss.NewStyle().Bold(true).Foreground(colAccent)
	hintDescStyle  = lipgloss.NewStyle().Foreground(colMuted)
	overlayBox     = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colAccent).Padding(1, 2)
	overlayBoxWarn = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colError).Padding(1, 2)
	paletteSel     = lipgloss.NewStyle().Bold(true).Foreground(colText).Background(colSelBg).Padding(0, 1)
	paletteDesc    = lipgloss.NewStyle().Foreground(colMuted)
)
