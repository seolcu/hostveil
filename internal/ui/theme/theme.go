// Package theme is the single source of truth for Hostveil's colors.
//
// The design is near-monochrome: color marks risk (severity), safety, and
// structure, which is where the cursor is and which key does what. The TUI
// builds its styles from these values and the dashboard's stylesheet is
// generated from them.
//
// This package holds data and string formatting only, so neither UI pulls in
// the other's dependencies through it.
package theme

import (
	"fmt"
	"sort"
	"strings"
)

// Palette is the fifteen semantic roles the design system draws from. Every
// value is a lowercase "#rrggbb" string.
//
// Ink, Ink2 and Ink3 are the background and its two raised surfaces. Line and
// Line2 are hairlines, and Line2 is also the selection ground. Bone and Slate
// are primary and muted text.
//
// Crit, High, Med and Low are heats. The four of them serve the score bands;
// only three carry a severity (severityColor in internal/ui/tui). Accent is
// spent only on structure and never says how bad something is.
//
// Manual and Unavail mark findings Hostveil has no button for. They are muted,
// since a host can have many Manual findings by design, and kept apart from
// each other, from Med and from Accent.
type Palette struct {
	Ink     string
	Ink2    string
	Ink3    string
	Line    string
	Line2   string
	Bone    string
	Slate   string
	Crit    string
	High    string
	Med     string
	Low     string
	Safe    string
	Accent  string
	Manual  string
	Unavail string
}

// Theme is a named palette. ID is what a user types and what is saved; Name is
// what a picker shows.
type Theme struct {
	ID      string
	Name    string
	Palette Palette
}

// themes is the registry, in the order both pickers list them. The first is
// the default.
var themes = []Theme{
	{
		ID:   "hostveil",
		Name: "Hostveil",
		Palette: Palette{
			// The website's dark scheme and the mark use this palette too. The
			// neutrals have no hue, so the only color on a clean screen is
			// Safe. Accent is a blue so that structure is not read as safety.
			Ink: "#111113", Ink2: "#0b0b0c", Ink3: "#1c1c1f",
			Line: "#2c2c2e", Line2: "#3a3a3c",
			Bone: "#f5f5f7", Slate: "#98989d",
			Crit: "#ff6b6b", High: "#ff9f43", Med: "#f2c94c", Low: "#7d7d84",
			Safe: "#3ccf7e", Accent: "#4aa3ff",
			Manual: "#b89a78", Unavail: "#9d93d6",
		},
	},
	{
		ID:   "onedark",
		Name: "One Dark",
		Palette: Palette{
			// Atom's One Dark. Line is darker than the page, as in the
			// original.
			//
			// Slate and Crit are published below the contrast floor, so each
			// is raised past it. Slate, Manual and Unavail are chosen so that
			// their 256-color entries clear it too. Crit is raised further,
			// because the next step down quantises to a flat grey
			// (xterm 246) on a 256-color terminal. See
			// TestEveryHeatSurvivesA256ColorTerminal. Low is a near-neutral
			// grey: most blue-greys that clear the floor quantise to the same
			// color as Slate, or to one brighter than a HIGH finding. Bone is
			// lifted by eye: this screen is denser than an editor's.
			Ink: "#282c34", Ink2: "#21252b", Ink3: "#2f343f",
			Line: "#181a1f", Line2: "#3e4451",
			Bone: "#c8ccd4", Slate: "#8e939a",
			Crit: "#ed7379", High: "#d19a66", Med: "#e5c07b", Low: "#99989a",
			Safe: "#98c379", Accent: "#61afef",
			Manual: "#b09c74", Unavail: "#9c88c8",
		},
	},
	{
		ID:   "gruvbox",
		Name: "Gruvbox Dark",
		Palette: Palette{
			Ink: "#1d2021", Ink2: "#282828", Ink3: "#32302f",
			Line: "#3c3836", Line2: "#504945",
			Bone: "#ebdbb2", Slate: "#a89984",
			// The published red and grey sit below the contrast floor on the
			// raised surface, so both are lifted past it.
			Crit: "#fb533f", High: "#fe8019", Med: "#fabd2f", Low: "#92857a",
			Safe: "#b8bb26", Accent: "#83a598",
			Manual: "#bb9250", Unavail: "#9591c7",
		},
	},
	{
		ID:   "nord",
		Name: "Nord",
		Palette: Palette{
			// Nord's published background (#2e3440) is so light that its red
			// has 3:1 contrast. The ramp is shifted down one step: #2e3440 is
			// the raised surface and the page sits below it.
			//
			// Slate is six units greener than the published blue, and Low is
			// greyer. Both blues quantise to xterm 103, which is below the
			// contrast floor on this page.
			Ink: "#22262e", Ink2: "#2a2f3a", Ink3: "#2e3440",
			Line: "#3b4252", Line2: "#4c566a",
			Bone: "#eceff4", Slate: "#8d9caf",
			Crit: "#cf818a", High: "#d08770", Med: "#ebcb8b", Low: "#888e9a",
			Safe: "#a3be8c", Accent: "#88c0d0",
			Manual: "#af9071", Unavail: "#b18eb0",
		},
	},
	{
		ID:   "catppuccin",
		Name: "Catppuccin Mocha",
		Palette: Palette{
			// Low is slightly redder than Mocha's own greys. The darker of
			// those quantise to xterm 102 or 103, which is below the contrast
			// floor on the 256-color page. Slate is bluer and greener than
			// Mocha's for the same reason.
			Ink: "#1e1e2e", Ink2: "#181825", Ink3: "#313244",
			Line: "#313244", Line2: "#45475a",
			Bone: "#cdd6f4", Slate: "#929cb4",
			Crit: "#f38ba8", High: "#fab387", Med: "#f9e2af", Low: "#8986a1",
			Safe: "#a6e3a1", Accent: "#89b4fa",
			Manual: "#b99b73", Unavail: "#9c94c7",
		},
	},
	{
		ID:   "tokyonight",
		Name: "Tokyo Night",
		Palette: Palette{
			Ink: "#1a1b26", Ink2: "#16161e", Ink3: "#24283b",
			Line: "#292e42", Line2: "#3b4261",
			Bone: "#c0caf5", Slate: "#9aa5ce",
			// Accent is nine units bluer than the published blue, which
			// quantised one step from this theme's muted text.
			Crit: "#f7768e", High: "#ff9e64", Med: "#e0af68", Low: "#7c82ae",
			Safe: "#9ece6a", Accent: "#71a2f7",
			Manual: "#af8f6a", Unavail: "#9a8cc4",
		},
	},
}

// All returns every theme, in picker order.
func All() []Theme {
	out := make([]Theme, len(themes))
	copy(out, themes)
	return out
}

// Default is the theme used when nothing has been chosen.
func Default() Theme { return themes[0] }

// Lookup finds a theme by ID.
func Lookup(id string) (Theme, bool) {
	for _, t := range themes {
		if t.ID == id {
			return t, true
		}
	}
	return Theme{}, false
}

// IDs lists every theme ID, for error messages and help text.
func IDs() []string {
	out := make([]string, 0, len(themes))
	for _, t := range themes {
		out = append(out, t.ID)
	}
	return out
}

// vars maps each palette role to its CSS custom property name.
func (p Palette) vars() map[string]string {
	return map[string]string{
		"--ink": p.Ink, "--ink-2": p.Ink2, "--ink-3": p.Ink3,
		"--line": p.Line, "--line-2": p.Line2,
		"--bone": p.Bone, "--slate": p.Slate,
		"--crit": p.Crit, "--high": p.High, "--med": p.Med, "--low": p.Low,
		"--safe": p.Safe, "--accent": p.Accent,
		"--manual": p.Manual, "--unavail": p.Unavail,
	}
}

func (p Palette) block(selector string) string {
	v := p.vars()
	names := make([]string, 0, len(v))
	for name := range v {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	fmt.Fprintf(&b, "%s {\n", selector)
	// The browser draws checkboxes, <select> dropdowns and scrollbars from
	// color-scheme, not from --ink, and would use the light default.
	// TestEveryPaletteIsDark holds the assumption.
	b.WriteString("  color-scheme: dark;\n")
	for _, name := range names {
		fmt.Fprintf(&b, "  %s: %s;\n", name, v[name])
	}
	b.WriteString("}\n")
	return b.String()
}

// CSS renders every palette as custom properties. The default is emitted bare
// on :root, so the page paints correctly before any script runs. Each theme,
// the default included, also gets a data-theme block for the picker.
func CSS(defaultID string) string {
	def, ok := Lookup(defaultID)
	if !ok {
		def = Default()
	}

	var b strings.Builder
	b.WriteString("/* Generated by internal/ui/theme: do not edit by hand. */\n")
	fmt.Fprintf(&b, "/* default: %s */\n", def.ID)
	b.WriteString(def.Palette.block(":root"))
	for _, t := range themes {
		b.WriteString("\n")
		b.WriteString(t.Palette.block(fmt.Sprintf(":root[data-theme=%q]", t.ID)))
	}
	return b.String()
}

// JS renders the theme list and the applier that runs before first paint. It is
// a separate file because the dashboard's Content-Security-Policy blocks inline
// script; loading it as a blocking script in <head> stops the default palette
// flashing.
func JS(defaultID string) string {
	var b strings.Builder
	b.WriteString("/* Generated by internal/ui/theme: do not edit by hand. */\n")
	b.WriteString("window.HOSTVEIL_THEMES = [\n")
	for _, t := range themes {
		fmt.Fprintf(&b, "  {id: %q, name: %q},\n", t.ID, t.Name)
	}
	b.WriteString("];\n")
	fmt.Fprintf(&b, "window.HOSTVEIL_THEME_DEFAULT = %q;\n", defaultOrFallback(defaultID))
	b.WriteString(`try {
  var saved = localStorage.getItem("hostveil.theme");
  if (saved && window.HOSTVEIL_THEMES.some(function (t) { return t.id === saved; })) {
    document.documentElement.setAttribute("data-theme", saved);
  }
} catch (e) { /* private mode: the served default still applies */ }
`)
	return b.String()
}

func defaultOrFallback(id string) string {
	if t, ok := Lookup(id); ok {
		return t.ID
	}
	return Default().ID
}
