// Package clirender renders a scan Report as text, JSON or SARIF for the CLI.
package clirender

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/textwidth"
)

// Options controls text rendering.
type Options struct {
	Color   bool
	Verbose bool // include descriptions and fix guidance
	// Glyphs is which symbol set to draw the status markers from.
	Glyphs glyph.Set
}

// Text renders a human-readable report.
func Text(r model.Report, opts Options) string {
	var b strings.Builder
	c := palette(opts.Color)

	// No domain ran, so the number would be arbitrary.
	if !r.Score.Applicable {
		fmt.Fprintf(&b, "%sSecurity score: %sN/A; no domain could be scanned%s\n\n", c.bold, c.dim, c.reset)
	} else {
		fmt.Fprintf(&b, "%sSecurity score: %s%d/100%s%s\n",
			c.bold, scoreColor(c, r.Score.Overall), r.Score.Overall, c.reset,
			headroomNote(c, r.Score))
		if line := pointsLeftLine(r.Score.Left); line != "" {
			fmt.Fprintf(&b, "%s%s%s\n", c.dim, line, c.reset)
		}
		b.WriteString("\n")
	}

	for _, ax := range r.Score.Axes {
		if !ax.Applicable {
			fmt.Fprintf(&b, "  %-22s %s%s%s\n", ax.Label, c.dim, "N/A (not run)", c.reset)
			continue
		}
		// "(partial)" is the CLI's form of the "~" in model.ScoreAxis.ValueText.
		partial := ""
		if ax.Degraded {
			partial = c.yellow + " (partial)" + c.reset
		}
		fmt.Fprintf(&b, "  %-22s %3d/100  %s%s%s\n", ax.Label, ax.Score, severityCounts(ax), partial,
			headroomNote(c, ax))
	}
	b.WriteString("\n")

	for _, d := range r.Domains {
		if d.Absent() {
			continue
		}
		switch d.State {
		case model.ScanSkipped:
			fmt.Fprintf(&b, "  %s%s %s skipped: %s%s\n", c.dim, opts.Glyphs.Of(glyph.Skipped), d.Source, d.Reason, c.reset)
		case model.ScanDegraded:
			fmt.Fprintf(&b, "  %s%s %s partial: %s%s\n", c.yellow, opts.Glyphs.Of(glyph.Partial), d.Source, d.Reason, c.reset)
		case model.ScanError:
			fmt.Fprintf(&b, "  %s%s %s error: %s%s\n", c.red, opts.Glyphs.Of(glyph.Failed), d.Source, d.Reason, c.reset)
		}
	}

	active := r.Select(model.Filter{})
	if len(active) == 0 {
		// "Clean" is a claim about the whole host, so it may only be made when the
		// whole host was examined.
		if n := r.IncompleteDomains(); n > 0 {
			fmt.Fprintf(&b, "\n%sNo problems found in the domains that ran, but %d did not complete (see above).%s\n",
				c.yellow, n, c.reset)
		} else {
			fmt.Fprintf(&b, "\n%sNo problems found. Clean.%s\n", c.green, c.reset)
		}
		return b.String()
	}

	fmt.Fprintf(&b, "\n%sFindings (%d):%s\n\n", c.bold, len(active), c.reset)
	for i, f := range active {
		// Verbose entries span several lines and need a separator; the plain
		// listing is a table.
		if opts.Verbose && i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "  %s[%s]%s %s  %s%s%s",
			sevColor(c, f.Severity), strings.ToUpper(f.Severity.String()), c.reset,
			f.ID, c.bold, f.Title, c.reset)
		if f.Service != "" {
			fmt.Fprintf(&b, " %s(%s)%s", c.dim, f.Service, c.reset)
		}
		// The fix is already applied, so "Auto" would offer it a second time.
		if f.Pending {
			fmt.Fprintf(&b, " %sapplied, waiting to take effect%s\n", c.yellow, c.reset)
		} else {
			fmt.Fprintf(&b, " %s%s%s\n", c.dim, f.Remediation.Label(), c.reset)
		}
		if opts.Verbose {
			if f.Description != "" {
				fmt.Fprintf(&b, "      %s\n", textwidth.Wrap(f.Description, 72, "      "))
			}
			if f.HowToFix != "" {
				fmt.Fprintf(&b, "      %sFix:%s %s\n", c.green, c.reset, textwidth.Wrap(f.HowToFix, 72, "      "))
			}
		}
	}
	b.WriteString(nextSteps(active, opts))
	return b.String()
}

// nextSteps closes the report with the commands that act on what it listed.
func nextSteps(active []model.Finding, opts Options) string {
	if len(active) == 0 {
		return ""
	}
	c := palette(opts.Color)

	auto := len(model.AutoFixable(active))

	var b strings.Builder
	fmt.Fprintf(&b, "\n%sNext:%s\n", c.bold, c.reset)
	if auto > 0 {
		// First because it needs no decision from the operator.
		fmt.Fprintf(&b, "  %shostveil fix --all%s        apply the %d safe fix(es); each is previewed and reversible\n",
			c.green, c.reset, auto)
	}
	fmt.Fprintf(&b, "  %shostveil explain <id>%s     what a finding means and why it matters\n", c.green, c.reset)
	fmt.Fprintf(&b, "  %shostveil fix <id>%s         preview one fix and apply it after confirming\n", c.green, c.reset)
	if !opts.Verbose {
		fmt.Fprintf(&b, "  %shostveil scan -v%s          show every finding's description and fix guidance\n", c.green, c.reset)
	}
	return b.String()
}

// maxDeltaLines bounds how many findings DeltaSummary names per group. A new
// stack or a release that renames findings can produce thousands.
const maxDeltaLines = 10

// DeltaSummary renders the short "since last scan" summary.
func DeltaSummary(d model.Delta, opts Options) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\nSince last scan: %d resolved, %d new, %d changed, %d still present.\n",
		len(d.Resolved), len(d.New), len(d.Changed), d.StillPresent)
	deltaLines(&b, "  "+opts.Glyphs.Of(glyph.OK)+" resolved: ", d.Resolved)
	deltaLines(&b, "  + new: ", d.New)
	changedLines(&b, d.Changed)
	return b.String()
}

// maxChangedValue bounds how long an evidence value may be before it is
// summarised. An aggregate finding can carry thousands of IDs in one value.
const maxChangedValue = 40

// changedLines names findings that persisted but moved, and says how.
func changedLines(b *strings.Builder, cs []model.FindingChange) {
	shown := cs
	if len(shown) > maxDeltaLines {
		shown = shown[:maxDeltaLines]
	}
	for _, c := range shown {
		fmt.Fprintf(b, "  ~ changed: %s%s\n", idAndService(c.Current), changeDetail(c))
	}
	if rest := len(cs) - len(shown); rest > 0 {
		fmt.Fprintf(b, "  ~ changed: … and %d more\n", rest)
	}
}

func idAndService(f model.Finding) string {
	if f.Service == "" {
		return f.ID
	}
	return f.ID + " (" + f.Service + ")"
}

func changeDetail(c model.FindingChange) string {
	var parts []string
	if c.Previous.Severity != c.Current.Severity {
		parts = append(parts, fmt.Sprintf("severity %s → %s",
			c.Previous.Severity, c.Current.Severity))
	}
	for _, k := range c.ChangedEvidence() {
		before, after := c.Previous.Evidence[k], c.Current.Evidence[k]
		if len(before) <= maxChangedValue && len(after) <= maxChangedValue {
			parts = append(parts, fmt.Sprintf("%s %s → %s", k, orNone(before), orNone(after)))
			continue
		}
		// Too long to show whole, so it is a list: report what entered and left.
		parts = append(parts, k+" "+membership(c.EvidenceListDelta(k)))
	}
	if len(parts) == 0 {
		return ""
	}
	return ": " + strings.Join(parts, ", ")
}

// maxNamedItems bounds how many list members are named per direction.
const maxNamedItems = 5

// membership renders "+3 (CVE-A, CVE-B, CVE-C), -1 (CVE-X)".
func membership(added, removed []string) string {
	var parts []string
	if len(added) > 0 {
		parts = append(parts, fmt.Sprintf("+%d (%s)", len(added), nameSome(added)))
	}
	if len(removed) > 0 {
		parts = append(parts, fmt.Sprintf("-%d (%s)", len(removed), nameSome(removed)))
	}
	if len(parts) == 0 {
		// Reordered or reformatted, with the same members.
		return "changed"
	}
	return strings.Join(parts, ", ")
}

func nameSome(items []string) string {
	if len(items) <= maxNamedItems {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s, and %d more", strings.Join(items[:maxNamedItems], ", "), len(items)-maxNamedItems)
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// deltaLines names up to maxDeltaLines findings and says how many it left out.
func deltaLines(b *strings.Builder, prefix string, fs []model.Finding) {
	shown := fs
	if len(shown) > maxDeltaLines {
		shown = shown[:maxDeltaLines]
	}
	for _, f := range shown {
		fmt.Fprintf(b, "%s%s\n", prefix, idAndService(f))
	}
	if rest := len(fs) - len(shown); rest > 0 {
		fmt.Fprintf(b, "%s… and %d more\n", prefix, rest)
	}
}

// JSON renders the report as indented JSON.
func JSON(r model.Report) (string, error) {
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// severityCounts renders an axis's findings by severity, most severe first.
func severityCounts(ax model.ScoreAxis) string {
	var parts []string
	for _, c := range ax.Counts {
		if c.N > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c.N, c.Severity))
		}
	}
	if len(parts) == 0 {
		return "clean"
	}
	return strings.Join(parts, ", ")
}

type colors struct {
	bold, dim, reset, red, green, yellow, orange string
}

func palette(on bool) colors {
	if !on {
		return colors{}
	}
	return colors{
		bold:   "\x1b[1m",
		dim:    "\x1b[2m",
		reset:  "\x1b[0m",
		red:    "\x1b[31m",
		green:  "\x1b[32m",
		yellow: "\x1b[33m",
		orange: "\x1b[38;5;208m",
	}
}

// sevColor is the color a severity is drawn in. Orange belongs to a score band.
func sevColor(c colors, s model.Severity) string {
	switch s {
	case model.SeverityHigh:
		return c.red
	case model.SeverityMedium:
		return c.yellow
	default:
		return c.dim
	}
}

func scoreColor(c colors, score uint8) string {
	switch model.BandFor(score) {
	case model.BandGood:
		return c.green
	case model.BandFair:
		return c.yellow
	case model.BandPoor:
		return c.orange
	default:
		return c.red
	}
}

// headroom is one axis or the overall score. Each decides whether its own
// headroom is worth showing.
type headroom interface{ Headroom() (uint8, bool) }

func headroomNote(c colors, h headroom) string {
	after, show := h.Headroom()
	if !show {
		return ""
	}
	return fmt.Sprintf("%s  → %d after safe fixes%s", c.dim, after, c.reset)
}

// pointsLeftLine says where the points short of 100 are, or nothing.
func pointsLeftLine(l model.PointsLeft) string {
	var parts []string
	if l.Pending > 0 {
		parts = append(parts, fmt.Sprintf("+%d after restarts (%s)", l.Pending, plural(l.PendingCount, "fix", "fixes")))
	}
	if l.Review > 0 {
		parts = append(parts, fmt.Sprintf("%d with a fix to review first (%s)", l.Review, plural(l.ReviewCount, "finding", "findings")))
	}
	if l.Manual > 0 {
		parts = append(parts, fmt.Sprintf("%d to fix by hand (%s)", l.Manual, plural(l.ManualCount, "finding", "findings")))
	}
	if l.Unavailable > 0 {
		parts = append(parts, fmt.Sprintf("%d with no fix yet (%s)", l.Unavailable, plural(l.UnavailableCount, "finding", "findings")))
	}
	if len(parts) == 0 {
		return ""
	}
	return "Points left: " + strings.Join(parts, " · ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
