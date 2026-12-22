package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// The changelog page is generated from CHANGELOG.md and CHANGELOG.ko.md, so it
// cannot differ from them. They are read relative to the working directory, so
// sitegen has to run from the repository root.

// changelogFile is the source for one language's page.
func changelogFile(lang string) string {
	if lang == "ko" {
		return "CHANGELOG.ko.md"
	}
	return "CHANGELOG.md"
}

// renderChangelog reads a changelog and returns the HTML for its release entries:
// everything from the first version heading on. The page's own title and
// introduction are in content/{en,ko}/docs/changelog.html.
func renderChangelog(lang string) (string, error) {
	raw, err := os.ReadFile(changelogFile(lang))
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", changelogFile(lang), err)
	}
	body := string(raw)
	if i := strings.Index(body, "\n## "); i >= 0 {
		body = body[i+1:]
	}
	if err := checkChangelogSyntax(changelogFile(lang), body); err != nil {
		return "", err
	}
	return changelogHTML(body), nil
}

var (
	// versionHeading matches "## [3.20.1](compare-url) (2026-08-15)".
	versionHeading = regexp.MustCompile(`^## \[([^\]]+)\]\(([^)]+)\)(?:\s+\((.+)\))?\s*$`)
	// The rest of the inline syntax the changelog uses. Underscores are left out:
	// they appear only inside identifiers in code spans.
	mdLink = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)
	mdBold = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	mdEm   = regexp.MustCompile(`\*([^*]+)\*`)
)

// unsupported are the Markdown constructs this converter does not implement.
// Using one is an error, because the page would otherwise be published with raw
// Markdown on it.
var unsupported = []struct {
	pattern *regexp.Regexp
	what    string
}{
	{regexp.MustCompile("(?m)^```"), "a fenced code block"},
	{regexp.MustCompile(`(?m)^\s*\|`), "a table"},
	{regexp.MustCompile(`(?m)^\s*> `), "a blockquote"},
	{regexp.MustCompile(`!\[`), "an image"},
	{regexp.MustCompile(`(?m)^\s*\d+\. `), "an ordered list"},
	{regexp.MustCompile(`(?m)^  [*-] `), "a nested list"},
	{regexp.MustCompile("(?m)^    [^ ]"), "an indented code block"},
}

func checkChangelogSyntax(name, body string) error {
	for _, u := range unsupported {
		if loc := u.pattern.FindStringIndex(body); loc != nil {
			line := strings.Count(body[:loc[0]], "\n") + 1
			return fmt.Errorf("%s:%d uses %s, which cmd/sitegen/changelog.go does not render.\n"+
				"Either write the entry in the subset the rest of the file uses; headings, "+
				"bullets, links, `code`, **bold**, *emphasis*, or teach changelogHTML to render it. "+
				"Publishing it unrendered is the one option that is not available",
				name, line, u.what)
		}
	}
	return nil
}

// changelogHTML converts the release entries. The file uses version headings,
// section headings, paragraphs, and flat bullets whose continuation lines are
// indented two spaces.
func changelogHTML(body string) string {
	var b strings.Builder
	var item []string // the current bullet's raw lines, continuations joined
	var para []string // a top-level paragraph, which the file wraps at 76 columns

	flushPara := func() {
		if len(para) == 0 {
			return
		}
		fmt.Fprintf(&b, "          <p>%s</p>\n", inline(strings.Join(para, " ")))
		para = nil
	}

	flushItem := func() {
		if len(item) == 0 {
			return
		}
		b.WriteString("            <li>\n")
		for _, para := range splitParagraphs(item) {
			fmt.Fprintf(&b, "              <p>%s</p>\n", inline(para))
		}
		b.WriteString("            </li>\n")
		item = nil
	}
	inList := false
	closeList := func() {
		flushItem()
		if inList {
			b.WriteString("          </ul>\n")
			inList = false
		}
	}
	endBlock := func() {
		flushPara()
		closeList()
	}

	for _, line := range strings.Split(body, "\n") {
		switch {
		case strings.HasPrefix(line, "## "):
			endBlock()
			b.WriteString(versionHTML(line))
		case strings.HasPrefix(line, "### "):
			endBlock()
			fmt.Fprintf(&b, "          <h3>%s</h3>\n", inline(strings.TrimSpace(line[4:])))
		case strings.HasPrefix(line, "* "):
			flushPara()
			flushItem()
			if !inList {
				b.WriteString("          <ul class=\"changelog-entries\">\n")
				inList = true
			}
			item = []string{strings.TrimSpace(line[2:])}
		case strings.HasPrefix(line, "  ") && len(item) > 0:
			item = append(item, strings.TrimSpace(line))
		case strings.TrimSpace(line) == "":
			// A blank line ends a top-level paragraph. Inside a bullet it
			// separates two paragraphs of the same entry.
			flushPara()
			if len(item) > 0 {
				item = append(item, "")
			}
		default:
			// A top-level paragraph arrives one wrapped line at a time.
			closeList()
			para = append(para, strings.TrimSpace(line))
		}
	}
	endBlock()
	return strings.TrimRight(b.String(), "\n")
}

// splitParagraphs joins a bullet's wrapped lines back into paragraphs. An empty
// entry marks the break between two.
func splitParagraphs(lines []string) []string {
	var out []string
	var cur []string
	for _, l := range lines {
		if l == "" {
			if len(cur) > 0 {
				out = append(out, strings.Join(cur, " "))
				cur = nil
			}
			continue
		}
		cur = append(cur, l)
	}
	if len(cur) > 0 {
		out = append(out, strings.Join(cur, " "))
	}
	return out
}

// versionHTML renders a version heading, with an id so a release can be linked
// to.
func versionHTML(line string) string {
	m := versionHeading.FindStringSubmatch(line)
	if m == nil {
		// Render an unexpected shape as text so the heading is not lost.
		return fmt.Sprintf("          <h2>%s</h2>\n", inline(strings.TrimSpace(line[3:])))
	}
	version, compareURL, date := m[1], m[2], m[3]
	var b strings.Builder
	fmt.Fprintf(&b, "          <h2 id=\"v%s\"><a href=\"%s\">%s</a>",
		escAttr(version), escAttr(compareURL), escText(version))
	if date != "" {
		fmt.Fprintf(&b, " <span class=\"changelog-date\">%s</span>", escText(date))
	}
	b.WriteString("</h2>\n")
	return b.String()
}

// inline renders the four inline constructs. It escapes first, because the
// changelog quotes text with angle brackets, such as `<unit>.d/`.
func inline(s string) string {
	s = escText(s)
	// Code first, and its content is set aside, so an asterisk inside backticks
	// is not read as emphasis.
	var codes []string
	s = replaceCode(s, func(inner string) string {
		codes = append(codes, inner)
		return fmt.Sprintf("\x00%d\x00", len(codes)-1)
	})
	s = mdLink.ReplaceAllString(s, `<a href="$2">$1</a>`)
	s = mdBold.ReplaceAllString(s, "<strong>$1</strong>")
	s = mdEm.ReplaceAllString(s, "<em>$1</em>")
	for i, c := range codes {
		s = strings.Replace(s, fmt.Sprintf("\x00%d\x00", i), "<code>"+c+"</code>", 1)
	}
	return s
}

// replaceCode passes the content of each backtick span to fn.
func replaceCode(s string, fn func(string) string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "`")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		j := strings.Index(s[i+1:], "`")
		if j < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteString(fn(s[i+1 : i+1+j]))
		s = s[i+j+2:]
	}
}
