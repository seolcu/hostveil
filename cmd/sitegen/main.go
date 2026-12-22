// Command sitegen renders the Hostveil website (site/) from shared templates,
// per-page content fragments, and one metadata manifest (pages.json).
//
// Regenerate from the repository root and commit the output, which CI checks is
// up to date:
//
//	go run ./cmd/sitegen         # writes into ./site
//	go run ./cmd/sitegen out     # writes into ./out
//
// The output must be the same for the same commit, so it carries no timestamps.
package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/seolcu/hostveil/internal/fix"
)

const siteURL = "https://hostveil.seolcu.com"

//go:embed templates/*.tmpl
//go:embed pages.json
//go:embed all:content
var assets embed.FS

// Metadata scalars in pages.json are plain text; these escape them for the two
// HTML contexts they land in. Apostrophes stay literal.
var (
	textReplacer = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	attrReplacer = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
)

func escText(s string) string { return textReplacer.Replace(s) }
func escAttr(s string) string { return attrReplacer.Replace(s) }

var knownGroups = map[string]bool{"getting-started": true, "guide": true, "reference": true}

// Meta is one page's per-language head metadata (plain text, from pages.json).
type Meta struct {
	Title         string `json:"title"`
	Description   string `json:"description"`
	OGTitle       string `json:"ogTitle"`
	OGDescription string `json:"ogDescription"`
	Nav           string `json:"nav,omitempty"`
}

type Landing struct {
	OGType string `json:"ogType"`
	En     Meta   `json:"en"`
	Ko     Meta   `json:"ko"`
}

type DocPage struct {
	Slug   string `json:"slug"`
	Group  string `json:"group"`
	OGType string `json:"ogType"`
	En     Meta   `json:"en"`
	Ko     Meta   `json:"ko"`
}

type Manifest struct {
	Landing Landing   `json:"landing"`
	Docs    []DocPage `json:"docs"`
}

// Strings holds every piece of localized site chrome.
type Strings struct {
	SkipLink, NavAria, BrandAria                                     string
	NavDocs, NavFeatures, NavInstall                                 string
	LNavFeatures, LNavChecks, LNavScreenshots, LNavInstall, LNavDocs string
	SidebarAria, SidebarToggle                                       string
	SearchPlaceholder, SearchAria, SearchResultsAria                 string
	GroupGettingStarted, GroupGuide, GroupReference                  string
	FooterTagline, FooterNavAria, FooterDocs, FooterReleases         string
	FooterChangelog                                                  string
	LightboxAria, LightboxClose                                      string
	OGImageAlt                                                       string
}

var chrome = map[string]Strings{
	"en": {
		SkipLink: "Skip to content", NavAria: "Primary navigation", BrandAria: "Hostveil home",
		NavDocs: "Docs", NavFeatures: "Features", NavInstall: "Install",
		LNavFeatures: "Features", LNavChecks: "Checks", LNavScreenshots: "Screenshots", LNavInstall: "Install", LNavDocs: "Docs",
		SidebarAria: "Documentation navigation", SidebarToggle: "Documentation menu",
		SearchPlaceholder: "Search the docs…", SearchAria: "Search documentation", SearchResultsAria: "Search results",
		GroupGettingStarted: "Getting started", GroupGuide: "Guide", GroupReference: "Reference",
		FooterTagline: "Guided security hardening for self-hosted Linux servers.", FooterNavAria: "Footer links",
		FooterDocs: "Docs", FooterReleases: "Releases",
		FooterChangelog: "Changelog",
		LightboxAria:    "Enlarged screenshot",
		LightboxClose:   "Close image",
		OGImageAlt:      "The Hostveil mark and name above the line: Security hardening for self-hosted Linux servers.",
	},
	"ko": {
		SkipLink: "본문으로 건너뛰기", NavAria: "주요 내비게이션", BrandAria: "Hostveil 홈",
		NavDocs: "문서", NavFeatures: "기능", NavInstall: "설치",
		LNavFeatures: "기능", LNavChecks: "점검", LNavScreenshots: "스크린샷", LNavInstall: "설치", LNavDocs: "문서",
		SidebarAria: "문서 내비게이션", SidebarToggle: "문서 메뉴",
		SearchPlaceholder: "문서 검색…", SearchAria: "문서 검색", SearchResultsAria: "검색 결과",
		GroupGettingStarted: "시작하기", GroupGuide: "가이드", GroupReference: "레퍼런스",
		FooterTagline: "셀프호스팅 리눅스 서버 보안 강화 도구", FooterNavAria: "푸터 링크",
		FooterDocs: "문서", FooterReleases: "릴리스",
		FooterChangelog: "변경 이력",
		LightboxAria:    "확대된 스크린샷",
		LightboxClose:   "이미지 닫기",
		OGImageAlt:      "Hostveil 로고와 이름, 그리고 문구: 셀프호스팅 서버 보안 강화 도구.",
	},
}

var langName = map[string]string{"en": "English", "ko": "한국어"}

// Item is one sidebar link. ExtraAttrs is anything beyond its href and active
// state.
type Item struct{ Href, Label, ActiveAttr, ExtraAttrs string }

// Group is one labelled sidebar section.
type Group struct {
	Heading string
	Items   []Item
}

// View is the fully-resolved model handed to a template.
type View struct {
	Strings
	Lang                                               string
	Title, Description, OGTitle, OGDescription, OGType string
	Canonical, HrefEn, HrefKo                          string
	OGImageW, OGImageH                                 int
	OGLocaleLine, AssetLinks                           string
	BrandHref, DocsCurrentAttr                         string
	LDocsHref, FooterDocsHref, FooterChangelogHref     string
	LangHref, LangLang, LangLabel                      string
	Groups                                             []Group
	Content                                            string
}

func other(lang string) string {
	if lang == "en" {
		return "ko"
	}
	return "en"
}

// docsPath is the site-absolute path of a docs page in the given language.
func docsPath(lang, slug string) string {
	base := "/docs/"
	if lang == "ko" {
		base = "/ko/docs/"
	}
	if slug == "index" {
		return base
	}
	return base + slug
}

func landingPath(lang string) string {
	if lang == "ko" {
		return "/ko/"
	}
	return "/"
}

// assetLinks builds the <link>/<script> block for a page type and language.
func assetLinks(kind, lang string) string {
	var prefix string
	switch {
	case kind == "docs" && lang == "ko":
		prefix = "../../"
	case kind == "docs" || lang == "ko":
		prefix = "../"
	default:
		prefix = ""
	}
	var b strings.Builder
	link := func(href string) { fmt.Fprintf(&b, "    <link rel=\"stylesheet\" href=\"%s\">\n", href) }
	script := func(src string) { fmt.Fprintf(&b, "    <script src=\"%s\" defer></script>\n", src) }
	fmt.Fprintf(&b, "    <link rel=\"icon\" type=\"image/svg+xml\" href=\"%sassets/favicon.svg\">\n", prefix)
	link(prefix + "styles.css")
	if kind == "docs" {
		link(prefix + "docs.css")
	}
	// Last of the stylesheets, because it overrides styles.css and docs.css at
	// equal specificity. Korean pages only, so an English page does not fetch the
	// Hangul fonts for the word in its language switcher.
	if lang == "ko" {
		link(prefix + "korean.css")
	}
	if kind == "docs" {
		script(prefix + "docs.js")
	} else {
		script(prefix + "script.js")
	}
	if lang == "en" { // lang-suggest banner is English-only
		script(prefix + "lang-suggest.js")
	}
	return b.String()
}

func ogLocaleLine(lang string) string {
	if lang == "ko" {
		return "    <meta property=\"og:locale\" content=\"ko_KR\">\n" +
			"    <meta property=\"og:locale:alternate\" content=\"en_US\">\n"
	}
	return "    <meta property=\"og:locale\" content=\"en_US\">\n" +
		"    <meta property=\"og:locale:alternate\" content=\"ko_KR\">\n"
}

func groupHeading(s Strings, key string) string {
	switch key {
	case "getting-started":
		return s.GroupGettingStarted
	case "guide":
		return s.GroupGuide
	default:
		return s.GroupReference
	}
}

// sidebar builds the three grouped sections, marking the current slug active.
func sidebar(m Manifest, lang, current string) []Group {
	s := chrome[lang]
	order := []string{"getting-started", "guide", "reference"}
	groups := make([]Group, 0, len(order))
	for _, key := range order {
		g := Group{Heading: groupHeading(s, key)}
		for _, d := range m.Docs {
			if d.Group != key {
				continue
			}
			href := d.Slug
			if d.Slug == "index" {
				href = "./"
			}
			nav := d.En.Nav
			if lang == "ko" {
				nav = d.Ko.Nav
			}
			active := ""
			if d.Slug == current {
				active = ` class="active" aria-current="page"`
			}
			// The search index is built in the browser from every page in this
			// sidebar. The changelog would outweigh the docs in the results and
			// overflow the sessionStorage cache.
			extra := ""
			if d.Slug == changelogSlug {
				extra = ` data-noindex`
			}
			g.Items = append(g.Items, Item{Href: href, Label: escText(nav), ActiveAttr: active, ExtraAttrs: extra})
		}
		groups = append(groups, g)
	}
	return groups
}

func base(lang string, meta Meta, ogType string) View {
	oth := other(lang)
	w, h := ogImageSize()
	return View{
		Strings:       chrome[lang],
		Lang:          lang,
		Title:         escText(meta.Title),
		Description:   escAttr(meta.Description),
		OGTitle:       escAttr(meta.OGTitle),
		OGDescription: escAttr(meta.OGDescription),
		OGType:        ogType,
		OGLocaleLine:  ogLocaleLine(lang),
		LangLang:      oth,
		LangLabel:     langName[oth],
		OGImageW:      w,
		OGImageH:      h,
	}
}

func render(t *template.Template, name, out string, v View) error {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, v); err != nil {
		return err
	}
	body := strings.TrimRight(buf.String(), "\n") + "\n"
	//nolint:gosec // G301: generated site output, meant to be readable
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	//nolint:gosec // G306: generated site output, meant to be readable
	return os.WriteFile(out, []byte(body), 0o644)
}

func fragment(kind, lang, slug string) (string, error) {
	var p string
	if kind == "landing" {
		p = filepath.Join("content", lang, "index.html")
	} else {
		p = filepath.Join("content", lang, "docs", slug+".html")
	}
	b, err := assets.ReadFile(p)
	if err != nil {
		return "", err
	}
	frag := strings.TrimRight(string(b), "\n")

	// Only the releases are generated. The fragment holds the introduction and
	// the pager, and a marker says where the releases go between them.
	if kind == "docs" && slug == changelogSlug {
		if !strings.Contains(frag, changelogMarker) {
			return "", fmt.Errorf("content/%s/docs/%s.html has no %s, so the releases have nowhere to go",
				lang, changelogSlug, changelogMarker)
		}
		entries, err := renderChangelog(lang)
		if err != nil {
			return "", err
		}
		frag = strings.Replace(frag, changelogMarker, entries, 1)
	}

	if kind == "docs" && slug == checksSlug {
		if !strings.Contains(frag, fixActionsMarker) {
			return "", fmt.Errorf("content/%s/docs/%s.html has no %s, so the fix actions have nowhere to go",
				lang, checksSlug, fixActionsMarker)
		}
		actions, err := renderFixActions(lang)
		if err != nil {
			return "", err
		}
		frag = strings.Replace(frag, fixActionsMarker, actions, 1)
		synced, _, err := syncChecks(frag, lang, fix.Default())
		if err != nil {
			return "", err
		}
		frag = linkFixColumnRows(synced, fix.Default())
	}
	return frag, nil
}

// changelogSlug is the page the releases go into, and changelogMarker is where.
const (
	changelogSlug   = "changelog"
	changelogMarker = "<!--releases-->"
)

// prune removes previously generated files, so a removed or renamed slug does not
// leave an orphaned page behind.
func prune(outDir string) error {
	for _, g := range []string{"*.html", "ko/*.html", "docs/*.html", "ko/docs/*.html", "sitemap.xml", "robots.txt"} {
		matches, err := filepath.Glob(filepath.Join(outDir, g))
		if err != nil {
			return err
		}
		for _, m := range matches {
			//nolint:gosec // G703: globbed from the output directory it owns
			if err := os.Remove(m); err != nil {
				return err
			}
		}
	}
	return nil
}

func main() {
	outDir := "site"
	if len(os.Args) > 1 {
		outDir = os.Args[1]
	}

	raw, err := assets.ReadFile("pages.json")
	must(err)
	var m Manifest
	must(json.Unmarshal(raw, &m))
	for _, d := range m.Docs {
		if !knownGroups[d.Group] {
			must(fmt.Errorf("slug %q has unknown group %q (want one of getting-started/guide/reference)", d.Slug, d.Group))
		}
	}

	t := template.Must(template.ParseFS(assets, "templates/*.tmpl"))
	must(syncSources(fix.Default()))
	must(prune(outDir))

	count := 0
	// Collected as pages are rendered, so the sitemap lists exactly those.
	var pages []page
	for _, lang := range []string{"en", "ko"} {
		landingMeta := m.Landing.En
		if lang == "ko" {
			landingMeta = m.Landing.Ko
		}
		v := base(lang, landingMeta, m.Landing.OGType)
		v.Canonical = siteURL + landingPath(lang)
		v.HrefEn = siteURL + landingPath("en")
		v.HrefKo = siteURL + landingPath("ko")
		v.LangHref = landingPath(other(lang))
		v.BrandHref = "#top"
		v.LDocsHref = docsPath(lang, "index")
		v.FooterDocsHref = v.LDocsHref
		v.FooterChangelogHref = docsPath(lang, changelogSlug)
		v.AssetLinks = assetLinks("landing", lang)
		frag, err := fragment("landing", lang, "")
		must(err)
		v.Content = frag
		out := filepath.Join(outDir, "index.html")
		if lang == "ko" {
			out = filepath.Join(outDir, "ko", "index.html")
		}
		must(render(t, "page", out, v))
		pages = append(pages, page{canonical: v.Canonical, en: v.HrefEn, ko: v.HrefKo})
		count++

		for _, d := range m.Docs {
			meta := d.En
			if lang == "ko" {
				meta = d.Ko
			}
			v := base(lang, meta, d.OGType)
			v.Canonical = siteURL + docsPath(lang, d.Slug)
			v.HrefEn = siteURL + docsPath("en", d.Slug)
			v.HrefKo = siteURL + docsPath("ko", d.Slug)
			v.LangHref = docsPath(other(lang), d.Slug)
			v.BrandHref = "../"
			v.FooterDocsHref = "./"
			v.FooterChangelogHref = changelogSlug
			v.AssetLinks = assetLinks("docs", lang)
			v.Groups = sidebar(m, lang, d.Slug)
			if d.Slug == "index" {
				v.DocsCurrentAttr = ` aria-current="page"`
			}
			frag, err := fragment("docs", lang, d.Slug)
			must(err)
			v.Content = frag
			out := filepath.Join(outDir, "docs", d.Slug+".html")
			if lang == "ko" {
				out = filepath.Join(outDir, "ko", "docs", d.Slug+".html")
			}
			must(render(t, "docs", out, v))
			pages = append(pages, page{canonical: v.Canonical, en: v.HrefEn, ko: v.HrefKo})
			count++
		}
	}
	must(writeSitemap(outDir, pages))
	fmt.Printf("sitegen: wrote %d pages, a sitemap and a robots.txt into %s/\n", count, outDir)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "sitegen:", err)
		os.Exit(1)
	}
}
