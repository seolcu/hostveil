package main

import (
	"fmt"
	"image"
	_ "image/png"
	"os"
	"path/filepath"
	"strings"
)

// page is one rendered URL and its two language alternates, captured as the
// page is written.
type page struct {
	canonical, en, ko string
}

// sitemap renders the URL set with hreflang alternates. It has no <lastmod>: a
// file mtime or build time would make the output differ between two runs of the
// same commit, which CI checks. Crawlers ignore <changefreq> and <priority>.
func sitemap(pages []page) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"` + "\n")
	b.WriteString(`        xmlns:xhtml="http://www.w3.org/1999/xhtml">` + "\n")
	for _, p := range pages {
		b.WriteString("  <url>\n")
		fmt.Fprintf(&b, "    <loc>%s</loc>\n", escText(p.canonical))
		fmt.Fprintf(&b, "    <xhtml:link rel=\"alternate\" hreflang=\"en\" href=\"%s\"/>\n", escAttr(p.en))
		fmt.Fprintf(&b, "    <xhtml:link rel=\"alternate\" hreflang=\"ko\" href=\"%s\"/>\n", escAttr(p.ko))
		fmt.Fprintf(&b, "    <xhtml:link rel=\"alternate\" hreflang=\"x-default\" href=\"%s\"/>\n", escAttr(p.en))
		b.WriteString("  </url>\n")
	}
	b.WriteString("</urlset>\n")
	return b.String()
}

// robots allows everything and points at the sitemap.
func robots() string {
	return "User-agent: *\nAllow: /\n\nSitemap: " + siteURL + "/sitemap.xml\n"
}

func writeSitemap(outDir string, pages []page) error {
	//nolint:gosec // G306: generated site output, meant to be readable; see render
	if err := os.WriteFile(filepath.Join(outDir, "sitemap.xml"), []byte(sitemap(pages)), 0o644); err != nil {
		return err
	}
	//nolint:gosec // G306: generated site output, meant to be readable; see render
	return os.WriteFile(filepath.Join(outDir, "robots.txt"), []byte(robots()), 0o644)
}

// ogImage is the card a link to the site unfurls as, drawn by
// scripts/social-preview.py.
const ogImage = "social-preview.png"

// ogImageSize reads the card's dimensions from the file for the og:image tags.
// When it cannot be read, the size is 0 by 0 and the tags are omitted.

func ogImageSize() (int, int) {
	f, err := os.Open(filepath.Join("site", "assets", ogImage))
	if err != nil {
		return 0, 0
	}
	defer func() { _ = f.Close() }()
	cfg, _, err := image.DecodeConfig(f)
	if err != nil {
		return 0, 0
	}
	return cfg.Width, cfg.Height
}
