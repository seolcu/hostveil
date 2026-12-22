package proxy

import (
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Caddy is audited for an exposed admin API, which has no authentication and can
// replace the whole running configuration, and for `file_server browse`. Its
// `protocols` option accepts nothing older than TLS 1.2, so there is no TLS rule.
//
// Only the Caddyfile is read. A JSON configuration is a coverage gap.

// caddyDefaultConfig is the path both the packages and the official image use.
const caddyDefaultConfig = "/etc/caddy/Caddyfile"

// caddyGlobal is the parent recorded for a line inside the global options block,
// which a bare `{` opens. `admin` is valid only there.
const caddyGlobal = "{"

// caddyLine is one directive: its tokens, and the first token of the line that
// opened the block it sits in ("" at top level).
type caddyLine struct {
	tokens []string
	parent string
}

// caddyLines splits a Caddyfile into directives. A newline ends a directive, and
// a token opens or closes a block only when it is a whole unquoted brace, because
// braces inside a token are placeholders (`{env.ADMIN}`). A heredoc's body is
// content the proxy serves, so it is skipped.
func caddyLines(body string) []caddyLine {
	var out []caddyLine
	var stack []string
	parent := func() string {
		if len(stack) == 0 {
			return ""
		}
		return stack[len(stack)-1]
	}
	heredoc := ""
	for _, line := range strings.Split(body, "\n") {
		if heredoc != "" {
			// The closing marker may be followed by the directive's remaining arguments
			// (`HTML 200`).
			if f := strings.Fields(line); len(f) > 0 && f[0] == heredoc {
				heredoc = ""
			}
			continue
		}
		var cur []string
		flush := func() {
			if len(cur) > 0 {
				out = append(out, caddyLine{tokens: cur, parent: parent()})
			}
			cur = nil
		}
		for _, t := range caddyTokens(line) {
			switch {
			case t.text == "{" && !t.quoted:
				open := caddyGlobal
				if len(cur) > 0 {
					open = cur[0]
				}
				flush()
				stack = append(stack, open)
			case t.text == "}" && !t.quoted:
				flush()
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			default:
				cur = append(cur, t.text)
			}
		}
		if n := len(cur); n > 0 && strings.HasPrefix(cur[n-1], "<<") && len(cur[n-1]) > 2 {
			heredoc = cur[n-1][2:]
		}
		flush()
	}
	return out
}

type caddyToken struct {
	text   string
	quoted bool
}

// caddyTokens splits one line. `#` starts a comment only at the start of a token.
// A quoted token that runs past the end of the line is cut there.
func caddyTokens(line string) []caddyToken {
	var out []caddyToken
	var b strings.Builder
	in, quoted := false, false
	end := func() {
		if in {
			out = append(out, caddyToken{text: b.String(), quoted: quoted})
		}
		b.Reset()
		in, quoted = false, false
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			end()
		case c == '#' && !in:
			return out
		case (c == '"' || c == '`') && !in:
			in, quoted = true, true
			j := i + 1
			for ; j < len(line) && line[j] != c; j++ {
				if c == '"' && line[j] == '\\' && j+1 < len(line) {
					j++
				}
				b.WriteByte(line[j])
			}
			i = j
			end()
		default:
			in = true
			b.WriteByte(c)
		}
	}
	end()
	return out
}

// caddyAdmin returns the admin address the global options set, if any.
func caddyAdmin(lines []caddyLine) (string, bool) {
	for _, l := range lines {
		if l.parent != caddyGlobal || l.tokens[0] != "admin" {
			continue
		}
		if len(l.tokens) < 2 {
			// `admin { ... }` with no address keeps the default.
			return "", false
		}
		return l.tokens[1], true
	}
	return "", false
}

// caddyBrowse reports whether any file_server turns directory listing on, inline
// (`file_server /media/* browse`) or as a subdirective of its block.
func caddyBrowse(lines []caddyLine) bool {
	for _, l := range lines {
		switch {
		case l.tokens[0] == "file_server":
			for _, t := range l.tokens[1:] {
				if t == "browse" {
					return true
				}
			}
		case l.tokens[0] == "browse" && l.parent == "file_server":
			return true
		}
	}
	return false
}

// adminExposed reports whether an admin listen address is reachable from beyond
// this host or container, and the port when the address names one. A placeholder
// (`{env.ADMIN}`) is not judged, because its value is not in the file.
func adminExposed(addr string) (exposed bool, port string) {
	addr = strings.TrimSpace(addr)
	if addr == "" || addr == "off" || strings.Contains(addr, "{") {
		return false, ""
	}
	if network, rest, ok := strings.Cut(addr, "/"); ok {
		if strings.HasPrefix(network, "unix") {
			return false, ""
		}
		addr = rest
	}
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	switch {
	case host == "":
		return true, p
	case strings.EqualFold(host, "localhost"):
		return false, p
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.IsLoopback() {
		return false, p
	}
	return true, p
}

// caddyFiles returns every file reachable from entry through import directives,
// plus the ones it could not read. resolve maps an absolute import pattern onto a
// host path; for a container it goes through the bind mounts.
func caddyFiles(entry string, resolve func(string) (string, bool)) (files, unread []string) {
	return includedFiles(entry, func(file, body string) []string {
		var patterns []string
		for _, l := range caddyLines(body) {
			if l.tokens[0] != "import" || len(l.tokens) < 2 {
				continue
			}
			// A snippet name (`import common`) matches no file; the snippet is
			// defined in a file already being read.
			pattern := l.tokens[1]
			if !filepath.IsAbs(pattern) {
				patterns = append(patterns, filepath.Join(filepath.Dir(file), pattern))
			} else if host, ok := resolve(pattern); ok {
				patterns = append(patterns, host)
			}
		}
		return patterns
	})
}

// caddyAudit is what one Caddy configuration says.
type caddyAudit struct {
	files     []string
	unread    []string
	admin     string // the address set by the global options, if any
	adminFile string
	browse    []string // files turning directory listing on
}

func auditCaddyfile(entry string, resolve func(string) (string, bool)) caddyAudit {
	var a caddyAudit
	a.files, a.unread = caddyFiles(entry, resolve)
	for _, f := range a.files {
		b, err := platform.ReadFileBounded(f, 4<<20)
		if err != nil {
			a.unread = append(a.unread, f)
			continue
		}
		lines := caddyLines(string(b))
		if addr, ok := caddyAdmin(lines); ok && a.adminFile == "" {
			a.admin, a.adminFile = addr, f
		}
		if caddyBrowse(lines) {
			a.browse = append(a.browse, f)
		}
	}
	return a
}

// auditHostCaddy reads a packaged Caddy's configuration directory. It returns the
// findings, the files that list directories, and the coverage gap if any.
func auditHostCaddy(root string) (findings []model.Finding, browse []string, gap string, covered bool) {
	entry := filepath.Join(root, "Caddyfile")
	if _, err := os.Stat(entry); err != nil {
		if os.IsNotExist(err) {
			if js, _ := filepath.Glob(filepath.Join(root, "*.json")); len(js) > 0 {
				return nil, nil, "Caddy is configured with JSON (" + strings.Join(js, ", ") + "), which is not audited", false
			}
			return nil, nil, "", false
		}
		return nil, nil, "could not read " + entry + "; Caddy's configuration was not audited; re-run with sudo", false
	}
	a := auditCaddyfile(entry, func(p string) (string, bool) { return p, true })
	if len(a.files) == 0 {
		return nil, nil, "could not read " + entry + "; Caddy's configuration was not audited; re-run with sudo", false
	}
	if len(a.unread) > 0 {
		gap = "could not read " + strings.Join(a.unread, ", ") + "; directives there were not audited; re-run with sudo"
	}
	if exposed, _ := adminExposed(a.admin); exposed {
		findings = append(findings, caddyAdminFinding(a.admin, "admin "+a.admin+" in "+a.adminFile,
			model.SeverityHigh, "", a.adminFile))
	}
	return findings, a.browse, gap, true
}

func isCaddy(s compose.Service) bool {
	return imageBase(s.Image) == "caddy"
}

func imageBase(ref string) string {
	img := strings.ToLower(ref)
	if i := strings.LastIndex(img, "/"); i >= 0 {
		img = img[i+1:]
	}
	if i := strings.IndexAny(img, ":@"); i >= 0 {
		img = img[:i]
	}
	return img
}

// containerPath maps a path inside a container onto the host through the
// service's bind mounts. The longest matching target wins.
func containerPath(svc compose.Service, p string) (string, bool) {
	best := -1
	var out string
	for _, v := range svc.Volumes {
		if !v.Bind || v.Target == "" {
			continue
		}
		t := path.Clean(v.Target)
		if p != t && !strings.HasPrefix(p, t+"/") {
			continue
		}
		if len(t) > best {
			best = len(t)
			out = filepath.Join(v.Source, strings.TrimPrefix(p, t))
		}
	}
	return out, best >= 0
}

// caddyConfigArg returns the service's --config path, or the image's default.
func caddyConfigArg(svc compose.Service) string {
	var args []string
	for _, entry := range svc.Command {
		args = append(args, strings.Fields(entry)...)
	}
	for i, arg := range args {
		a := strings.TrimSpace(arg)
		if v, ok := strings.CutPrefix(a, "--config="); ok {
			return v
		}
		if a == "--config" && i+1 < len(args) {
			return strings.TrimSpace(args[i+1])
		}
	}
	return caddyDefaultConfig
}

// auditContainerCaddy audits one Caddy service. An admin option in the Caddyfile
// overrides CADDY_ADMIN.
func auditContainerCaddy(p compose.Project, name string, svc compose.Service) (findings []model.Finding, browse []string, gap string) {
	cfg := caddyConfigArg(svc)
	var a caddyAudit
	switch host, mounted := containerPath(svc, cfg); {
	case strings.HasSuffix(strings.ToLower(cfg), ".json"):
		gap = "service " + name + " runs Caddy with a JSON configuration (" + cfg + "), which is not audited"
	case mounted:
		a = auditCaddyfile(host, func(q string) (string, bool) { return containerPath(svc, q) })
		switch {
		case len(a.files) == 0:
			gap = "could not read " + host + " (service " + name + "'s Caddyfile); its configuration was not audited"
		case len(a.unread) > 0:
			gap = "could not read " + strings.Join(a.unread, ", ") + "; directives there were not audited"
		}
	case cfg != caddyDefaultConfig:
		gap = "service " + name + " reads its Caddyfile from " + cfg + ", which is not a bind mount Hostveil can read"
	}
	// Neither mounted nor overridden is the image's own Caddyfile, which keeps the
	// default admin address and serves no listing.

	addr, where := a.admin, "admin "+a.admin+" in "+a.adminFile
	if a.adminFile == "" {
		if v, ok := svc.Environment["CADDY_ADMIN"]; ok {
			addr, where = v, "environment: CADDY_ADMIN="+v
		}
	}
	if exposed, port := adminExposed(addr); exposed {
		// Inside a container, a non-loopback address is reachable from every container
		// on the network, which takes a foothold. Publishing the port exposes it
		// off-host.
		sev := model.SeverityMedium
		if port == "" {
			port = "2019"
		}
		for _, pt := range svc.Ports {
			if pt.ContainerPort == port && pt.ExposedOnAllInterfaces() {
				sev = model.SeverityHigh
			}
		}
		extra := []model.FindingOption{model.WithEvidence("image", svc.Image)}
		if p.File != "" {
			extra = append(extra, model.WithMetadata("file", p.File), model.WithEvidence("file", p.File))
		}
		if p.Name != "" {
			extra = append(extra, model.WithEvidence("project", p.Name))
		}
		findings = append(findings, caddyAdminFinding(addr, where, sev, name, a.adminFile, extra...))
	}
	return findings, a.browse, gap
}

func caddyAdminFinding(addr, where string, sev model.Severity, service, file string, extra ...model.FindingOption) model.Finding {
	desc := "Caddy's admin API is listening on " + strconv.Quote(addr) + " beyond loopback. " +
		"It has no authentication, and it is not a status page: a single request can read the running configuration or replace it, " +
		"which means anyone who reaches the port can reroute every site this proxy serves, point it at a server of their own, or turn it off."
	if service != "" && sev != model.SeverityHigh {
		desc += " The port is not published to the host, so reaching it takes a foothold in another container on the same network first, which is exactly what a compromised neighbour has."
	}
	fix := "Set the global option back to the default (`admin localhost:2019`), or `admin off` if nothing calls the API, then `systemctl reload caddy`. " +
		"If something off the host manages Caddy, use the `remote` admin listener, which requires client certificates, and keep this one on loopback."
	if service != "" {
		fix = "Keep the admin address on loopback: remove the non-loopback CADDY_ADMIN value or `admin` option (" + where + "), " +
			"and do not publish port 2019. Recreate the container afterwards: Caddy reads this at start. " +
			"If something outside the container manages Caddy, use the `remote` admin listener, which requires client certificates."
	}
	opts := []model.FindingOption{
		model.WithDescription(desc),
		model.WithHowToFix(fix),
		model.WithEvidence("address", addr),
		model.WithEvidence("set-in", where),
	}
	if service != "" {
		opts = append(opts, model.WithService(service))
	}
	if file != "" {
		opts = append(opts, model.WithEvidence("config", file))
	}
	opts = append(opts, extra...)
	// A host-installed Caddy reloads an edited Caddyfile. A container reads it only
	// at start and may take the address from CADDY_ADMIN.
	kind := model.RemediationManual
	if service == "" && file != "" {
		kind = model.RemediationReview
		opts = append(opts, model.WithMetadata("caddy_host", "true"))
	} else {
		opts = append(opts, model.WithWhyNoFix("Hostveil rewrites the admin address in a host Caddyfile and reloads Caddy; "+
			"inside a container the address comes from CADDY_ADMIN or a mounted file read only at start."))
	}
	return model.NewFinding("proxy.admin-api-exposed",
		"The reverse proxy's admin API is reachable without authentication",
		sev, model.SourceProxy, kind, opts...)
}
