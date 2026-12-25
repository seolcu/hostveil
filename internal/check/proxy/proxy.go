// Package proxy audits the reverse proxy: nginx and Caddy installed as packages,
// and Traefik and Caddy run as Compose services.
//
// Three things are left out. Plain HTTP on port 80 is correct for a redirect
// vhost and behind a TLS-terminating tunnel, and the config cannot tell those
// apart from a mistake. Missing security headers are too minor to report.
// Certificate expiry and issuer are not in the configuration.
package proxy

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker reports weaknesses in a host's reverse proxy.
type Checker struct {
	// NginxRoot is the nginx configuration directory; empty means /etc/nginx.
	NginxRoot string
	// CaddyRoot is the packaged Caddy's configuration directory. Empty skips it, so
	// a test that sets only NginxRoot does not read the host's /etc/caddy.
	CaddyRoot string
	// Discover finds Compose projects; nil means compose.Discover.
	Discover func(ctx context.Context, r platform.CommandRunner) ([]compose.Project, []string, error)
	// Fail2banConfDir holds jail.local and jail.d/; empty means /etc/fail2ban.
	Fail2banConfDir string
}

// New returns a proxy checker reading the standard locations.
func New() *Checker { return &Checker{NginxRoot: "/etc/nginx", CaddyRoot: "/etc/caddy"} }

// Source identifies the reverse-proxy domain.
func (*Checker) Source() model.Source { return model.SourceProxy }

// Available requires something that could be a reverse proxy. A host without one
// is not insecure for it, so the domain is skipped.
func (c *Checker) Available(ctx context.Context, env platform.Env) (bool, string) {
	if ok, why := platform.AuditableOS(); !ok {
		return false, why
	}
	if isDir(c.root()) || (c.CaddyRoot != "" && isDir(c.CaddyRoot)) {
		return true, ""
	}
	if ok, _ := platform.DockerReachable(ctx, env.Runner); ok {
		return true, ""
	}
	return false, "no reverse proxy found (no " + c.root() + " or /etc/caddy, and Docker cannot be " +
		"reached)"
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func (c *Checker) root() string {
	if c.NginxRoot != "" {
		return c.NginxRoot
	}
	return "/etc/nginx"
}

// Check audits the packaged and containerised proxies and reports what it could
// not read.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	var cov check.Coverage
	var findings []model.Finding
	// Directory listing is one finding however many proxies turn it on.
	var nginxListing, caddyListing []string

	if isDir(c.root()) {
		fs, listing, unread := auditNginx(c.root())
		findings = append(findings, fs...)
		nginxListing = listing
		cov.Covered(1)
		if len(unread) > 0 {
			cov.Missed(0, "cannot read "+strings.Join(unread, ", ")+
				"; directives there were not checked; re-run with sudo")
		}
		findings = append(findings, c.auditScanProtection(ctx, env.Runner, &cov)...)
	}

	if c.CaddyRoot != "" && isDir(c.CaddyRoot) {
		fs, listing, gap, covered := auditHostCaddy(c.CaddyRoot)
		findings = append(findings, fs...)
		caddyListing = append(caddyListing, listing...)
		if covered {
			cov.Covered(1)
		}
		if gap != "" {
			cov.Missed(0, gap)
		}
	}

	if ok, why := platform.DockerReachable(ctx, env.Runner); ok {
		projects, unparsed, err := c.discover(ctx, env.Runner)
		switch {
		case err != nil:
			cov.Missed(0, "cannot enumerate Compose projects; a proxy in a container was not checked")
		default:
			cov.Covered(1)
			fs, listing, gaps := auditCompose(projects)
			findings = append(findings, fs...)
			caddyListing = append(caddyListing, listing...)
			for _, g := range gaps {
				cov.Missed(0, g)
			}
			if len(unparsed) > 0 {
				cov.Missed(0, "cannot read "+strings.Join(unparsed, ", ")+
					"; a proxy defined there was not checked")
			}
		}
	} else if why != "" {
		// A host without Docker has no containerised proxy, which is a complete
		// answer.
		if !strings.Contains(why, "not installed") {
			cov.Missed(0, why+"; a proxy in a container was not checked")
		}
	}

	if len(nginxListing) > 0 || len(caddyListing) > 0 {
		findings = append(findings, directoryListingFinding(nginxListing, caddyListing))
	}

	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	return findings, cov.Err()
}

func (c *Checker) discover(ctx context.Context, r platform.CommandRunner) ([]compose.Project, []string, error) {
	if c.Discover != nil {
		return c.Discover(ctx, r)
	}
	return compose.Discover(ctx, r)
}

// auditCompose audits the containerised proxies. It returns the findings, the
// Caddyfiles that turn listing on, and what it could not read.
func auditCompose(projects []compose.Project) (out []model.Finding, listing, gaps []string) {
	for _, p := range projects {
		for _, name := range p.ServiceNames() {
			svc := p.Services[name]
			switch {
			case isTraefik(svc):
				if where, ok := traefikInsecureAPI(svc); ok {
					out = append(out, traefikFinding(p, name, svc, where))
				}
			case isCaddy(svc):
				fs, browse, gap := auditContainerCaddy(p, name, svc)
				out = append(out, fs...)
				listing = append(listing, browse...)
				if gap != "" {
					gaps = append(gaps, gap)
				}
			}
		}
	}
	return out, listing, gaps
}

// isTraefik decides from the image, because a service may have any name.
func isTraefik(s compose.Service) bool {
	return imageBase(s.Image) == "traefik"
}

// traefikInsecureAPI reports whether this service turns on the unauthenticated
// API, and where it says so.
func traefikInsecureAPI(s compose.Service) (string, bool) {
	for _, entry := range s.Command {
		for _, tok := range strings.Fields(entry) {
			a := strings.ToLower(strings.Trim(strings.TrimSpace(tok), `"'`))
			if a == "--api.insecure" {
				return "command: " + strings.TrimSpace(tok), true
			}
			if val, ok := strings.CutPrefix(a, "--api.insecure="); ok && isTrue(val) {
				return "command: " + strings.TrimSpace(tok), true
			}
		}
	}
	for k, v := range s.Environment {
		if strings.EqualFold(k, "TRAEFIK_API_INSECURE") && isTrue(v) {
			return "environment: " + k + "=" + v, true
		}
	}
	return "", false
}

func isTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

func traefikFinding(p compose.Project, name string, svc compose.Service, where string) model.Finding {
	opts := []model.FindingOption{
		model.WithService(name),
		model.WithDescription(
			"Traefik's dashboard and API run in insecure mode, which has no login. Anyone who can " +
				"reach them, by default on port 8080, sees every host name this proxy serves and the " +
				"internal address behind it."),
		model.WithHowToFix(
			"Remove the insecure API setting (" + where + ") and recreate the container. To keep the " +
				"dashboard, use `--api=true`, add a router for `api@internal` and protect it with a " +
				"login, for example with the basicauth middleware."),
		model.WithEvidence("set-in", where),
		model.WithEvidence("image", svc.Image),
	}
	if p.File != "" {
		opts = append(opts, model.WithMetadata("file", p.File), model.WithEvidence("file", p.File))
	}
	if len(p.Files) > 0 {
		opts = append(opts, model.WithMetadata("files", strings.Join(p.Files, model.PathListSeparator)))
	}
	if p.Name != "" {
		opts = append(opts, model.WithEvidence("project", p.Name))
	}
	kind := model.RemediationReview
	if !strings.HasPrefix(where, "command: ") || p.File == "" {
		kind = model.RemediationManual
		opts = append(opts, model.WithWhyNoFix("Hostveil can remove this only from the `command:` "+
			"list of a Compose file. Here it is set in an environment variable, or Hostveil has no "+
			"Compose file to edit."))
	}
	return model.NewFinding("proxy.traefik-api-insecure",
		"Traefik's dashboard is open without a login",
		model.SeverityHigh, model.SourceProxy, kind, opts...)
}

// auditNginx returns the findings, the files that turn directory listing on, and
// the files it could not read.
func auditNginx(root string) ([]model.Finding, []string, []string) {
	files, unread := nginxFiles(root)

	weak := map[string][]string{} // file -> the offending protocol names
	var listing []string

	for _, f := range files {
		b, err := platform.ReadFileBounded(f, 4<<20)
		if err != nil {
			unread = append(unread, f)
			continue
		}
		for _, st := range statements(string(b)) {
			if protos := weakProtocols(st); len(protos) > 0 {
				weak[f] = append(weak[f], protos...)
			}
			if autoindexOn(st) && !slices.Contains(listing, f) {
				listing = append(listing, f)
			}
		}
	}

	var out []model.Finding
	if len(weak) > 0 {
		out = append(out, weakTLSFinding(weak))
	}
	sort.Strings(unread)
	return out, listing, unread
}

// deprecatedTLS lists the versions deprecated by RFC 8996 and older.
var deprecatedTLS = []string{"sslv2", "sslv3", "tlsv1", "tlsv1.1"}

// statements splits an nginx configuration into directives. They end at `;` or a
// brace and several can share a line (`location /files { autoindex on; }`), so
// reading by line would miss settings.
func statements(body string) [][]string {
	var sb strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	var out [][]string
	for _, raw := range strings.FieldsFunc(sb.String(), func(r rune) bool {
		return r == ';' || r == '{' || r == '}'
	}) {
		if fields := strings.Fields(raw); len(fields) > 0 {
			out = append(out, fields)
		}
	}
	return out
}

// weakProtocols returns the deprecated protocols an ssl_protocols line enables.
func weakProtocols(fields []string) []string {
	if len(fields) < 2 || fields[0] != "ssl_protocols" {
		return nil
	}
	var found []string
	for _, f := range fields[1:] {
		got := strings.ToLower(f)
		for _, bad := range deprecatedTLS {
			// Compared whole, because "tlsv1" is a prefix of "tlsv1.2".
			if got == bad {
				found = append(found, f)
			}
		}
	}
	return found
}

func autoindexOn(fields []string) bool {
	return len(fields) == 2 && fields[0] == "autoindex" && strings.EqualFold(fields[1], "on")
}

func weakTLSFinding(weak map[string][]string) model.Finding {
	files := make([]string, 0, len(weak))
	for f := range weak {
		files = append(files, f)
	}
	sort.Strings(files)

	seen := map[string]bool{}
	var protos []string
	for _, f := range files {
		for _, p := range weak[f] {
			if key := strings.ToLower(p); !seen[key] {
				seen[key] = true
				protos = append(protos, p)
			}
		}
	}
	kind, why := singleFileFix(files, "ssl_protocols")
	return model.NewFinding("proxy.tls-deprecated-protocols",
		"The proxy accepts outdated TLS versions",
		model.SeverityMedium, model.SourceProxy, kind, model.WithWhyNoFix(why),
		model.WithDescription(
			"An `ssl_protocols` line enables "+strings.Join(protos, ", ")+". These versions have "+
				"known weaknesses, and an attacker between a visitor and this server may be able to "+
				"make a connection use one. Current browsers do not need them."),
		model.WithHowToFix(
			"Set `ssl_protocols TLSv1.2 TLSv1.3;` in "+strings.Join(files, ", ")+". Check the "+
				"file with `nginx -t` and run `systemctl reload nginx`. nginx keeps using the old "+
				"settings until it reloads."),
		model.WithEvidence("protocols", strings.Join(protos, ", ")),
		model.WithEvidence("config", strings.Join(files, ", ")),
	)
}

func directoryListingFinding(nginx, caddy []string) model.Finding {
	var what, fix []string
	if len(nginx) > 0 {
		what = append(what, "`autoindex on` makes nginx")
		fix = append(fix, "Set `autoindex off;` in "+strings.Join(nginx, ", ")+", check it with "+
			"`nginx -t` and run `systemctl reload nginx`.")
	}
	if len(caddy) > 0 {
		what = append(what, "`file_server browse` makes Caddy")
		fix = append(fix, "Remove `browse` from `file_server` in "+strings.Join(caddy, ", ")+", "+
			"check it with `caddy validate` and run `systemctl reload caddy`, or recreate the "+
			"container.")
	}
	files := append(append([]string{}, nginx...), caddy...)
	kind, why := singleFileFix(nginx, "autoindex")
	if len(caddy) > 0 {
		kind, why = model.RemediationManual, "Hostveil can turn listings off for nginx, but not "+
			"for Caddy."
	}
	return model.NewFinding("proxy.directory-listing",
		"The proxy shows the contents of its directories",
		model.SeverityMedium, model.SourceProxy, kind, model.WithWhyNoFix(why),
		model.WithDescription(
			strings.Join(what, ", and ")+" list the files in every directory without an index "+
				"file. Anyone who can reach the site can then find files you did not mean to "+
				"publish, such as a backup, a database dump or a .env file."),
		model.WithHowToFix(
			strings.Join(fix, " ")+
				" If a directory is meant to be browsable, keep the listing on for that path "+
				"only."),
		model.WithEvidence("config", strings.Join(files, ", ")),
	)
}

// nginxFiles returns every configuration file reachable from root through include
// directives, plus the paths it could not read. Debian keeps almost everything in
// included files.
func nginxFiles(root string) (files, unread []string) {
	return includedFiles(filepath.Join(root, "nginx.conf"), func(_, body string) []string {
		var patterns []string
		for _, fields := range statements(body) {
			if len(fields) != 2 || fields[0] != "include" {
				continue
			}
			pattern := strings.Trim(fields[1], `"'`)
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(root, pattern)
			}
			patterns = append(patterns, pattern)
		}
		return patterns
	})
}

// includedFiles returns every file reachable from entry, plus the paths it could
// not read. includes returns the glob patterns one file's body includes. There is
// no nesting limit, because nginx has none; seen ends a cycle.
func includedFiles(entry string, includes func(file, body string) []string) (files, unread []string) {
	seen := map[string]bool{}
	var walk func(p string)
	walk = func(p string) {
		if seen[p] {
			return
		}
		seen[p] = true
		b, err := platform.ReadFileBounded(p, 4<<20)
		if err != nil {
			unread = append(unread, p)
			return
		}
		files = append(files, p)
		for _, pattern := range includes(p, string(b)) {
			matches, gerr := filepath.Glob(pattern)
			if gerr != nil {
				continue
			}
			if len(matches) == 0 && strings.ContainsAny(pattern, "*?[") {
				if _, rerr := os.ReadDir(filepath.Dir(pattern)); rerr != nil && !os.IsNotExist(rerr) {
					unread = append(unread, pattern)
				}
				continue
			}
			for _, m := range matches {
				fi, serr := os.Stat(m)
				if serr != nil {
					if !os.IsNotExist(serr) {
						unread = append(unread, m)
					}
					continue
				}
				if !fi.IsDir() {
					walk(m)
				}
			}
		}
	}
	walk(entry)
	sort.Strings(files)
	sort.Strings(unread)
	return files, unread
}

// singleFileFix is the remediation for an nginx directive set in files. A fix
// edits one file, so a directive in several is Manual: editing one would leave
// the others in force.
func singleFileFix(files []string, directive string) (model.RemediationKind, string) {
	if len(files) == 1 {
		return model.RemediationReview, ""
	}
	return model.RemediationManual, "`" + directive + "` is set in " + strconv.Itoa(len(files)) +
		" files, and Hostveil changes only one file per fix."
}
