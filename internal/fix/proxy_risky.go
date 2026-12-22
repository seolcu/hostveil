package fix

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
	"gopkg.in/yaml.v3"
)

// registerProxyRisky wires the proxy findings whose edit can cut someone off.
// AfterWrite has nginx and Caddy check the file before the reload, and the old
// file goes back if either refuses.
func registerProxyRisky(r *Registry) {
	r.Register("proxy.tls-deprecated-protocols", buildNginxModernTLS)
	r.Register("proxy.directory-listing", buildNginxNoAutoindex)
	r.Register("proxy.traefik-api-insecure", buildTraefikSecureAPI)
	r.Register("proxy.admin-api-exposed", buildCaddyAdminLoopback)
}

// nginxReload validates the whole live configuration, which is the only way to
// validate an included fragment, and then reloads.
//
// try-reload-or-restart leaves a stopped nginx stopped. A plain reload would fail
// there and undo the fix, and reload-or-restart would start it.
var nginxReload = [][]string{{"nginx", "-t"}, {"systemctl", "try-reload-or-restart", "nginx"}}

const proxyRevertNote = "If the proxy refuses the new configuration, Hostveil puts the original " +
	"file back. " + canRollBack

// singleConfig is the one file an nginx finding names.
func singleConfig(f model.Finding) (string, error) {
	files := strings.Split(f.Evidence["config"], ", ")
	if len(files) != 1 || files[0] == "" {
		return "", fmt.Errorf("finding %s names %d configuration files; a fix edits exactly one", f.ID, len(files))
	}
	return files[0], nil
}

var sslProtocolsDirective = regexp.MustCompile(`(^|[ \t{;])ssl_protocols([ \t]+)([^;]*);`)

func containsDeprecatedTLS(raw string) bool {
	for _, tok := range strings.Fields(strings.ToLower(raw)) {
		switch tok {
		case "sslv2", "sslv3", "tlsv1", "tlsv1.1":
			return true
		}
	}
	return false
}

func splitNginxComment(line string) (code, comment string) {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' {
			return line[:i], line[i:]
		}
	}
	return line, ""
}

func rewriteNginxDeprecatedTLS(in []byte) ([]byte, bool) {
	lines := strings.SplitAfter(string(in), "\n")
	changed := false
	for i, line := range lines {
		code, comment := splitNginxComment(line)
		updated := sslProtocolsDirective.ReplaceAllStringFunc(code, func(m string) string {
			sub := sslProtocolsDirective.FindStringSubmatch(m)
			if len(sub) < 4 || !containsDeprecatedTLS(sub[3]) {
				return m
			}
			changed = true
			return sub[1] + "ssl_protocols TLSv1.2 TLSv1.3;"
		})
		lines[i] = updated + comment
	}
	return []byte(strings.Join(lines, "")), changed
}

func buildNginxModernTLS(f model.Finding) (Fix, error) {
	p, err := singleConfig(f)
	if err != nil {
		return Fix{}, err
	}
	return Fix{Label: "Accept only TLS 1.2 and 1.3", Kind: model.RemediationReview, Actions: []Action{{
		Label: "Set `ssl_protocols` to TLSv1.2 TLSv1.3 everywhere in " + p + " and reload nginx",
		Benefit: "Visitors can no longer connect with an outdated TLS version. Current browsers " +
			"are not affected.",
		Warning: "Very old clients, such as an old Android phone, an old Java program or an " +
			"embedded device, can no longer connect. " + proxyRevertNote,
		Kind: ActionEdit, Path: p,
		Transform: func(in []byte) ([]byte, error) {
			out, changed := rewriteNginxDeprecatedTLS(in)
			if !changed {
				return nil, fmt.Errorf("%s no longer sets deprecated ssl_protocols; re-scan before fixing", p)
			}
			return out, nil
		},
		AfterWrite: nginxReload,
	}}}, nil
}

var autoindexOnDirective = regexp.MustCompile(`(?i)(^|[ \t{;])autoindex[ \t]+on[ \t]*;`)

func rewriteNginxAutoindex(in []byte) ([]byte, bool) {
	lines := strings.SplitAfter(string(in), "\n")
	changed := false
	for i, line := range lines {
		code, comment := splitNginxComment(line)
		if autoindexOnDirective.MatchString(code) {
			code = autoindexOnDirective.ReplaceAllString(code, "${1}autoindex off;")
			changed = true
		}
		lines[i] = code + comment
	}
	return []byte(strings.Join(lines, "")), changed
}

func buildNginxNoAutoindex(f model.Finding) (Fix, error) {
	p, err := singleConfig(f)
	if err != nil {
		return Fix{}, err
	}
	return Fix{Label: "Turn off directory listing", Kind: model.RemediationReview, IndividualOnly: true, Actions: []Action{{
		Label: "Set `autoindex off;` everywhere in " + p + " and reload nginx",
		Benefit: "Visitors can no longer browse a directory to find files such as a backup or a " +
			".env file. Someone who knows the name of a file can still open it.",
		Warning: "Directories you meant to be browsable, such as a download folder, answer with " +
			"error 403. Turn the listing back on for those paths only. " + proxyRevertNote,
		Kind: ActionEdit, Path: p,
		Transform: func(in []byte) ([]byte, error) {
			out, changed := rewriteNginxAutoindex(in)
			if !changed {
				return nil, fmt.Errorf("%s no longer turns autoindex on; re-scan before fixing", p)
			}
			return out, nil
		},
		AfterWrite: nginxReload,
	}}}, nil
}

// buildTraefikSecureAPI removes --api.insecure from the service's command list.
// Traefik reads its flags at start, so the first alternative recreates the
// container that fronts every other service and the second leaves that to the
// operator.
func buildTraefikSecureAPI(f model.Finding) (Fix, error) {
	where := f.Evidence["set-in"]
	flag, ok := strings.CutPrefix(where, "command: ")
	if !ok {
		return Fix{}, fmt.Errorf("finding %s is set by %q; no command flag sets it", f.ID, where)
	}
	flag = strings.Trim(strings.TrimSpace(flag), `"`)
	p, err := composeKeyTarget(f, func(s compose.Service) bool {
		for _, c := range s.Command {
			if strings.Trim(strings.TrimSpace(c), `"`) == flag {
				return true
			}
		}
		return false
	})
	if err != nil {
		return Fix{}, err
	}
	svc := f.Service
	remove := func(d *compose.Doc) error {
		return d.RemoveSeqItem(svc, "command", func(n *yaml.Node) bool {
			return n.Kind == yaml.ScalarNode && strings.Trim(strings.TrimSpace(n.Value), `"`) == flag
		})
	}
	benefit := "The open dashboard is gone, so strangers can no longer see what runs behind the " +
		"proxy."
	risk := "You cannot use the dashboard until you add a router for `api@internal` with a login. " +
		canRollBack
	now := composeEdit(p, "Remove "+flag+" and recreate "+svc+" now", benefit,
		risk+" Every connection through this proxy drops for a few seconds while "+svc+" is "+
			"recreated.", svc, remove)
	now.TakesEffectOn = ""
	allFiles, err := composeFiles(f)
	if err != nil {
		return Fix{}, err
	}
	now.AfterWrite = [][]string{composeArgv(allFiles, "up", "-d", svc)}
	later := composeEdit(p, "Remove "+flag+", and recreate "+svc+" later yourself", benefit, risk+" "+recreateNote(svc), svc, remove)
	return Fix{Label: "Turn off Traefik's open dashboard", Kind: model.RemediationReview,
		IndividualOnly: true, Actions: []Action{now, later}}, nil
}

var caddyAdminLine = regexp.MustCompile(`^([ \t]*)admin[ \t]+[^\s{}#]+`)

// rewriteCaddyGlobalAdmin rewrites the admin directive only inside the
// top-of-file global options block, never in site blocks or nested subblocks.
func rewriteCaddyGlobalAdmin(in []byte) ([]byte, bool) {
	lines := strings.SplitAfter(string(in), "\n")
	depth := 0
	inGlobal := false
	for i, line := range lines {
		code, comment := splitNginxComment(line)
		trimmed := strings.TrimSpace(code)
		if !inGlobal {
			if trimmed == "" {
				continue
			}
			if trimmed != "{" {
				return in, false
			}
			inGlobal = true
			depth = 1
			continue
		}
		if depth == 1 {
			if loc := caddyAdminLine.FindStringSubmatchIndex(code); loc != nil {
				lines[i] = code[:loc[0]] + code[loc[2]:loc[3]] + "admin localhost:2019" + code[loc[1]:] + comment
				return []byte(strings.Join(lines, "")), true
			}
		}
		for _, tok := range strings.Fields(trimmed) {
			switch tok {
			case "{":
				depth++
			case "}":
				depth--
			}
		}
		if depth <= 0 {
			break
		}
	}
	return in, false
}

// buildCaddyAdminLoopback puts the admin address back to Caddy's default in a
// host Caddyfile.
func buildCaddyAdminLoopback(f model.Finding) (Fix, error) {
	p := f.Evidence["config"]
	if p == "" || f.Metadata["caddy_host"] != "true" {
		return Fix{}, fmt.Errorf("finding %s is not a host Caddyfile Hostveil can edit and reload", f.ID)
	}
	return Fix{Label: "Limit Caddy's admin API to this host", Kind: model.RemediationReview, IndividualOnly: true,
		Actions: []Action{{
			Label: "Set `admin localhost:2019` in " + p + ", check the file and reload Caddy",
			Benefit: "Only programs on this host can reach the API that changes the proxy's " +
				"configuration.",
			Warning: "Anything on another machine that changes Caddy through this API, such as a " +
				"deploy script, stops working. The sites stay up, but such changes fail. " +
				proxyRevertNote,
			Kind: ActionEdit, Path: p,
			Transform: func(in []byte) ([]byte, error) {
				out, changed := rewriteCaddyGlobalAdmin(in)
				if !changed {
					return nil, fmt.Errorf("%s no longer sets admin; re-scan before fixing", p)
				}
				return out, nil
			},
			AfterWrite: [][]string{
				{"caddy", "validate", "--config", p, "--adapter", "caddyfile"},
				{"systemctl", "try-reload-or-restart", "caddy"},
			},
			// caddy sends a reload to the admin address the new config names. After
			// the rollback that is the exposed one, while the running Caddy listens
			// on loopback and refuses it ("host not allowed: 0.0.0.0:2019"), so the
			// address is given explicitly.
			AfterRestore: [][]string{
				{"caddy", "validate", "--config", p, "--adapter", "caddyfile"},
				{"caddy", "reload", "--config", p, "--adapter", "caddyfile", "--address", "localhost:2019", "--force"},
			},
		}}}, nil
}
