package docs

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"testing"
)

// osGated are the checkers whose Available must consult platform.AuditableOS,
// with the reason. They probe something that exists on macOS and means something
// else there. The other checkers probe something a non-Linux host lacks and skip
// on their own.
var osGated = map[string]string{
	"firewall": "probes only ufw, firewall-cmd, nft and iptables; on a host with none of them " +
		"nothing fails, and the absence of a failure was read as the absence of a firewall; a " +
		"top-severity finding on every Mac, whose packet filter is pf",
	"accounts": "/etc/passwd exists on macOS as a stub (the account database is Open Directory), " +
		"so the UID-0 scan passes against something that does not describe the host, and the " +
		"missing /etc/shadow produces advice to re-run with sudo that cannot ever help",
	"agent": "enumerates homes out of that same /etc/passwd keeping uid 0 and 1000..65533; macOS " +
		"accounts start at 501, so it finds only /var/root and reports 'no agent runtime' about a " +
		"host whose /Users it never opened",
	"forensic": "reads journald, auditd, logrotate and rsyslog, none of which macOS has; its " +
		"logging is the unified log, so every check would either find nothing to judge or report " +
		"'no log leaves this host' about a system whose logging it never examined",
	"proxy": "reads /etc/nginx, which Homebrew's nginx does not use; its configuration is under " +
		"the prefix, so the domain would report a clean proxy on a Mac that is running one, and " +
		"the Traefik half would be deciding from a Docker daemon on a host whose own reverse " +
		"proxy it never opened",
	"backup": "probes Linux backup paths under /etc and /home and ignores macOS Time Machine, so " +
		"without the gate it would report 'no backup configured' on every Mac",
}

// Every test host is Linux, where the gate returns true, so a checker that stopped
// calling it would behave the same here. That is why this reads the source.
func TestTheOSGateIsWhereItHasToBe(t *testing.T) {
	domains := checkDomains(t)
	for domain := range osGated {
		if !slices.Contains(domains, domain) {
			t.Errorf("osGated names %s, and internal/check has no such domain", domain)
		}
	}
	for _, domain := range domains {
		path := filepath.Join(repoRoot(t), "internal", "check", domain, domain+".go")
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			continue
		}
		reason, listed := osGated[domain]
		switch gated := availableCallsAuditableOS(file); {
		case listed && !gated:
			t.Errorf("internal/check/%s's Available does not consult platform.AuditableOS; %s", domain, reason)
		case gated && !listed:
			t.Errorf("internal/check/%s is OS-gated but osGated has no entry saying why; the gate "+
				"silences a whole domain on a platform, which needs a sentence", domain)
		}
	}
}

// checkDomains lists the packages under internal/check that hold a file of their
// own name.
func checkDomains(t *testing.T) []string {
	t.Helper()
	entries, err := filepath.Glob(filepath.Join(repoRoot(t), "internal", "check", "*", "*.go"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	seen := map[string]bool{}
	for _, p := range entries {
		dir := filepath.Base(filepath.Dir(p))
		if filepath.Base(p) == dir+".go" {
			seen[dir] = true
		}
	}
	out := slices.Sorted(maps.Keys(seen))
	if len(out) < 10 {
		t.Fatalf("only %d detection domains found (%v); the discovery is broken",
			len(out), out)
	}
	return out
}

func availableCallsAuditableOS(file *ast.File) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Available" || fn.Recv == nil {
			return true
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "AuditableOS" {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "platform" {
				found = true
			}
			return true
		})
		return false
	})
	return found
}
