package accounts

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// sudoListArgv asks sudo what one user may run. sudoers has aliases, groups
// resolved through nsswitch or LDAP, and include rules, so the effective answer
// comes from sudo itself.
//
// -U needs root. -n makes sudo fail where it would prompt.
func sudoListArgv(user string) []string {
	return []string{"sudo", "-n", "-l", "-U", user}
}

// sudoTags are the tags sudoers allows in front of a command. NOPASSWD applies
// from where it appears until a later PASSWD, so `NOPASSWD: /bin/ls, PASSWD: ALL`
// asks for a password before unrestricted use.
var sudoTags = []string{
	"NOPASSWD", "PASSWD", "NOEXEC", "EXEC", "SETENV", "NOSETENV",
	"LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT", "NOLOG_OUTPUT",
	"FOLLOW", "NOFOLLOW", "MAIL", "NOMAIL", "INTERCEPT", "NOINTERCEPT",
}

// grantsPasswordlessRoot reports whether `sudo -l` output for one user says that
// user can run anything as root without a password. A NOPASSWD rule on a named
// command is ordinary administration and is not reported.
func grantsPasswordlessRoot(out string) bool {
	// Defaults !authenticate turns the password off for every rule, and the
	// privilege lines then carry no tag.
	noAuth := strings.Contains(out, "!authenticate")

	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		// A privilege line begins with the runas spec. The Defaults block above
		// has no parenthesised prefix.
		if !strings.HasPrefix(line, "(") {
			continue
		}
		close := strings.Index(line, ")")
		if close < 0 {
			continue
		}
		if !runasAllowsRoot(line[1:close]) {
			continue
		}
		if commandsAreUnrestricted(line[close+1:], noAuth) {
			return true
		}
	}
	return false
}

// runasAllowsRoot reports whether a sudoers runas spec inside (...) permits
// running as root (ALL, root, #0, or empty ()), honoring negations such as
// (ALL, !root) and ignoring group-only specs like (: root).
func runasAllowsRoot(spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return true
	}
	userPart, _, hasColon := strings.Cut(spec, ":")
	userPart = strings.TrimSpace(userPart)
	if hasColon && userPart == "" {
		return false
	}
	grants := false
	for _, tok := range strings.Split(userPart, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		neg := strings.HasPrefix(tok, "!")
		name := strings.TrimSpace(strings.TrimPrefix(tok, "!"))
		if name == "ALL" || name == "root" || name == "#0" {
			grants = !neg
		}
	}
	return grants
}

// commandsAreUnrestricted walks one privilege line's command list, carrying the
// NOPASSWD state across commas as sudoers does, and reports whether ALL is
// reachable without a password.
func commandsAreUnrestricted(spec string, nopasswd bool) bool {
	for _, entry := range strings.Split(spec, ",") {
		cmd := strings.TrimSpace(entry)
		// Tags stack: `NOPASSWD: SETENV: ALL` is valid.
		for {
			tag, rest, found := strings.Cut(cmd, ":")
			tag = strings.TrimSpace(tag)
			if !found || !isSudoTag(tag) {
				break
			}
			switch tag {
			case "NOPASSWD":
				nopasswd = true
			case "PASSWD":
				nopasswd = false
			}
			cmd = strings.TrimSpace(rest)
		}
		if nopasswd && cmd == "ALL" {
			return true
		}
	}
	return false
}

func isSudoTag(s string) bool { return slices.Contains(sudoTags, s) }

// errNoSudo and errNotRoot are values because Check treats the first as covered
// and the second as a coverage gap.
var (
	errNoSudo  = errors.New("sudo is not installed")
	errNotRoot = errors.New("sudo shows other accounts' rules only to root")
)

// askSudo runs one `sudo -l -U user`.
func askSudo(ctx context.Context, r platform.CommandRunner, user string) ([]byte, error) {
	argv := sudoListArgv(user)
	return r.Run(ctx, argv[0], argv[1:]...)
}

// passwordlessSudoers returns the login accounts that can become root without a
// password, according to sudo. root is skipped.
//
// `sudo -l -U someone` exits non-zero both for an account with no sudo rights and
// when a non-root caller may not use -U, and only translated prose tells them
// apart. Asking about root first settles it: a failure there means every later
// failure would be a refusal. A host whose sudoers grants root nothing is
// reported as a gap, which is the safe error.
//
// A sudo that timed out or was killed has no exit status and gave no answer about
// that account. Such accounts are returned in unanswered.
func passwordlessSudoers(ctx context.Context, r platform.CommandRunner, users []string) (found, unanswered []string, err error) {
	if _, err := r.LookPath("sudo"); err != nil {
		return nil, nil, errNoSudo
	}
	if _, err := askSudo(ctx, r, "root"); err != nil {
		return nil, nil, errNotRoot
	}
	for _, u := range users {
		if u == "root" {
			continue
		}
		out, err := askSudo(ctx, r, u)
		if err != nil {
			if code, exited := platform.ExitCode(err); !exited || code < 0 {
				unanswered = append(unanswered, u)
			}
			continue // no sudo rights
		}
		if grantsPasswordlessRoot(string(out)) {
			found = append(found, u)
		}
	}
	sort.Strings(found)
	return found, unanswered, nil
}
