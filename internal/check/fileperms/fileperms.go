// Package fileperms checks the permission bits and the owner of sensitive host
// files.
package fileperms

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Rule declares the strictest acceptable permission for one sensitive file. A
// file is flagged when perm &^ MaxMode != 0.
type Rule struct {
	Path        string      // exact path, or a glob when Glob is true
	Patterns    []string    // several paths or globs, used in place of Path
	Glob        bool        // expand Path with filepath.Glob
	MaxMode     os.FileMode // strictest acceptable perm bits
	Sev         model.Severity
	ID          string
	Title       string
	Desc        string
	Remediation model.RemediationKind
}

// paths resolves the rule to the concrete files to stat. An error is a coverage
// gap.
//
// filepath.Glob reports an unreadable directory as zero matches and a nil error,
// so an empty result is confirmed by reading the directory. This assumes the
// wildcard is in the last path element.
func (r Rule) paths() ([]string, error) {
	patterns := r.Patterns
	if len(patterns) == 0 {
		if !r.Glob {
			return []string{r.Path}, nil
		}
		patterns = []string{r.Path}
	}
	var out []string
	seen := map[string]bool{}
	for _, pattern := range patterns {
		matches := []string{pattern}
		if strings.ContainsAny(pattern, "*?[") {
			var err error
			if matches, err = filepath.Glob(pattern); err != nil {
				return nil, fmt.Errorf("cannot expand %s: %w", pattern, err)
			}
			if len(matches) == 0 {
				dir := filepath.Dir(pattern)
				if _, err := os.ReadDir(dir); err != nil && !os.IsNotExist(err) {
					return nil, fmt.Errorf("cannot read %s; the files it holds were not checked", dir)
				}
			}
		}
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// ownerFindingID reports sensitive files not owned by root. Mode 0600 gives the
// owner full access, so a /etc/shadow owned by an ordinary user passes the mode
// rules. All files share one finding because the remediation is the same.
const ownerFindingID = "fileperms.owner"

// rootUID owns every file in the rule table on a real host.
const rootUID = 0

// Checker reports sensitive files with over-permissive modes.
type Checker struct {
	// Rules is the set of files to check; overridable for tests.
	Rules []Rule
	// OwnerUID is the uid every rule's file must belong to: root, or the
	// account running the suite in tests.
	OwnerUID int
}

// New returns a fileperms checker with the default sensitive-file rules.
func New() *Checker { return &Checker{Rules: DefaultRules(), OwnerUID: rootUID} }

// DefaultRules is the shipped rule table. internal/fix's round-trip tests read it
// too.
func DefaultRules() []Rule {
	return []Rule{
		{Path: "/etc/shadow", MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.shadow",
			Title: "/etc/shadow is more permissive than it should be",
			Desc:  "/etc/shadow holds every account's password hash. If it is readable or writable beyond root (and the shadow group), those hashes can be stolen and cracked offline, or an attacker can set a password directly."},
		{Path: "/etc/passwd", MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.passwd",
			Title: "/etc/passwd is writable by non-root users",
			Desc:  "/etc/passwd defines every account. If it is writable by anyone but root, a local user can add an account or change a UID to escalate to root."},
		{Path: "/etc/group", MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.group",
			Title: "/etc/group is writable by non-root users",
			Desc:  "/etc/group defines group membership. If it is writable by non-root users, a local user can add themselves to a privileged group (e.g. sudo, docker) and escalate."},
		{Path: "/etc/gshadow", MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.gshadow", Title: "/etc/gshadow is more permissive than it should be", Desc: "/etc/gshadow contains protected group credentials and membership data; access beyond root and the shadow group can expose credentials or enable privilege escalation."},
		{Path: "/etc/sudoers", MaxMode: 0o440, Sev: model.SeverityHigh, ID: "fileperms.sudoers", Title: "/etc/sudoers is writable or broadly readable", Desc: "A non-root user who can alter sudo policy can grant themselves root access."},
		{Path: "/etc/sudoers.d/*", Glob: true, MaxMode: 0o440, Sev: model.SeverityHigh, ID: "fileperms.sudoers-dropins", Title: "A sudoers drop-in is writable or broadly readable", Desc: "Sudoers drop-ins carry the same authority as /etc/sudoers; a writable one is a direct path to root."},
		{Path: "/etc/cron.d/*", Glob: true, MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.cron", Title: "A system cron definition is writable by non-root users", Desc: "Files in /etc/cron.d can schedule commands as root, so non-root write access is a direct privilege-escalation path."},
		{Path: "/etc/systemd/system/*.service", Glob: true, MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.systemd-units", Title: "A systemd service unit is writable by non-root users", Desc: "A writable system service definition lets a local user replace a command that systemd later starts as root."},
		{Path: "/root/.docker/config.json", MaxMode: 0o600, Sev: model.SeverityHigh, ID: "fileperms.docker-config", Title: "Root's Docker credentials are readable by other users", Desc: "Docker's config can contain registry authentication tokens; users who can read it can pull private images or publish as the host's registry identity."},
		{Path: "/boot/grub/grub.cfg", MaxMode: 0o600, Sev: model.SeverityHigh, ID: "fileperms.grub-config", Title: "The GRUB configuration is readable or writable beyond root", Desc: "The bootloader configuration contains kernel command lines and controls what starts before normal host protections are active."},
		{Path: "/boot/grub2/grub.cfg", MaxMode: 0o600, Sev: model.SeverityHigh, ID: "fileperms.grub2-config", Title: "The GRUB2 configuration is readable or writable beyond root", Desc: "The bootloader configuration controls the kernel and startup options before the operating system's access controls apply."},
		{Path: "/etc/at.allow", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.at-allow", Title: "The at allowlist is writable by non-root users", Desc: "The at allowlist controls who may schedule future commands; only root should be able to change that policy."},
		{Path: "/etc/at.deny", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.at-deny", Title: "The at denylist is writable by non-root users", Desc: "A user who can alter the at denylist can change who may schedule commands for later execution."},
		{Path: "/etc/cron.allow", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.cron-allow", Title: "The cron allowlist is writable by non-root users", Desc: "The cron allowlist decides who may schedule recurring jobs and should be controlled only by root."},
		{Path: "/etc/cron.deny", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.cron-deny", Title: "The cron denylist is writable by non-root users", Desc: "A user who can alter the cron denylist can change who is permitted to schedule recurring jobs."},
		// Write and read are two findings: Debian and Ubuntu ship 0644, which only
		// lets local accounts read root's schedule, while a writable crontab is a
		// path to root.
		{Path: "/etc/crontab", MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.crontab", Title: "The system crontab is writable by non-root users", Desc: "The system crontab runs commands as root, so non-root write access is a direct privilege-escalation path."},
		{Path: "/etc/crontab", MaxMode: 0o600, Sev: model.SeverityLow, ID: "fileperms.crontab-readable", Title: "The system crontab is readable by every local account", Desc: "Any local account can read the schedule and command lines of root's system jobs, which can name scripts, paths or credentials worth targeting."},
		{Path: "/etc/passwd-", MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.passwd-backup", Title: "The passwd backup is writable by non-root users", Desc: "The backup account database can be restored later, so unauthorized changes can become active credentials after recovery work."},
		{Path: "/etc/ssh/sshd_config", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.sshd-config",
			Title: "sshd_config is writable by non-root users",
			Desc:  "If the SSH server config is writable by non-root users, an attacker can weaken it (re-enable root login or password auth) and take over remote access."},
		{Path: "/etc/ssh/ssh_host_*_key", Glob: true, MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.hostkey",
			Title: "SSH host private key is readable beyond root",
			Desc:  "An SSH host private key readable by non-root users lets them impersonate this server, enabling man-in-the-middle attacks on anyone connecting over SSH."},
		{Patterns: []string{"/usr/bin/*-linux-gnu-as", "/usr/bin/*-linux-gnu-ld.bfd", "/usr/bin/as", "/usr/bin/ld.bfd", "/usr/bin/gcc"}, MaxMode: 0o750, Sev: model.SeverityLow, ID: "fileperms.compiler", Remediation: model.RemediationReview,
			Title: "The system compiler is available to every local user",
			Desc:  "Restricting compiler execution to administrators removes a convenient way for a local foothold to build exploit code, while development hosts may legitimately need broader access."},
	}
}

// Source identifies the fileperms domain.
func (*Checker) Source() model.Source { return model.SourceFilePerms }

// Available is always true. Files that do not exist are skipped.
func (*Checker) Available(_ context.Context, _ platform.Env) (bool, string) {
	return true, ""
}

// Check flags every rule's file whose mode is too permissive or whose owner is not
// root. A file it could not look at is a coverage gap.
func (c *Checker) Check(_ context.Context, _ platform.Env) ([]model.Finding, error) {
	var findings []model.Finding
	var wrongOwner, wrongOwnerPaths []string
	seenWrongOwner := map[string]bool{}
	var cov check.Coverage
	for _, rule := range c.Rules {
		paths, err := rule.paths()
		if err != nil {
			cov.Missed(1, err.Error())
			continue
		}
		cov.Covered(1)

		var badPaths []string
		var badEvidence []string
		var unstattable []string
		for _, p := range paths {
			fi, err := os.Stat(p)
			switch {
			case os.IsNotExist(err):
				continue // nothing to judge
			case err != nil:
				unstattable = append(unstattable, p)
				continue
			case !fi.Mode().IsRegular():
				// Stat follows symlinks, and `systemctl mask` makes a unit a
				// symlink to /dev/null, which is 0666. Only regular files are
				// judged, and the fix refuses anything else too.
				continue
			}
			// Independent of the mode, which can be right while the owner is not.
			if uid, ok := fileUID(fi); ok && uid != c.OwnerUID && !seenWrongOwner[p] {
				seenWrongOwner[p] = true
				wrongOwner = append(wrongOwner, fmt.Sprintf("%s (uid %d)", p, uid))
				wrongOwnerPaths = append(wrongOwnerPaths, p)
			}
			if fi.Mode().Perm()&^rule.MaxMode != 0 {
				badPaths = append(badPaths, p)
				badEvidence = append(badEvidence, fmt.Sprintf("%s (%#o)", p, fi.Mode().Perm()))
			}
		}
		if len(unstattable) > 0 {
			sort.Strings(unstattable)
			cov.Missed(0, "cannot read "+strings.Join(unstattable, ", ")+
				"; their permissions were not checked")
		}
		if len(badPaths) == 0 {
			continue
		}
		sort.Strings(badPaths)
		sort.Strings(badEvidence)
		kind := rule.Remediation
		if kind == model.RemediationUnset {
			kind = model.RemediationAuto
		}
		findings = append(findings, model.NewFinding(rule.ID, rule.Title, rule.Sev,
			model.SourceFilePerms, kind,
			model.WithDescription(rule.Desc),
			model.WithHowToFix(fmt.Sprintf("Tighten the mode to %#o or stricter, e.g. `chmod %#o %s`.", rule.MaxMode, rule.MaxMode, badPaths[0])),
			model.WithEvidence("files", strings.Join(badEvidence, model.EvidenceSeparator)),
			// The fix reads "paths": a path may contain the ", " or " (" that
			// "files" uses.
			model.WithEvidence("paths", strings.Join(badPaths, model.PathListSeparator)),
			model.WithEvidence("expected", fmt.Sprintf("%#o", rule.MaxMode)),
		))
	}

	if len(wrongOwner) > 0 {
		sort.Strings(wrongOwner)
		sort.Strings(wrongOwnerPaths)
		findings = append(findings, model.NewFinding(ownerFindingID,
			"A sensitive system file is not owned by root",
			model.SeverityHigh, model.SourceFilePerms, model.RemediationReview,
			model.WithDescription("These files are owned by an account other than root. Permission bits are only half of who can read and write a file: the other half is who the owner is. A mode-0600 /etc/shadow grants everything to its owner and nothing to anyone else, so if that owner is an ordinary user, they hold every password hash on the host while the permissions look exactly right."),
			model.WithHowToFix("Restore root ownership of the user and leave the group as it is, e.g. `chown root "+strings.SplitN(wrongOwner[0], " ", 2)[0]+"`. Check the group too: /etc/shadow is usually root:shadow on Debian and root:root elsewhere. If this happened to several files at once, something restored them as the wrong user; look at how they got there before assuming a chown is the whole fix."),
			model.WithEvidence("files", strings.Join(wrongOwner, model.EvidenceSeparator)),
			model.WithEvidence("owner-paths", strings.Join(wrongOwnerPaths, model.PathListSeparator)),
		))
	}
	return findings, cov.Err()
}

// fileUID reports the owning uid. ok is false where the platform gives none.
func fileUID(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
