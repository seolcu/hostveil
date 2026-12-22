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
					return nil, fmt.Errorf("cannot read %s; the files in it were not checked", dir)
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
			Title: "/etc/shadow has permissions that are too open",
			Desc: "/etc/shadow holds the password hash of every account. Someone who can read it " +
				"can guess passwords on their own computer, with no limit on attempts. Someone who " +
				"can write to it can set a password."},
		{Path: "/etc/passwd", MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.passwd",
			Title: "Users other than root can write to /etc/passwd",
			Desc: "/etc/passwd lists every account. A user who can write to it can add an account " +
				"or become root."},
		{Path: "/etc/group", MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.group",
			Title: "Users other than root can write to /etc/group",
			Desc: "/etc/group lists who belongs to each group. A user who can write to it can join " +
				"sudo or docker and become root."},
		{Path: "/etc/gshadow", MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.gshadow", Title: "/etc/gshadow " +
			"has permissions that are too open", Desc: "/etc/gshadow " +
			"holds group passwords and members. A user who can read it can try to guess the group " +
			"passwords, and one who can write to it can join groups such as sudo."},
		{Path: "/etc/sudoers", MaxMode: 0o440, Sev: model.SeverityHigh, ID: "fileperms.sudoers", Title: "/etc/sudoers " +
			"has permissions that are too open", Desc: "/etc/sudoers " +
			"decides who can use sudo. A user who can write to it can become root, and one who can " +
			"read it learns which accounts have sudo."},
		{Path: "/etc/sudoers.d/*", Glob: true, MaxMode: 0o440, Sev: model.SeverityHigh, ID: "fileperms.sudoers-dropins", Title: "A " +
			"file in /etc/sudoers.d has permissions that are too open", Desc: "Files " +
			"in /etc/sudoers.d work like /etc/sudoers. A user who can write to one can become root, " +
			"and one who can read it learns which accounts have sudo."},
		{Path: "/etc/cron.d/*", Glob: true, MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.cron", Title: "Users " +
			"other than root can write to a file in /etc/cron.d", Desc: "Scheduled " +
			"jobs in /etc/cron.d can run as root. A user who can write to one of these files can run " +
			"any command as root."},
		{Path: "/etc/systemd/system/*.service", Glob: true, MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.systemd-units", Title: "Users " +
			"other than root can write to a systemd service file", Desc: "systemd " +
			"starts most services as root. A user who can write to a service file can change the " +
			"command that runs."},
		{Path: "/root/.docker/config.json", MaxMode: 0o600, Sev: model.SeverityHigh, ID: "fileperms.docker-config", Title: "Other " +
			"users can access root's Docker credentials", Desc: "This " +
			"file can hold login tokens for image registries. A user who can read it can pull your " +
			"private images or push images under your account."},
		{Path: "/boot/grub/grub.cfg", MaxMode: 0o600, Sev: model.SeverityHigh, ID: "fileperms.grub-config", Title: "Users " +
			"other than root can access the GRUB configuration", Desc: "GRUB " +
			"starts the kernel, before any of this host's protections run. A user who can write to " +
			"its configuration can change how the host starts, and one who can read it may see a " +
			"boot password hash."},
		{Path: "/boot/grub2/grub.cfg", MaxMode: 0o600, Sev: model.SeverityHigh, ID: "fileperms.grub2-config", Title: "Users " +
			"other than root can access the GRUB2 configuration", Desc: "GRUB2 " +
			"starts the kernel, before any of this host's protections run. A user who can write to " +
			"its configuration can change how the host starts, and one who can read it may see a " +
			"boot password hash."},
		{Path: "/etc/at.allow", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.at-allow", Title: "Users " +
			"other than root can write to /etc/at.allow", Desc: "This " +
			"file lists who can schedule a command for later with `at`. Only root should be able to " +
			"change it."},
		{Path: "/etc/at.deny", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.at-deny", Title: "Users " +
			"other than root can write to /etc/at.deny", Desc: "This " +
			"file lists who cannot schedule a command for later with `at`. Only root should be able " +
			"to change it."},
		{Path: "/etc/cron.allow", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.cron-allow", Title: "Users " +
			"other than root can write to /etc/cron.allow", Desc: "This " +
			"file lists who can schedule repeating jobs with cron. Only root should be able to " +
			"change it."},
		{Path: "/etc/cron.deny", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.cron-deny", Title: "Users " +
			"other than root can write to /etc/cron.deny", Desc: "This " +
			"file lists who cannot schedule repeating jobs with cron. Only root should be able to " +
			"change it."},
		// Write and read are two findings: Debian and Ubuntu ship 0644, which only
		// lets local accounts read root's schedule, while a writable crontab is a
		// path to root.
		{Path: "/etc/crontab", MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.crontab", Title: "Users " +
			"other than root can write to /etc/crontab", Desc: "Jobs " +
			"in /etc/crontab can run as root. A user who can write to this file can run any command " +
			"as root."},
		{Path: "/etc/crontab", MaxMode: 0o600, Sev: model.SeverityLow, ID: "fileperms.crontab-readable", Title: "Users " +
			"other than root can read /etc/crontab", Desc: "Any " +
			"local account can see which commands root runs and when. They can contain script names, " +
			"paths or passwords that help an attacker."},
		{Path: "/etc/passwd-", MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.passwd-backup", Title: "Users " +
			"other than root can write to /etc/passwd-", Desc: "/etc/passwd- " +
			"is the backup of the account list. If someone changes it and you restore it later, " +
			"their changes become real accounts."},
		{Path: "/etc/ssh/sshd_config", MaxMode: 0o644, Sev: model.SeverityMedium, ID: "fileperms.sshd-config",
			Title: "Users other than root can write to sshd_config",
			Desc: "sshd_config holds the SSH server's settings. A user who can write to it can " +
				"allow root or password logins and use them to get in."},
		{Path: "/etc/ssh/ssh_host_*_key", Glob: true, MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.hostkey",
			Title: "Users other than root can read an SSH host private key",
			Desc: "This key proves to people connecting over SSH that they reached your server. " +
				"Someone who copies it can pretend to be your server and intercept their connections."},
		{Patterns: []string{"/usr/bin/*-linux-gnu-as", "/usr/bin/*-linux-gnu-ld.bfd", "/usr/bin/as", "/usr/bin/ld.bfd", "/usr/bin/gcc"}, MaxMode: 0o750, Sev: model.SeverityLow, ID: "fileperms.compiler", Remediation: model.RemediationReview,
			Title: "Every local user can use the system compiler",
			Desc: "An attacker who gets a local account can use the compiler to build attack tools " +
				"here. If people develop software on this host, they may need it."},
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
			model.WithHowToFix(fmt.Sprintf("Limit the permissions to %#o, for example with `chmod "+
				"%#o %s`.", rule.MaxMode, rule.MaxMode, badPaths[0])),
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
			model.WithDescription("These files belong to an account other than root. The owner of a "+
				"file can change its permissions, so that account can read and write these files "+
				"whatever their permissions say. If it owns /etc/shadow, for example, it can read "+
				"every password hash on the host."),
			model.WithHowToFix("Make root the owner and leave the group as it is, for example with "+
				"`chown root "+strings.SplitN(wrongOwner[0], " ", 2)[0]+"`. Check the group too: "+
				"/etc/shadow is usually root:shadow on Debian and root:root elsewhere. If several "+
				"files changed owner at once, find out how. A backup restored as the wrong user can "+
				"do this, and other files may be affected."),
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
