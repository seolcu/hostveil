// Package accounts checks who can become root on the host and how local
// passwords are set up. It reads /etc/passwd and /etc/shadow, and asks sudo for
// the effective sudo rules (see sudoListArgv).
package accounts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker reports account-hygiene problems from the local user databases.
type Checker struct {
	// PasswdPath and ShadowPath are overridable for tests.
	PasswdPath string
	ShadowPath string
	// An empty path disables the check that reads it.
	LoginDefsPath string
	IssuePath     string
	IssueNetPath  string
	LimitsPath    string
}

// New returns an accounts checker reading the standard system databases.
func New() *Checker {
	return &Checker{PasswdPath: "/etc/passwd", ShadowPath: "/etc/shadow", LoginDefsPath: "/etc/login.defs", IssuePath: "/etc/issue", IssueNetPath: "/etc/issue.net", LimitsPath: "/etc/security/limits.conf"}
}

// Source identifies the accounts domain.
func (*Checker) Source() model.Source { return model.SourceAccounts }

// Available requires a Linux host with a readable /etc/passwd. An unreadable
// /etc/shadow is left to Check, which reports the domain Degraded.
//
// The OS gate is needed because macOS has an /etc/passwd that does not describe
// its accounts.
func (c *Checker) Available(_ context.Context, _ platform.Env) (bool, string) {
	if ok, why := platform.AuditableOS(); !ok {
		return false, why + ", where " + c.PasswdPath + " does not describe the accounts"
	}
	f, err := os.Open(c.PasswdPath) // fixed system path
	if err != nil {
		return false, "cannot read " + c.PasswdPath
	}
	_ = f.Close()
	return true, ""
}

// Check parses the user databases and emits account-hygiene findings.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	passwd, err := os.ReadFile(c.PasswdPath) // fixed system path
	if err != nil {
		return nil, err
	}

	// Each question can go unanswered on its own: the UID-0 scan needs
	// /etc/passwd, the password scan /etc/shadow, and the sudo scan sudo and root.
	var cov check.Coverage
	cov.Covered(1) // /etc/passwd

	loginShell := map[string]bool{} // username -> has an interactive login shell
	var logins []string
	var rogueRoot []string
	uids := map[int][]string{}
	for _, line := range strings.Split(string(passwd), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		name, shell := fields[0], fields[6]
		loginShell[name] = !platform.IsNonLoginShell(shell)
		if loginShell[name] {
			logins = append(logins, name)
		}
		// The kernel parses "00" as 0, so compare the UID numerically.
		if uid, err := strconv.Atoi(strings.TrimSpace(fields[2])); err == nil {
			uids[uid] = append(uids[uid], name)
			if uid == 0 && name != "root" {
				rogueRoot = append(rogueRoot, name)
			}
		}
	}

	// A locked and expired account cannot authenticate by password or key, so
	// it is excluded from the UID-0 finding. The uid0 fix leaves this state.
	shadow, shadowErr := os.ReadFile(c.ShadowPath) // fixed system path
	if shadowErr == nil {
		rogueRoot = slices.DeleteFunc(rogueRoot, disabledAccounts(shadow, time.Now()))
	}

	var findings []model.Finding
	if len(rogueRoot) > 0 {
		sort.Strings(rogueRoot)
		findings = append(findings, model.NewFinding(
			"accounts.uid0", "Non-root account with root's UID (0)",
			model.SeverityHigh, model.SourceAccounts, model.RemediationReview,
			model.WithDescription("An account other than root has UID 0, so it has all of root's "+
				"privileges under another name. Attackers often add an account like this to get back "+
				"in. There is almost never a good reason for one."),
			model.WithHowToFix("Find out why "+strings.Join(rogueRoot, ", ")+" has UID 0. If you "+
				"did not set it up, lock and expire it (`usermod --lock --expiredate 1 "+rogueRoot[0]+"`) "+
				"so it can no longer log in. Once nothing depends on it, remove it (`userdel`) or "+
				"give it a normal, unique UID. Use sudo to give an account admin rights."),
			model.WithEvidence("accounts", strings.Join(rogueRoot, ", ")),
		))
	}
	var duplicateUIDs []string
	for uid, names := range uids {
		if uid == 0 || len(names) < 2 {
			continue
		}
		sort.Strings(names)
		duplicateUIDs = append(duplicateUIDs, strconv.Itoa(uid)+": "+strings.Join(names, ", "))
	}
	if len(duplicateUIDs) > 0 {
		sort.Strings(duplicateUIDs)
		findings = append(findings, model.NewFinding("accounts.duplicate-uid", "Multiple accounts share the same UID", model.SeverityMedium, model.SourceAccounts, model.RemediationManual,
			model.WithDescription("Linux identifies an account by its UID, so accounts that share "+
				"one can change each other's files, and logs cannot tell them apart."),
			model.WithHowToFix("Give each account its own UID with `usermod -u`, then change the "+
				"owner of the files the old UID owned."),
			model.WithEvidence("uids", strings.Join(duplicateUIDs, model.EvidenceSeparator))))
	}

	if c.LoginDefsPath != "" {
		if data, err := os.ReadFile(c.LoginDefsPath); err == nil {
			defs := loginDefaults(data)
			minRounds := atoiOrZero(defs["SHA_CRYPT_MIN_ROUNDS"])
			maxRounds := atoiOrZero(defs["SHA_CRYPT_MAX_ROUNDS"])
			if minRounds < 5000 || maxRounds < 5000 {
				findings = append(findings, model.NewFinding("accounts.password-rounds", "The cost "+
					"of hashing passwords is not set", model.SeverityLow, model.SourceAccounts, model.RemediationAuto,
					model.WithDescription("If someone steals the password hashes, more hashing "+
						"rounds make each guess slower. This applies to SHA-crypt hashes (SHA-256 or "+
						"SHA-512) created after the change."),
					model.WithHowToFix("Set SHA_CRYPT_MIN_ROUNDS and SHA_CRYPT_MAX_ROUNDS to 5000 or "+
						"more in "+c.LoginDefsPath+"."), model.WithEvidence("config", c.LoginDefsPath)))
			}
			if mask := defs["UMASK"]; mask != "027" && mask != "077" && mask != "0027" && mask != "0077" {
				findings = append(findings, model.NewFinding("accounts.default-umask", "Every "+
					"account can read new files by default", model.SeverityLow, model.SourceAccounts, model.RemediationAuto,
					model.WithDescription("The default umask decides who can read a file when it is "+
						"created. With 027, only the owner and the file's group can."),
					model.WithHowToFix("Check that nothing you run needs its new files to be "+
						"readable by every account. Then set UMASK 027 in "+c.LoginDefsPath+"."), model.WithEvidence("config", c.LoginDefsPath), model.WithEvidence("value", mask)))
			}
			minDays := atoiOrZero(defs["PASS_MIN_DAYS"])
			maxDays := atoiOrZero(defs["PASS_MAX_DAYS"])
			if minDays < 1 || maxDays == 0 || maxDays > 365 {
				findings = append(findings, model.NewFinding("accounts.password-aging", "Passwords "+
					"never expire by default", model.SeverityLow, model.SourceAccounts, model.RemediationAuto,
					model.WithDescription("Passwords of new accounts can stay valid for more than a "+
						"year, so a leaked one keeps working. They can also be changed several times "+
						"in a row, which gets around rules against reusing an old password."),
					model.WithHowToFix("Set PASS_MIN_DAYS to 1 and PASS_MAX_DAYS to 365 in "+c.LoginDefsPath+"."), model.WithEvidence("config", c.LoginDefsPath)))
			}
		}
	}
	if c.LimitsPath != "" {
		if data, err := os.ReadFile(c.LimitsPath); err == nil {
			limitFiles := [][]byte{data}
			if dropIns, gerr := filepath.Glob(filepath.Join(filepath.Dir(c.LimitsPath), "limits.d", "*.conf")); gerr == nil {
				sort.Strings(dropIns)
				for _, p := range dropIns {
					if d, rerr := platform.ReadFileBounded(p, 1<<20); rerr == nil {
						limitFiles = append(limitFiles, d)
					}
				}
			}
			if !hasCoreLimit(limitFiles...) {
				findings = append(findings, model.NewFinding("accounts.core-dumps", "Core dumps are "+
					"not disabled", model.SeverityLow, model.SourceAccounts, model.RemediationAuto,
					model.WithDescription("When a program crashes, Linux can write its memory to a "+
						"file called a core dump. That memory can contain passwords and keys."),
					model.WithHowToFix("Set a hard core-size limit of zero in "+c.LimitsPath+" "+
						"(`* hard core 0`)."), model.WithEvidence("config", c.LimitsPath)))
			}
		}
	}
	for _, banner := range []struct{ id, path string }{{"accounts.local-banner", c.IssuePath}, {"accounts.remote-banner", c.IssueNetPath}} {
		if banner.path == "" {
			continue
		}
		data, err := os.ReadFile(banner.path)
		if err == nil && hasAccessWarning(string(data)) {
			continue
		}
		findings = append(findings, model.NewFinding(banner.id, "The login screen has no warning "+
			"against unauthorized access", model.SeverityLow, model.SourceAccounts, model.RemediationReview,
			model.WithDescription("A warning before login tells people that only authorized users "+
				"may log in and that activity may be recorded. Some organizations require one."),
			model.WithHowToFix("Add an access warning to "+banner.path+"."), model.WithEvidence("config", banner.path)))
	}

	// Without /etc/shadow the password check did not run, so the domain is
	// Degraded.
	if shadowErr != nil {
		cov.Missed(1, "cannot read "+c.ShadowPath+"; empty passwords were not checked; re-run "+
			"with sudo")
	} else {
		cov.Covered(1)
		var passwordless, weakHashes []string
		for _, line := range strings.Split(string(shadow), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) < 2 {
				continue
			}
			name, hash := fields[0], fields[1]
			if hash == "" && loginShell[name] {
				passwordless = append(passwordless, name)
			}
			if loginShell[name] && (strings.HasPrefix(hash, "$1$") || (!strings.HasPrefix(hash, "$") && hash != "" && !strings.HasPrefix(hash, "!") && !strings.HasPrefix(hash, "*"))) {
				weakHashes = append(weakHashes, name)
			}
		}
		if len(passwordless) > 0 {
			sort.Strings(passwordless)
			findings = append(findings, model.NewFinding(
				"accounts.emptypassword", "A login account has no password",
				model.SeverityHigh, model.SourceAccounts, model.RemediationReview,
				model.WithDescription("Anyone at the console, or any user of this server who runs "+
					"`su`, can become this account without a password. The same is true over SSH if "+
					"it allows empty passwords."),
				model.WithHowToFix("Set a strong password (`passwd "+passwordless[0]+"`). If "+
					"nobody needs to log in to the account, lock it (`passwd -l "+passwordless[0]+"`). "+
					"Affected: "+strings.Join(passwordless, ", ")+"."),
				model.WithEvidence("accounts", strings.Join(passwordless, ", ")),
			))
		}
		if len(weakHashes) > 0 {
			sort.Strings(weakHashes)
			findings = append(findings, model.NewFinding("accounts.weak-password-hash", "A login account uses a weak password hash", model.SeverityMedium, model.SourceAccounts, model.RemediationReview,
				model.WithDescription("The account's password is stored as a DES or MD5 hash. If "+
					"someone steals the hash, a modern computer can recover the password quickly."),
				model.WithHowToFix("Set ENCRYPT_METHOD to YESCRYPT or SHA512 in /etc/login.defs, "+
					"then have each affected account set a new password."),
				model.WithEvidence("accounts", strings.Join(weakHashes, ", "))))
		}
	}

	// A host without sudo is covered: no sudo rule can grant anything there.
	sudoers, unanswered, err := passwordlessSudoers(ctx, env.Runner, logins)
	switch {
	case errors.Is(err, errNoSudo):
		cov.Covered(1)
	case errors.Is(err, errNotRoot):
		cov.Missed(1, "sudo shows other accounts' rules only to root; accounts that can become root "+
			"without a password were not checked; re-run with sudo")
	default:
		if len(unanswered) > 0 {
			cov.Missed(1, "sudo did not answer for "+check.ListPaths(unanswered)+"; whether these "+
				"accounts can become root without a password was not checked")
		} else {
			cov.Covered(1)
		}
		if len(sudoers) > 0 {
			findings = append(findings, model.NewFinding(
				"accounts.sudo-nopasswd", "An account can become root without a password",
				model.SeverityMedium, model.SourceAccounts, model.RemediationManual,
				model.WithDescription("A sudo rule lets this account run any command as root without "+
					"a password. Anyone who gets the account's SSH key, or a shell through a service "+
					"it runs, becomes root immediately. Cloud and VM images add this rule for the "+
					"first login, and it often stays."),
				model.WithHowToFix("Set a password with `passwd "+sudoers[0]+"` and check in a "+
					"second session that it works. An account with no password and no NOPASSWD rule "+
					"cannot use sudo at all. Then run `sudo visudo` (or `sudo visudo -f "+
					"/etc/sudoers.d/<file>`) and change the rule for "+strings.Join(sudoers, ", ")+" "+
					"from `NOPASSWD: ALL` to `ALL`. Keep a root shell open until sudo works with the "+
					"password."),
				model.WithEvidence("accounts", strings.Join(sudoers, ", ")),
			))
		}
	}

	return findings, cov.Err()
}

func loginDefaults(data []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			out[fields[0]] = fields[1]
		}
	}
	return out
}

func atoiOrZero(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func hasAccessWarning(s string) bool {
	s = strings.ToLower(s)
	words := []string{"authorized", "access", "monitor", "prohibited", "unauthorized"}
	for _, word := range words {
		if !strings.Contains(s, word) {
			return false
		}
	}
	return true
}

func hasCoreLimit(files ...[]byte) bool {
	disabled := false
	for _, data := range files {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
			if len(fields) == 4 && fields[0] == "*" && (fields[1] == "hard" || fields[1] == "-") && fields[2] == "core" {
				disabled = fields[3] == "0"
			}
		}
	}
	return disabled
}

// disabledAccounts reports, for a shadow file, whether an account can no longer
// authenticate: its password is locked (a leading '!') and its expiry date
// (field 8, days since the epoch) has passed. A locked password alone still
// admits an SSH key.
func disabledAccounts(shadow []byte, now time.Time) func(string) bool {
	today := now.Unix() / 86400
	disabled := map[string]bool{}
	for _, line := range strings.Split(string(shadow), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 8 || !strings.HasPrefix(fields[1], "!") {
			continue
		}
		if expire, err := strconv.ParseInt(strings.TrimSpace(fields[7]), 10, 64); err == nil && expire <= today {
			disabled[fields[0]] = true
		}
	}
	return func(name string) bool { return disabled[name] }
}
