// Package backup audits host backup readiness: whether a recognized backup
// tool or schedule is configured, and whether backup repository credentials
// are protected against local account disclosure.
package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker reports missing backup tooling and exposed backup credentials.
type Checker struct {
	// Root prefixes every filesystem path read; "" and "/" mean the real host.
	Root string
}

// New returns a backup readiness checker.
func New() *Checker { return &Checker{} }

// Source identifies the backup domain.
func (*Checker) Source() model.Source { return model.SourceBackup }

// Available gates on Linux hosts via platform.AuditableOS.
func (*Checker) Available(context.Context, platform.Env) (bool, string) {
	return platform.AuditableOS()
}

var backupBinaries = []string{
	"restic",
	"kopia",
	"borg",
	"borgmatic",
	"proxmox-backup-client",
	"vzdump",
	"duplicity",
	"backrest",
}

var backupConfigIndicators = []string{
	"/etc/pve/jobs.cfg",
	"/etc/restic",
	"/etc/borgmatic",
	"/etc/borgmatic.d",
	"/etc/proxmox-backup",
	"/root/.config/kopia",
	"/root/.config/backrest",
	"/home/*/.config/kopia",
	"/home/*/.config/backrest",
}

var credentialGlobs = []string{
	"/etc/restic/*",
	"/etc/borgmatic/config.yaml",
	"/etc/borgmatic.d/*.yaml",
	"/etc/borgmatic.d/*.yml",
	"/etc/proxmox-backup/*",
	"/root/.config/kopia/repository.config*",
	"/root/.config/backrest/config.json",
	"/home/*/.config/kopia/repository.config*",
	"/home/*/.config/backrest/config.json",
}

func (c *Checker) path(p string) string {
	if c.Root == "" || c.Root == "/" {
		return p
	}
	return filepath.Join(c.Root, p)
}

// Check verifies backup presence and credential file permissions. Other users' home
// directories are closed to a scan without root, and a backup configured in one
// must not be reported as missing.
func (c *Checker) Check(_ context.Context, env platform.Env) ([]model.Finding, error) {
	var out []model.Finding

	configured := false
	for _, bin := range backupBinaries {
		if platform.Has(env.Runner, bin) {
			configured = true
			break
		}
	}
	var blind []string
	for _, p := range backupConfigIndicators {
		matches, unread := check.Glob(c.path(p))
		configured = configured || len(matches) > 0
		blind = append(blind, unread...)
	}

	if !configured && len(blind) == 0 {
		out = append(out, model.NewFinding(
			"backup.none-configured",
			"No backup tool found",
			model.SeverityMedium,
			model.SourceBackup,
			model.RemediationManual,
			model.WithDescription("Hostveil found no backup tool it knows (restic, kopia, borg, "+
				"borgmatic, proxmox-backup-client, vzdump, duplicity or backrest) and no settings "+
				"for one. Without a backup outside this host, a failed disk, a bad upgrade or "+
				"ransomware can destroy your data for good."),
			model.WithHowToFix("Install a backup tool such as Restic (Backrest gives it a web "+
				"interface) or Kopia. Schedule encrypted backups to storage outside this host, and "+
				"test a restore from time to time."),
		))
	}

	var cov check.Coverage
	cov.Covered(1)
	creds, unread := c.auditCredentialPerms()
	out = append(out, creds...)
	if blind = append(blind, unread...); len(blind) > 0 {
		slices.Sort(blind)
		cov.Missed(1, "cannot read "+check.ListPaths(slices.Compact(blind))+
			"; a backup configured there was not checked; re-run with sudo")
	}
	return out, cov.Err()
}

// auditCredentialPerms also returns the directories it could not look in.
func (c *Checker) auditCredentialPerms() ([]model.Finding, []string) {
	var paths, blind []string
	for _, pattern := range credentialGlobs {
		matches, unread := check.Glob(c.path(pattern))
		paths = append(paths, matches...)
		blind = append(blind, unread...)
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)

	var out []model.Finding
	for _, p := range paths {
		// Lstat and the regular-file test keep a user-controlled link from
		// making root tighten an unrelated system file.
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		perm := fi.Mode().Perm()
		if perm&0o077 == 0 {
			continue
		}
		out = append(out, model.NewFinding(
			"backup.credentials-exposed",
			"Backup settings are open to other accounts",
			model.SeverityHigh,
			model.SourceBackup,
			model.RemediationAuto,
			model.WithService(filepath.Base(p)),
			model.WithDescription(fmt.Sprintf("%s has mode %04o, so accounts other than its owner "+
				"can open it. Files like this often hold the passphrase and storage keys of a "+
				"backup. With those, someone can read or delete your backups.", p, perm)),
			model.WithHowToFix("Run `chmod 0600 "+p+"` so that only the owner can read and change "+
				"it."),
			model.WithEvidence("path", p),
			model.WithEvidence("mode", fmt.Sprintf("%04o", perm)),
			model.WithEvidence("expected", "0600"),
		))
	}
	return out, blind
}
