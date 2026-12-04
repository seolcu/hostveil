// Package backup audits host backup readiness: whether a recognized backup
// tool or schedule is configured, and whether backup repository credentials
// are protected against local account disclosure.
package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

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

// Check verifies backup presence and credential file permissions.
func (c *Checker) Check(_ context.Context, env platform.Env) ([]model.Finding, error) {
	var out []model.Finding

	configured := false
	for _, bin := range backupBinaries {
		if platform.Has(env.Runner, bin) {
			configured = true
			break
		}
	}
	if !configured {
		for _, p := range backupConfigIndicators {
			if _, err := os.Stat(c.path(p)); err == nil {
				configured = true
				break
			}
		}
	}
	if !configured {
		if matches, _ := filepath.Glob(c.path("/home/*/.config/kopia")); len(matches) > 0 {
			configured = true
		}
		if matches, _ := filepath.Glob(c.path("/home/*/.config/backrest")); len(matches) > 0 {
			configured = true
		}
	}

	if !configured {
		out = append(out, model.NewFinding(
			"backup.none-configured",
			"No backup tool or schedule detected",
			model.SeverityMedium,
			model.SourceBackup,
			model.RemediationManual,
			model.WithDescription("Hostveil found no recognized backup tool (restic, kopia, borg, borgmatic, proxmox-backup-client, vzdump, duplicity, or backrest) and no standard backup configuration directory on this host. Without encrypted off-host backups, ransomware or a failed upgrade can permanently destroy your data."),
			model.WithHowToFix("Install an encrypted backup tool such as Restic (with Backrest) or Kopia, schedule automated snapshots to off-host storage, and test a restore periodically."),
		))
	}

	out = append(out, c.auditCredentialPerms()...)
	return out, nil
}

func (c *Checker) auditCredentialPerms() []model.Finding {
	seen := map[string]bool{}
	var paths []string
	for _, pattern := range credentialGlobs {
		matches, err := filepath.Glob(c.path(pattern))
		if err != nil {
			continue
		}
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				paths = append(paths, m)
			}
		}
	}
	sort.Strings(paths)

	var out []model.Finding
	for _, p := range paths {
		// Lstat refuses symlinks so a user-controlled link cannot trick root
		// into tightening an unrelated system file.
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
			"Backup configuration or credential file is readable by other users",
			model.SeverityHigh,
			model.SourceBackup,
			model.RemediationAuto,
			model.WithService(filepath.Base(p)),
			model.WithDescription(fmt.Sprintf("%s has mode %04o. Backup configuration files often hold repository encryption passphrases and S3 or storage access keys, so group or world readability lets any local account steal or wipe your off-host backups.", p, perm)),
			model.WithHowToFix("Restrict "+p+" to owner read/write only (`chmod 0600 "+p+"`)."),
			model.WithEvidence("path", p),
			model.WithEvidence("mode", fmt.Sprintf("%04o", perm)),
			model.WithEvidence("expected", "0600"),
		))
	}
	return out
}

// IsUnderHome reports whether path is beneath /home/.
func IsUnderHome(path string) bool {
	return strings.HasPrefix(filepath.Clean(path), "/home/")
}
