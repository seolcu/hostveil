// Package forensic audits forensic readiness: whether this host keeps the
// evidence an investigation would need after an intrusion.
//
// Every finding is Low because a missing log gives nobody access. The retention
// target is ninety days, because intrusions are often noticed weeks after they
// start.
package forensic

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// retentionDays is the evidence window every retention check measures against.
const retentionDays = 90

// Checker reports gaps in what this host records for a later investigation.
type Checker struct {
	// Root is prepended to every file path; overridable for tests.
	Root string
}

// New returns a forensic-readiness checker reading the real filesystem.
func New() *Checker { return &Checker{Root: "/"} }

// Source identifies the forensic-readiness domain.
func (*Checker) Source() model.Source { return model.SourceForensic }

// Available requires a Linux host. Each check gates itself on the tool it needs.
func (c *Checker) Available(_ context.Context, _ platform.Env) (bool, string) {
	return platform.AuditableOS()
}

// Check runs every readiness check. A check whose tool gave no answer is a
// coverage gap.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	var (
		findings []model.Finding
		gaps     []string
		total    int
	)
	run := func(name string, fn func() ([]model.Finding, bool)) {
		total++
		fs, ok := fn()
		findings = append(findings, fs...)
		if !ok {
			gaps = append(gaps, name)
		}
	}
	run("journald", func() ([]model.Finding, bool) { return c.checkJournald(ctx, env) })
	run("audit", func() ([]model.Finding, bool) { return c.checkAudit(ctx, env) })
	run("time sync", func() ([]model.Finding, bool) { return c.checkTimeSync(ctx, env) })
	run("logrotate", func() ([]model.Finding, bool) { return c.checkLogrotate() })
	run("web logs", func() ([]model.Finding, bool) { return c.checkWebLogs() })
	run("remote logging", func() ([]model.Finding, bool) { return c.checkRemoteLog(ctx, env) })
	run("docker logging", func() ([]model.Finding, bool) { return c.checkDockerLog() })

	if len(gaps) > 0 {
		return findings, &check.PartialError{
			Reason:  "could not check " + strings.Join(gaps, ", "),
			Covered: total - len(gaps),
			Total:   total,
		}
	}
	return findings, nil
}

func (c *Checker) path(p string) string { return filepath.Join(c.Root, p) }

// read returns a file's contents. found is false when there is nothing to read, and
// ok is false when the file exists and could not be read.
func (c *Checker) read(p string) (src string, found, ok bool) {
	b, err := os.ReadFile(c.path(p))
	if err != nil {
		return "", false, check.Absent(err)
	}
	return string(b), true, true
}

func (c *Checker) exists(p string) bool {
	_, err := os.Stat(c.path(p))
	return err == nil
}
