package fix

import (
	"fmt"
	"io/fs"

	"github.com/seolcu/hostveil/internal/model"
)

func registerBackup(r *Registry) {
	r.Register("backup.credentials-exposed", buildTightenBackupCreds)
}

func buildTightenBackupCreds(f model.Finding) (Fix, error) {
	p := f.Evidence["path"]
	if p == "" {
		return Fix{}, fmt.Errorf("finding %s names no path", f.ID)
	}
	return Fix{
		Label: "Restrict backup credential file to owner only",
		Kind:  model.RemediationAuto,
		Actions: []Action{{
			Label:    "chmod " + p + " to 0600",
			Benefit:  "Removes group and world access from the backup credential file so other local accounts cannot read repository passphrases or storage keys.",
			Kind:     ActionMode,
			Paths:    []string{p},
			NoFollow: true,
			Mode:     func(cur fs.FileMode) fs.FileMode { return tighten(cur, 0o600) },
		}},
	}, nil
}
