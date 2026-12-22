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
		Label: "Make the backup settings file readable only by its owner",
		Kind:  model.RemediationAuto,
		Actions: []Action{{
			Label: "chmod " + p + " to 0600",
			Benefit: "Other accounts on this host can no longer read the passphrase and storage " +
				"keys in it.",
			Kind:     ActionMode,
			Paths:    []string{p},
			NoFollow: true,
			Mode:     func(cur fs.FileMode) fs.FileMode { return tighten(cur, 0o600) },
		}},
	}, nil
}
