package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/seolcu/hostveil/internal/diff"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// maxEditBytes bounds a no-follow read of an edit target in a user's home, where
// the path could be a FIFO or lead to /dev/zero.
const maxEditBytes = 1 << 20

// PreviewFix returns, per available action, what the fix would change: a diff
// for edits, the command list for execs. It writes and runs nothing. All UIs use
// it.
func (e *Engine) PreviewFix(f model.Finding) (model.FixPreview, error) {
	fx, ok, err := e.buildFix(f)
	if err != nil {
		return model.FixPreview{}, err
	}
	if !ok {
		return model.FixPreview{}, fmt.Errorf("no fix available for %s", f.ID)
	}

	// The same resolution the finding went through, so that the preview and the
	// finding are labelled alike.
	preview := model.FixPreview{FindingID: f.ID, Label: fx.Label, Kind: resolvedKind(f.Remediation, fx)}
	for i, a := range fx.Actions {
		ap := model.ActionPreview{Index: i, Label: a.Label, Benefit: a.Benefit, Warning: a.Warning,
			CheckFirst: a.CheckFirst, TakesEffectOn: a.TakesEffectOn}
		switch a.Kind {
		case fix.ActionEdit:
			ap.Type = "edit"
			ap.Path = editPath(a)
			d, err := e.previewEdit(a, f.ID)
			if err != nil {
				return model.FixPreview{}, err
			}
			ap.Diff = d
			ap.Commands = a.AfterWrite
			ap.Irreversible = a.Irreversible
		case fix.ActionExec:
			ap.Type = "exec"
			ap.Commands = a.Commands
		case fix.ActionMode:
			ap.Type = "mode"
			d, err := previewMode(a)
			if err != nil {
				return model.FixPreview{}, err
			}
			ap.Diff = d
		default:
			return model.FixPreview{}, fmt.Errorf("action %d of %s has unknown kind %v", i, f.ID, a.Kind)
		}
		preview.Actions = append(preview.Actions, ap)
	}
	return preview, nil
}

// previewEdit computes an edit action's diff from the file and its pure
// Transform.
func (e *Engine) previewEdit(a fix.Action, id string) (string, error) {
	a.Path = editPath(a)
	orig, _, err := readEditTarget(a)
	if err != nil {
		return "", err
	}
	next, err := e.safeTransform(a, id, orig)
	if err != nil {
		return "", err
	}
	return diff.Unified(a.Path, string(orig), string(next)), nil
}

// maxLinks bounds the chain editPath follows, as the kernel bounds its own.
const maxLinks = 40

// editPath is the file an edit has to write: a.Path, or the file it links to.
// The write is a rename, which would replace the link with a regular file and
// leave the linked one unedited, and a rollback would not bring the link back.
//
// A link is followed only when root, the current user or the owner of the linked
// file made it. Any other account could use it to choose a file for root to edit.
func editPath(a fix.Action) string {
	if a.SafeRoot != "" || a.NoFollow {
		return a.Path
	}
	target, err := os.Stat(a.Path)
	if err != nil {
		return a.Path
	}
	owner, _, ok := platform.FileOwner(target)
	if !ok {
		return a.Path
	}
	p := a.Path
	for range maxLinks {
		fi, err := os.Lstat(p)
		if err != nil {
			return a.Path
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			// A package or the boot rewrites these directories, so for a link
			// into one the regular file in its place is the lasting edit.
			if !os.SameFile(fi, target) || strings.HasPrefix(p, "/usr/") || strings.HasPrefix(p, "/lib/") || strings.HasPrefix(p, "/run/") {
				return a.Path
			}
			return p
		}
		if uid, _, ok := platform.FileOwner(fi); !ok || (uid != 0 && uid != os.Geteuid() && uid != owner) {
			return a.Path
		}
		next, err := os.Readlink(p)
		if err != nil {
			return a.Path
		}
		if !filepath.IsAbs(next) {
			next = filepath.Join(filepath.Dir(p), next)
		}
		p = next
	}
	return a.Path
}

// readEditTarget reads an edit action's file and reports whether the action is
// about to create it.
//
// A CreateIfMissing action treats an absent file as empty input. Any other read
// error stays an error, because a permission denial does not mean the file is
// absent.
func readEditTarget(a fix.Action) (data []byte, creating bool, err error) {
	if a.SafeRoot != "" {
		data, err = platform.ReadFileBeneath(a.SafeRoot, a.Path, maxEditBytes)
	} else if a.NoFollow {
		// A target inside somebody's home. See fix.Action.NoFollow.
		data, err = platform.ReadFileNoFollow(a.Path, maxEditBytes)
	} else {
		data, err = os.ReadFile(a.Path) // path from a discovered finding
	}
	switch {
	case err == nil:
		return data, false, nil
	case a.CreateIfMissing && errors.Is(err, fs.ErrNotExist):
		return nil, true, nil
	default:
		return nil, false, err
	}
}

// previewMode renders a mode action as a table. diff.Unified returns "" here,
// because a mode change leaves the bytes identical.
func previewMode(a fix.Action) (string, error) {
	changes, err := planModes(a)
	if err != nil {
		return "", err
	}
	return modeTable(changes), nil
}
