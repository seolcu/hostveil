package core

import (
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/textwidth"
)

// modeChange is one file whose permission bits a mode action would alter.
type modeChange struct {
	path     string
	from, to fs.FileMode
	// owner is set when the action changes the owner: the uid and gid the
	// file has now, and the uid it will have.
	owner           bool
	uid, gid, toUID int
}

// planModes computes each path's new mode without changing anything, and reports
// only the paths that would change.
//
// A stat failure aborts the whole plan, because tightening three of four files
// would report success with the fourth still exposed.
//
// It uses Lstat and a type check. Some paths are in user homes, where the account
// can leave a symlink that would send root's chmod to its target.
func planModes(a fix.Action) ([]modeChange, error) {
	var changes []modeChange
	for _, p := range a.Paths {
		var fi os.FileInfo
		var err error
		if a.SafeRoot != "" {
			fi, err = platform.StatBeneath(a.SafeRoot, p)
		} else {
			fi, err = os.Lstat(p)
		}
		if err != nil {
			return nil, err
		}
		if m := fi.Mode(); !m.IsRegular() && !m.IsDir() {
			return nil, fmt.Errorf("%s is not a regular file or directory (%v), so its permissions were not changed", p, m.Type())
		}
		cur := fi.Mode()
		next := a.Mode(cur)
		c := modeChange{path: p, from: cur, to: next}
		if a.ChownUID != nil {
			uid, gid, ok := platform.FileOwner(fi)
			if !ok {
				return nil, fmt.Errorf("%s: cannot read its owner", p)
			}
			if uid != *a.ChownUID {
				c.owner, c.uid, c.gid, c.toUID = true, uid, gid, *a.ChownUID
			}
		}
		if next != cur || c.owner {
			changes = append(changes, c)
		}
	}
	return changes, nil
}

// modeTable renders a plan that has already been made. applyMode passes the plan
// it is about to apply, so the recorded summary describes the same changes.
//
// Paths are padded by display width, because they may not be ASCII.
func modeTable(changes []modeChange) string {
	if len(changes) == 0 {
		return "Permissions are already as strict as required."
	}
	width := 0
	for _, c := range changes {
		if w := textwidth.Of(c.path); w > width {
			width = w
		}
	}
	var b strings.Builder
	for _, c := range changes {
		pad := c.path + strings.Repeat(" ", width-textwidth.Of(c.path))
		if c.from != c.to {
			fmt.Fprintf(&b, "%s  %#o → %#o\n", pad, c.from.Perm(), c.to.Perm())
		}
		if c.owner {
			fmt.Fprintf(&b, "%s  owner uid %d → %d\n", pad, c.uid, c.toUID)
		}
	}
	return b.String()
}
