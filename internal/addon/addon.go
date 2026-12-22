// Package addon installs and finds the programs that extend Hostveil without
// being part of its binary.
//
// An add-on is a separate executable at a fixed path. Hostveil runs it with
// the operator's arguments and shares nothing else with it, so an add-on needs
// no plugin interface and cannot change a scan or a fix. Because it may run as
// root, only the add-ons listed in All can be installed, their archives go
// through the same verification as a Hostveil update, and Find refuses a file
// that anyone but root could have written.
package addon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/seolcu/hostveil/internal/platform"
	"github.com/seolcu/hostveil/internal/selfupdate"
)

// Dir is where add-ons live. install.sh --uninstall names it too.
const Dir = "/usr/local/libexec/hostveil"

// ErrNotInstalled is returned by Find when the add-on's file does not exist.
var ErrNotInstalled = errors.New("the add-on is not installed")

// Addon is one installable program.
type Addon struct {
	Name    string // the subcommand that runs it
	Summary string
	Product selfupdate.Product
}

// All lists every add-on Hostveil will install.
var All = []Addon{{
	Name:    "triage",
	Summary: "collect evidence and check whether this host has been compromised",
	Product: selfupdate.Product{Name: "hostveil-triage", Repo: "seolcu/hostveil-triage"},
}}

// ByName finds an add-on in All.
func ByName(name string) (Addon, bool) {
	for _, a := range All {
		if a.Name == name {
			return a, true
		}
	}
	return Addon{}, false
}

func (a Addon) path(dir string) string { return filepath.Join(dir, a.Product.Name) }

// Find returns the add-on's executable, or ErrNotInstalled, or an error naming
// why the file cannot be trusted.
func Find(a Addon) (string, error) { return find(a, Dir, 0) }

func find(a Addon, dir string, owner uint32) (string, error) {
	path := a.path(dir)
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNotInstalled
	} else if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%s is not executable", path)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	for p, info := range map[string]os.FileInfo{path: fi, dir: dirInfo} {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != owner || info.Mode().Perm()&0o022 != 0 {
			return "", fmt.Errorf("%s can be changed by an account other than root, so Hostveil will not run it; "+
				"reinstall it with `hostveil addon install %s`", p, a.Name)
		}
	}
	return path, nil
}

// Install writes a verified binary into Dir.
func Install(a Addon, binary []byte) error { return install(a, Dir, binary) }

func install(a Addon, dir string, binary []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: other accounts must be able to run the add-on
		return err
	}
	// MkdirAll is subject to the umask, and an existing directory keeps its mode.
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: same reason
		return err
	}
	path := a.path(dir)
	// WriteFileAtomic keeps the mode of a file it replaces, and a file that
	// Find refuses must not pass its mode on.
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return platform.WriteFileAtomic(path, binary, 0o755)
}

// Remove deletes the add-on, and Dir once it is empty. It reports false when
// there was nothing to delete.
func Remove(a Addon) (bool, error) { return remove(a, Dir) }

func remove(a Addon, dir string) (bool, error) {
	err := os.Remove(a.path(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	_ = os.Remove(dir) // fails when another add-on is still there
	return true, nil
}

// Version asks an installed add-on for its version.
func Version(ctx context.Context, r platform.CommandRunner, path string) (string, error) {
	return selfupdate.InstalledVersion(ctx, r, path)
}
