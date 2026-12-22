package addon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func installed(t *testing.T) (a Addon, dir string, me uint32) {
	t.Helper()
	a, dir, me = All[0], filepath.Join(t.TempDir(), "hostveil"), uint32(os.Getuid())
	if err := install(a, dir, []byte("#!/bin/sh\n")); err != nil {
		t.Fatal(err)
	}
	return a, dir, me
}

func TestAnInstalledAddonIsFoundAndRemoved(t *testing.T) {
	a, dir, me := installed(t)
	if _, err := find(a, dir, me); err != nil {
		t.Fatal(err)
	}
	if ok, err := remove(a, dir); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("the empty add-on directory was left behind")
	}
	if _, err := find(a, dir, me); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("err = %v, want ErrNotInstalled", err)
	}
	if ok, err := remove(a, dir); ok || err != nil {
		t.Errorf("removing what is not there: %v %v", ok, err)
	}
}

// Hostveil runs the add-on as root, so each of these is a way for another
// account to run code as root.
func TestAnAddonSomeoneElseCouldWriteIsRefused(t *testing.T) {
	for name, spoil := range map[string]func(path, dir string) error{
		"group-writable file":      func(p, _ string) error { return os.Chmod(p, 0o775) },
		"world-writable directory": func(_, d string) error { return os.Chmod(d, 0o757) },
		"not executable":           func(p, _ string) error { return os.Chmod(p, 0o644) },
		"symlink": func(p, _ string) error {
			if err := os.Rename(p, p+".real"); err != nil {
				return err
			}
			return os.Symlink(p+".real", p)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, dir, me := installed(t)
			if err := spoil(a.path(dir), dir); err != nil {
				t.Fatal(err)
			}
			if _, err := find(a, dir, me); err == nil || errors.Is(err, ErrNotInstalled) {
				t.Errorf("err = %v, want a refusal", err)
			}
		})
	}
	t.Run("another owner", func(t *testing.T) {
		a, dir, me := installed(t)
		if _, err := find(a, dir, me+1); err == nil {
			t.Error("a file owned by another account was accepted")
		}
	})
}

func TestReinstallingRepairsTheMode(t *testing.T) {
	a, dir, me := installed(t)
	if err := os.Chmod(a.path(dir), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := install(a, dir, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if _, err := find(a, dir, me); err != nil {
		t.Error(err)
	}
}
