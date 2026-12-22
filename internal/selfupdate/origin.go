package selfupdate

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// DetectOrigin works out how the binary at path was installed, and so which tool
// may replace it. Overwriting a dpkg-owned file leaves the package database
// wrong, and the next `apt upgrade` reverts the update or refuses, so anything
// uncertain is OriginUnknown.
func DetectOrigin(ctx context.Context, r platform.CommandRunner, path string) Origin {
	if path == "" {
		return OriginUnknown
	}
	// Package managers first: a file inside GOBIN can also be owned by a package.
	if ownedByDpkg(ctx, r, path) {
		return OriginDeb
	}
	if ownedByRPM(ctx, r, path) {
		return OriginRPM
	}
	if underGoBin(path) {
		return OriginGoInstall
	}
	// The install script's destination.
	if filepath.Clean(path) == "/usr/bin/hostveil" {
		return OriginStandalone
	}
	return OriginUnknown
}

// ownedByDpkg asks dpkg whether it put the file there. It matches the package
// name before ": " so another package owning a path containing "hostveil" does
// not match.
func ownedByDpkg(ctx context.Context, r platform.CommandRunner, path string) bool {
	if !platform.Has(r, "dpkg") {
		return false
	}
	out, err := r.Run(ctx, "dpkg", "-S", path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pkgs, _, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		for _, pkg := range strings.Split(pkgs, ",") {
			pkg = strings.TrimSpace(pkg)
			if pkg == "hostveil" || strings.HasPrefix(pkg, "hostveil:") {
				return true
			}
		}
	}
	return false
}

// ownedByRPM is the same question for rpm. `rpm -qf` prints "file ... is not
// owned by any package" and exits non-zero when nothing owns it.
func ownedByRPM(ctx context.Context, r platform.CommandRunner, path string) bool {
	if !platform.Has(r, "rpm") {
		return false
	}
	out, err := r.Run(ctx, "rpm", "-qf", path)
	return err == nil && strings.Contains(string(out), "hostveil")
}

// underGoBin reports whether the path is where `go install` would have put it. It
// reads the environment directly, because the host may no longer have a Go
// toolchain.
func underGoBin(path string) bool {
	clean := filepath.Clean(path)
	var dirs []string
	if v := os.Getenv("GOBIN"); v != "" {
		dirs = append(dirs, v)
	}
	if v := os.Getenv("GOPATH"); v != "" {
		for _, p := range filepath.SplitList(v) {
			dirs = append(dirs, filepath.Join(p, "bin"))
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, "go", "bin"))
	}
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if filepath.Clean(filepath.Join(d, "hostveil")) == clean {
			return true
		}
	}
	return false
}
