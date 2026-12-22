package selfupdate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/seolcu/hostveil/internal/platform"
)

// PackageAsset is the release's own package file for this origin and
// architecture, e.g. hostveil_3.17.0_linux_amd64.deb. Hostveil has no apt or dnf
// repository, so `apt install --only-upgrade hostveil` would find nothing and
// exit 0.
func PackageAsset(o Origin, version string) (string, error) {
	ext := ""
	switch o {
	case OriginDeb:
		ext = "deb"
	case OriginRPM:
		ext = "rpm"
	default:
		return "", fmt.Errorf("origin %s has no package asset", o)
	}
	return fmt.Sprintf("hostveil_%s_%s_%s.%s", version, runtime.GOOS, runtime.GOARCH, ext), nil
}

// InstallPackage installs a downloaded package file by path through the package
// manager, so its database stays correct.
func InstallPackage(ctx context.Context, r platform.CommandRunner, o Origin, path string) error {
	argv, err := installArgv(r, o, path)
	if err != nil {
		return err
	}
	if out, err := r.Run(ctx, argv[0], argv[1:]...); err != nil {
		return fmt.Errorf("%s failed: %w\n%s", argv[0], err, out)
	}
	return nil
}

func installArgv(r platform.CommandRunner, o Origin, path string) ([]string, error) {
	switch o {
	case OriginDeb:
		if platform.Has(r, "apt-get") {
			// apt warns that its command line is not a stable interface for
			// scripts.
			return []string{"apt-get", "install", "-y", "--allow-downgrades", path}, nil
		}
		if platform.Has(r, "dpkg") {
			return []string{"dpkg", "-i", path}, nil
		}
		return nil, fmt.Errorf("this copy was installed from a .deb package, but neither apt-get nor dpkg is on PATH")
	case OriginRPM:
		if platform.Has(r, "dnf") {
			return []string{"dnf", "install", "-y", path}, nil
		}
		if platform.Has(r, "rpm") {
			return []string{"rpm", "-U", "--force", path}, nil
		}
		return nil, fmt.Errorf("this copy was installed from an .rpm package, but neither dnf nor rpm is on PATH")
	}
	return nil, fmt.Errorf("origin %s is not a package", o)
}

// RemovePackage uninstalls through the tool that owns the binary.
func RemovePackage(ctx context.Context, r platform.CommandRunner, o Origin) error {
	var argv []string
	switch {
	case o == OriginDeb && platform.Has(r, "apt-get"):
		argv = []string{"apt-get", "remove", "-y", "hostveil"}
	case o == OriginDeb && platform.Has(r, "dpkg"):
		argv = []string{"dpkg", "-r", "hostveil"}
	case o == OriginRPM && platform.Has(r, "dnf"):
		argv = []string{"dnf", "remove", "-y", "hostveil"}
	case o == OriginRPM && platform.Has(r, "rpm"):
		argv = []string{"rpm", "-e", "hostveil"}
	default:
		return fmt.Errorf("there is no package tool on PATH to remove %s", o)
	}
	if out, err := r.Run(ctx, argv[0], argv[1:]...); err != nil {
		return fmt.Errorf("%s failed: %w\n%s", argv[0], err, out)
	}
	return nil
}

// Rebuild reinstalls a go-install binary from source. A release archive would
// replace the operator's own build with a published one.
//
// The module path has no /vN suffix, so Go refuses every tag from v2 on and
// @latest is v1.3.0. The main branch is the newest source it can name.
func Rebuild(ctx context.Context, r platform.CommandRunner) error {
	if !platform.Has(r, "go") {
		return fmt.Errorf("this copy was installed with `go install`, but Go is no longer on PATH, " +
			"so it cannot be rebuilt")
	}
	target := "github.com/" + Repo + "/cmd/hostveil@main"
	if out, err := r.Run(ctx, "go", "install", target); err != nil {
		return fmt.Errorf("go install failed: %w\n%s", err, out)
	}
	return nil
}

// WriteTemp puts downloaded bytes where a package tool can read them. The
// directory is private, so another local account cannot swap the file between the
// verification and the install.
func WriteTemp(name string, data []byte) (path string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "hostveil-update-")
	if err != nil {
		return "", func() {}, err
	}
	path = filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		_ = os.RemoveAll(dir) // best effort; the caller is about to fail anyway
		return "", func() {}, err
	}
	return path, func() { _ = os.RemoveAll(dir) }, nil
}
