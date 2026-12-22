// Package selfupdate replaces or removes the Hostveil binary in place.
//
// It fetches code from the network and installs it as root, so these rules hold:
//
// - The checksum is mandatory. A download that does not match the release's
// checksums file is discarded.
// - The build provenance is checked wherever `gh` is installed, and a failed
// check is a refusal.
// - A binary a package manager owns is never overwritten. It is updated with the
// release's own .deb or .rpm.
// - Nothing is written until everything is verified, and the write is a rename.
package selfupdate

import (
	"context"
	"errors"
	"strings"
)

// Repo is where Hostveil's own releases come from. It is a constant so nothing at
// run time can point the updater elsewhere.
const Repo = "seolcu/hostveil"

// Product is a program whose releases this package can verify. Name is both
// the binary and the prefix of the release's file names.
type Product struct {
	Name string
	Repo string
}

// Hostveil is the product this binary is.
var Hostveil = Product{Name: "hostveil", Repo: Repo}

// Origin is how the running binary got onto this host.
type Origin int

const (
	// OriginUnknown means the install method could not be established. Hostveil
	// then gives advice and changes nothing.
	OriginUnknown Origin = iota
	// OriginStandalone is a binary from the install script, which Hostveil
	// replaces directly.
	OriginStandalone
	// OriginDeb is a binary dpkg owns. Updated and removed through apt.
	OriginDeb
	// OriginRPM is a binary rpm owns. Updated and removed through dnf.
	OriginRPM
	// OriginGoInstall is a binary built from source into GOBIN. It has no release
	// archive, so it is rebuilt from source.
	OriginGoInstall
)

// String names the origin for a message.
func (o Origin) String() string {
	switch o {
	case OriginStandalone:
		return "the install script"
	case OriginDeb:
		return "a .deb package"
	case OriginRPM:
		return "an .rpm package"
	case OriginGoInstall:
		return "go install"
	default:
		return "an unknown method"
	}
}

// Advice is what to tell an operator when the origin is unknown.
func (o Origin) Advice() string {
	return "Hostveil could not tell how this binary was installed, so it will not replace or delete it. " +
		"Use the tool that put it there. If you installed it with the script, it should be at " +
		"/usr/bin/hostveil; a copy somewhere else is yours to manage."
}

// Release is a version and the archive that carries it.
type Release struct {
	Version string // without the leading v
	Asset   string // the archive's file name
	URL     string // where the archive is
	Sums    string // where the release's checksums file is
}

// SameVersion compares two versions, ignoring a leading v. The binary is stamped
// "v3.17.0", and Latest trims the release tag to "3.17.0" for the asset URL.
func SameVersion(a, b string) bool {
	a, b = strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")
	return a != "" && a == b
}

// ctxErr returns the context's own error when it was cancelled, so an
// interruption is not reported as a failure.
func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// WithAsset points a release at a different published file. The .deb and the .rpm
// are listed in the same checksums file as the tarball.
func (r Release) WithAsset(name string) (Release, error) {
	if r.Asset == "" || !strings.HasSuffix(r.URL, r.Asset) {
		return Release{}, errors.New("release asset URL does not end in its asset name")
	}
	base := strings.TrimSuffix(r.URL, r.Asset)
	r.Asset, r.URL = name, base+name
	return r, nil
}
