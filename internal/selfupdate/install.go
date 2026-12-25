package selfupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// Provenance verifies the release's signed build attestation, which proves who
// built the archive; the checksum proves only that it arrived intact. Without gh
// it reports checked as false and no error, because gh cannot be required. A
// failed verification is an error.
func Provenance(ctx context.Context, r platform.CommandRunner, p Product, archive string) (checked bool, err error) {
	if !platform.Has(r, "gh") {
		return false, nil
	}
	// Without the workflow, an attestation from any other workflow in the
	// repository would pass. install.sh asks for the same one.
	workflow := p.Repo + "/.github/workflows/release.yml"
	if _, err := r.Run(ctx, "gh", "attestation", "verify", archive, "--repo", p.Repo, "--signer-workflow", workflow); err != nil {
		return true, fmt.Errorf("the archive was not installed. Its checksum matched, "+
			"but GitHub could not confirm that %s's release workflow built it: %w", p.Repo, err)
	}
	return true, nil
}

// BinaryFromArchive returns the archive's entry named after the product and
// ignores every other entry.
func BinaryFromArchive(p Product, archive []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("the download is not a gzip archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var found []byte
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading the archive: %w", err)
		}
		if hdr.Name != p.Name {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("the archive's %s entry is not a regular file", p.Name)
		}
		if found != nil {
			return nil, fmt.Errorf("the archive contains more than one %s binary", p.Name)
		}
		bin, err := io.ReadAll(io.LimitReader(tr, maxArchive+1))
		if err != nil {
			return nil, err
		}
		if len(bin) > maxArchive {
			return nil, fmt.Errorf("the archive's %s entry is larger than %d bytes", p.Name, maxArchive)
		}
		if len(bin) == 0 {
			return nil, fmt.Errorf("the archive's %s entry is empty", p.Name)
		}
		found = bin
	}
	if found == nil {
		return nil, fmt.Errorf("the archive does not contain a %s binary", p.Name)
	}
	return found, nil
}

// Replace writes the new binary over path, keeping its mode. It has to be a
// rename: the kernel refuses to open a running executable for writing (ETXTBSY),
// and an interrupted write would leave no working Hostveil.
func Replace(path string, binary []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("reading the current binary: %w", err)
	}
	return platform.WriteFileAtomic(path, binary, info.Mode().Perm())
}

// Remove deletes the binary. State is left alone; see StateNote.
func Remove(path string) error { return os.Remove(path) }

// StateNote is what to say before removing the binary, or "" when dir does not
// exist. The checkpoints stay, because an operator may still want to undo a fix
// after uninstalling. install.sh gives the same note.
func StateNote(dir string) string {
	if dir == "" {
		return ""
	}
	if _, err := os.Stat(dir); err != nil {
		return ""
	}
	return "Saved scans and the backups of the files Hostveil edited are kept in:\n  " + dir +
		"\nYou need the backups to undo a fix. To delete everything:\n  rm -rf " + dir
}

// InstalledVersion asks the binary at path for its version. An update needs this
// check because `apt-get install` of a version dpkg already records exits 0 and
// changes nothing.
func InstalledVersion(ctx context.Context, r platform.CommandRunner, path string) (string, error) {
	out, err := r.Run(ctx, path, "version")
	if err != nil {
		return "", err
	}
	// "Hostveil v3.17.0": the last field.
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return "", fmt.Errorf("%s printed nothing for `version`", path)
	}
	return fields[len(fields)-1], nil
}
