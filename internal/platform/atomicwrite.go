package platform

import (
	"fmt"
	"os"
	"path/filepath"
)

// WriteFileAtomic replaces path's contents by writing a temporary file beside it
// and renaming that over the target, so a reader sees either the old file or the
// new one. A half-written sshd_config after a crash could lock the operator out
// of the host, and with it out of the checkpoint.
//
// The temporary is in the target's own directory because rename(2) is atomic only
// within one filesystem.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".hostveil-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once the rename succeeds

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	// CreateTemp makes the file 0600.
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	// The rename replaces the inode, so without this a fix running as root would
	// hand the operator's own compose file to root.
	if err := preserveOwner(tmp, path); err != nil {
		_ = tmp.Close()
		return err
	}
	// Without this, a crash after the rename can leave the new name pointing at
	// empty data.
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	// The rename itself is durable only once the directory is synced.
	//nolint:gosec // G304: dir is the selected destination's parent and is opened only to fsync it
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("opening %s to persist the rename: %w", dir, err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("persisting the rename in %s: %w", dir, err)
	}
	return nil
}

// preserveOwner gives tmp the same uid and gid as the file it is about to
// replace. A file that does not exist yet has no owner to preserve. chown is
// skipped when the ids already match, because it needs root.
func preserveOwner(tmp *os.File, path string) error {
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	uid, gid, ok := FileOwner(fi)
	if !ok {
		return fmt.Errorf("cannot read the owner of %s to preserve it", path)
	}

	tmpFI, err := tmp.Stat()
	if err != nil {
		return err
	}
	if tmpUID, tmpGID, ok := FileOwner(tmpFI); ok && tmpUID == uid && tmpGID == gid {
		return nil
	}
	if err := tmp.Chown(uid, gid); err != nil {
		return fmt.Errorf("cannot preserve ownership (%d:%d) of %s: %w", uid, gid, path, err)
	}
	return nil
}
