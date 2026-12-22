package platform

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// These functions are for paths another account can shape, such as anything under
// a user's home. os.ReadFile and os.Chmod follow symlinks, so for root a config
// file replaced with a link to /etc/passwd would redirect the operation there,
// and a FIFO would block it in open(2).

// ReadFileNoFollow reads a regular file of at most limit bytes. It refuses a
// symlink in the final path component and does not block on a FIFO.
func ReadFileNoFollow(path string, limit int64) ([]byte, error) {
	return readRegular(path, syscall.O_NOFOLLOW, limit)
}

// ReadFileBounded is ReadFileNoFollow for system files, where symlinks are
// followed because distributions use them (/etc/sysctl.d/99-sysctl.conf on
// Ubuntu).
func ReadFileBounded(path string, limit int64) ([]byte, error) {
	return readRegular(path, 0, limit)
}

// readRegular opens with O_NONBLOCK, so a FIFO with no writer cannot block it,
// and checks the type on the descriptor, so the file cannot be swapped between
// the check and the read.
func readRegular(path string, flags int, limit int64) ([]byte, error) {
	//nolint:gosec // G304: this is the guarded opener for variable paths
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|flags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file (%v)", path, fi.Mode().Type())
	}
	return readLimited(f, path, limit)
}

func readLimited(r io.Reader, path string, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, fmt.Errorf("%s: invalid size limit %d", path, limit)
	}
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return b, nil
}

// ChmodNoFollow changes a file's or directory's permission bits through a
// descriptor opened with O_NOFOLLOW. A symlink at path fails with ELOOP.
func ChmodNoFollow(path string, mode os.FileMode) error {
	//nolint:gosec // G304: this is the guarded opener for variable paths
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Chmod(mode)
}

// ChownNoFollow changes a regular file's owner through a descriptor and refuses a
// symlink. It is for an output file an elevated command created for the user who
// ran sudo.
func ChownNoFollow(path string, uid, gid int) error {
	//nolint:gosec // G304: the descriptor is opened with O_NOFOLLOW
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	return f.Chown(uid, gid)
}

// ChownNoFollowPath is ChownNoFollow for the owner fix and its rollback, which
// also act on directories. A gid of -1 leaves the group alone.
func ChownNoFollowPath(path string, uid, gid int) error {
	//nolint:gosec // G304: the descriptor is opened with O_NOFOLLOW
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() && !fi.IsDir() {
		return fmt.Errorf("%s: not a regular file or directory", path)
	}
	return f.Chown(uid, gid)
}

// FileOwner reads the uid and gid out of a FileInfo, or reports false on a
// platform whose FileInfo does not carry them.
func FileOwner(fi os.FileInfo) (uid, gid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
