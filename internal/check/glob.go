package check

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Glob is filepath.Glob that also reports the directories it could not look in,
// which filepath.Glob treats as empty. A path that does not exist is not
// reported. Both lists are sorted and hold no duplicates.
func Glob(pattern string) (matches, unread []string) {
	dir, base := filepath.Split(pattern)
	dir = filepath.Clean(dir)
	dirs := []string{dir}
	if hasMeta(dir) {
		dirs, unread = Glob(dir)
	}
	for _, d := range dirs {
		if !hasMeta(base) {
			p := filepath.Join(d, base)
			if _, err := os.Lstat(p); err == nil {
				matches = append(matches, p)
			} else if !Absent(err) {
				unread = append(unread, blockedAt(p))
			}
			continue
		}
		entries, err := os.ReadDir(d)
		if err != nil && !Absent(err) {
			unread = append(unread, blockedAt(filepath.Join(d, base)))
		}
		for _, e := range entries {
			if ok, _ := filepath.Match(base, e.Name()); ok {
				matches = append(matches, filepath.Join(d, e.Name()))
			}
		}
	}
	slices.Sort(matches)
	slices.Sort(unread)
	return slices.Compact(matches), slices.Compact(unread)
}

// Absent reports whether err means that nothing exists at the path. Any other
// error is a file that could not be looked at.
func Absent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// ListPaths joins paths for a coverage reason and shortens a long list, so a scan
// without root on a host with many accounts stays readable.
func ListPaths(paths []string) string {
	const most = 5
	if len(paths) <= most {
		return strings.Join(paths, ", ")
	}
	return strings.Join(paths[:most], ", ") + " and " + strconv.Itoa(len(paths)-most) + " more"
}

// blockedAt returns the closest directory above p that can be seen, which is the
// one that keeps p from being looked at. Paths below one closed directory share it.
func blockedAt(p string) string {
	d := filepath.Dir(p)
	for d != filepath.Dir(d) {
		if _, err := os.Lstat(d); err == nil {
			break
		}
		d = filepath.Dir(d)
	}
	return d
}

func hasMeta(p string) bool { return strings.ContainsAny(p, `*?[\`) }
