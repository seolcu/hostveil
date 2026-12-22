package check

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestGlobReportsTheDirectoriesItCouldNotRead(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"home/alice/.config/kopia", "home/bob", "etc"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A link to itself fails with ELOOP, for root too.
	carol := filepath.Join(root, "home/carol")
	if err := os.Symlink(carol, carol); err != nil {
		t.Fatal(err)
	}

	matches, unread := Glob(filepath.Join(root, "home/*/.config/kopia"))
	if want := []string{filepath.Join(root, "home/alice/.config/kopia")}; !slices.Equal(matches, want) {
		t.Errorf("matches = %v, want %v", matches, want)
	}
	if want := []string{carol}; !slices.Equal(unread, want) {
		t.Errorf("unread = %v, want %v", unread, want)
	}
	if m, u := Glob(filepath.Join(carol, "*.conf")); len(m) != 0 || !slices.Equal(u, []string{carol}) {
		t.Errorf("a directory that cannot be listed: matches %v, unread %v", m, u)
	}
	for _, p := range []string{"etc/restic/*", "etc/restic", "opt/*/x"} {
		if m, u := Glob(filepath.Join(root, p)); len(m) != 0 || len(u) != 0 {
			t.Errorf("%s does not exist: matches %v, unread %v", p, m, u)
		}
	}
}

func TestListPathsShortensALongList(t *testing.T) {
	if got := ListPaths([]string{"/a", "/b"}); got != "/a, /b" {
		t.Errorf("got %q", got)
	}
	if got := ListPaths(strings.Fields("/a /b /c /d /e /f /g")); got != "/a, /b, /c, /d, /e and 2 more" {
		t.Errorf("got %q", got)
	}
}
