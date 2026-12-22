package systemd

import (
	"strings"
	"testing"
)

// Drop-ins apply in file name order whichever directory they are in, so a vendor's
// 90-vendor.conf under /usr/lib would override 50-hostveil.conf under /etc.
func TestTheDropInNameSortsAfterEveryLoadedOne(t *testing.T) {
	const unit = "app.service"
	dir := "/etc/systemd/system/" + unit + ".d/"

	for _, tc := range []struct {
		name, loaded, want string
	}{
		{"no drop-ins at all", "", dir + "50-hostveil.conf"},
		{"one that sorts before", "/usr/lib/systemd/system/service.d/10-timeout-abort.conf", dir + "50-hostveil.conf"},
		{"a vendor file that sorts after", "/usr/lib/systemd/system/app.service.d/90-vendor.conf", dir + "99-hostveil.conf"},
		{"several, the last one deciding",
			"/usr/lib/systemd/system/service.d/10-timeout-abort.conf /etc/systemd/system/app.service.d/60-local.conf",
			dir + "99-hostveil.conf"},
		{"reuses own 50-hostveil drop-in", "/etc/systemd/system/app.service.d/50-hostveil.conf", dir + "50-hostveil.conf"},
		{"reuses own 99-hostveil drop-in after vendor",
			"/usr/lib/systemd/system/app.service.d/60-vendor.conf /etc/systemd/system/app.service.d/99-hostveil.conf",
			dir + "99-hostveil.conf"},
		{"one that outranks anything we would write", "/etc/systemd/system/app.service.d/zz-final.conf", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := dropInPath(unit, tc.loaded); got != tc.want {
				t.Errorf("dropInPath(%q) = %q, want %q", tc.loaded, got, tc.want)
			}
		})
	}
}

func TestTheInstructionNamesTheFileThatOutranksIt(t *testing.T) {
	u := unit{ID: "app.service", DropInPaths: "/etc/systemd/system/app.service.d/zz-final.conf"}
	got := howToFix(u, rules[0])
	if strings.Contains(got, "Create /etc/") {
		t.Errorf("the instruction still says to create a file that would be overridden:\n%s", got)
	}
	if !strings.Contains(got, "zz-final.conf") {
		t.Errorf("the instruction does not name the drop-in that outranks it:\n%s", got)
	}
}

// systemd prints the types that stay allowed for `RestrictNamespaces=mnt user`.
func TestAPartialNamespaceRestrictionIsNotOff(t *testing.T) {
	for value, want := range map[string]bool{"no": true, "yes": false, "mnt user": false, "": false} {
		for _, r := range rules {
			if r.id == "systemd.restrict-namespaces" && r.flagged(unit{RestrictNamespaces: value}) != want {
				t.Errorf("RestrictNamespaces=%q: flagged = %v, want %v", value, !want, want)
			}
		}
	}
}
