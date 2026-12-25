package fix

import (
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

func sysctlFinding(setBy string) model.Finding {
	opts := []model.FindingOption{
		model.WithEvidence("set", "kernel.dmesg_restrict=1"),
	}
	if setBy != "" {
		opts = append(opts, model.WithEvidence("set-by", setBy))
	}
	return model.NewFinding("sysctl.dmesg-restrict", "Any user can read the kernel log",
		model.SeverityLow, model.SourceSysctl, model.RemediationReview, opts...)
}

// persist returns the alternative that survives a reboot.
func persist(t *testing.T, setBy string) Action {
	t.Helper()
	fx, err := buildSysctl(sysctlFinding(setBy))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(fx); err != nil {
		t.Fatalf("fix does not validate: %v", err)
	}
	return fx.Actions[0]
}

// Ubuntu links /etc/sysctl.d/99-sysctl.conf to /etc/sysctl.conf, so it is read
// after every drop-in and one written there would change nothing.
func TestPersistEditsTheFileThatOutranksTheDropIn(t *testing.T) {
	a := persist(t, "/etc/sysctl.conf:65")

	if a.Path != "/etc/sysctl.conf" {
		t.Fatalf("path = %q, want /etc/sysctl.conf: a drop-in there would be overridden", a.Path)
	}
	if a.CreateIfMissing {
		t.Error("the origin file exists by definition; creating it would mean the origin was wrong")
	}

	got, err := a.Transform([]byte("# tuning\nkernel.dmesg_restrict = 0\nvm.swappiness = 10\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := "# tuning\nkernel.dmesg_restrict = 1\nvm.swappiness = 10\n"
	if string(got) != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestPersistKeepsTheDropInWhenItStillWins(t *testing.T) {
	a := persist(t, "/etc/sysctl.d/10-distro.conf:1")
	if a.Path != "/etc/sysctl.d/60-hostveil-dmesg-restrict.conf" {
		t.Errorf("path = %q, want the drop-in: 10- is read before 60-", a.Path)
	}
	if strings.Contains(a.Warning, "will have no effect") {
		t.Errorf("this one does take effect: %q", a.Warning)
	}
}

func TestPersistWritesTheDropInWithNoOrigin(t *testing.T) {
	a := persist(t, "")
	if a.Path != "/etc/sysctl.d/60-hostveil-dmesg-restrict.conf" {
		t.Errorf("path = %q, want the drop-in", a.Path)
	}
	if !a.CreateIfMissing {
		t.Error("the drop-in does not exist yet, so the fix has to create it")
	}
}

// A package upgrade replaces files under /usr/lib without a history entry.
func TestPersistDeclinesToEditAPackageOwnedFile(t *testing.T) {
	a := persist(t, "/usr/lib/sysctl.d/99-vendor.conf:3")
	if a.Path != "/etc/sysctl.d/60-hostveil-dmesg-restrict.conf" {
		t.Errorf("path = %q, want the drop-in: /usr/lib is not ours to edit", a.Path)
	}
	if !strings.Contains(a.Warning, "will have no effect") ||
		!strings.Contains(a.Warning, "/usr/lib/sysctl.d/99-vendor.conf") {
		t.Errorf("the warning must name the file that overrides this one: %q", a.Warning)
	}
}

func TestSetSysctlAssignments(t *testing.T) {
	stamp := "\n# by Hostveil\n"
	for _, tc := range []struct {
		name  string
		in    string
		pairs []string
		want  string
	}{
		{
			name: "preserves the left-hand side and replaces everything after the =",
			in:   "  -kernel/dmesg_restrict   = 0   # why\n",
			// sysctl.d has no trailing-comment syntax, so "0   # why" was the
			// whole value.
			pairs: []string{"kernel.dmesg_restrict=1"},
			want:  "  -kernel/dmesg_restrict   = 1\n",
		},
		{
			name:  "rewrites every assignment, the winning one included",
			in:    "kernel.dmesg_restrict = 0\nvm.swappiness = 10\nkernel.dmesg_restrict = 0\n",
			pairs: []string{"kernel.dmesg_restrict=1"},
			want:  "kernel.dmesg_restrict = 1\nvm.swappiness = 10\nkernel.dmesg_restrict = 1\n",
		},
		{
			name:  "appends a key the file does not assign",
			in:    "vm.swappiness = 10\n",
			pairs: []string{"fs.protected_symlinks=1"},
			want:  "vm.swappiness = 10\n\n# by Hostveil\nfs.protected_symlinks = 1\n",
		},
		{
			name:  "rewrites one key and appends the other",
			in:    "fs.protected_symlinks = 0\n",
			pairs: []string{"fs.protected_symlinks=1", "fs.protected_hardlinks=1"},
			want:  "fs.protected_symlinks = 1\n\n# by Hostveil\nfs.protected_hardlinks = 1\n",
		},
		{
			name:  "leaves commented-out assignments alone",
			in:    "# kernel.dmesg_restrict = 0\nkernel.dmesg_restrict = 0\n",
			pairs: []string{"kernel.dmesg_restrict=1"},
			want:  "# kernel.dmesg_restrict = 0\nkernel.dmesg_restrict = 1\n",
		},
		{
			name: "leaves a glob alone and appends the exact key",
			// Rewriting a glob's value would change other parameters.
			in:    "net.ipv4.conf.*.accept_redirects = 1\n",
			pairs: []string{"net.ipv4.conf.all.accept_redirects=0"},
			want:  "net.ipv4.conf.*.accept_redirects = 1\n\n# by Hostveil\nnet.ipv4.conf.all.accept_redirects = 0\n",
		},
		{
			name:  "adds the missing trailing newline before appending",
			in:    "vm.swappiness = 10",
			pairs: []string{"kernel.dmesg_restrict=1"},
			want:  "vm.swappiness = 10\n\n# by Hostveil\nkernel.dmesg_restrict = 1\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := string(setSysctlAssignments([]byte(tc.in), tc.pairs, stamp))
			if got != tc.want {
				t.Errorf("got:\n%q\nwant:\n%q", got, tc.want)
			}
		})
	}
}

func TestSetSysctlAssignmentsIsIdempotent(t *testing.T) {
	stamp := "\n# by Hostveil\n"
	pairs := []string{"kernel.dmesg_restrict=1"}
	once := setSysctlAssignments([]byte("vm.swappiness = 10\n"), pairs, stamp)
	twice := setSysctlAssignments(once, pairs, stamp)
	if string(once) != string(twice) {
		t.Errorf("second apply changed the file:\n%s\n---\n%s", once, twice)
	}
}

func TestReadAfter(t *testing.T) {
	const dropIn = "/etc/sysctl.d/60-hostveil-dmesg-restrict.conf"
	for _, tc := range []struct {
		origin string
		want   bool
	}{
		{"/etc/sysctl.conf", true},
		// Ubuntu's symlink to it.
		{"/etc/sysctl.d/99-sysctl.conf", true},
		{"/etc/sysctl.d/90-local.conf", true},
		{"/etc/sysctl.d/10-distro.conf", false},
		{"/usr/lib/sysctl.d/50-default.conf", false},
		// The same name in another directory is masked, never ordered after.
		{"/usr/lib/sysctl.d/60-hostveil-dmesg-restrict.conf", false},
	} {
		if got := readAfter(tc.origin, dropIn); got != tc.want {
			t.Errorf("readAfter(%q) = %v, want %v", tc.origin, got, tc.want)
		}
	}
}

func TestOriginPath(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"/etc/sysctl.conf:65", "/etc/sysctl.conf"},
		{"/etc/sysctl.d/90-local.conf:1", "/etc/sysctl.d/90-local.conf"},
		// A path may contain a colon.
		{"/etc/odd:name/sysctl.conf:12", "/etc/odd:name/sysctl.conf"},
	} {
		if got := originPath(sysctlFinding(tc.in)); got != tc.want {
			t.Errorf("originPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The checker reads a commented-out block as no block, so the fix has to add one.
func TestACommentedOutLineIsNotAlreadyThere(t *testing.T) {
	f := model.NewFinding("sysctl.module-dccp", "t", model.SeverityLow, model.SourceSysctl, model.RemediationAuto,
		model.WithEvidence("config", "/etc/modprobe.d/hostveil.conf"), model.WithEvidence("module", "dccp"))
	fx, err := buildModuleBlock(f)
	if err != nil {
		t.Fatal(err)
	}
	const line = "install dccp /bin/false\n"
	out, err := fx.Actions[0].Transform([]byte("# " + line))
	if err != nil || string(out) != "# "+line+line {
		t.Errorf("module block: got %q, %v", out, err)
	}
	if again, _ := fx.Actions[0].Transform(out); string(again) != string(out) {
		t.Errorf("a second apply changed the file: %q", again)
	}

	rule := "-w /etc/passwd -p wa -k x"
	out, err = addAuditRules("", []string{rule})([]byte("# " + rule + "\n"))
	if err != nil || string(out) != "# "+rule+"\n"+rule+"\n" {
		t.Errorf("audit rule: got %q, %v", out, err)
	}
}
