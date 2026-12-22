package updates

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
)

// apt reads every fragment in lexical order and the last assignment wins, so
// 20auto-upgrades enabling the option does not decide it here.
func TestAptReadsTheOptionAptWouldRead(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "20auto-upgrades"), `APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
`)
	write(t, filepath.Join(dir, "99-disable-auto-upgrades"), `APT::Periodic::Unattended-Upgrade "0";
`)

	c := &Checker{
		AptConfigPath:  filepath.Join(dir, "20auto-upgrades"),
		AptConfDirPath: dir,
	}
	env := checktest.New().Also("apt-config", "unattended-upgrade", "apt").
		Script(`APT::Periodic::Unattended-Upgrade "0";`+"\n",
			"apt-config", "dump", "APT::Periodic::Unattended-Upgrade").Env()

	// The unlisted pending updates are a gap in the other half of the domain.
	fs, _ := c.auditApt(context.Background(), env)
	var got model.Finding
	for _, f := range fs {
		if f.ID == "updates.disabled" {
			got = f
		}
	}
	if got.ID == "" {
		t.Fatal("unattended upgrades are switched off by the last fragment apt reads, and the domain reported nothing")
	}
	if want := filepath.Join(dir, "99-disable-auto-upgrades"); got.Evidence["set-by"] != want {
		t.Errorf("set-by = %q, want %q; the fix has to edit the file whose assignment apt reads last",
			got.Evidence["set-by"], want)
	}
	if got.Evidence["config"] != got.Evidence["set-by"] {
		t.Errorf("the fix is pointed at %q while %q is what decides", got.Evidence["config"], got.Evidence["set-by"])
	}
}

func TestTheOrdinaryAptHostStillPointsAtTheConventionalFile(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "20auto-upgrades")
	write(t, conf, `APT::Periodic::Unattended-Upgrade "0";`+"\n")

	c := &Checker{AptConfigPath: conf, AptConfDirPath: dir}
	env := checktest.New().Also("apt-config", "unattended-upgrade", "apt").
		Script(`APT::Periodic::Unattended-Upgrade "0";`+"\n",
			"apt-config", "dump", "APT::Periodic::Unattended-Upgrade").Env()

	// The unlisted pending updates are a gap in the other half of the domain.
	fs, _ := c.auditApt(context.Background(), env)
	for _, f := range fs {
		if f.ID != "updates.disabled" {
			continue
		}
		if f.Evidence["config"] != conf {
			t.Errorf("config = %q, want the conventional file %q", f.Evidence["config"], conf)
		}
		return
	}
	t.Fatal("no updates.disabled finding on a host with unattended upgrades switched off")
}

// A host with no apt-config is not a host with the option unset.
func TestWithoutAptConfigTheSingleFileIsTheFallback(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "20auto-upgrades")
	write(t, conf, `APT::Periodic::Unattended-Upgrade "1";`+"\n")

	c := &Checker{AptConfigPath: conf, AptConfDirPath: dir}
	env := checktest.New().Also("unattended-upgrade", "apt").Env() // no apt-config

	// The unlisted pending updates are a gap in the other half of the domain.
	fs, _ := c.auditApt(context.Background(), env)
	for _, f := range fs {
		if f.ID == "updates.disabled" {
			t.Error("the fallback read the file as disabled when it says \"1\"")
		}
	}
}

// Naming a file apt never opens would send the fix to edit it.
func TestAFragmentAptIgnoresIsNotTheWinner(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "20auto-upgrades"), `APT::Periodic::Unattended-Upgrade "0";`+"\n")
	write(t, filepath.Join(dir, "99-disable.dpkg-dist"), `APT::Periodic::Unattended-Upgrade "0";`+"\n")
	write(t, filepath.Join(dir, "99-backup~"), `APT::Periodic::Unattended-Upgrade "0";`+"\n")

	if got, want := aptOrigin(dir), filepath.Join(dir, "20auto-upgrades"); got != want {
		t.Errorf("aptOrigin = %q, want %q; apt does not read the other two", got, want)
	}
}

func TestAptOriginIgnores50UnattendedUpgradesAndMatchesBlockSyntax(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "20auto-upgrades"), `APT::Periodic::Unattended-Upgrade "0";`+"\n")
	write(t, filepath.Join(dir, "50unattended-upgrades"), `Unattended-Upgrade::Allowed-Origins {
	"${distro_id}:${distro_codename}";
};
Unattended-Upgrade::Automatic-Reboot "false";
`)

	if got, want := aptOrigin(dir), filepath.Join(dir, "20auto-upgrades"); got != want {
		t.Errorf("aptOrigin = %q, want %q; 50unattended-upgrades does not assign APT::Periodic::Unattended-Upgrade", got, want)
	}

	write(t, filepath.Join(dir, "90periodic"), "APT::Periodic {\n\tUnattended-Upgrade \"0\";\n};\n")
	if got, want := aptOrigin(dir), filepath.Join(dir, "90periodic"); got != want {
		t.Errorf("aptOrigin = %q, want %q for braced APT::Periodic block", got, want)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// apt reads apt.conf after every fragment in apt.conf.d.
func TestAptConfWinsOverTheFragments(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "apt.conf.d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "20auto-upgrades"), `APT::Periodic::Unattended-Upgrade "1";`+"\n")
	write(t, filepath.Join(root, "apt.conf"), `APT::Periodic::Unattended-Upgrade "0";`+"\n")
	if got, want := aptOrigin(dir), filepath.Join(root, "apt.conf"); got != want {
		t.Errorf("aptOrigin = %q, want %q", got, want)
	}

	c := &Checker{AptConfigPath: filepath.Join(dir, "20auto-upgrades"), AptConfDirPath: dir}
	env := checktest.New().Script(`APT::Periodic::Unattended-Upgrade "0";`+"\n",
		"apt-config", "dump", "APT::Periodic::Unattended-Upgrade").Env()
	fs, _ := c.auditApt(context.Background(), env)
	f := find(t, fs, "updates.disabled")
	if !strings.Contains(f.HowToFix, filepath.Join(root, "apt.conf")) || strings.Contains(f.HowToFix, "20auto-upgrades") {
		t.Errorf("the instruction names a file that does not decide: %s", f.HowToFix)
	}
}
