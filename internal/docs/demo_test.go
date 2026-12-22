package docs

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// run.sh prints one fixed dashboard address. vagrant-libvirt can bind only IPv6
// when IPv4 8787 is taken and still report success, and auto-correct picks
// another port. Either way the printed URL reaches the wrong process.
func TestDemoDashboardPortStaysTruthful(t *testing.T) {
	vf := readRepoFile(t, filepath.Join("demo", "Vagrantfile"))
	if !strings.Contains(vf, `guest: 8787, host: 8787, auto_correct: false`) {
		t.Fatal("demo/Vagrantfile must keep guest and host port 8787 fixed and disable silent auto-correction")
	}

	run := readRepoFile(t, filepath.Join("demo", "run.sh"))
	preflight := strings.Index(run, "    require_free_web_port\n")
	up := strings.Index(run, "    vagrant up\n")
	if preflight < 0 || up < 0 || preflight > up {
		t.Fatal("demo/run.sh must reject an occupied 8787 before vagrant up starts the VM")
	}
	if !strings.Contains(run, "    clear_stale_forward\n") ||
		!strings.Contains(run, `index($0, " -L *:8787:")`) {
		t.Fatal("demo/run.sh must clear this checkout's stale libvirt SSH port forward before boot")
	}
}

// homelab has no .sh suffix, so a search for *.sh would skip it.
func TestDemoHelperIsValidShell(t *testing.T) {
	for _, name := range []string{"run.sh", "provision.sh", "homelab"} {
		path := filepath.Join(repoRoot(t), "demo", name)
		if out, err := exec.Command("bash", "-n", path).CombinedOutput(); err != nil {
			t.Errorf("bash -n demo/%s: %v\n%s", name, err, out)
		}
	}
}

// A Go older than go.mod's directive makes the VM's build download another
// toolchain, which fails without internet.
func TestDemoProvisionsTheGoThatGoModAsksFor(t *testing.T) {
	mod := regexp.MustCompile(`(?m)^go (\S+)$`).FindStringSubmatch(readRepoFile(t, "go.mod"))
	prov := regexp.MustCompile(`(?m)^GO_VERSION=(\S+)$`).FindStringSubmatch(
		readRepoFile(t, filepath.Join("demo", "provision.sh")))
	if mod == nil || prov == nil {
		t.Fatalf("could not read the Go version (go.mod: %v, provision.sh: %v)", mod != nil, prov != nil)
	}
	if goVersionLess(prov[1], mod[1]) {
		t.Errorf("demo/provision.sh installs Go %s, older than go.mod's %s", prov[1], mod[1])
	}
}

func goVersionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}
