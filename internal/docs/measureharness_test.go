package docs

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// check.py accepts leftover changes when a Review fix without a checkpoint was
// applied. Counting a fix that was only listed, or that failed, would switch the
// rollback claim off.
func TestTheHarnessCountsOnlyAppliedReviewFixes(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	run := readRepoFile(t, filepath.Join("scripts", "measure", "run.sh"))
	body := regexp.MustCompile(`(?ms)^checkpoint_count\(\).*?^apply_reviewed\(\) \{.*?^\}`).FindString(run)
	if body == "" {
		t.Fatal("scripts/measure/run.sh no longer defines apply_reviewed")
	}

	work := t.TempDir()
	// Two applied fixes, one of them with a checkpoint, one that failed and one
	// individual-only fix, in the words of cmd/hostveil/fix.go.
	script := `set -euo pipefail
say() { :; }
hostveil() {
  if [ "$1" = history ]; then
    if [ -e "$WORK/applied" ]; then echo "[rollback: hostveil rollback 20260101-000000.0-1-a]"; fi
    return 0
  fi
  touch "$WORK/applied"
  cat <<'EOF'
And 3 Review fixes, using the first alternative of each:
  • ssh.passwordauth: a
  • updates.disabled: b
  • firewall.inactive: c

✗ Applied 2, 1 failed.
  ✗ firewall.inactive: no route

1 fixes can break a service that relies on the old setting, so --all leaves them out.
  • hostveil fix compose.ds016 --service web
    d
EOF
  return 1
}
` + body + "\napply_reviewed\n"
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "WORK="+work)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apply_reviewed: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(work, "reviewed.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"applied":2,"left_a_checkpoint":1,"not_reversible":1}`
	if strings.TrimSpace(string(got)) != want {
		t.Errorf("reviewed.json = %s, want %s", got, want)
	}
}
