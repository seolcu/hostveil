package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	composecheck "github.com/seolcu/hostveil/internal/check/compose"
	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// These tests drive `fix` and `rollback` through a fake Docker daemon and a real
// compose file in a temp directory.

// exposedRedis publishes a datastore on 0.0.0.0, which is compose.ds018: High,
// and Auto-fixable by binding it to loopback.
const exposedRedis = "services:\n  cache:\n    image: redis\n    ports:\n      - \"6379:6379\"\n"

// fixtureHost points newEngine at a temp compose file and a temp state
// directory for the duration of one test, and returns the compose path.
func fixtureHost(t *testing.T) string {
	t.Helper()
	t.Setenv("HOSTVEIL_NO_SUDO", "1")
	path := filepath.Join(t.TempDir(), "docker-compose.yml")
	if err := os.WriteFile(path, []byte(exposedRedis), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()

	// Every engine built here shares one state directory, or a fix applied by
	// `fix` would be invisible to `history`.
	build := func() *core.Engine {
		return core.New(core.Config{
			Registry: check.NewRegistry(composecheck.New()),
			Fixes:    fix.Default(),
			Store:    history.NewStore(stateDir),
			Runner:   checktest.ComposeProjects(map[string]string{"demo": path}),
		})
	}
	origEngine, origEngineWithAI := newEngine, newEngineWithAI
	newEngine = build
	newEngineWithAI = func(bool) *core.Engine { return build() }
	t.Cleanup(func() { newEngine, newEngineWithAI = origEngine, origEngineWithAI })
	return path
}

// withStdin feeds the prompt reader a scripted answer.
func withStdin(t *testing.T, input string) {
	t.Helper()
	origIn, origReader := stdin, promptIn
	stdin, promptIn = strings.NewReader(input), nil
	t.Cleanup(func() { stdin, promptIn = origIn, origReader })
}

func runCmd(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	t.Setenv("HOSTVEIL_NO_SUDO", "1")
	var code int
	out := captureStdout(t, func() { code = fn() })
	return code, out
}

// --- fix ---

func TestFixAppliesAndPrintsTheRollbackID(t *testing.T) {
	path := fixtureHost(t)

	code, out := runCmd(t, func() int {
		return cmdFix(context.Background(), []string{"compose.ds018", "--yes"})
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "Roll it back with: hostveil rollback ") {
		t.Errorf("the outcome must name the rollback ID:\n%s", out)
	}
	after, _ := os.ReadFile(path)
	if !strings.Contains(string(after), "127.0.0.1:6379:6379") {
		t.Errorf("the fix did not reach the file:\n%s", after)
	}
}

func TestFixDecliningTheConfirmationChangesNothing(t *testing.T) {
	path := fixtureHost(t)
	withStdin(t, "n\n")

	code, out := runCmd(t, func() int {
		return cmdFix(context.Background(), []string{"compose.ds018"})
	})
	if code != 0 {
		t.Errorf("declining is not a failure, exit = %d", code)
	}
	if !strings.Contains(out, "Nothing was changed") {
		t.Errorf("the user should be told nothing happened:\n%s", out)
	}
	if after, _ := os.ReadFile(path); string(after) != exposedRedis {
		t.Errorf("the file changed despite a declined confirmation:\n%s", after)
	}
}

func TestFixOnlyAnExplicitYesApplies(t *testing.T) {
	for _, answer := range []string{"", "\n", "no\n", "maybe\n", "Y E S\n"} {
		path := fixtureHost(t)
		withStdin(t, answer)
		_, _ = runCmd(t, func() int { return cmdFix(context.Background(), []string{"compose.ds018"}) })
		if after, _ := os.ReadFile(path); string(after) != exposedRedis {
			t.Errorf("answer %q applied the fix:\n%s", answer, after)
		}
	}
}

// A reader per prompt reads ahead, and the second prompt then sees EOF, which is
// a "no".
func TestTwoPromptsInARowBothGetTheirAnswer(t *testing.T) {
	withStdin(t, "1\ny\n")
	if got := prompt("first: "); got != "1" {
		t.Fatalf("first prompt read %q", got)
	}
	if !promptYesNo("second:") {
		t.Error("the second prompt lost its answer to the first prompt's buffer")
	}
}

func TestFixReportsAnUnknownFinding(t *testing.T) {
	fixtureHost(t)
	code, _ := runCmd(t, func() int {
		return cmdFix(context.Background(), []string{"compose.nosuchthing", "--yes"})
	})
	if code != 1 {
		t.Errorf("exit = %d, want 1 for a finding that is not there", code)
	}
}

func TestFixWithNoArgumentIsAUsageError(t *testing.T) {
	code, _ := runCmd(t, func() int { return cmdFix(context.Background(), nil) })
	if code != 2 {
		t.Errorf("exit = %d, want 2 for a missing finding ID", code)
	}
}

func TestFixAllAppliesOnlyTheSafeOnes(t *testing.T) {
	path := fixtureHost(t)

	code, out := runCmd(t, func() int {
		return cmdFix(context.Background(), []string{"--all", "--yes"})
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "Applied") {
		t.Errorf("the summary should say what was applied:\n%s", out)
	}
	after, _ := os.ReadFile(path)
	if !strings.Contains(string(after), "127.0.0.1:6379:6379") {
		t.Errorf("the auto fix did not reach the file:\n%s", after)
	}
}

// An unattended caller reads the mark and the exit status, so both have to show
// the failure.
func TestFixAllReportsFailureWhenNothingCouldBeApplied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes through a read-only directory, so the fix cannot be made to fail this way")
	}
	path := fixtureHost(t)

	// The fix writes through a temp file beside the target, so a read-only
	// directory stops it at the write, after the backup.
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	code, out := runCmd(t, func() int {
		return cmdFix(context.Background(), []string{"--all", "--yes"})
	})
	if code == 0 {
		t.Errorf("exit = 0 on a batch where every fix failed\n%s", out)
	}
	if strings.Contains(out, "✓") {
		t.Errorf("a failed batch is marked with a tick:\n%s", out)
	}
	if !strings.Contains(out, "failed") {
		t.Errorf("the summary does not say anything failed:\n%s", out)
	}
}

// --- rollback and history ---

func TestHistoryThenRollbackRestoresTheFile(t *testing.T) {
	path := fixtureHost(t)

	if code, out := runCmd(t, func() int {
		return cmdFix(context.Background(), []string{"compose.ds018", "--yes"})
	}); code != 0 {
		t.Fatalf("fix failed: %d\n%s", code, out)
	}

	code, listing := runCmd(t, func() int { return cmdHistory(context.Background(), nil) })
	if code != 0 {
		t.Fatalf("history exit = %d", code)
	}
	id := rollbackIDFrom(t, listing)

	if code, out := runCmd(t, func() int {
		return cmdRollback(context.Background(), []string{id})
	}); code != 0 {
		t.Fatalf("rollback exit = %d\n%s", code, out)
	}
	if after, _ := os.ReadFile(path); string(after) != exposedRedis {
		t.Errorf("rollback did not restore the original:\n%s", after)
	}
}

// Rollback keeps no backup of its own, so overwriting a later edit could not be
// undone.
func TestRollbackDeclinesOverAnExternalEdit(t *testing.T) {
	path := fixtureHost(t)
	if code, _ := runCmd(t, func() int {
		return cmdFix(context.Background(), []string{"compose.ds018", "--yes"})
	}); code != 0 {
		t.Fatal("fix failed")
	}
	_, listing := runCmd(t, func() int { return cmdHistory(context.Background(), nil) })
	id := rollbackIDFrom(t, listing)

	if err := os.WriteFile(path, []byte(exposedRedis+"# edited by hand\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, _ := runCmd(t, func() int { return cmdRollback(context.Background(), []string{id}) })
	if code != 1 {
		t.Errorf("a declined rollback should exit 1, got %d", code)
	}
	after, _ := os.ReadFile(path)
	if !strings.Contains(string(after), "edited by hand") {
		t.Error("the declined rollback discarded the operator's edit anyway")
	}
}

func TestRollbackForceOverridesTheDecline(t *testing.T) {
	path := fixtureHost(t)
	if code, _ := runCmd(t, func() int {
		return cmdFix(context.Background(), []string{"compose.ds018", "--yes"})
	}); code != 0 {
		t.Fatal("fix failed")
	}
	_, listing := runCmd(t, func() int { return cmdHistory(context.Background(), nil) })
	id := rollbackIDFrom(t, listing)

	if err := os.WriteFile(path, []byte(exposedRedis+"# edited by hand\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCmd(t, func() int {
		return cmdRollback(context.Background(), []string{id, "--force"})
	}); code != 0 {
		t.Fatalf("--force exit = %d\n%s", code, out)
	}
	if after, _ := os.ReadFile(path); string(after) != exposedRedis {
		t.Errorf("--force did not restore the backup:\n%s", after)
	}
}

func TestRollbackWithNoIDIsAUsageError(t *testing.T) {
	code, _ := runCmd(t, func() int { return cmdRollback(context.Background(), nil) })
	if code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
}

func TestRollbackOfAnUnknownCheckpointFails(t *testing.T) {
	fixtureHost(t)
	code, _ := runCmd(t, func() int {
		return cmdRollback(context.Background(), []string{"20200101-000000.000-dead-beef"})
	})
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}
}

func TestHistoryOnAFreshHostSaysSo(t *testing.T) {
	fixtureHost(t)
	code, out := runCmd(t, func() int { return cmdHistory(context.Background(), nil) })
	if code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}
	if !strings.Contains(out, "No fixes have been applied yet") {
		t.Errorf("an empty history should say so:\n%s", out)
	}
}

// rollbackIDFrom pulls a checkpoint ID out of what `history` printed.
func rollbackIDFrom(t *testing.T, listing string) string {
	t.Helper()
	const marker = "hostveil rollback "
	i := strings.Index(listing, marker)
	if i < 0 {
		t.Fatalf("history printed no rollback command:\n%s", listing)
	}
	rest := listing[i+len(marker):]
	if j := strings.IndexAny(rest, "] \n"); j >= 0 {
		rest = rest[:j]
	}
	if rest == "" {
		t.Fatalf("could not read a checkpoint ID from:\n%s", listing)
	}
	return rest
}

// The TUI and the dashboard show both on the screen that asks for the answer.
func TestPreviewSaysWhatToCheckAndWhatCannotBeUndone(t *testing.T) {
	p := model.FixPreview{Actions: []model.ActionPreview{{
		Type: "edit", Label: "l", Diff: "d", CheckFirst: "Log in with a key first.", Irreversible: true,
	}}}
	out := captureStdout(t, func() { printPreview(model.Finding{ID: "ssh.rootlogin"}, p, 0) })
	for _, want := range []string{"Before you apply: Log in with a key first.", "cannot roll this back"} {
		if !strings.Contains(out, want) {
			t.Errorf("the preview does not say %q:\n%s", want, out)
		}
	}
}

func TestFixRefusesAnAlternativeThatDoesNotExist(t *testing.T) {
	path := fixtureHost(t)
	code, _ := runCmd(t, func() int {
		return cmdFix(context.Background(), []string{"compose.ds018", "--action", "2", "--yes"})
	})
	if code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}
	if after, _ := os.ReadFile(path); string(after) != exposedRedis {
		t.Errorf("another alternative was applied instead:\n%s", after)
	}
}
