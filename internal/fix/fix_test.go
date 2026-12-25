package fix

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/fix/fixtest"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// This enumerates the registry, so a new registration cannot slip in unvalidated.
func TestEveryRegisteredFixIsValid(t *testing.T) {
	r := Default()
	for _, id := range r.Patterns() {
		// A glob has no single representative finding to build from, and a "cve.*"
		// one would match the per-CVE findings the registry declines.
		if strings.ContainsAny(id, "*?") {
			t.Errorf("glob pattern %q has no representative finding; register an exact ID, or extend this test", id)
			continue
		}
		f := fixtest.Finding(id)
		fx, ok, err := r.Build(f)
		if err != nil {
			t.Errorf("%s: build error: %v", id, err)
			continue
		}
		if !ok {
			t.Errorf("%s: no fix registered", id)
			continue
		}
		if err := Validate(fx); err != nil {
			t.Errorf("%s: %v", id, err)
		}
		if !fx.Kind.IsFixable() {
			t.Errorf("%s: kind %v is not fixable", id, fx.Kind)
		}
	}
}

// TestKnownUnregisteredFindings pins the findings that have no fix for a reason
// recorded in Default's doc comment. Registering one means removing its entry from
// declineReasons.
func TestKnownUnregisteredFindings(t *testing.T) {
	r := Default()
	for _, id := range DeclinedIDs() {
		if r.Has(id) {
			t.Errorf("%s has a registered fix, but is declined with the reason %q", id, WhyNoFix(id))
		}
	}
}

// A stale entry would claim a checker's caution for a fix that is gone.
func TestCheckerDeclaresReviewNamesRegisteredFixes(t *testing.T) {
	r := Default()
	for id := range checkerDeclaresReview {
		if !r.Has(id) {
			t.Errorf("checkerDeclaresReview names %s, which has no registered fix", id)
		}
		fx, ok, err := r.Build(fixtest.Finding(id))
		if err != nil || !ok {
			t.Errorf("%s: build ok=%v err=%v", id, ok, err)
			continue
		}
		if fx.EffectiveKind() != model.RemediationReview {
			t.Errorf("%s is floored to Review but the registry reports %v", id, fx.EffectiveKind())
		}
	}
}

// Both halves in one test, because a "cve.*" glob would satisfy the first and
// break the second.
func TestCVERollupIsFixableButPerCVEIsNot(t *testing.T) {
	r := Default()
	if !r.Has("cve.outdated-image") {
		t.Error("the per-image rollup should have a registered fix")
	}
	for _, id := range []string{"cve.cve-2021-1234", "cve.cve-2024-9999"} {
		if r.Has(id) {
			t.Errorf("%s matched a fix; a per-CVE finding must never resolve to one", id)
		}
	}
}

// The second alternative is for anyone who cannot take a restart now, at the cost
// of not remediating yet.
func TestRepullFixHasTwoIndependentAlternatives(t *testing.T) {
	fx, ok, err := Default().Build(fixtest.Finding("cve.outdated-image"))
	if err != nil || !ok {
		t.Fatalf("build: ok=%v err=%v", ok, err)
	}
	if fx.Kind != model.RemediationReview {
		t.Errorf("kind = %v, want Review; exec fixes are never Auto", fx.Kind)
	}
	if len(fx.Actions) != 2 {
		t.Fatalf("expected 2 alternatives, got %d", len(fx.Actions))
	}
	if len(fx.Actions[0].Commands) != 2 {
		t.Errorf("pull-and-recreate should be one action of 2 commands, got %d", len(fx.Actions[0].Commands))
	}
	if len(fx.Actions[1].Commands) != 1 {
		t.Errorf("pull-only should be a single command, got %d", len(fx.Actions[1].Commands))
	}
	for i, a := range fx.Actions {
		if a.Kind != ActionExec {
			t.Errorf("action %d is not an exec", i)
		}
		// The preview is the only place a user learns there is no checkpoint.
		if !strings.Contains(a.Warning, noRollback) {
			t.Errorf("action %d warning does not mention the absence of rollback: %q", i, a.Warning)
		}
	}
}

// applyExec has no working directory, so a bare "docker compose" would resolve
// against whatever directory the daemon runs in.
func TestRepullFixTargetsTheComposeFile(t *testing.T) {
	f := fixtest.Finding("cve.outdated-image")
	fx, _, err := Default().Build(f)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range fx.Actions {
		for j, cmd := range a.Commands {
			idx := slices.Index(cmd, "-f")
			if idx < 0 || idx+1 >= len(cmd) {
				t.Errorf("action %d command %d has no -f: %v", i, j, cmd)
				continue
			}
			if cmd[idx+1] != f.Metadata["file"] {
				t.Errorf("action %d command %d targets %q, want %q", i, j, cmd[idx+1], f.Metadata["file"])
			}
			// The bare name from the compose file, never f.Service.
			if cmd[len(cmd)-1] != f.Metadata["service"] {
				t.Errorf("action %d command %d does not end with the bare service: %v", i, j, cmd)
			}
		}
	}
}

// A pull on a digest changes nothing, and a build error is how classify learns
// there is no fix.
func TestRepullRefusesDigestPinnedImages(t *testing.T) {
	f := model.NewFinding("cve.outdated-image", "t", model.SeverityHigh,
		model.SourceCVE, model.RemediationManual,
		model.WithService("app"),
		model.WithMetadata("file", "/tmp/docker-compose.yml"),
		model.WithMetadata("service", "app"),
		model.WithEvidence("reference", "digest"),
	)
	if _, _, err := Default().Build(f); err == nil {
		t.Error("expected a build error for a digest-pinned image")
	}
}

func TestMemLimitFixOffersSeveralValues(t *testing.T) {
	fx, ok, err := Default().Build(fixtest.Finding("compose.ds010"))
	if err != nil || !ok {
		t.Fatalf("build: ok=%v err=%v", ok, err)
	}
	if fx.Kind != model.RemediationReview {
		t.Errorf("kind = %v, want Review", fx.Kind)
	}
	if len(fx.Actions) < 2 {
		t.Fatalf("expected >= 2 alternatives, got %d", len(fx.Actions))
	}
	in := []byte("services:\n  app:\n    image: myapp\n")
	seen := map[string]bool{}
	for i, a := range fx.Actions {
		out, err := a.Transform(in)
		if err != nil {
			t.Fatalf("action %d: %v", i, err)
		}
		if !strings.Contains(string(out), "mem_limit") {
			t.Errorf("action %d did not set mem_limit: %s", i, out)
		}
		// Each alternative must be a distinct edit.
		if seen[string(out)] {
			t.Errorf("action %d produced an output identical to an earlier alternative", i)
		}
		seen[string(out)] = true

		if again, _ := a.Transform(in); string(again) != string(out) {
			t.Errorf("action %d transform is not deterministic", i)
		}
	}
}

func TestEditTransformIsDeterministic(t *testing.T) {
	fx, _, err := Default().Build(fixtest.Finding("compose.ds006"))
	if err != nil {
		t.Fatal(err)
	}
	in := []byte("services:\n  app:\n    image: myapp\n")
	out, err := fx.Actions[0].Transform(in)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) == string(in) {
		t.Error("transform made no change")
	}
	out2, _ := fx.Actions[0].Transform(in)
	if string(out) != string(out2) {
		t.Error("transform is not deterministic")
	}
}

// Only ever removing bits is what makes this fix safe unattended.
func TestTightenOnlyRemovesBits(t *testing.T) {
	cases := []struct {
		current, mask, want fs.FileMode
		why                 string
	}{
		{0o666, 0o644, 0o644, "world-writable stripped to the rule"},
		{0o644, 0o640, 0o640, "other-read stripped"},
		{0o604, 0o640, 0o600, "must NOT become 0640, that would grant group read"},
		{0o600, 0o640, 0o600, "already stricter than the rule is left alone"},
		{0o400, 0o644, 0o400, "stricter in every bit, untouched"},
	}
	for _, c := range cases {
		if got := tighten(c.current, c.mask); got != c.want {
			t.Errorf("tighten(%#o, %#o) = %#o, want %#o; %s", c.current, c.mask, got, c.want, c.why)
		}
		if got := tighten(c.current, c.mask); got&^c.current != 0 {
			t.Errorf("tighten(%#o, %#o) = %#o added bits %#o", c.current, c.mask, got, got&^c.current)
		}
	}
}

// The checker judged the file on its permission bits, so only those may change.
func TestTightenPreservesSpecialBits(t *testing.T) {
	got := tighten(fs.ModeSetuid|fs.ModeSticky|0o666, 0o644)
	if got&fs.ModeSetuid == 0 || got&fs.ModeSticky == 0 {
		t.Errorf("tighten dropped special bits: %v", got)
	}
	if got.Perm() != 0o644 {
		t.Errorf("perm = %#o, want 0644", got.Perm())
	}
}

// planModes compares tighten's result against the full fs.FileMode, so dropping
// the type bit would checkpoint and chmod a compliant directory.
func TestTightenPreservesModeDir(t *testing.T) {
	if got := tighten(fs.ModeDir|0o777, 0o700); got != fs.ModeDir|0o700 {
		t.Errorf("tighten(d0777, 0700) = %v, want d0700", got)
	}
	compliant := fs.ModeDir | 0o700
	if got := tighten(compliant, 0o700); got != compliant {
		t.Errorf("tighten(%v, 0700) = %v, want it unchanged", compliant, got)
	}
}

func TestFilePermsFixIsAutoAndModeShaped(t *testing.T) {
	f := model.NewFinding("fileperms.hostkey", "t", model.SeverityHigh,
		model.SourceFilePerms, model.RemediationAuto,
		model.WithEvidence("paths", strings.Join(
			[]string{"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key"},
			model.PathListSeparator)),
		model.WithEvidence("expected", "0640"),
	)
	fx, ok, err := Default().Build(f)
	if err != nil || !ok {
		t.Fatalf("build: ok=%v err=%v", ok, err)
	}
	if fx.Kind != model.RemediationAuto {
		t.Errorf("kind = %v, want Auto", fx.Kind)
	}
	if err := Validate(fx); err != nil {
		t.Fatal(err)
	}
	a := fx.Actions[0]
	if a.Kind != ActionMode {
		t.Fatalf("action kind = %v, want ActionMode", a.Kind)
	}
	if len(a.Paths) != 2 {
		t.Errorf("paths = %v, want both host keys", a.Paths)
	}
	if got := a.Mode(0o644); got != 0o640 {
		t.Errorf("Mode(0644) = %#o, want 0640", got)
	}
}

func TestFilePermsFixRefusesIncompleteEvidence(t *testing.T) {
	for _, ev := range []map[string]string{
		{"expected": "0640"},     // no paths
		{"paths": "/etc/shadow"}, // no expected mode
		{"paths": "/etc/shadow", "expected": "not-a-mode"},
	} {
		f := model.NewFinding("fileperms.shadow", "t", model.SeverityHigh,
			model.SourceFilePerms, model.RemediationAuto)
		for k, v := range ev {
			model.WithEvidence(k, v)(&f)
		}
		if _, _, err := Default().Build(f); err == nil {
			t.Errorf("expected a build error for evidence %v", ev)
		}
	}
}

// A path may contain ", ", which separates the human-readable "files" evidence.
func TestFilePermsFixHandlesPathsContainingTheHumanSeparator(t *testing.T) {
	want := []string{"/home/me/logs, old/config.json", "/etc/plain"}
	f := model.NewFinding("fileperms.shadow", "t", model.SeverityHigh,
		model.SourceFilePerms, model.RemediationAuto,
		model.WithEvidence("paths", strings.Join(want, model.PathListSeparator)),
		model.WithEvidence("expected", "0600"),
	)

	fx, ok, err := Default().Build(f)
	if err != nil || !ok {
		t.Fatalf("build: ok=%v err=%v", ok, err)
	}
	got := fx.Actions[0].Paths
	if len(got) != len(want) {
		t.Fatalf("paths = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("path %d = %q, want %q", i, got[i], want[i])
		}
	}
}

// Re-resolving a floating tag may pick up a fix for the CVE, and Hostveil cannot
// confirm that it did, so the Benefit must not promise it.
func TestOutdatedImageBenefitDoesNotOverpromise(t *testing.T) {
	fx, ok, err := Default().Build(fixtest.Finding("cve.outdated-image"))
	if err != nil || !ok {
		t.Fatalf("build: ok=%v err=%v", ok, err)
	}
	if len(fx.Actions) != 2 {
		t.Fatalf("cve.outdated-image has %d actions, want 2", len(fx.Actions))
	}

	pullNow := fx.Actions[0].Benefit
	if !strings.Contains(pullNow, "may") {
		t.Errorf("action 0's Benefit does not use non-guarantee language: %q", pullNow)
	}
	if strings.Contains(pullNow, "will fix") || strings.Contains(pullNow, "fixes the") {
		t.Errorf("action 0's Benefit oversells the fix as guaranteed: %q", pullNow)
	}

	downloadOnly := fx.Actions[1].Benefit
	if !strings.Contains(downloadOnly, "read the release notes first") {
		t.Errorf("action 1's Benefit does not explain it lets the operator inspect before committing: %q", downloadOnly)
	}
}

// Without its own timeout the pull is killed after platform.DefaultTimeout, which
// a large image exceeds.
func TestImagePullsOutlastTheDefaultTimeout(t *testing.T) {
	fx, ok, err := Default().Build(fixtest.Finding("cve.outdated-image"))
	if err != nil || !ok {
		t.Fatalf("build: ok=%v err=%v", ok, err)
	}
	for _, a := range fx.Actions {
		if a.Timeout <= platform.DefaultTimeout {
			t.Errorf("%q has timeout %v, want more than %v", a.Label, a.Timeout, platform.DefaultTimeout)
		}
	}
}
