package main

import (
	"context"
	"encoding/json"
	"flag"
	"strconv"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

func finding(sev model.Severity, fixed bool) model.Finding {
	f := model.NewFinding("ssh.rootlogin", "t", sev, model.SourceSSH, model.RemediationManual)
	f.Fixed = fixed
	return f
}

// exitCode is the CI contract: wrong here, and every pipeline gate always passes
// or always fails.
func TestExitCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		fs   []model.Finding
		want int
	}{
		{"no findings", nil, 0},
		{"high only", []model.Finding{finding(model.SeverityHigh, false)}, 1},
		{"medium only", []model.Finding{finding(model.SeverityMedium, false)}, 0},
		{"low only", []model.Finding{finding(model.SeverityLow, false)}, 0},
		{
			"a fixed high finding does not gate",
			[]model.Finding{finding(model.SeverityHigh, true)},
			0,
		},
		{
			"one unfixed high finding among fixed ones still gates",
			[]model.Finding{finding(model.SeverityHigh, true), finding(model.SeverityHigh, false)},
			1,
		},
		{
			"medium and low together never gate",
			[]model.Finding{finding(model.SeverityMedium, false), finding(model.SeverityLow, false)},
			0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitCode(model.Report{Findings: tc.fs}); got != tc.want {
				t.Errorf("exitCode = %d, want %d", got, tc.want)
			}
		})
	}
}

// A failed domain contributes no findings, so without its own code a blind scan
// would look like a clean host to CI.
func TestExitCodeReflectsDomainState(t *testing.T) {
	domain := func(st model.ScanState) model.DomainResult {
		return model.DomainResult{Source: model.SourceCompose, State: st}
	}
	for _, tc := range []struct {
		name    string
		fs      []model.Finding
		domains []model.DomainResult
		want    int
	}{
		{"a failed domain is not a clean host", nil, []model.DomainResult{domain(model.ScanError)}, 3},
		{"a skipped domain is ordinary", nil, []model.DomainResult{domain(model.ScanSkipped)}, 0},
		{"a degraded domain is reported and does not gate", nil, []model.DomainResult{domain(model.ScanDegraded)}, 0},
		{"everything ran and found nothing", nil, []model.DomainResult{domain(model.ScanDone)}, 0},
		{
			"findings outrank an incomplete scan",
			[]model.Finding{finding(model.SeverityHigh, false)},
			[]model.DomainResult{domain(model.ScanError)},
			1,
		},
		{
			"one failed domain among healthy ones still counts",
			nil,
			[]model.DomainResult{domain(model.ScanDone), domain(model.ScanError), domain(model.ScanSkipped)},
			3,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := exitCode(model.Report{Findings: tc.fs, Domains: tc.domains})
			if got != tc.want {
				t.Errorf("exitCode = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestParseFlagsTreatsHelpAsSuccess(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		fs := flag.NewFlagSet("scan", flag.ContinueOnError)
		fs.SetOutput(discard{})
		fs.Bool("json", false, "")
		if code := parseFlags(fs, []string{arg}); code != 0 {
			t.Errorf("parseFlags(%q) = %d, want 0", arg, code)
		}
	}
}

func TestParseFlagsRejectsUnknownFlag(t *testing.T) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(discard{})
	fs.Bool("json", false, "")
	if code := parseFlags(fs, []string{"--nope"}); code != 2 {
		t.Errorf("parseFlags(--nope) = %d, want 2", code)
	}
}

func TestParseFlagsCarriesOnWhenValid(t *testing.T) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "")
	if code := parseFlags(fs, []string{"--json"}); code != -1 {
		t.Fatalf("parseFlags = %d, want -1 (carry on)", code)
	}
	if !*jsonOut {
		t.Error("--json was not applied")
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// A leading flag has to reach scan's parser on a terminal as well, or the TUI
// would open and drop it.
func TestResolveCommand(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		interactive bool
		wantCmd     string
		wantArgs    []string
	}{
		{"bare word is the subcommand", []string{"scan", "--json"}, true, "scan", []string{"--json"}},
		{"nothing on a terminal opens the TUI", nil, true, "tui", nil},
		{"nothing when piped prints a scan", nil, false, "scan", nil},

		{"--json on a terminal reaches scan", []string{"--json"}, true, "scan", []string{"--json"}},
		{"--json piped reaches scan", []string{"--json"}, false, "scan", []string{"--json"}},
		{"unknown flag reaches scan to be rejected", []string{"--bogus"}, true, "scan", []string{"--bogus"}},
		{"-v shorthand reaches scan", []string{"-v"}, true, "scan", []string{"-v"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, args := resolveCommand(tc.args, tc.interactive)
			if cmd != tc.wantCmd {
				t.Errorf("cmd = %q, want %q", cmd, tc.wantCmd)
			}
			if len(args) != len(tc.wantArgs) {
				t.Fatalf("args = %v, want %v", args, tc.wantArgs)
			}
			for i := range args {
				if args[i] != tc.wantArgs[i] {
					t.Errorf("args = %v, want %v", args, tc.wantArgs)
				}
			}
		})
	}
}

func TestFlagHandlingDoesNotDependOnTTY(t *testing.T) {
	for _, args := range [][]string{{"--json"}, {"--bogus"}, {"-v", "--no-color"}, {"scan"}} {
		tty, _ := resolveCommand(args, true)
		piped, _ := resolveCommand(args, false)
		if tty != piped {
			t.Errorf("%v dispatches to %q on a terminal but %q when piped", args, tty, piped)
		}
	}
}

// The subcommands are called directly: run() would re-exec under sudo, and a
// valid theme would leave cmdServe listening.
func TestUnknownThemeIsAUsageError(t *testing.T) {
	t.Setenv("HOSTVEIL_NO_SUDO", "1")
	for name, cmd := range map[string]func(context.Context, []string) int{"tui": cmdTUI, "serve": cmdServe} {
		if code := cmd(context.Background(), []string{"--theme", "no-such-theme"}); code != 2 {
			t.Errorf("%s --theme no-such-theme exited %d, want 2", name, code)
		}
	}
}

func TestResolveThemePrefersTheFlag(t *testing.T) {
	t.Setenv(themeEnv, "gruvbox")
	got, err := resolveTheme("nord")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "nord" {
		t.Errorf("resolveTheme = %q, want nord", got.ID)
	}
}

func TestResolveThemeReadsTheEnvironment(t *testing.T) {
	t.Setenv(themeEnv, "tokyonight")
	got, err := resolveTheme("")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "tokyonight" {
		t.Errorf("resolveTheme = %q, want tokyonight", got.ID)
	}
}

// High replaced the older Critical and High levels. The set of findings that
// fails a CI gate must be the same as on the four-level scale, which snapshots on
// disk still hold as ordinals.
func TestTheGateStillMeansWhatItMeant(t *testing.T) {
	for _, tc := range []struct {
		ordinal int
		name    string
		gated   bool
	}{
		{0, "critical", true},
		{1, "high", true},
		{2, "medium", false},
		{3, "low", false},
	} {
		var sev model.Severity
		if err := json.Unmarshal([]byte(strconv.Itoa(tc.ordinal)), &sev); err != nil {
			t.Fatalf("%s (%d) no longer reads at all: %v", tc.name, tc.ordinal, err)
		}
		want := 0
		if tc.gated {
			want = 1
		}
		if got := exitCode(model.Report{Findings: []model.Finding{finding(sev, false)}}); got != want {
			t.Errorf("a finding that was %s exits %d, and used to exit %d; the CI gate moved",
				tc.name, got, want)
		}
	}
}
