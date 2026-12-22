package compose

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/platform"
)

func writeCompose(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const goodStack = "services:\n  app:\n    image: myapp\n    privileged: true\n"

// A skipped stack must not score as an audited one.
func TestAnUnparseableProjectDegradesTheDomain(t *testing.T) {
	dir := t.TempDir()
	good := writeCompose(t, dir, "good.yml", goodStack)
	bad := writeCompose(t, dir, "bad.yml", "services:\n  app:\n    ports: [ {{{ ]\n")

	r := checktest.ComposeProjects(map[string]string{"good": good, "bad": bad})
	findings, err := (&Checker{}).Check(context.Background(), platform.Env{Runner: r})

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected a PartialError, got %v", err)
	}
	if !strings.Contains(partial.Reason, bad) {
		t.Errorf("the reason should name the unparseable file: %q", partial.Reason)
	}
	if partial.Covered != 1 || partial.Total != 2 {
		t.Errorf("coverage = %d/%d, want 1/2", partial.Covered, partial.Total)
	}
	var sawPrivileged bool
	for _, f := range findings {
		if f.ID == "compose.ds001" {
			sawPrivileged = true
		}
	}
	if !sawPrivileged {
		t.Error("findings from the project that parsed must be kept")
	}
}

func TestAllProjectsParsingIsNotDegraded(t *testing.T) {
	dir := t.TempDir()
	good := writeCompose(t, dir, "good.yml", goodStack)

	r := checktest.ComposeProjects(map[string]string{"good": good})
	if _, err := (&Checker{}).Check(context.Background(), platform.Env{Runner: r}); err != nil {
		t.Errorf("a fully parseable host must not degrade: %v", err)
	}
}

// docker sometimes lists a project with no config file. Nothing was left unread.
func TestAProjectWithNoConfigFileIsNotPartialCoverage(t *testing.T) {
	r := checktest.ComposeProjects(map[string]string{"orphan": ""})
	if _, err := (&Checker{}).Check(context.Background(), platform.Env{Runner: r}); err != nil {
		t.Errorf("a project with no config file must not degrade: %v", err)
	}
}
