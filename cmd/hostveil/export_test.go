package main

import (
	"context"
	"strings"
	"testing"
)

func TestExportRequiresFormat(t *testing.T) {
	fixtureHost(t)
	code, _ := runCmd(t, func() int {
		return cmdExport(context.Background(), nil)
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2 (usage error) for a missing --format", code)
	}
}

func TestExportMarkdownToStdoutDescribesTheFinding(t *testing.T) {
	fixtureHost(t)
	code, out := runCmd(t, func() int {
		return cmdExport(context.Background(), []string{"--format", "markdown"})
	})
	// The fixture has an unfixed High finding, which exits 1 as it does for scan.
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (unfixed High finding)\n%s", code, out)
	}
	if !strings.Contains(out, "# Hostveil security report") {
		t.Errorf("stdout is not the Markdown report:\n%s", out)
	}
	if !strings.Contains(out, "compose.ds018") && !strings.Contains(out, "Database is open") {
		t.Errorf("the exposed-redis finding is missing from the export:\n%s", out)
	}
}
