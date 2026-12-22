package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A usage error must exit before sudo is reached, so a typo does not cost a
// password. The real binary runs with a stub `sudo` on PATH that writes a file if
// it is called.
func TestABadFlagCostsNoPassword(t *testing.T) {
	bin := buildHostveil(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "sudo-was-called")
	stubSudo(t, dir, marker)

	for _, args := range [][]string{
		{"--no-such-flag"},         // routed to scan, which is root-benefiting
		{"scan", "--no-such-flag"}, // and named explicitly
		{"fix", "--no-such-flag"},
		{"serve", "--no-such-flag"},
	} {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()

		if _, statErr := os.Stat(marker); statErr == nil {
			t.Errorf("%v: sudo was invoked for a command that then failed on a usage error:\n%s", args, out)
			_ = os.Remove(marker)
		}
		if err == nil {
			t.Errorf("%v exited 0:\n%s", args, out)
		}
		if !strings.Contains(string(out), "no-such-flag") {
			t.Errorf("%v: the usage error does not name the bad flag:\n%s", args, out)
		}
	}
}

// Without this, the test above would also pass on a binary that never elevates.
func TestASoundCommandStillAsksForRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("already root; there is nothing to elevate to")
	}
	bin := buildHostveil(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "sudo-was-called")
	stubSudo(t, dir, marker)

	cmd := exec.Command(bin, "scan", "--only", "sysctl")
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, _ := cmd.CombinedOutput()

	if _, statErr := os.Stat(marker); statErr != nil {
		t.Errorf("a valid command did not elevate, so plain `hostveil` no longer behaves like `sudo hostveil`:\n%s", out)
	}
}

func TestAMissingSudoSaysSoRatherThanGoingQuiet(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("already root; elevation is not attempted at all")
	}
	bin := buildHostveil(t)
	empty := t.TempDir() // a PATH with no sudo in it

	cmd := exec.Command(bin, "scan", "--only", "sysctl")
	cmd.Env = append(os.Environ(), "PATH="+empty)
	out, _ := cmd.CombinedOutput()

	if !strings.Contains(string(out), "no sudo on PATH") {
		t.Errorf("Hostveil ran unprivileged without saying why:\n%s", out)
	}
}

// A command that calls parseFlags directly and never elevates runs unprivileged
// and fails halfway through.
func TestNoCommandParsesFlagsWithoutElevating(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	// A command may parse on its own if it also elevates on its own. `update
	// --check` needs that, because it does not need root.
	direct := map[string][]string{}
	elevates := map[string]bool{}
	var checked int
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") ||
			name == "parseflags.go" || name == "elevate.go" {
			continue
		}
		file, perr := parser.ParseFile(fset, name, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", name, perr)
		}
		checked++
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			switch id.Name {
			case "maybeElevate":
				elevates[name] = true
			case "parseFlags":
				direct[name] = append(direct[name], fset.Position(call.Pos()).String())
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no command files were read; the walk is looking in the wrong place")
	}
	for name, at := range direct {
		if !elevates[name] {
			t.Errorf("%s calls parseFlags directly at %s and never calls maybeElevate; "+
				"use parseAndElevate, or the command parses its flags and never asks for root",
				name, strings.Join(at, ", "))
		}
	}
}

func buildHostveil(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "hostveil")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// stubSudo writes a `sudo` that records that it was called and exits.
func stubSudo(t *testing.T, dir, marker string) {
	t.Helper()
	script := "#!/bin/sh\ntouch " + marker + "\nexit 0\n"
	path := filepath.Join(dir, "sudo")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}
