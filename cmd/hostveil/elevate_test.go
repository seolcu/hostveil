package main

import "testing"

func TestNeedsRoot(t *testing.T) {
	cases := map[string]bool{
		"scan":      true,
		"tui":       true,
		"fix":       true,
		"serve":     true,
		"web":       true,
		"explain":   true,
		"rollback":  true,
		"history":   true,
		"update":    true,
		"uninstall": true,
		"version":   false,
		"help":      false,
		"":          false,
		"bogus":     false,
	}
	for cmd, want := range cases {
		if got := needsRoot(cmd); got != want {
			t.Errorf("needsRoot(%q) = %v, want %v", cmd, got, want)
		}
	}
}

func TestAlreadyElevatedFiresOnWhatSudoActuallySets(t *testing.T) {
	// sudo sets SUDO_USER even when the target account is not root.
	t.Setenv("HOSTVEIL_ELEVATED", "")
	t.Setenv("SUDO_USER", "operator")
	if !alreadyElevated() {
		t.Error("SUDO_USER means sudo has already run; elevating again loops")
	}
}

func TestAlreadyElevatedStillHonoursTheDocumentedVariable(t *testing.T) {
	t.Setenv("SUDO_USER", "")
	t.Setenv("HOSTVEIL_ELEVATED", "1")
	if !alreadyElevated() {
		t.Error("HOSTVEIL_ELEVATED is documented and a wrapper may set it")
	}
}

func TestAnOrdinaryShellIsNotAlreadyElevated(t *testing.T) {
	t.Setenv("HOSTVEIL_ELEVATED", "")
	t.Setenv("SUDO_USER", "")
	if alreadyElevated() {
		t.Error("a plain shell has neither variable set")
	}
}
