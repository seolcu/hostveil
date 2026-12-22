package platform

import "testing"

func TestIsNonLoginShell(t *testing.T) {
	for _, tc := range []struct {
		shell string
		want  bool
		why   string
	}{
		{"/usr/sbin/nologin", true, "Debian, Ubuntu"},
		{"/sbin/nologin", true, "RHEL, Fedora"},
		{"/usr/bin/nologin", true, "Arch"},
		{"/run/current-system/sw/bin/nologin", true, "NixOS"},
		{"/usr/local/sbin/nologin", true, "hand-built"},
		{"nologin", true, "no path at all"},

		{"/bin/false", true, ""},
		{"/usr/bin/false", true, ""},
		{"/bin/true", true, "exits successfully and immediately"},
		{"", true, "no shell recorded"},
		{"   ", true, "whitespace only"},
		{"  /usr/sbin/nologin  ", true, "passwd fields can carry stray space"},

		{"/bin/bash", false, ""},
		{"/bin/sh", false, ""},
		{"/usr/bin/zsh", false, ""},
		{"/usr/bin/fish", false, ""},
		{"/bin/falsehood", false, "substring only"},
		{"/usr/bin/nologind", false, "substring only"},
		{"/opt/truecrypt/bin/truecrypt", false, "substring only"},
	} {
		if got := IsNonLoginShell(tc.shell); got != tc.want {
			t.Errorf("IsNonLoginShell(%q) = %v, want %v (%s)", tc.shell, got, tc.want, tc.why)
		}
	}
}
