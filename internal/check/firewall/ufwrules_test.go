package firewall

import "testing"

const ufwVerbose = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
6379/tcp                   DENY IN     Anywhere
5432                       ALLOW IN    10.0.0.0/8
22/tcp                     ALLOW IN    Anywhere
80,443/tcp                 ALLOW IN    Anywhere
6000:6007/tcp              ALLOW IN    Anywhere
6379/tcp (v6)              DENY IN     Anywhere (v6)
22/tcp (v6)                ALLOW IN    Anywhere (v6)
`

func TestUFWBlocksFollowsFirstMatchThenDefault(t *testing.T) {
	v := parseUFWStatus(ufwVerbose)
	if !v.Active {
		t.Fatal("ufw reads as inactive")
	}
	for port, want := range map[int]bool{
		6379:  true,  // denied in both families
		5432:  false, // allowed from a subnet
		22:    false,
		443:   false,
		6003:  false,
		27017: true, // no rule, default deny
	} {
		if got := v.Blocks(port); got != want {
			t.Errorf("Blocks(%d) = %v, want %v", port, got, want)
		}
	}
}

func TestUFWWithDefaultAllowBlocksOnlyWhatItDenies(t *testing.T) {
	v := parseUFWStatus("Status: active\nDefault: allow (incoming), allow (outgoing)\n\nTo  Action  From\n--  ------  ----\n3306/tcp  DENY IN  Anywhere\n")
	// The deny covers IPv4 only, and IPv6 falls through to the default allow.
	if v.Blocks(3306) {
		t.Error("a v4-only deny under a default of allow leaves v6 open")
	}
	v6 := parseUFWStatus("Status: active\nDefault: allow (incoming), allow (outgoing)\n\nTo  Action  From\n--  ------  ----\n3306/tcp  DENY IN  Anywhere\n3306/tcp (v6)  DENY IN  Anywhere (v6)\n")
	if !v6.Blocks(3306) {
		t.Error("a deny in both families blocks the port")
	}
}

func TestUFWInactiveBlocksNothing(t *testing.T) {
	v := parseUFWStatus("Status: inactive\n")
	if v.Active || v.Blocks(6379) {
		t.Error("an inactive ufw blocks nothing")
	}
}

func TestUFWSourceScopedDenyDoesNotBlockEveryone(t *testing.T) {
	status := `Status: active
Default: allow (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
6379/tcp                   DENY IN     192.168.1.50
6379/tcp (v6)              DENY IN     fe80::1
`
	v := parseUFWStatus(status)
	if v.Blocks(6379) {
		t.Error("a source-scoped DENY rule does not block the port for other sources")
	}
}

func TestUFWUnparsedInboundAllowMakesViewUnclear(t *testing.T) {
	status := `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
6379/tcp on eth0           ALLOW IN    Anywhere
`
	v := parseUFWStatus(status)
	if v.Blocks(6379) || v.Blocks(5432) {
		t.Error("an unparsed inbound ALLOW rule must prevent Blocks from returning true")
	}

	udpOnly := `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
53/udp                     ALLOW IN    Anywhere
`
	v2 := parseUFWStatus(udpOnly)
	if !v2.Blocks(6379) {
		t.Error("a UDP-only allow rule must not mark the TCP view unclear")
	}
}

// `ufw allow OpenSSH` prints the profile's name after the port.
func TestUFWReadsAppProfileRules(t *testing.T) {
	v := parseUFWStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp (OpenSSH)           ALLOW IN    Anywhere
80,443/tcp (Nginx Full)    ALLOW IN    Anywhere
22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)
80,443/tcp (Nginx Full (v6)) ALLOW IN    Anywhere (v6)
`)
	for port, want := range map[int]bool{22: false, 443: false, 3306: true} {
		if got := v.Blocks(port); got != want {
			t.Errorf("Blocks(%d) = %v, want %v", port, got, want)
		}
	}
}

// A long profile name leaves one space before the action, and a comment adds a
// column after the source.
func TestUFWReadsALongAppProfileRuleWithAComment(t *testing.T) {
	v := parseUFWStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp (OpenSSH)           ALLOW IN    Anywhere
3306,33060/tcp (Database Server) ALLOW IN    Anywhere                   # app db
`)
	if v.Blocks(3306) {
		t.Error("3306 is allowed from anywhere")
	}
	if !v.Blocks(5432) {
		t.Error("5432 has no allow rule")
	}
}
