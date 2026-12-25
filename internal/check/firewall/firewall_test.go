package firewall

import (
	"context"
	"errors"
	"github.com/seolcu/hostveil/internal/platform"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
)

func countFindings(t *testing.T, r *checktest.Runner) int {
	t.Helper()
	fs, err := New().Check(context.Background(), r.Env())
	if err != nil {
		t.Fatal(err)
	}
	return len(fs)
}

func TestFirewallActiveUFW(t *testing.T) {
	r := checktest.New().Only("ufw").Outputs(map[string]string{"ufw status": "Status: active\n", "ufw status verbose": "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"})
	if n := countFindings(t, r); n != 0 {
		t.Errorf("active ufw should yield no finding, got %d", n)
	}
}

func TestFirewallInactive(t *testing.T) {
	r := checktest.New().Only("ufw").Outputs(map[string]string{"ufw status": "Status: inactive\n"})
	if n := countFindings(t, r); n != 1 {
		t.Errorf("inactive ufw should yield one finding, got %d", n)
	}
}

func TestFirewallNoneInstalled(t *testing.T) {
	r := checktest.New().Only()
	if n := countFindings(t, r); n != 1 {
		t.Errorf("no firewall installed should yield one finding, got %d", n)
	}
}

func TestFirewallFirewalld(t *testing.T) {
	r := checktest.New().Only("firewall-cmd").Outputs(map[string]string{"firewall-cmd --state": "running\n", "firewall-cmd --get-default-zone": "public\n", "firewall-cmd --zone=public --list-all": "public (active)\n  target: default\n"})
	if n := countFindings(t, r); n != 0 {
		t.Errorf("running firewalld should yield no finding, got %d", n)
	}
}

func TestFirewallNftablesActive(t *testing.T) {
	ruleset := `table inet filter {
	chain input {
		type filter hook input priority 0; policy drop;
		ct state established,related accept
	}
}`
	r := checktest.New().Only("nft").Outputs(map[string]string{"nft list ruleset": ruleset})
	if n := countFindings(t, r); n != 0 {
		t.Errorf("an active input-dropping nftables firewall should yield no finding, got %d", n)
	}
}

// Docker's nftables tables are for container networking and are not a host
// firewall.
func TestFirewallDockerRulesNotCountedAsFirewall(t *testing.T) {
	dockerRuleset := `table ip nat {
	chain DOCKER { }
	chain POSTROUTING { type nat hook postrouting priority srcnat; policy accept; }
}
table ip filter {
	chain DOCKER { }
	chain FORWARD { type filter hook forward priority filter; policy accept; }
}`
	r := checktest.New().Only("nft").Outputs(map[string]string{"nft list ruleset": dockerRuleset})
	if n := countFindings(t, r); n != 1 {
		t.Errorf("Docker's nftables tables must not count as a firewall; expected 1 finding, got %d", n)
	}
}

// `ufw status` needs root, so a failure says nothing about whether a firewall
// exists.
func TestFirewallUnreadableIsNotReportedAsAbsent(t *testing.T) {
	r := checktest.New().Only("ufw")

	fs, err := New().Check(context.Background(), r.Env())
	if len(fs) != 0 {
		t.Errorf("unreadable firewall state must not produce a finding, got %v", fs)
	}

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected a PartialError so the domain reports Degraded, got %v", err)
	}
	if !strings.Contains(partial.Reason, "sudo") {
		t.Errorf("reason should tell the user how to fix it, got %q", partial.Reason)
	}
}

// Some firewalld versions print "running" to stderr, which the runner does not
// capture.
func TestFirewalldDetectedWhenStateGoesToStderr(t *testing.T) {
	r := checktest.New().Only("firewall-cmd").Outputs(map[string]string{"firewall-cmd --state": "", "firewall-cmd --get-default-zone": "public\n", "firewall-cmd --zone=public --list-all": "public (active)\n  target: default\n"})
	if n := countFindings(t, r); n != 0 {
		t.Errorf("firewalld running with empty stdout must count as active, got %d findings", n)
	}
}

func TestIptablesOnlyHostIsNotFlagged(t *testing.T) {
	r := checktest.New().Only("iptables").Outputs(map[string]string{
		"iptables -S INPUT": "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
	})
	if n := countFindings(t, r); n != 0 {
		t.Errorf("an iptables INPUT DROP policy is a host firewall, got %d findings", n)
	}
}

func TestIptablesAcceptPolicyIsStillFlagged(t *testing.T) {
	r := checktest.New().Only("iptables").Outputs(map[string]string{
		"iptables -S INPUT": "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
	})
	if n := countFindings(t, r); n != 1 {
		t.Errorf("an iptables ACCEPT policy is not a firewall; want 1 finding, got %d", n)
	}
}

func TestFirewallProbeStatuses(t *testing.T) {
	cases := []struct {
		name string
		r    *checktest.Runner
		want Status
	}{
		{"no tools installed", checktest.New().Only(), StatusInactive},
		{"ufw answers active", checktest.New().Only("ufw").Outputs(map[string]string{"ufw status": "Status: active\n", "ufw status verbose": "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"}), StatusActive},
		{"ufw answers inactive", checktest.New().Only("ufw").Outputs(map[string]string{"ufw status": "Status: inactive\n"}), StatusInactive},
		{"ufw installed but unreadable", checktest.New().Only("ufw"), StatusUnknown},
		{"one tool unreadable, another confirms active", checktest.New().Only("ufw", "nft").Outputs(map[string]string{"ufw status": "Status: active\n", "ufw status verbose": "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"}), StatusActive},
		{"firewalld installed but unreadable", checktest.New().Only("firewall-cmd"), StatusUnknown},
		{"iptables answers drop", checktest.New().Only("iptables").Outputs(map[string]string{"iptables -S INPUT": "-P INPUT DROP\n"}), StatusActive},
		{"iptables answers accept", checktest.New().Only("iptables").Outputs(map[string]string{"iptables -S INPUT": "-P INPUT ACCEPT\n"}), StatusInactive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := Probe(context.Background(), tc.r); got != tc.want {
				t.Errorf("Probe() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBothFirewallGapsAreReported(t *testing.T) {
	r := checktest.New().Only("ufw", "docker", "iptables").Docker("27.0.0").Outputs(map[string]string{
		"ufw status": "Status: active\n",
		// The default policy line is missing: gap one.
		"ufw status verbose":                        "Status: active\n",
		"docker ps --format {{.Names}}\t{{.Ports}}": "db\t0.0.0.0:5432->5432/tcp\n",
		// `iptables -S DOCKER-USER` is unscripted: gap two.
	})
	_, err := New().Check(context.Background(), platform.Env{Runner: r})

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError, got %v", err)
	}
	if !strings.Contains(partial.Reason, "default policy for incoming traffic") {
		t.Errorf("the first gap is missing: %q", partial.Reason)
	}
	if !strings.Contains(partial.Reason, "DOCKER-USER") {
		t.Errorf("the second gap is missing: %q", partial.Reason)
	}
}

// An operator changing the SSH port runs two at once. The fix has to allow both,
// or it cuts off one of them.
func TestTheFindingNamesEveryPortSSHDIsListeningOn(t *testing.T) {
	ss := `LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=4))
LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=5))
LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("nginx",pid=9,fd=6))
`
	env := checktest.New().Without(ProbedTools...).Listeners(ss).Env()
	fs, err := New().Check(context.Background(), env)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(fs) == 0 {
		t.Fatal("a host with no firewall reported nothing")
	}
	// The same port on IPv4 and IPv6 is one port.
	if got, want := fs[0].Evidence["ssh_port"], "22,2222"; got != want {
		t.Errorf("ssh_port = %q, want %q", got, want)
	}
}

// None of the probed tools exists in a container, so without this gate every
// container would get a HIGH firewall.inactive finding.
func TestAContainerIsSkippedRatherThanAccused(t *testing.T) {
	c := New()
	c.InContainer = func() (bool, string) { return true, "this is a container (/.dockerenv)" }

	ok, why := c.Available(context.Background(), platform.Env{})
	if ok {
		t.Fatal("a container must not be audited for a host firewall it cannot have; " +
			"reporting one is Hostveil describing its own blindness as a finding")
	}
	for _, want := range []string{"container", "host"} {
		if !strings.Contains(strings.ToLower(why), want) {
			t.Errorf("skip reason does not mention %q, so the operator cannot tell why the "+
				"domain went away:\n  %s", want, why)
		}
	}
}

func TestAHostIsStillAudited(t *testing.T) {
	c := New()
	c.InContainer = func() (bool, string) { return false, "" }

	if ok, why := c.Available(context.Background(), platform.Env{}); !ok {
		t.Errorf("Available = false (%q); the absence of a firewall on a host is a finding", why)
	}
}

// Proxmox VE filters through its own chains under an INPUT policy of ACCEPT.
func TestProxmoxFirewall(t *testing.T) {
	dir := t.TempDir()
	old := pveClusterFirewall
	t.Cleanup(func() { pveClusterFirewall = old })
	iptables := "-P INPUT ACCEPT\n-A INPUT -j PVEFW-INPUT\n"

	for _, tc := range []struct {
		name    string
		status  string
		cluster string // "" = no cluster.fw
		want    []string
	}{
		{"enabled, default policy", "Status: enabled/running\n", "", nil},
		{"enabled, pending changes", "Status: enabled/running (pending changes)\n", "[OPTIONS]\nenable: 1\n", nil},
		{"enabled, policy_in DROP", "Status: enabled/running\n", "[OPTIONS]\nenable: 1\npolicy_in: DROP\n", nil},
		{"enabled, policy_in ACCEPT", "Status: enabled/running\n", "[OPTIONS]\n\nenable: 1\npolicy_in: ACCEPT\n\n[RULES]\n", []string{"firewall.default-allow"}},
		{"disabled", "Status: disabled/running\n", "", []string{"firewall.inactive"}},
		{"stopped", "Status: enabled/stopped\n", "", []string{"firewall.inactive"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pveClusterFirewall = dir + "/" + strings.ReplaceAll(tc.name, " ", "_") + ".fw"
			if tc.cluster != "" {
				if err := os.WriteFile(pveClusterFirewall, []byte(tc.cluster), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r := checktest.New().Only("pve-firewall", "iptables").Outputs(map[string]string{
				"pve-firewall status": tc.status,
				"iptables -S INPUT":   iptables,
			})
			fs, err := New().Check(context.Background(), r.Env())
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range fs {
				got = append(got, f.ID)
				if f.ID == "firewall.inactive" && !strings.Contains(f.HowToFix, "cluster.fw") {
					t.Errorf("the how-to must point at the datacenter firewall, got %q", f.HowToFix)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("findings = %v, want %v", got, tc.want)
			}
		})
	}
}

// The rows are from OpenSSH 10.0 and 9.2 with one X11 and one `ssh -R` forward.
func TestForwardedPortsAreNotSSHPorts(t *testing.T) {
	for name, ss := range map[string]string{
		"sshd-session": `LISTEN 0 128 127.0.0.1:6010 0.0.0.0:* users:(("sshd-session",pid=818,fd=13))
LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=807,fd=6))
LISTEN 0 128 0.0.0.0:9001 0.0.0.0:* users:(("sshd-session",pid=818,fd=11))
LISTEN 0 128 [::1]:9000 [::]:* users:(("sshd-session",pid=818,fd=8))
`,
		"sshd": `LISTEN 0 128 127.0.0.1:6010 0.0.0.0:* users:(("sshd",pid=736,fd=9))
LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=732,fd=3))
LISTEN 0 128 [::1]:9000 [::]:* users:(("sshd",pid=736,fd=3))
`,
	} {
		ports, ok := sshPorts(context.Background(), checktest.New().Listeners(ss))
		if !ok || !slices.Equal(ports, []int{2222}) {
			t.Errorf("%s: ports = %v, want only 2222", name, ports)
		}
	}
}

func TestAFinalCatchAllRuleIsAFirewall(t *testing.T) {
	for name, tc := range map[string]struct {
		out  string
		want bool
	}{
		"oracle cloud":     {"-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n", true},
		"drop":             {"-P INPUT ACCEPT\n-A INPUT -j DROP\n", true},
		"conditional drop": {"-P INPUT ACCEPT\n-A INPUT -s 10.0.0.1/32 -j DROP\n", false},
		"accepted before":  {"-P INPUT ACCEPT\n-A INPUT -j ACCEPT\n-A INPUT -j DROP\n", false},
	} {
		if got := hasDropPolicy(tc.out); got != tc.want {
			t.Errorf("iptables %s: got %v, want %v", name, got, tc.want)
		}
	}
	chain := func(hook, rules string) string {
		return "table ip filter {\n\tchain X {\n\t\ttype filter hook " + hook + " priority filter; policy accept;\n" + rules + "\t}\n\tchain other {\n\t\tdrop\n\t}\n}\n"
	}
	for name, tc := range map[string]struct {
		out  string
		want bool
	}{
		"counter reject":   {chain("input", "\t\ttcp dport 22 counter packets 1 bytes 2 accept\n\t\tcounter packets 9 bytes 540 reject with icmp host-prohibited\n"), true},
		"plain drop":       {chain("input", "\t\tdrop\n"), true},
		"conditional drop": {chain("input", "\t\tip saddr 10.0.0.1 drop\n"), false},
		"accepted before":  {chain("input", "\t\taccept\n\t\tdrop\n"), false},
		"forward only":     {chain("forward", "\t\tdrop\n"), false},
	} {
		if got := hasHostFirewall(tc.out); got != tc.want {
			t.Errorf("nft %s: got %v, want %v", name, got, tc.want)
		}
	}
}

// These chains end in a catch-all drop that IPv4 traffic does not reach.
func TestACatchAllThatIPv4DoesNotReachIsNotAFirewall(t *testing.T) {
	for _, out := range []string{
		"-P INPUT ACCEPT\n-A INPUT -j RETURN\n-A INPUT -j DROP\n",
		"-P INPUT ACCEPT\n-A INPUT -g OPEN\n-A INPUT -j DROP\n",
	} {
		if hasDropPolicy(out) {
			t.Errorf("iptables: read as a firewall:\n%s", out)
		}
	}
	chain := func(family, rules string) string {
		return "table " + family + " filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n" + rules + "\t}\n}\n"
	}
	for _, out := range []string{
		chain("ip6", "\t\tcounter packets 0 bytes 0 drop\n"),
		chain("bridge", "\t\tdrop\n"),
		chain("inet", "\t\treturn\n\t\tdrop\n"),
		chain("inet", "\t\tgoto open\n\t\tdrop\n"),
	} {
		if hasHostFirewall(out) {
			t.Errorf("nft: read as a firewall:\n%s", out)
		}
	}
	if !hasHostFirewall(chain("ip6", "\t\tdrop\n") + chain("ip", "\t\tdrop\n")) {
		t.Error("an IPv4 catch-all after an IPv6 one is a firewall")
	}
}
