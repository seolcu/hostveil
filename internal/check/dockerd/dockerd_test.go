package dockerd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// The commands the fixtures script, as argv.
var (
	infoArgv = []string{"docker", "info", "--format", "{{json .}}"}
	unitArgv = []string{"systemctl", "show", "docker.service", "--property=LoadState,ExecStart", "--no-pager"}
)

// hardenedInfo is a daemon with every default this domain checks turned on.
const hardenedInfo = `{"SecurityOptions":["name=seccomp,profile=builtin","name=no-new-privileges","name=userns"],"LiveRestoreEnabled":true}`

const bareInfo = `{"SecurityOptions":["name=seccomp,profile=builtin"],"LiveRestoreEnabled":false}`

// execStart renders `systemctl show` output as systemd prints it.
func execStart(args string) string {
	return "ExecStart={ path=/usr/bin/dockerd ; argv[]=/usr/bin/dockerd " + args +
		" ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
}

// env builds an environment with the given `docker info` output and dockerd flags.
func env(info, unitArgs string) platform.Env {
	r := checktest.New().Only("docker").Docker("27.0.0").Script(info, infoArgv...)
	if unitArgs != "" {
		r.Script("LoadState=loaded\n"+execStart(unitArgs), unitArgv...)
	}
	return platform.Env{ServiceManager: platform.SMSystemd, Runner: r}
}

// host writes a fixture host: a daemon.json (skipped when empty), a group file, a
// passwd file and a unix socket with the given mode.
//
// The socket is in os.MkdirTemp because a unix socket path is limited to about 104
// bytes, and darwin's per-test temp directories exceed that.
type fixture struct {
	c *Checker
}

func host(t *testing.T, daemonJSON, group, passwd string, mode os.FileMode) fixture {
	t.Helper()
	dir, err := os.MkdirTemp("", "hvdockerd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	c := &Checker{
		DaemonConfig: filepath.Join(dir, "daemon.json"),
		SocketPath:   filepath.Join(dir, "docker.sock"),
		GroupPath:    filepath.Join(dir, "group"),
		PasswdPath:   filepath.Join(dir, "passwd"),
		Unit:         "docker.service",
	}
	if daemonJSON != "" {
		write(t, c.DaemonConfig, daemonJSON)
	}
	if mode != 0 {
		l, err := net.Listen("unix", c.SocketPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		if err := os.Chmod(c.SocketPath, mode); err != nil {
			t.Fatal(err)
		}
	}

	// The socket belongs to the test user's group, which differs between
	// machines, and changing it needs root. %GID% in the fixtures is replaced
	// with the socket's real gid.
	gid := "999"
	if mode != 0 {
		s, _, _, _ := c.readSocket()
		gid = strconv.FormatUint(uint64(s.gid), 10)
	}
	write(t, c.GroupPath, strings.ReplaceAll(group, "%GID%", gid))
	write(t, c.PasswdPath, strings.ReplaceAll(passwd, "%GID%", gid))
	return fixture{c: c}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// cleanGroup is a docker group with no members. See host for %GID%.
const cleanGroup = "root:x:0:\ndocker:x:%GID%:\n"
const cleanPasswd = "root:x:0:0:root:/root:/bin/bash\n"

func (f fixture) check(t *testing.T, e platform.Env) []model.Finding {
	t.Helper()
	fs, err := f.c.Check(context.Background(), e)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return fs
}

func find(fs []model.Finding, id string) *model.Finding {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

func mustFind(t *testing.T, fs []model.Finding, id string) model.Finding {
	t.Helper()
	f := find(fs, id)
	if f == nil {
		t.Fatalf("expected %s; got %v", id, ids(fs))
	}
	return *f
}

func mustNotFind(t *testing.T, fs []model.Finding, id string) {
	t.Helper()
	if f := find(fs, id); f != nil {
		t.Fatalf("did not expect %s; got %v", id, ids(fs))
	}
}

func ids(fs []model.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func TestUnauthenticatedTCPFromDaemonJSON(t *testing.T) {
	h := host(t, `{"hosts":["unix:///var/run/docker.sock","tcp://0.0.0.0:2375"]}`,
		cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H fd://"))

	f := mustFind(t, fs, "dockerd.api-unauthenticated")
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want Critical", f.Severity)
	}
	if got := f.Evidence["endpoints"]; got != "tcp://0.0.0.0:2375" {
		t.Errorf("endpoints evidence = %q", got)
	}
	if !strings.Contains(f.Evidence["configured in"], "daemon.json") {
		t.Errorf("configured-in evidence = %q, should name daemon.json", f.Evidence["configured in"])
	}
}

// Packages put the listening socket on the unit's ExecStart.
func TestUnauthenticatedTCPFromExecStart(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H fd:// -H tcp://0.0.0.0:2375"))

	f := mustFind(t, fs, "dockerd.api-unauthenticated")
	if !strings.Contains(f.Evidence["configured in"], "unit") {
		t.Errorf("configured-in evidence = %q, should name the unit", f.Evidence["configured in"])
	}
}

func TestUnauthenticatedTCPFromAttachedHostFlag(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "--host=tcp://0.0.0.0:2375"))
	mustFind(t, fs, "dockerd.api-unauthenticated")
}

func TestTLSVerifiedTCPIsClean(t *testing.T) {
	h := host(t, `{"hosts":["tcp://0.0.0.0:2376"],"tlsverify":true,"tlscacert":"/etc/docker/ca.pem","tlscert":"/etc/docker/cert.pem"}`,
		cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H fd://"))

	mustNotFind(t, fs, "dockerd.api-unauthenticated")
	mustNotFind(t, fs, "dockerd.api-tls-unverified")
}

func TestTLSVerifiedFromExecStartIsClean(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H tcp://0.0.0.0:2376 --tlsverify"))
	mustNotFind(t, fs, "dockerd.api-unauthenticated")
	mustNotFind(t, fs, "dockerd.api-tls-unverified")
}

func TestTLSWithoutVerifyIsItsOwnFinding(t *testing.T) {
	h := host(t, `{"hosts":["tcp://0.0.0.0:2376"],"tls":true,"tlscert":"/etc/docker/cert.pem"}`,
		cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H fd://"))

	f := mustFind(t, fs, "dockerd.api-tls-unverified")
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want High", f.Severity)
	}
	mustNotFind(t, fs, "dockerd.api-unauthenticated")
}

func TestCertificateWithoutTLSFlagStillCountsAsTLS(t *testing.T) {
	h := host(t, `{"hosts":["tcp://0.0.0.0:2376"],"tlscert":"/etc/docker/cert.pem"}`,
		cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H fd://"))
	mustFind(t, fs, "dockerd.api-tls-unverified")
	mustNotFind(t, fs, "dockerd.api-unauthenticated")
}

func TestExplicitTLSVerifyFalseIsNotVerified(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H tcp://0.0.0.0:2375 --tlsverify=false"))
	mustFind(t, fs, "dockerd.api-unauthenticated")
}

func TestLoopbackTCPIsNotAFinding(t *testing.T) {
	h := host(t, `{"hosts":["tcp://127.0.0.1:2375"]}`, cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H fd://"))
	mustNotFind(t, fs, "dockerd.api-unauthenticated")
	mustNotFind(t, fs, "dockerd.api-tls-unverified")
}

func TestUnixAndFdSocketsAreNotEndpoints(t *testing.T) {
	h := host(t, `{"hosts":["unix:///var/run/docker.sock","fd://"]}`, cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H fd://"))
	mustNotFind(t, fs, "dockerd.api-unauthenticated")
}

func TestListenerCorroboratesEvidence(t *testing.T) {
	h := host(t, `{"hosts":["tcp://0.0.0.0:2375"]}`, cleanGroup, cleanPasswd, 0o660)
	e := env(hardenedInfo, "-H fd://")
	e.Runner.(*checktest.Runner).Also("ss").Listeners(
		"State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n" +
			`LISTEN 0      4096   0.0.0.0:2375        0.0.0.0:*         users:(("dockerd",pid=1,fd=3))` + "\n")

	f := mustFind(t, h.check(t, e), "dockerd.api-unauthenticated")
	if got := f.Evidence["listening"]; got != "0.0.0.0:2375" {
		t.Errorf("listening evidence = %q, want the observed socket", got)
	}
}

func TestMissingSsIsNotPartial(t *testing.T) {
	h := host(t, `{"hosts":["tcp://0.0.0.0:2375"]}`, cleanGroup, cleanPasswd, 0o660)
	// env() does not script ss.
	fs, err := h.c.Check(context.Background(), env(hardenedInfo, "-H fd://"))
	if err != nil {
		t.Fatalf("a missing ss must not degrade the domain: %v", err)
	}
	f := mustFind(t, fs, "dockerd.api-unauthenticated")
	if _, ok := f.Evidence["listening"]; ok {
		t.Error("no listener evidence should be attached when ss is unavailable")
	}
}

func TestWorldWritableSocket(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o666)
	f := mustFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.socket-world-writable")
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want Critical", f.Severity)
	}
	if f.Evidence["mode"] != "0666" {
		t.Errorf("mode evidence = %q, want 0666", f.Evidence["mode"])
	}
}

func TestDefaultSocketModeIsClean(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	mustNotFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.socket-world-writable")
}

// Connecting to a unix socket requires write permission.
func TestWorldReadableSocketIsNotAFinding(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o664)
	mustNotFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.socket-world-writable")
}

// Without a local socket the daemon is reached over DOCKER_HOST.
func TestAbsentSocketIsNotPartial(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0) // mode 0 creates no socket
	fs, err := h.c.Check(context.Background(), env(hardenedInfo, "-H fd://"))
	if err != nil {
		t.Fatalf("an absent socket must not degrade the domain: %v", err)
	}
	mustNotFind(t, fs, "dockerd.socket-world-writable")
	mustNotFind(t, fs, "dockerd.group-members")
}

func TestGroupMembersAreMediumForHumans(t *testing.T) {
	h := host(t, "", "root:x:0:\ndocker:x:%GID%:alice\n",
		cleanPasswd+"alice:x:1000:2000::/home/alice:/bin/bash\n", 0o660)
	f := mustFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.group-members")
	if f.Severity != model.SeverityMedium {
		t.Errorf("severity = %v, want Medium for a human administrator", f.Severity)
	}
	if f.Evidence["members"] != "alice" {
		t.Errorf("members evidence = %q", f.Evidence["members"])
	}
}

func TestGroupMembersEscalateForServiceAccounts(t *testing.T) {
	h := host(t, "", "root:x:0:\ndocker:x:%GID%:alice,ci_runner\n",
		cleanPasswd+"alice:x:1000:2000::/home/alice:/bin/bash\nci_runner:x:997:997::/nonexistent:/usr/sbin/nologin\n", 0o660)
	f := mustFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.group-members")
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want High when a service account holds the group", f.Severity)
	}
	if !strings.Contains(f.Description, "ci_runner") {
		t.Errorf("description should name the service account: %q", f.Description)
	}
}

func TestHighUIDNologinAccountIsAServiceAccount(t *testing.T) {
	h := host(t, "", "root:x:0:\ndocker:x:%GID%:runner\n",
		cleanPasswd+"runner:x:3000:3000::/srv/runner:/bin/false\n", 0o660)
	f := mustFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.group-members")
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want High", f.Severity)
	}
}

// `useradd -g docker` leaves no entry in the group's member list.
func TestPrimaryGIDCountsAsMembership(t *testing.T) {
	h := host(t, "", "root:x:0:\ndocker:x:%GID%:\n",
		cleanPasswd+"bob:x:1001:%GID%::/home/bob:/bin/bash\n", 0o660)
	f := mustFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.group-members")
	if f.Evidence["members"] != "bob" {
		t.Errorf("members evidence = %q, want the primary-group member", f.Evidence["members"])
	}
}

// daemon.json's "group" key can name any group, so looking up "docker" could
// report a clean host.
func TestSocketGroupIsResolvedByGidNotByName(t *testing.T) {
	h := host(t, "", cleanGroup+"wheel:x:4242:carol\n",
		cleanPasswd+"carol:x:1000:2000::/home/carol:/bin/bash\n", 0o660)
	// The fixture socket is owned by the test user's gid, so check the lookup
	// itself.
	if got := h.c.groupName(4242); got != "wheel" {
		t.Fatalf("groupName(4242) = %q, want wheel", got)
	}
	members, ok, _ := h.c.readMembers(4242)
	if !ok || len(members) != 1 || members[0].name != "carol" {
		t.Fatalf("readMembers(4242) = %v (ok=%v), want carol", members, ok)
	}
}

func TestRootIsNotReportedAsAGroupMember(t *testing.T) {
	h := host(t, "", "root:x:0:\ndocker:x:%GID%:root\n", cleanPasswd, 0o660)
	mustNotFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.group-members")
}

func TestDaemonDefaultsFromDockerInfo(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(bareInfo, "-H fd://"))
	for _, id := range []string{"dockerd.no-new-privileges", "dockerd.userns-remap", "dockerd.live-restore"} {
		mustFind(t, fs, id)
	}
}

func TestHardenedDaemonIsClean(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	fs := h.check(t, env(hardenedInfo, "-H fd://"))
	if len(fs) != 0 {
		t.Errorf("a correctly configured daemon should produce nothing; got %v", ids(fs))
	}
}

func TestSwarmSuppressesLiveRestore(t *testing.T) {
	const swarm = `{"SecurityOptions":["name=no-new-privileges","name=userns"],"LiveRestoreEnabled":false,"Swarm":{"LocalNodeState":"active"}}`
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	mustNotFind(t, h.check(t, env(swarm, "-H fd://")), "dockerd.live-restore")
}

func TestRootlessSuppressesUsernsAndGroup(t *testing.T) {
	const rootless = `{"SecurityOptions":["name=rootless","name=no-new-privileges"],"LiveRestoreEnabled":true}`
	h := host(t, "", "root:x:0:\ndocker:x:%GID%:alice\n",
		cleanPasswd+"alice:x:1000:2000::/home/alice:/bin/bash\n", 0o660)
	fs := h.check(t, env(rootless, "-H fd://"))
	mustNotFind(t, fs, "dockerd.userns-remap")
	mustNotFind(t, fs, "dockerd.group-members")
}

func TestRootlessDowngradesTheAPIFinding(t *testing.T) {
	const rootless = `{"SecurityOptions":["name=rootless","name=no-new-privileges","name=userns"],"LiveRestoreEnabled":true}`
	h := host(t, `{"hosts":["tcp://0.0.0.0:2375"]}`, cleanGroup, cleanPasswd, 0o660)
	f := mustFind(t, h.check(t, env(rootless, "-H fd://")), "dockerd.api-unauthenticated")
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want High on a rootless daemon", f.Severity)
	}
}

func TestDockerInfoFailureIsPartialNotFatal(t *testing.T) {
	h := host(t, `{"hosts":["tcp://0.0.0.0:2375"]}`, cleanGroup, cleanPasswd, 0o666)
	e := env(hardenedInfo, "-H fd://")
	e.Runner.(*checktest.Runner).Unscript(infoArgv...)

	fs, err := h.c.Check(context.Background(), e)
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want a PartialError", err)
	}
	if partial.Covered != 4 || partial.Total != 7 {
		t.Errorf("coverage = %d/%d, want 4/7", partial.Covered, partial.Total)
	}
	mustFind(t, fs, "dockerd.api-unauthenticated")
	mustFind(t, fs, "dockerd.socket-world-writable")
}

func TestAbsentDaemonJSONIsNotPartial(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	if _, err := h.c.Check(context.Background(), env(hardenedInfo, "-H fd://")); err != nil {
		t.Fatalf("an absent daemon.json must not degrade the domain: %v", err)
	}
}

// The unit may set no -H flags while daemon.json declares an exposed socket.
func TestUnreadableDaemonJSONWithAUnitIsPartial(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	// A directory fails with EISDIR even for root, which would read a chmod 000
	// file.
	if err := os.Mkdir(h.c.DaemonConfig, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := h.c.Check(context.Background(), env(hardenedInfo, "-H fd://"))
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("an unreadable daemon.json must degrade the domain, got %v", err)
	}
	if partial.Covered != 5 || partial.Total != 7 {
		t.Errorf("coverage = %d/%d, want 5/7", partial.Covered, partial.Total)
	}
}

func TestUnreadableDaemonJSONAndNoUnitIsPartial(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	if err := os.Mkdir(h.c.DaemonConfig, 0o755); err != nil {
		t.Fatal(err)
	}
	e := env(hardenedInfo, "") // no systemctl output
	_, err := h.c.Check(context.Background(), e)
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want a PartialError", err)
	}
	if partial.Covered != 5 || partial.Total != 7 {
		t.Errorf("coverage = %d/%d, want 5/7", partial.Covered, partial.Total)
	}
}

func TestUnreadableGroupIsPartial(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	if err := os.Remove(h.c.GroupPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(h.c.GroupPath, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := h.c.Check(context.Background(), env(hardenedInfo, "-H fd://"))
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want a PartialError", err)
	}
	if partial.Covered != 6 || partial.Total != 7 {
		t.Errorf("coverage = %d/%d, want 6/7", partial.Covered, partial.Total)
	}
}

func TestAvailableRequiresAReachableDaemon(t *testing.T) {
	r := checktest.New().Only("docker") // the daemon probe is not scripted
	ok, reason := New().Available(context.Background(), platform.Env{Runner: r})
	if ok {
		t.Fatal("Available should be false when the daemon does not answer")
	}
	if !strings.Contains(reason, "docker group") && !strings.Contains(reason, "sudo") {
		t.Errorf("reason = %q, should tell the operator what to do", reason)
	}
}

func TestAvailableWhenDockerIsAbsent(t *testing.T) {
	ok, reason := New().Available(context.Background(), platform.Env{Runner: checktest.New().Only()})
	if ok {
		t.Fatal("Available should be false with no Docker at all")
	}
	if reason == "" {
		t.Error("a skipped domain must say why")
	}
}

// A finding that fails validation is dropped after the scan.
func TestEveryFindingValidates(t *testing.T) {
	h := host(t, `{"hosts":["tcp://0.0.0.0:2375"]}`,
		"root:x:0:\ndocker:x:%GID%:alice\n",
		cleanPasswd+"alice:x:1000:2000::/home/alice:/bin/bash\n", 0o666)
	fs := h.check(t, env(bareInfo, "-H fd://"))
	if len(fs) == 0 {
		t.Fatal("expected findings from a thoroughly misconfigured daemon")
	}
	for _, f := range fs {
		if err := f.Validate(); err != nil {
			t.Errorf("%s: %v", f.ID, err)
		}
		if f.Source != model.SourceDockerd {
			t.Errorf("%s: source = %v, want SourceDockerd", f.ID, f.Source)
		}
		if !strings.HasPrefix(f.ID, "dockerd.") {
			t.Errorf("%s is not namespaced by its domain", f.ID)
		}
		// Every fix here restarts the daemon or changes who can reach it,
		// except live-restore, which Docker applies on a reload.
		want := model.RemediationReview
		if f.ID == "dockerd.live-restore" {
			want = model.RemediationAuto
		}
		if f.Remediation != want {
			t.Errorf("%s: remediation = %v; every dockerd fix needs a person to read it", f.ID, f.Remediation)
		}
		if f.Description == "" || f.HowToFix == "" {
			t.Errorf("%s: a finding is only as good as its prose", f.ID)
		}
	}
}

// Evidence built from a map has a random order unless it is sorted, and would
// read as a change on every scan.
func TestEvidenceIsStableAcrossScans(t *testing.T) {
	h := host(t, `{"hosts":["tcp://0.0.0.0:2375","tcp://10.0.0.5:2376"]}`,
		"root:x:0:\ndocker:x:%GID%:zoe,alice,mallory\n",
		cleanPasswd+"alice:x:1000:2000::/home/alice:/bin/bash\nzoe:x:1002:2000::/home/zoe:/bin/bash\nmallory:x:1003:2000::/home/mallory:/bin/bash\n",
		0o660)
	first := fmt.Sprint(h.check(t, env(bareInfo, "-H fd://")))
	for i := range 5 {
		if got := fmt.Sprint(h.check(t, env(bareInfo, "-H fd://"))); got != first {
			t.Fatalf("scan %d differs from the first:\n%s\n%s", i+2, first, got)
		}
	}
}

func TestServiceAccountShellsAcrossDistributions(t *testing.T) {
	for _, shell := range []string{
		"/usr/sbin/nologin",                  // Debian, Ubuntu
		"/sbin/nologin",                      // RHEL, Fedora
		"/usr/bin/nologin",                   // Arch
		"/run/current-system/sw/bin/nologin", // NixOS
		"/bin/false",
		"/bin/true", // exits successfully and immediately; still no session
		"",          // no shell recorded
	} {
		t.Run(shell, func(t *testing.T) {
			h := host(t, "", "root:x:0:\ndocker:x:%GID%:runner\n",
				cleanPasswd+"runner:x:3000:3000::/srv/runner:"+shell+"\n", 0o660)
			f := mustFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.group-members")
			if f.Severity != model.SeverityHigh {
				t.Errorf("a docker-group member with shell %q has no interactive login, "+
					"so the finding must be High, got %v", shell, f.Severity)
			}
		})
	}
}

func TestHumanAdministratorStaysMedium(t *testing.T) {
	for _, shell := range []string{"/bin/bash", "/usr/bin/zsh", "/bin/falsehood"} {
		t.Run(shell, func(t *testing.T) {
			h := host(t, "", "root:x:0:\ndocker:x:%GID%:alice\n",
				cleanPasswd+"alice:x:3000:3000::/home/alice:"+shell+"\n", 0o660)
			f := mustFind(t, h.check(t, env(hardenedInfo, "-H fd://")), "dockerd.group-members")
			if f.Severity != model.SeverityMedium {
				t.Errorf("shell %q is a real login, so the finding must stay Medium, got %v", shell, f.Severity)
			}
		})
	}
}

// systemctl show exits 0 and prints an empty ExecStart for a missing unit, so a
// snap or rootless Docker's TCP socket would go unnoticed.
func TestAUnitThatIsNotFoundIsNotAnInspectedUnit(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	e := env(hardenedInfo, "")
	e.Runner.(*checktest.Runner).Script("LoadState=not-found\n", unitArgv...)

	_, err := h.c.Check(context.Background(), e)
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want a PartialError: the unit was not inspected", err)
	}
}

// Packages put the listening socket on the unit, so an absent daemon.json does not
// settle the question.
func TestNoDaemonJSONAndNoReadableUnitIsNotAudited(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	// env with no unit args leaves `systemctl show` unscripted, so it fails.
	_, err := h.c.Check(context.Background(), env(hardenedInfo, ""))

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want a PartialError", err)
	}
	if partial.Covered >= partial.Total {
		t.Errorf("coverage = %d/%d, want the two API rules missing", partial.Covered, partial.Total)
	}
}

// `tlsverify` may be set on the unit, so trusting the file alone could report an
// unauthenticated API on a host running mutual TLS.
func TestDaemonJSONDoesNotMakeUpForAnUnreadableUnit(t *testing.T) {
	h := host(t, `{"hosts":["tcp://0.0.0.0:2376"]}`, cleanGroup, cleanPasswd, 0o660)
	fs, err := h.c.Check(context.Background(), env(hardenedInfo, ""))

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want a PartialError", err)
	}
	if f := find(fs, "dockerd.api-unauthenticated"); f != nil {
		t.Errorf("reported an unauthenticated API without having read the unit's TLS flags: %+v", f.Evidence)
	}
}

// Under OpenRC the daemon's flags are in a file this checker does not read, and
// `docker info` does not report them.
func TestANonSystemdHostCannotAuditTheAPISocket(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	e := env(hardenedInfo, "-H fd://")
	e.ServiceManager = platform.SMOpenRC

	fs, err := h.c.Check(context.Background(), e)
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want a PartialError so the axis reports Degraded", err)
	}
	if !strings.Contains(partial.Reason, "systemd") {
		t.Errorf("the reason should say why the flags are unreadable: %q", partial.Reason)
	}
	if len(fs) == 0 && partial.Covered == 0 {
		t.Error("the daemon defaults and the socket mode were still readable")
	}
}

func TestUnparseableDaemonJSONWithAUnitIsPartial(t *testing.T) {
	h := host(t, "", cleanGroup, cleanPasswd, 0o660)
	write(t, h.c.DaemonConfig, "{not json")

	_, err := h.c.Check(context.Background(), env(hardenedInfo, "-H fd:// -H tcp://0.0.0.0:2375"))
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("an unparseable daemon.json must produce a PartialError, got %v", err)
	}
	if !strings.Contains(partial.Reason, "daemon.json") {
		t.Errorf("reason = %q, want daemon.json mentioned", partial.Reason)
	}
}

// pflag, which dockerd parses its flags with, takes a short flag's value attached.
func TestTheAttachedHostFlagIsRead(t *testing.T) {
	for argv, want := range map[string][]string{
		"/usr/bin/dockerd -Htcp://0.0.0.0:2375 -Hfd://": {"tcp://0.0.0.0:2375", "fd://"},
		"/usr/bin/dockerd -H=tcp://0.0.0.0:2375":        {"tcp://0.0.0.0:2375"},
		"/usr/bin/dockerd -H tcp://0.0.0.0:2375":        {"tcp://0.0.0.0:2375"},
	} {
		if hosts, _, _ := parseDaemonFlags(argv); !slices.Equal(hosts, want) {
			t.Errorf("%s: hosts = %q, want %q", argv, hosts, want)
		}
	}
}
