package forensic

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// host is a fake root filesystem plus a scripted runner. newHost scripts every
// command to its healthy answer.
type host struct {
	t    *testing.T
	root string
	r    *checktest.Runner
}

func newHost(t *testing.T) *host {
	t.Helper()
	h := &host{t: t, root: t.TempDir(), r: checktest.New()}
	h.write("/var/log/journal/.keep", "")
	h.write("/etc/rsyslog.d/90-remote.conf", "*.* @@logs.example:514\n")
	h.r.Script("# /etc/systemd/journald.conf\n[Journal]\n", journaldCatConfigArgv...)
	h.r.Script("LoadState=loaded\nActiveState=active\n", auditdShowArgv...)
	h.r.Script("No rules\n", auditctlListArgv...)
	h.r.Script("NTPSynchronized=yes\nNTP=yes\n", timedatectlArgv...)
	h.r.Script("ActiveState=inactive\n", journalUploadArgv...)
	return h
}

func (h *host) write(p, content string) {
	h.t.Helper()
	full := filepath.Join(h.root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) scan() ([]model.Finding, error) {
	h.t.Helper()
	c := &Checker{Root: h.root}
	return c.Check(context.Background(), platform.Env{ServiceManager: platform.SMSystemd, Runner: h.r})
}

func ids(fs []model.Finding) map[string]model.Finding {
	out := map[string]model.Finding{}
	for _, f := range fs {
		out[f.ID] = f
		if err := f.Validate(); err != nil {
			panic(err)
		}
	}
	return out
}

func TestAHealthyHostHasNoFindings(t *testing.T) {
	fs, err := newHost(t).scan()
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("findings on a healthy host: %v", ids(fs))
	}
}

func TestJournalInMemoryIsFlagged(t *testing.T) {
	for name, tc := range map[string]struct {
		conf    string
		journal bool
		want    bool
	}{
		"volatile":                 {"[Journal]\nStorage=volatile\n", true, true},
		"auto without the dir":     {"[Journal]\n", false, true},
		"auto with the dir":        {"[Journal]\n", true, false},
		"persistent without dir":   {"[Journal]\nStorage=persistent\n", false, false},
		"drop-in overrides":        {"[Journal]\nStorage=volatile\n# /etc/systemd/journald.conf.d/50-x.conf\n[Journal]\nStorage=persistent\n", false, false},
		"other section is ignored": {"[Upload]\nStorage=volatile\n[Journal]\n", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			if !tc.journal {
				_ = os.RemoveAll(filepath.Join(h.root, "var/log/journal"))
			}
			h.r.Script("# /etc/systemd/journald.conf\n"+tc.conf, journaldCatConfigArgv...)
			fs, _ := h.scan()
			f, got := ids(fs)["forensic.journald-volatile"]
			if got != tc.want {
				t.Fatalf("flagged = %v, want %v", got, tc.want)
			}
			if got && f.Metadata["journald_dropin"] == "" {
				t.Error("no drop-in path for the fix to write")
			}
		})
	}
}

func TestTheDropInSortsAfterEveryLoadedOne(t *testing.T) {
	if got := journaldDropIn([]string{"10-a.conf", "95-z.conf"}); got != JournaldDropInDir+"99-hostveil-forensic.conf" {
		t.Errorf("got %q", got)
	}
	if got := journaldDropIn([]string{"zz.conf"}); got != "" {
		t.Errorf("no name sorts after zz.conf, got %q", got)
	}
}

func TestShortJournalRetentionIsFlagged(t *testing.T) {
	for v, want := range map[string]bool{"2week": true, "1month": true, "30d": true, "3month": false, "1y": false, "0": false, "nonsense": false} {
		h := newHost(t)
		h.r.Script("[Journal]\nMaxRetentionSec="+v+"\n", journaldCatConfigArgv...)
		fs, _ := h.scan()
		if _, got := ids(fs)["forensic.journald-retention"]; got != want {
			t.Errorf("MaxRetentionSec=%s: flagged = %v, want %v", v, got, want)
		}
	}
}

func TestParseTimespan(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"90day": 90 * 24 * time.Hour, "2w": 14 * 24 * time.Hour, "1h 30min": 90 * time.Minute, "3600": time.Hour,
	} {
		if got, ok := parseTimespan(in); !ok || got != want {
			t.Errorf("%q = %v, %v; want %v", in, got, ok, want)
		}
	}
}

func TestAuditd(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		h := newHost(t)
		h.r.Script("LoadState=not-found\nActiveState=inactive\n", auditdShowArgv...)
		fs, _ := h.scan()
		if _, ok := ids(fs)["forensic.auditd-missing"]; !ok {
			t.Error("not flagged")
		}
	})
	t.Run("masked", func(t *testing.T) {
		h := newHost(t)
		h.r.Script("LoadState=masked\nActiveState=inactive\n", auditdShowArgv...)
		fs, _ := h.scan()
		if got := ids(fs)["forensic.auditd-missing"].Description; !strings.Contains(got, "masked") {
			t.Errorf("description = %q", got)
		}
	})
	webHost := func(t *testing.T, rules string) map[string]model.Finding {
		h := newHost(t)
		h.write("/usr/sbin/apache2", "")
		h.write("/etc/passwd", "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n")
		h.r.Script(rules, auditctlListArgv...)
		fs, _ := h.scan()
		return ids(fs)
	}
	t.Run("web server without an exec rule", func(t *testing.T) {
		f, ok := webHost(t, "No rules\n")["forensic.service-exec-unaudited"]
		if !ok || f.Metadata["service_uid"] != "33" || f.Service != "www-data" {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("an existing rule by uid counts", func(t *testing.T) {
		if _, ok := webHost(t, "-a always,exit -F arch=b64 -S execve -F euid=33 -F key=www-exec\n")["forensic.service-exec-unaudited"]; ok {
			t.Error("flagged despite a rule")
		}
	})
	t.Run("www-data alone is not a web server", func(t *testing.T) {
		h := newHost(t)
		h.write("/etc/passwd", "www-data:x:33:33::/var/www:/usr/sbin/nologin\n")
		fs, _ := h.scan()
		if _, ok := ids(fs)["forensic.service-exec-unaudited"]; ok {
			t.Error("flagged a host with no web server")
		}
	})
	t.Run("rules unreadable is partial", func(t *testing.T) {
		h := newHost(t)
		h.write("/usr/sbin/nginx", "")
		h.write("/etc/passwd", "www-data:x:33:33::/var/www:/usr/sbin/nologin\n")
		h.r.Fail(errors.New("permission denied"), auditctlListArgv...)
		_, err := h.scan()
		var pe *check.PartialError
		if !errors.As(err, &pe) {
			t.Fatalf("err = %v, want a PartialError", err)
		}
	})
}

func TestTimeSync(t *testing.T) {
	h := newHost(t)
	h.r.Script("NTPSynchronized=no\nNTP=no\n", timedatectlArgv...)
	fs, _ := h.scan()
	if _, ok := ids(fs)["forensic.time-unsynced"]; !ok {
		t.Error("not flagged")
	}
}

const ubuntuRsyslog = `/var/log/syslog
/var/log/auth.log
{
	rotate 4
	weekly
	missingok
	postrotate
		/usr/lib/rsyslog/rsyslog-rotate
	endscript
}
`

func TestLogrotate(t *testing.T) {
	h := newHost(t)
	h.write("/etc/logrotate.conf", "weekly\nrotate 4\n")
	h.write("/etc/logrotate.d/rsyslog", ubuntuRsyslog)
	h.write("/etc/logrotate.d/nginx", "/var/log/nginx/*.log {\n\tdaily\n\trotate 120\n}\n")
	fs, _ := h.scan()
	got := 0
	for _, f := range fs {
		if f.ID == "forensic.logrotate-short" {
			got++
			if f.Metadata["logrotate_file"] != "/etc/logrotate.d/rsyslog" {
				t.Errorf("flagged %s", f.Metadata["logrotate_file"])
			}
		}
	}
	if got != 1 {
		t.Errorf("%d logrotate findings, want 1 (rsyslog keeps 35 days, nginx 121)", got)
	}
	if d := ParseLogrotate(ubuntuRsyslog)[0].Days(4, "weekly"); d != 35 {
		t.Errorf("rsyslog keeps %d days, want 35", d)
	}
	if d := (LogrotateBlock{Rotate: RotateFor("weekly"), Period: "weekly"}).Days(0, ""); d < retentionDays {
		t.Errorf("RotateFor(weekly) reaches only %d days", d)
	}
}

func TestWebLogFormats(t *testing.T) {
	t.Run("apache combined has no request size", func(t *testing.T) {
		h := newHost(t)
		h.write("/etc/apache2/apache2.conf", `LogFormat "%h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" combined`+"\n")
		h.write("/etc/apache2/sites-enabled/000-default.conf", "CustomLog ${APACHE_LOG_DIR}/access.log combined\n")
		fs, _ := h.scan()
		if _, ok := ids(fs)["forensic.weblog-no-size"]; !ok {
			t.Error("not flagged")
		}
	})
	t.Run("apache with %I is fine", func(t *testing.T) {
		h := newHost(t)
		h.write("/etc/apache2/apache2.conf", `LogFormat "%h %t \"%r\" %>s %I %O %D" forensic`+"\nCustomLog /var/log/apache2/access.log forensic\n")
		fs, _ := h.scan()
		if _, ok := ids(fs)["forensic.weblog-no-size"]; ok {
			t.Error("flagged a format with %I")
		}
	})
	t.Run("nginx default access log", func(t *testing.T) {
		h := newHost(t)
		h.write("/etc/nginx/nginx.conf", "http {\n  server { listen 80; }\n}\n")
		fs, _ := h.scan()
		if _, ok := ids(fs)["forensic.weblog-no-size"]; !ok {
			t.Error("not flagged")
		}
	})
	t.Run("nginx with request_length", func(t *testing.T) {
		h := newHost(t)
		h.write("/etc/nginx/nginx.conf", "http {\n  log_format f '$remote_addr [$time_local] \"$request\" $status $request_length $request_time';\n  access_log /var/log/nginx/access.log f;\n}\n")
		fs, _ := h.scan()
		if _, ok := ids(fs)["forensic.weblog-no-size"]; ok {
			t.Error("flagged a format with $request_length")
		}
	})
}

func TestRemoteLog(t *testing.T) {
	h := newHost(t)
	_ = os.Remove(filepath.Join(h.root, "etc/rsyslog.d/90-remote.conf"))
	h.write("/etc/rsyslog.conf", "# *.* @@commented.example\nauth.* /var/log/auth.log\n")
	fs, _ := h.scan()
	if _, ok := ids(fs)["forensic.no-remote-log"]; !ok {
		t.Error("not flagged")
	}
	h.r.Script("ActiveState=active\n", journalUploadArgv...)
	fs, _ = h.scan()
	if _, ok := ids(fs)["forensic.no-remote-log"]; ok {
		t.Error("flagged despite journal-upload")
	}
}

func TestJournaldDropInReusesHostveilOwnFiles(t *testing.T) {
	if got, want := journaldDropIn([]string{"90-hostveil-forensic.conf"}), JournaldDropInDir+"90-hostveil-forensic.conf"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := journaldDropIn([]string{"95-vendor.conf", "99-hostveil-forensic.conf"}), JournaldDropInDir+"99-hostveil-forensic.conf"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestLogrotateDefaultsAndNginxSkipComments(t *testing.T) {
	h := newHost(t)
	h.write("/etc/logrotate.conf", "# /var/log/example {\nweekly\nrotate 12\n")
	rot, per, _ := (&Checker{Root: h.root}).logrotateDefaults()
	if rot != 12 || per != "weekly" {
		t.Errorf("logrotateDefaults = (%d, %q), want (12, weekly)", rot, per)
	}

	h.write("/etc/nginx/nginx.conf", "http {\n  # log_format main '$request_length';\n  access_log /var/log/nginx/access.log main;\n}\n")
	fs, _ := h.scan()
	if _, ok := ids(fs)["forensic.weblog-no-size"]; !ok {
		t.Error("commented log_format with $request_length must not satisfy forensic.weblog-no-size")
	}
}

func TestExecRuleForNeverAndUnfiltered(t *testing.T) {
	u := serviceUser{name: "www-data", uid: "33"}
	if execRuleFor("-a never,exit -F arch=b64 -S execve -F euid=33\n", u) {
		t.Error("-a never,exit must not count as auditing execve")
	}
	if !execRuleFor("-a always,exit -F arch=b64 -S execve -k exec-all\n", u) {
		t.Error("unfiltered execve rule should cover service user")
	}
	if execRuleFor("-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=-1\n", u) {
		t.Error("auid>=1000 rule does not cover daemon user www-data")
	}
}

func TestAuditIdentityAndDockerLogDisabled(t *testing.T) {
	h := newHost(t)
	h.write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	h.write("/etc/shadow", "root:*:19000:0:99999:7:::\n")
	h.write("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n")
	h.write("/etc/ssh/sshd_config", "Port 22\n")
	h.r.Script("No rules\n", auditctlListArgv...)

	fs, _ := h.scan()
	if _, ok := ids(fs)["forensic.audit-identity-unaudited"]; !ok {
		t.Error("expected forensic.audit-identity-unaudited when identity watches are missing")
	}

	h.r.Script("-w /etc/passwd -p wa -k id\n-w /etc/shadow -p wa -k id\n-w /etc/sudoers -p wa -k id\n-w /etc/ssh/sshd_config -p wa -k id\n", auditctlListArgv...)
	fs, _ = h.scan()
	if _, ok := ids(fs)["forensic.audit-identity-unaudited"]; ok {
		t.Error("flagged forensic.audit-identity-unaudited despite all four watch rules")
	}

	h.write("/etc/docker/daemon.json", `{"log-driver": "none"}`)
	fs, _ = h.scan()
	if _, ok := ids(fs)["forensic.docker-log-disabled"]; !ok {
		t.Error("expected forensic.docker-log-disabled when daemon.json sets log-driver=none")
	}

	h.write("/etc/docker/daemon.json", `{"log-driver": "json-file"}`)
	fs, _ = h.scan()
	if _, ok := ids(fs)["forensic.docker-log-disabled"]; ok {
		t.Error("flagged forensic.docker-log-disabled when log-driver=json-file")
	}
}

func TestAnUnreadableFileIsNotAnAbsentOne(t *testing.T) {
	for _, tc := range []struct{ file, id, gap string }{
		{"/etc/rsyslog.d/50-forward.conf", "forensic.no-remote-log", "remote logging"},
		{"/etc/nginx/conf.d/logs.conf", "forensic.weblog-no-size", "web logs"},
		{"/etc/logrotate.conf", "forensic.logrotate-short", "logrotate"},
		{"/etc/logrotate.d/rsyslog", "forensic.logrotate-short", "logrotate"},
		{"/etc/docker/daemon.json", "forensic.docker-log-disabled", "docker logging"},
	} {
		h := newHost(t)
		h.write("/etc/rsyslog.d/90-remote.conf", "# nothing\n")
		h.write("/etc/nginx/nginx.conf", "access_log /var/log/nginx/access.log sized;\n")
		h.write("/etc/logrotate.d/nginx", "/var/log/nginx/*.log {\n\tdaily\n}\n")
		checktest.Unreadable(t, filepath.Join(h.root, tc.file))
		fs, err := h.scan()
		checktest.WantGap(t, err, tc.gap)
		if _, ok := ids(fs)[tc.id]; ok && tc.file != "/etc/logrotate.d/rsyslog" {
			t.Errorf("%s is unreadable and may hold the answer, and %s was reported", tc.file, tc.id)
		}
	}
}

func TestASubdirectoryIsNotAnUnreadableFile(t *testing.T) {
	h := newHost(t)
	h.write("/etc/nginx/sites-enabled/old/site", "")
	if _, err := h.scan(); err != nil {
		t.Errorf("nginx does not read a directory a glob matches: %v", err)
	}
}

func TestAnUnparsableDaemonJSONIsAGap(t *testing.T) {
	for body, want := range map[string]bool{"{\"log-driver\": \"none\",}": false, "": true} {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc/docker"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/docker/daemon.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := (&Checker{Root: root}).checkDockerLog(); ok != want {
			t.Errorf("%q: answered = %v, want %v", body, ok, want)
		}
	}
}
