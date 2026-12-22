package fix

import (
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

func scanJailFix(t *testing.T, accessLog, errorLog string) Fix {
	t.Helper()
	var opts []model.FindingOption
	if accessLog != "" {
		opts = append(opts, model.WithEvidence("access-log", accessLog))
	}
	if errorLog != "" {
		opts = append(opts, model.WithEvidence("error-log", errorLog))
	}
	fx, err := buildEnableScanJail(model.NewFinding("proxy.no-scan-jail", "Nothing is watching this proxy for URL/path scanning",
		model.SeverityMedium, model.SourceProxy, model.RemediationReview, opts...))
	if err != nil {
		t.Fatal(err)
	}
	return fx
}

func TestScanJailFixValidatesAsAReviewWithTwoAlternatives(t *testing.T) {
	fx := scanJailFix(t, "", "")
	if err := Validate(fx); err != nil {
		t.Fatalf("fix does not validate: %v", err)
	}
	if fx.Kind != model.RemediationReview {
		t.Errorf("kind = %v, want Review", fx.Kind)
	}
	if len(fx.Actions) != 2 {
		t.Fatalf("want exactly 2 alternatives, got %d", len(fx.Actions))
	}
}

func TestScanJailDefaultActionEnablesTheJailWithNoBantimeOverride(t *testing.T) {
	fx := scanJailFix(t, "", "")
	a := fx.Actions[0]
	if a.Kind != ActionEdit {
		t.Fatalf("kind = %v, want ActionEdit", a.Kind)
	}
	if a.Path != scanJailPath {
		t.Errorf("path = %q, want %q", a.Path, scanJailPath)
	}
	if !a.CreateIfMissing {
		t.Error("the drop-in does not exist yet by definition")
	}
	if a.TakesEffectOn == "" {
		t.Error("writing the file is not the same as fail2ban acting on it; TakesEffectOn must say so")
	}

	got, err := a.Transform(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := string(got)
	if !strings.Contains(body, "[nginx-botsearch]") {
		t.Fatalf("body does not enable the jail:\n%s", body)
	}
	if !strings.Contains(body, "enabled = true") {
		t.Fatalf("body does not enable the jail:\n%s", body)
	}
	if strings.Contains(body, "bantime") {
		t.Errorf("the recommended alternative should rely on fail2ban's own default bantime:\n%s", body)
	}
}

// Without `backend = auto` fail2ban reads the systemd journal for this filter,
// where nginx logs no requests, and the jail never bans anyone.
func TestScanJailAlwaysStatesAnExplicitBackend(t *testing.T) {
	fx := scanJailFix(t, "", "")
	for _, a := range fx.Actions {
		got, err := a.Transform(nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(got), "backend = auto") {
			t.Errorf("%s: body has no explicit backend, so fail2ban may silently watch the systemd "+
				"journal instead of the log files and never see a request at all:\n%s", a.Label, got)
		}
	}
}

func TestScanJailLongerAlternativeSetsAWeekLongBantime(t *testing.T) {
	fx := scanJailFix(t, "", "")
	got, err := fx.Actions[1].Transform(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "bantime = 1w") {
		t.Errorf("the longer alternative must set bantime = 1w, got:\n%s", got)
	}
}

func TestScanJailTransformIsIdempotent(t *testing.T) {
	fx := scanJailFix(t, "", "")
	for _, a := range fx.Actions {
		first, err := a.Transform(nil)
		if err != nil {
			t.Fatal(err)
		}
		second, err := a.Transform(first)
		if err != nil {
			t.Fatal(err)
		}
		if string(first) != string(second) {
			t.Errorf("%s: re-running Transform on its own output changed it:\nfirst:\n%s\nsecond:\n%s",
				a.Label, first, second)
		}
	}
}

// A vhost that returns nginx's own 404 writes only the access log, so both files
// must always be named.
func TestScanJailAlwaysNamesBothLogFiles(t *testing.T) {
	fx := scanJailFix(t, "", "")
	got, err := fx.Actions[0].Transform(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := string(got)
	if !strings.Contains(body, "%(nginx_access_log)s") {
		t.Errorf("no access-log evidence, so logpath must fall back to fail2ban's own macro:\n%s", body)
	}
	if !strings.Contains(body, "%(nginx_error_log)s") {
		t.Errorf("no error-log evidence, so logpath must fall back to fail2ban's own macro:\n%s", body)
	}
}

func TestScanJailUsesDiscoveredLogPathsOverTheFallback(t *testing.T) {
	fx := scanJailFix(t, "/srv/logs/nginx-access.log", "/srv/logs/nginx-error.log")
	got, err := fx.Actions[0].Transform(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := string(got)
	if !strings.Contains(body, "logpath = /srv/logs/nginx-access.log") {
		t.Errorf("a discovered access log must be named explicitly, got:\n%s", body)
	}
	if !strings.Contains(body, "/srv/logs/nginx-error.log") {
		t.Errorf("a discovered error log must be named explicitly, got:\n%s", body)
	}
}
