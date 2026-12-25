package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

func TestShouldSendModes(t *testing.T) {
	clean := model.Report{Score: model.ScoreBreakdown{Overall: 90, Applicable: true}}
	withHigh := model.Report{
		Score: model.ScoreBreakdown{Overall: 40, Applicable: true},
		Findings: []model.Finding{
			model.NewFinding("ssh.rootlogin", "Root login", model.SeverityHigh, model.SourceSSH, model.RemediationReview),
		},
	}
	noDelta := model.Delta{}
	withDelta := model.Delta{New: withHigh.Findings}

	if ShouldSend(ModeDrift, clean, noDelta) {
		t.Error("drift mode must not send when delta is empty")
	}
	if !ShouldSend(ModeDrift, withHigh, withDelta) {
		t.Error("drift mode must send when new findings appear")
	}
	if ShouldSend(ModeHigh, clean, noDelta) {
		t.Error("high mode must not send with no HIGH findings")
	}
	if !ShouldSend(ModeHigh, withHigh, noDelta) {
		t.Error("high mode must send when active HIGH finding exists")
	}
	if !ShouldSend(ModeAlways, clean, noDelta) {
		t.Error("always mode must always send")
	}
}

func TestSendGenericJSONWebhook(t *testing.T) {
	var got Payload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Errorf("unmarshal: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	rep := model.Report{
		Score: model.ScoreBreakdown{Overall: 55, Applicable: true},
		Findings: []model.Finding{
			model.NewFinding("ports.exposed-admin", "Admin exposed", model.SeverityHigh, model.SourcePorts, model.RemediationReview),
		},
	}
	delta := model.Delta{New: rep.Findings}

	if err := Send(context.Background(), srv.Client(), srv.URL, "homelab", rep, delta); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got.Host != "homelab" || got.Score == nil || *got.Score != 55 || got.High != 1 || len(got.New) != 1 {
		t.Fatalf("unexpected payload: %+v", got)
	}
}

// A webhook's URL is its credential, and the error ends up in a cron mail or a log.
func TestSendErrorsDoNotCarryTheURL(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	for _, u := range []string{srv.URL + "/hook/s3cret", "ftp://example.com/s3cret"} {
		err := Send(context.Background(), nil, u, "box", model.Report{}, model.Delta{})
		if err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("Send(%q) = %v, want an error without the secret", u, err)
		}
	}
}

// net/http turns a POST into a GET on a 301, 302 or 303, so the message is lost
// even when the target answers 200.
func TestSendReportsARedirectThatDropsTheMessage(t *testing.T) {
	for _, code := range []int{301, 302, 303} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hook" {
				http.Redirect(w, r, "/moved", code)
			}
		}))
		if err := Send(context.Background(), nil, srv.URL+"/hook", "box", model.Report{}, model.Delta{}); err == nil {
			t.Errorf("a %d redirect was reported as delivered", code)
		}
		srv.Close()
	}
}

func TestSendFollowsA307WithoutLeakingTheURL(t *testing.T) {
	var delivered bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/s3cret" {
			http.Redirect(w, r, "/moved", http.StatusTemporaryRedirect)
			return
		}
		body, _ := io.ReadAll(r.Body)
		delivered = r.Method == http.MethodPost && len(body) > 0
		if ref := r.Header.Get("Referer"); ref != "" {
			t.Errorf("Referer = %q, want none", ref)
		}
	}))
	defer srv.Close()
	if err := Send(context.Background(), nil, srv.URL+"/s3cret", "box", model.Report{}, model.Delta{}); err != nil {
		t.Fatal(err)
	}
	if !delivered {
		t.Error("the message did not reach the redirect target")
	}
}

func TestAnUnscoredScanIsNotReportedAsZero(t *testing.T) {
	p := buildPayload("box", model.Report{}, model.Delta{})
	if p.Score != nil || strings.Contains(p.Summary, "0/100") || !strings.Contains(p.Summary, "N/A") {
		t.Errorf("payload = %+v, want no score", p)
	}
}

func TestSendRejectsBadScheme(t *testing.T) {
	if err := Send(context.Background(), nil, "file:///etc/passwd", "box", model.Report{}, model.Delta{}); err == nil {
		t.Fatal("expected error for non-http URL")
	}
}
