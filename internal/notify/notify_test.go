package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
	if got.Host != "homelab" || got.Score != 55 || got.High != 1 || len(got.New) != 1 {
		t.Fatalf("unexpected payload: %+v", got)
	}
}

func TestSendRejectsBadScheme(t *testing.T) {
	if err := Send(context.Background(), nil, "file:///etc/passwd", "box", model.Report{}, model.Delta{}); err == nil {
		t.Fatal("expected error for non-http URL")
	}
}
