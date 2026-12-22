package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

func TestTrendRouteServesTheSparklineTheTUIDraws(t *testing.T) {
	s, _ := testServer(t)
	rec := serve(s, authed(s, localRequest(http.MethodGet, "/api/trend", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/trend returned %d: %s", rec.Code, rec.Body)
	}

	var payload struct {
		Points    []model.ScorePoint `json:"points"`
		Sparkline string             `json:"sparkline"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("payload is not the documented shape: %v\n%s", err, rec.Body)
	}
	if want := model.Sparkline(payload.Points); payload.Sparkline != want {
		t.Errorf("sparkline = %q, want %q; the route is not using model.Sparkline", payload.Sparkline, want)
	}
}

// A second bucketing rule in JavaScript could disagree with the TUI.
func TestDashboardDoesNotBucketScoresItself(t *testing.T) {
	js := readAsset(t, "app.js")
	if strings.Contains(js, "▁") || strings.Contains(js, "▂") || strings.Contains(js, "█") {
		t.Error("app.js contains block glyphs; the sparkline must come from model.Sparkline via /api/trend")
	}
	if !strings.Contains(js, "trend.sparkline") {
		t.Error("app.js does not render the server-rendered sparkline")
	}
	if !strings.Contains(js, `"/api/trend"`) {
		t.Error("app.js never fetches /api/trend")
	}

	index := readAsset(t, "index.html")
	if !strings.Contains(index, `id="trend"`) {
		t.Error("index.html has no element for the trend to render into")
	}
}
