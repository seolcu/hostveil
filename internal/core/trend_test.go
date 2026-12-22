package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// saveScan writes a snapshot with a chosen score. The id carries the time.
func saveScan(t *testing.T, s *history.Store, id string, overall uint8, applicable bool) {
	t.Helper()
	data, err := json.Marshal(model.Report{
		Score: model.ScoreBreakdown{Overall: overall, Applicable: applicable},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(id, data); err != nil {
		t.Fatal(err)
	}
}

func TestScoreHistoryReturnsEveryScanOldestFirst(t *testing.T) {
	dir := t.TempDir()
	store := history.NewStore(dir)
	e := New(Config{Store: store})

	// Saved out of order, because the listing must sort by the ids' timestamps.
	saveScan(t, store, "20260101-120000.000-c", 71, true)
	saveScan(t, store, "20260101-100000.000-a", 42, true)
	saveScan(t, store, "20260101-110000.000-b", 58, true)

	points, err := e.ScoreHistory()
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 3 {
		t.Fatalf("got %d points, want 3", len(points))
	}
	for i, want := range []uint8{42, 58, 71} {
		if points[i].Overall != want {
			t.Errorf("point %d = %d, want %d; the series is not oldest-first", i, points[i].Overall, want)
		}
	}
	if !points[0].At.Before(points[2].At) {
		t.Errorf("timestamps are not increasing: %v then %v", points[0].At, points[2].At)
	}
}

// Charted as 0, a scan that could not look would show a drop that never happened.
func TestScoreHistoryCarriesTheNotApplicableFlag(t *testing.T) {
	store := history.NewStore(t.TempDir())
	e := New(Config{Store: store})

	saveScan(t, store, "20260101-100000.000-a", 80, true)
	saveScan(t, store, "20260101-110000.000-b", 0, false)

	points, err := e.ScoreHistory()
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 2 {
		t.Fatalf("got %d points, want 2", len(points))
	}
	if !points[0].Applicable {
		t.Error("a scored scan came back as not applicable")
	}
	if points[1].Applicable {
		t.Error("an unscorable scan came back as applicable; it would be charted as a drop to 0")
	}
}

// One damaged snapshot costs that point and leaves the rest of the series.
func TestScoreHistorySkipsUnreadableSnapshots(t *testing.T) {
	dir := t.TempDir()
	store := history.NewStore(dir)
	e := New(Config{Store: store})

	saveScan(t, store, "20260101-100000.000-a", 42, true)
	saveScan(t, store, "20260101-120000.000-c", 71, true)
	if err := os.WriteFile(filepath.Join(dir, "scans", "20260101-110000.000-b.json"),
		[]byte(`{"score":{"over`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scans", "not-a-scan.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	points, err := e.ScoreHistory()
	if err != nil {
		t.Fatalf("one bad snapshot failed the whole call: %v", err)
	}
	if len(points) != 2 {
		t.Fatalf("got %d points, want the 2 readable ones", len(points))
	}
	if points[0].Overall != 42 || points[1].Overall != 71 {
		t.Errorf("wrong points survived: %+v", points)
	}
}

func TestScoreHistoryOnAFreshStateDirectory(t *testing.T) {
	e := New(Config{Store: history.NewStore(t.TempDir())})
	points, err := e.ScoreHistory()
	if err != nil {
		t.Fatalf("an empty store errored: %v", err)
	}
	if len(points) != 0 {
		t.Errorf("got %d points from an empty store", len(points))
	}
}
