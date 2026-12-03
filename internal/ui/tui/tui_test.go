package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	composecheck "github.com/seolcu/hostveil/internal/check/compose"
	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/ui/uitest"
)

func sampleReport() model.Report {
	findings := []model.Finding{
		model.NewFinding("compose.ds018", "Datastore exposed", model.SeverityHigh,
			model.SourceCompose, model.RemediationAuto, model.WithService("cache"),
			model.WithDescription("A datastore is reachable from the internet."),
			model.WithHowToFix("Bind it to localhost.")),
		model.NewFinding("compose.ds001", "Privileged mode", model.SeverityHigh,
			model.SourceCompose, model.RemediationManual, model.WithService("app"),
			model.WithDescription("Privileged mode is dangerous.")),
	}
	return model.Report{
		Findings: findings,
		Score:    model.ScoreReport(findings, map[model.Source]model.ScanState{model.SourceCompose: model.ScanDone}),
	}
}

// key builds a KeyPressMsg for a single rune or named key.
func send(m tea.Model, msg tea.Msg) tea.Model {
	next, _ := m.Update(msg)
	return next
}

// applyMsg drives the tea.Cmd a single-fix or batch apply issues and returns
// the message the apply itself produced.
//
// y and a now batch that command together with a ticker (see
// keyPreview/startBatch) so the screen can show a ticking elapsed clock
// while the apply is in flight, so cmd() answers with a tea.BatchMsg rather
// than the appliedMsg/batchAppliedMsg Update branches on. The apply
// command is always first in that batch; the ticker is never run here: its
// function blocks for a real wall-clock second, and these tests only want
// to know what the apply did.
func applyMsg(cmd tea.Cmd) tea.Msg {
	batch := cmd().(tea.BatchMsg)
	return batch[0]()
}

// siteFrame renders the one frame the website publishes.
//
// It is a function because the pinning test
// in siteframe_test.go has to render the identical thing: a screenshot
// reviewed against one frame and regenerated from another is not pinned at
// all.
//
// 150x31 and the three-pane console arrangement, because that is what the
// page has room for and what a terminal wide enough to use Hostveil
// shows. The fixture is a mixed host
// (a degraded domain, a skipped one, findings at all three levels, and a
// couple marked for a batch fix) so the picture carries the claims the page
// makes beside it instead of just looking alarming.
func siteFrame(t *testing.T) string {
	t.Helper()
	rep := uitest.PublishedReport()

	m := tea.Model(&appModel{mode: modeList, selected: map[string]bool{}})
	m = send(m, tea.WindowSizeMsg{Width: 150, Height: 31})
	m = send(m, scannedMsg{report: rep})

	// Mark a couple of auto-fixable findings. The frame is a documentation
	// screenshot, and multi-select is one of the things the caption claims;
	// an empty gutter shows the reader a feature that looks like it is not
	// there.
	am := m.(*appModel)
	for _, f := range am.active {
		if f.Remediation == model.RemediationAuto && len(am.selected) < 3 {
			am.selected[f.Key()] = true
		}
	}
	return am.View().Content
}

// TestSnapshotDump writes rendered TUI frames to HOSTVEIL_SNAPSHOT when it is
// set, and is a no-op in normal test runs. It is how the frames in the
// documentation are produced, and how a layout change is reviewed without a
// terminal in front of you.
//
// A file path gets the one frame the website uses (site/assets/tui.png, at
// its published 96x34); a directory gets every mode, one .ans per screen, for
// eyeballing a change across the whole interface. There is one
// hook: a second dumper drifts out of step with the first.
func TestSnapshotDump(t *testing.T) {
	path := os.Getenv("HOSTVEIL_SNAPSHOT")
	if path == "" {
		t.Skip("set HOSTVEIL_SNAPSHOT to dump a frame (a file for the site frame, a directory for every mode)")
	}
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		dumpEveryMode(t, path)
		return
	}
	if err := os.WriteFile(path, []byte(siteFrame(t)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The detail view's `e` key asks for an advisory AI explanation. With no
// provider the engine answers through AIError, which must render as a note
// in the detail pane, and a slow answer for a finding the user already
// left must be dropped.
func TestDetailAIExplanation(t *testing.T) {
	m := tea.Model(&appModel{mode: modeList, selected: map[string]bool{}, aiOK: true,
		engine: core.New(core.Config{Registry: check.NewRegistry()})})
	m = send(m, tea.WindowSizeMsg{Width: 96, Height: 34})
	m = send(m, scannedMsg{report: sampleReport()})
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "enter", Code: tea.KeyEnter}))

	am := m.(*appModel)
	if am.mode != modeDetail {
		t.Fatalf("mode = %v, want detail", am.mode)
	}
	next, cmd := am.handleKey(tea.KeyPressMsg(tea.Key{Text: "e"}))
	am = next.(*appModel)
	if !am.aiBusy || cmd == nil {
		t.Fatal("e should mark the pane busy and start the explain command")
	}
	if !strings.Contains(am.View().Content, "AI EXPLANATION") {
		t.Error("busy state should already show the AI section")
	}

	key := am.active[am.cursor].Key()
	m = send(tea.Model(am), explainedMsg{key: key, exp: model.Explanation{AIError: "no AI provider is reachable"}})
	am = m.(*appModel)
	if am.aiBusy || am.aiErr == "" {
		t.Errorf("the answer should land as a note: busy=%v err=%q", am.aiBusy, am.aiErr)
	}
	if !strings.Contains(am.View().Content, "no AI provider is reachable") {
		t.Error("the AI note is not rendered in the detail pane")
	}

	// Leave the detail view; a late answer must be dropped.
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "esc", Code: tea.KeyEscape}))
	m = send(m, explainedMsg{key: key, exp: model.Explanation{AI: "late answer"}})
	if am := m.(*appModel); am.aiText != "" {
		t.Error("an answer that arrives after leaving the detail view must be dropped")
	}
}

// TestListScrolls verifies the list viewport follows the cursor when there
// are more findings than fit on screen.
func TestListScrolls(t *testing.T) {
	// One real finding across twenty services, which is what a compose host
	// with twenty services looks like, and it keeps the fixture from
	// naming twenty findings Hostveil cannot report. The rows are told apart
	// by service, so the scroll assertions below read those.
	var fs []model.Finding
	for i := 0; i < 20; i++ {
		fs = append(fs, model.NewFinding("compose.ds006",
			"Missing no-new-privileges hardening", model.SeverityMedium,
			model.SourceCompose, model.RemediationManual,
			model.WithService(fmt.Sprintf("stack/svc-%02d", i))))
	}
	rep := model.Report{Findings: fs, Score: model.ScoreReport(fs, nil)}

	m := tea.Model(&appModel{mode: modeList})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 12}) // only a few rows fit
	m = send(m, scannedMsg{report: rep})
	for i := 0; i < 19; i++ { // move to the last finding
		m = send(m, tea.KeyPressMsg(tea.Key{Text: "j"}))
	}

	view := m.(*appModel).View().Content
	if !strings.Contains(view, "svc-19") {
		t.Error("the cursor's (last) finding should be visible after scrolling")
	}
	if strings.Contains(view, "svc-00") {
		t.Error("the first finding should have scrolled out of view")
	}
}

func TestFilterNarrowsList(t *testing.T) {
	fs := []model.Finding{
		model.NewFinding("compose.ds018", "Datastore exposed", model.SeverityHigh, model.SourceCompose, model.RemediationAuto, model.WithService("cache")),
		model.NewFinding("compose.ds001", "Privileged", model.SeverityMedium, model.SourceCompose, model.RemediationManual, model.WithService("app")),
		model.NewFinding("updates.disabled", "Auto-updates off", model.SeverityMedium, model.SourceUpdates, model.RemediationReview),
	}
	rep := model.Report{Findings: fs, Score: model.ScoreReport(fs, nil)}

	m := tea.Model(&appModel{mode: modeList, selected: map[string]bool{}})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: rep})
	if got := len(m.(*appModel).active); got != 3 {
		t.Fatalf("want 3 active, got %d", got)
	}

	// s once → minimum severity High → only the High finding.
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "s"}))
	if got := len(m.(*appModel).active); got != 1 {
		t.Errorf("severity filter: want 1, got %d", got)
	}
	// c → clear.
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "c"}))
	if got := len(m.(*appModel).active); got != 3 {
		t.Errorf("clear: want 3, got %d", got)
	}
	// d once → first present domain (compose) → 2 compose findings.
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "d"}))
	if got := len(m.(*appModel).active); got != 2 {
		t.Errorf("domain filter: want 2 compose, got %d", got)
	}
	// x → fixable-only, on top of compose → only the Auto ds018.
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "x"}))
	am := m.(*appModel)
	if len(am.active) != 1 || am.active[0].ID != "compose.ds018" {
		t.Errorf("fixable filter: want [compose.ds018], got %d findings", len(am.active))
	}
}

// TestMultiSelectBatchApply marks two auto-fixable findings and applies them
// as a batch through a real engine, confirming both files are edited.
func TestMultiSelectBatchApply(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	yaml := "services:\n" +
		"  cache:\n    image: redis\n    ports:\n      - \"6379:6379\"\n" +
		"  store:\n    image: redis\n    ports:\n      - \"6380:6380\"\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := core.New(core.Config{
		Registry: check.NewRegistry(composecheck.New()),
		Fixes:    fix.Default(),
		Store:    history.NewStore(t.TempDir()),
		Runner:   checktest.ComposeProjects(map[string]string{"demo": path}),
	})
	rep := engine.Scan(context.Background(), nil)

	m := tea.Model(&appModel{engine: engine, mode: modeList, selected: map[string]bool{}})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: rep})

	// Mark every auto-fixable exposed-datastore finding.
	am := m.(*appModel)
	marked := 0
	for _, f := range am.active {
		if f.ID == "compose.ds018" && f.Remediation == model.RemediationAuto {
			am.selected[f.Key()] = true
			marked++
		}
	}
	if marked != 2 {
		t.Fatalf("expected 2 exposed datastores to mark, got %d", marked)
	}

	// a asks first; y → batch command; run it and feed the result back.
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "a"}))
	if am := m.(*appModel); am.confirmBatch == nil || !strings.Contains(am.status, "Apply 2 safe fixes?") {
		t.Fatalf("a should ask before applying, status %q", am.status)
	}
	_, cmd := m.Update(tea.KeyPressMsg(tea.Key{Text: "y"}))
	if cmd == nil {
		t.Fatal("y should issue a batch command")
	}
	m = send(m, applyMsg(cmd))
	am = m.(*appModel)
	if !strings.Contains(am.status, "Applied 2") {
		t.Errorf("expected 'Applied 2' status, got %q", am.status)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "127.0.0.1:6379:6379") || !strings.Contains(string(data), "127.0.0.1:6380:6380") {
		t.Errorf("both datastores should be bound to loopback:\n%s", data)
	}
	// They stay on the list, marked pending. A compose file is not what the
	// running container reads, so the port is still published until the stack
	// is recreated and the score still charges it, and a row that vanished
	// while the number stayed put would leave the operator with a score they
	// cannot trace to anything.
	var pending int
	for _, f := range am.active {
		if f.ID == "compose.ds018" {
			if !f.Fixed || !f.Pending {
				t.Errorf("ds018 is listed as untouched after being fixed: fixed=%v pending=%v",
					f.Fixed, f.Pending)
			}
			pending++
		}
	}
	if pending != 2 {
		t.Errorf("both datastores should still be listed as pending, found %d", pending)
	}
	if len(am.selected) != 0 {
		t.Error("selection should be cleared after a batch apply")
	}
}

// TestSpaceTogglesOnlyAuto verifies space marks auto rows and ignores others.
func TestSpaceTogglesOnlyAuto(t *testing.T) {
	m := tea.Model(&appModel{mode: modeList, selected: map[string]bool{}})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: sampleReport()}) // ds018 Auto (cursor 0), ds001 Manual

	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeySpace})) // mark the Auto finding
	if got := len(m.(*appModel).selected); got != 1 {
		t.Fatalf("space on auto row: want 1 marked, got %d", got)
	}
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "j"}))          // to the Manual finding
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeySpace})) // should be a no-op
	if got := len(m.(*appModel).selected); got != 1 {
		t.Errorf("space on manual row must not mark: want 1, got %d", got)
	}
}

func TestListRenders(t *testing.T) {
	m := &appModel{engine: nil, mode: modeList}
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40}).(*appModel)
	m = send(m, scannedMsg{report: sampleReport()}).(*appModel)

	view := m.View().Content
	if !strings.Contains(view, "compose.ds018") || !strings.Contains(view, "compose.ds001") {
		t.Errorf("list view missing findings:\n%s", view)
	}
	if !strings.Contains(view, "SECURITY") {
		t.Error("list view missing score header")
	}
}

func TestNavigationAndDetail(t *testing.T) {
	m := tea.Model(&appModel{mode: modeList})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: sampleReport()})

	// Move down to the second finding, open detail.
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "j"}))
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))

	am := m.(*appModel)
	if am.mode != modeDetail {
		t.Fatalf("expected detail mode, got %v", am.mode)
	}
	view := am.View().Content
	if !strings.Contains(view, "Privileged mode is dangerous") {
		t.Errorf("detail view missing description:\n%s", view)
	}

	// Esc returns to the list.
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyEscape}))
	if m.(*appModel).mode != modeList {
		t.Error("esc should return to list mode")
	}
}

func TestManualFindingCannotBeFixed(t *testing.T) {
	m := tea.Model(&appModel{mode: modeList})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: sampleReport()})
	// Cursor on ds018 (fixable) → move to ds001 (manual).
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "j"}))
	m = send(m, tea.KeyPressMsg(tea.Key{Text: "f"}))
	am := m.(*appModel)
	if am.mode != modeMessage || !strings.Contains(am.status, "Manual") {
		t.Errorf("fixing a manual finding should show a message, got mode=%v status=%q", am.mode, am.status)
	}
}

// TestFixFlowThroughEngine drives preview→apply against a real engine and
// fixture file, confirming the TUI's thin path reaches the engine.
func TestFixFlowThroughEngine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(path, []byte("services:\n  cache:\n    image: redis\n    ports:\n      - \"6379:6379\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A real engine + fake runner, so engine.Scan populates the authoritative
	// current report the TUI refreshes from after a fix.
	engine := core.New(core.Config{
		Registry: check.NewRegistry(composecheck.New()),
		Fixes:    fix.Default(),
		Store:    history.NewStore(t.TempDir()),
		Runner:   checktest.ComposeProjects(map[string]string{"demo": path}),
	})
	rep := engine.Scan(context.Background(), nil)

	m := tea.Model(&appModel{engine: engine, mode: modeList})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: rep})
	// Put the cursor on the exposed-datastore finding.
	for i, f := range m.(*appModel).active {
		if f.ID == "compose.ds018" {
			m.(*appModel).cursor = i
		}
	}

	// Preview then apply, executing the returned commands synchronously.
	_, cmd := m.Update(tea.KeyPressMsg(tea.Key{Text: "f"}))
	if cmd == nil {
		t.Fatal("f should issue a preview command")
	}
	m = send(m, cmd()) // previewMsg
	if m.(*appModel).mode != modePreview {
		t.Fatalf("expected preview mode, got %v", m.(*appModel).mode)
	}
	_, cmd = m.Update(tea.KeyPressMsg(tea.Key{Text: "y"}))
	if cmd == nil {
		t.Fatal("y should issue an apply command")
	}
	m = send(m, applyMsg(cmd)) // appliedMsg

	am := m.(*appModel)
	if !strings.Contains(am.status, "Fix applied") {
		t.Errorf("expected applied status, got %q", am.status)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "127.0.0.1:6379:6379") {
		t.Errorf("fix not applied to file:\n%s", data)
	}
	// The engine marked ds018 fixed and pending (the file is correct and the
	// container still runs the old configuration) so it stays on the
	// refreshed list while the score keeps charging it.
	var found bool
	for _, f := range am.active {
		if f.ID == "compose.ds018" {
			found = true
			if !f.Fixed || !f.Pending {
				t.Errorf("ds018 listed as untouched after being fixed: fixed=%v pending=%v",
					f.Fixed, f.Pending)
			}
		}
	}
	if !found {
		t.Error("a fix that is not in force yet dropped off the list; the score still counts it")
	}
}

// TestRollbackFlowThroughEngine is the TUI half of "reversible anywhere":
// apply a fix, open the history screen with h, roll it back, and confirm
// the file is restored and the finding is back in the active list.
func TestRollbackFlowThroughEngine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	orig := "services:\n  cache:\n    image: redis\n    ports:\n      - \"6379:6379\"\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := core.New(core.Config{
		Registry: check.NewRegistry(composecheck.New()),
		Fixes:    fix.Default(),
		Store:    history.NewStore(t.TempDir()),
		Runner:   checktest.ComposeProjects(map[string]string{"demo": path}),
	})
	rep := engine.Scan(context.Background(), nil)

	m := tea.Model(&appModel{engine: engine, mode: modeList, selected: map[string]bool{}})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: rep})
	for i, f := range m.(*appModel).active {
		if f.ID == "compose.ds018" {
			m.(*appModel).cursor = i
		}
	}

	// Apply the fix.
	_, cmd := m.Update(tea.KeyPressMsg(tea.Key{Text: "f"}))
	m = send(m, cmd())
	_, cmd = m.Update(tea.KeyPressMsg(tea.Key{Text: "y"}))
	m = send(m, applyMsg(cmd))
	if data, _ := os.ReadFile(path); string(data) == orig {
		t.Fatal("fix was not applied")
	}
	// The message should point at the history screen. A bare ID could only be
	// used by quitting to the CLI.
	if !strings.Contains(m.(*appModel).status, "h to undo") {
		t.Errorf("apply status should point at the history screen, got %q", m.(*appModel).status)
	}

	// Dismiss the message, then open history with h.
	m = send(m, tea.KeyPressMsg(tea.Key{Text: " "}))
	_, cmd = m.Update(tea.KeyPressMsg(tea.Key{Text: "h"}))
	if cmd == nil {
		t.Fatal("h should issue a history command")
	}
	m = send(m, cmd())
	hm := m.(*appModel)
	if hm.mode != modeHistory {
		t.Fatalf("expected history mode, got %v", hm.mode)
	}
	if len(hm.checkpoints) != 1 {
		t.Fatalf("want 1 checkpoint, got %d", len(hm.checkpoints))
	}
	if view := m.(*appModel).View().Content; !strings.Contains(view, "compose.ds018") {
		t.Errorf("history view should name the finding:\n%s", view)
	}

	// enter → confirm screen → y rolls back.
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	if m.(*appModel).mode != modeRollbackConfirm {
		t.Fatalf("enter on a reversible checkpoint should ask to confirm, got %v", m.(*appModel).mode)
	}
	_, cmd = m.Update(tea.KeyPressMsg(tea.Key{Text: "y"}))
	if cmd == nil {
		t.Fatal("y should issue a rollback command")
	}
	m = send(m, applyMsg(cmd))

	am := m.(*appModel)
	if !strings.Contains(am.status, "Rolled back") {
		t.Errorf("expected rollback status, got %q", am.status)
	}
	if data, _ := os.ReadFile(path); string(data) != orig {
		t.Errorf("rollback did not restore the original bytes:\nwant:\n%s\ngot:\n%s", orig, data)
	}
	// The finding is back, so the TUI stops claiming a fix
	// that has been undone.
	var back bool
	for _, f := range am.active {
		if f.ID == "compose.ds018" {
			back = true
		}
	}
	if !back {
		t.Error("rolled-back finding should be in the active list again")
	}
}

// TestHistoryWithNoCheckpoints keeps h from opening an empty screen.
func TestHistoryWithNoCheckpoints(t *testing.T) {
	engine := core.New(core.Config{Fixes: fix.Default(), Store: history.NewStore(t.TempDir())})
	m := tea.Model(&appModel{engine: engine, mode: modeList, selected: map[string]bool{}})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: sampleReport()})

	_, cmd := m.Update(tea.KeyPressMsg(tea.Key{Text: "h"}))
	if cmd == nil {
		t.Fatal("h should issue a history command")
	}
	m = send(m, cmd())
	am := m.(*appModel)
	if am.mode != modeMessage {
		t.Errorf("empty history should show a message, got mode %v", am.mode)
	}
	if !strings.Contains(am.status, "No fixes") {
		t.Errorf("unexpected status: %q", am.status)
	}
}

// TestNonReversibleCheckpointOffersNoRollback: exec fixes back up no files,
// so the TUI must explain that there is nothing to roll back.
func TestNonReversibleCheckpointOffersNoRollback(t *testing.T) {
	m := &appModel{
		mode:   modeHistory,
		width:  100,
		height: 40,
		checkpoints: []model.Checkpoint{{
			ID: "cp1", FindingID: "updates.disabled", Label: "Enable unattended upgrades",
			Reversible: false, Commands: [][]string{{"systemctl", "enable", "unattended-upgrades"}},
		}},
	}
	next, _ := m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	am := next.(*appModel)
	if am.mode != modeMessage {
		t.Errorf("expected an explanatory message, got mode %v", am.mode)
	}
	if !strings.Contains(am.status, "nothing to restore") {
		t.Errorf("unexpected status: %q", am.status)
	}
}

// TestDeltaLineRendersOnlyWhenSomethingMoved: the engine computes a delta
// on every scan, but a first scan has nothing to compare against, and a
// scan that changed nothing should not add a line saying so.
func TestDeltaLineRendersOnlyWhenSomethingMoved(t *testing.T) {
	m := &appModel{engine: nil, mode: modeList}
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40}).(*appModel)

	m = send(m, scannedMsg{report: sampleReport()}).(*appModel)
	if strings.Contains(m.View().Content, "since last scan") {
		t.Error("a scan with no delta should not render a since-last-scan line")
	}

	prev := sampleReport().Findings[0]
	m = send(m, scannedMsg{
		report: sampleReport(),
		delta:  model.Delta{Resolved: []model.Finding{prev}, StillPresent: 2},
	}).(*appModel)
	view := m.View().Content
	if !strings.Contains(view, "since last scan") || !strings.Contains(view, "1 resolved") {
		t.Errorf("expected a since-last-scan summary naming 1 resolved:\n%s", view)
	}
}

func TestOfferActivateResetsTimerAndUsesRunCtx(t *testing.T) {
	engine := core.New(core.Config{Registry: check.NewRegistry(), Store: history.NewStore(t.TempDir())})
	m := &appModel{
		engine:        engine,
		mode:          modeMessage,
		offerActivate: true,
		applyElapsed:  9 * time.Second,
		width:         100,
		height:        30,
	}

	next, cmd := m.Update(tea.KeyPressMsg(tea.Key{Text: "y"}))
	am := next.(*appModel)
	if am.mode != modeApplying {
		t.Fatalf("mode = %v, want modeApplying", am.mode)
	}
	if am.applyElapsed != 0 || am.applyStartedAt.IsZero() {
		t.Errorf("apply timer not reset: started=%v elapsed=%v", am.applyStartedAt, am.applyElapsed)
	}
	if cmd == nil {
		t.Fatal("y on offerActivate should return a batched command")
	}
	batch, ok := cmd().(tea.BatchMsg)
	if !ok || len(batch) < 2 {
		t.Fatalf("expected batched activate + tick commands, got %T", cmd())
	}
	// Running the activate command with nil m.ctx must not panic.
	if _, ok := batch[0]().(activatedMsg); !ok {
		t.Errorf("first batched command returned %T, want activatedMsg", batch[0]())
	}
}

func TestKeyPreviewEmptyKeyDoesNotPanic(t *testing.T) {
	m := &appModel{
		mode: modePreview,
		preview: model.FixPreview{
			Actions: []model.ActionPreview{{Index: 0, Label: "Fix"}},
		},
	}
	m.keyPreview("")
}

func TestPreviewShowsCheckFirstAndTakesEffectOn(t *testing.T) {
	m := &appModel{
		mode:   modePreview,
		width:  90,
		height: 30,
		preview: model.FixPreview{
			FindingID: "ssh.passwordauth",
			Label:     "Disable password authentication",
			Kind:      model.RemediationReview,
			Actions: []model.ActionPreview{{
				Index:         0,
				Label:         "Set PasswordAuthentication no",
				Type:          "edit",
				Path:          "/etc/ssh/sshd_config",
				Diff:          "-PasswordAuthentication yes\n+PasswordAuthentication no\n",
				CheckFirst:    "Open a second terminal and confirm key login works.",
				TakesEffectOn: "sshd reload",
			}},
		},
	}
	view := plain(m.View().Content)
	if !strings.Contains(view, "BEFORE YOU APPLY") || !strings.Contains(view, "confirm key login works") {
		t.Errorf("preview missing CheckFirst:\n%s", view)
	}
	if !strings.Contains(view, "Takes effect after sshd reload.") {
		t.Errorf("preview missing TakesEffectOn:\n%s", view)
	}
}

func TestFullScreenModesScrollAndReset(t *testing.T) {
	longText := strings.Repeat("word ", 220) + "TAIL_MARKER"
	f := model.NewFinding("compose.ds018", "Datastore exposed", model.SeverityHigh,
		model.SourceCompose, model.RemediationAuto,
		model.WithDescription(longText),
		model.WithHowToFix("Fix it."))
	cp := model.Checkpoint{
		ID: "cp1", FindingID: f.ID, Label: f.Title, Reversible: true,
		Files: []string{"/etc/example.conf"},
		Diff:  strings.Repeat("+line\n", 40) + "+TAIL_MARKER\n",
	}

	cases := []struct {
		name string
		make func() *appModel
	}{
		{"detail", func() *appModel {
			return &appModel{mode: modeDetail, width: 60, height: 14, active: []model.Finding{f}}
		}},
		{"preview", func() *appModel {
			return &appModel{mode: modePreview, width: 60, height: 14, active: []model.Finding{f},
				preview: model.FixPreview{FindingID: f.ID, Label: f.Title, Actions: []model.ActionPreview{{
					Index: 0, Label: "Edit", Type: "edit", Diff: cp.Diff,
				}}}}
		}},
		{"rollbackConfirm", func() *appModel {
			return &appModel{mode: modeRollbackConfirm, width: 60, height: 14, checkpoints: []model.Checkpoint{cp}}
		}},
		{"forceConfirm", func() *appModel {
			return &appModel{mode: modeForceConfirm, width: 60, height: 14, status: longText, checkpoints: []model.Checkpoint{cp}}
		}},
		{"advice", func() *appModel {
			return &appModel{mode: modeAdvice, width: 60, height: 14, advice: model.Advice{Plain: longText}}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.make()
			top := plain(m.View().Content)
			if strings.Contains(top, "TAIL_MARKER") {
				t.Fatalf("%s fit without needing scroll; test fixture too short", tc.name)
			}
			for i := 0; i < 12; i++ {
				m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyPgDown})).(*appModel)
			}
			bottom := plain(m.View().Content)
			if !strings.Contains(bottom, "TAIL_MARKER") {
				t.Errorf("%s did not scroll to TAIL_MARKER:\n%s", tc.name, bottom)
			}
			m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyHome})).(*appModel)
			if m.scroll != 0 {
				t.Errorf("%s home left scroll = %d, want 0", tc.name, m.scroll)
			}
		})
	}

	// Entering modeDetail resets scroll from a prior screen.
	m := &appModel{mode: modeList, width: 80, height: 24, scroll: 15, active: []model.Finding{f}}
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter})).(*appModel)
	if m.mode != modeDetail || m.scroll != 0 {
		t.Errorf("entering modeDetail: mode=%v scroll=%d, want modeDetail scroll=0", m.mode, m.scroll)
	}
}

func TestRollbackConfirmEntersApplyingWithTicker(t *testing.T) {
	for _, md := range []mode{modeRollbackConfirm, modeForceConfirm} {
		m := &appModel{
			mode:        md,
			width:       96,
			height:      30,
			checkpoints: []model.Checkpoint{{ID: "cp1", Label: "Bind redis", Reversible: true}},
		}
		next, cmd := m.Update(tea.KeyPressMsg(tea.Key{Text: "y"}))
		am := next.(*appModel)
		if am.mode != modeApplying {
			t.Errorf("mode %v after y: got %v, want modeApplying", md, am.mode)
		}
		if !strings.Contains(am.applyLabel, "Bind redis") {
			t.Errorf("mode %v applyLabel = %q, want checkpoint label", md, am.applyLabel)
		}
		if am.applyStartedAt.IsZero() {
			t.Errorf("mode %v did not set applyStartedAt", md)
		}
		if cmd == nil {
			t.Fatalf("mode %v returned nil cmd", md)
		}
		if _, ok := cmd().(tea.BatchMsg); !ok {
			t.Errorf("mode %v cmd did not batch rollback and ticker", md)
		}
	}
}

func TestActivatedMsgUsesGlyphAndDeterministicOrder(t *testing.T) {
	engine := core.New(core.Config{Registry: check.NewRegistry(), Store: history.NewStore(t.TempDir())})
	m := &appModel{engine: engine, mode: modeApplying, gl: glyph.Nerd}

	m = send(m, activatedMsg{outcome: core.ActivateOutcome{
		Failed: map[string]string{"z-cmd": "errZ", "a-cmd": "errA", "m-cmd": "errM"},
	}}).(*appModel)
	want := "Recreate failed: a-cmd: errA; m-cmd: errM; z-cmd: errZ"
	if m.status != want {
		t.Errorf("failed status = %q, want %q", m.status, want)
	}

	m2 := &appModel{engine: engine, mode: modeApplying, gl: glyph.Nerd}
	m2 = send(m2, activatedMsg{outcome: core.ActivateOutcome{InForce: 2}}).(*appModel)
	if !strings.HasPrefix(m2.status, glyph.Nerd.Of(glyph.OK)+" ") {
		t.Errorf("activated status = %q, want Nerd OK glyph prefix", m2.status)
	}
}

func TestNavigationPolishKeysAndEmptyListHint(t *testing.T) {
	if !strings.Contains(emptyListHint, "h history") {
		t.Errorf("emptyListHint %q does not mention h history", emptyListHint)
	}

	var fs []model.Finding
	var cps []model.Checkpoint
	for i := 0; i < 25; i++ {
		fs = append(fs, model.NewFinding("compose.ds006", "No new privs", model.SeverityMedium,
			model.SourceCompose, model.RemediationAuto, model.WithService(fmt.Sprintf("svc-%02d", i))))
		cps = append(cps, model.Checkpoint{ID: fmt.Sprintf("cp-%02d", i), Label: "Fix", Reversible: true})
	}

	m := &appModel{mode: modeList, width: 100, height: 20, active: fs, checkpoints: cps}
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyPgDown})).(*appModel)
	if m.cursor == 0 {
		t.Error("pgdown in list did not advance cursor")
	}
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnd})).(*appModel)
	if m.cursor != len(fs)-1 {
		t.Errorf("end in list: cursor = %d, want %d", m.cursor, len(fs)-1)
	}
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyHome})).(*appModel)
	if m.cursor != 0 {
		t.Errorf("home in list: cursor = %d, want 0", m.cursor)
	}

	m.mode = modeHistory
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyPgDown})).(*appModel)
	if m.cpCursor == 0 {
		t.Error("pgdown in history did not advance cpCursor")
	}
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyEnd})).(*appModel)
	if m.cpCursor != len(cps)-1 {
		t.Errorf("end in history: cpCursor = %d, want %d", m.cpCursor, len(cps)-1)
	}
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyPgUp})).(*appModel)
	if m.cpCursor >= len(cps)-1 {
		t.Errorf("pgup in history did not move cpCursor up: %d", m.cpCursor)
	}
	m = send(m, tea.KeyPressMsg(tea.Key{Code: tea.KeyHome})).(*appModel)
	if m.cpCursor != 0 {
		t.Errorf("home in history: cpCursor = %d, want 0", m.cpCursor)
	}
}
