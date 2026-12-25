// Package tui is Hostveil's thin terminal UI. It renders the engine's report
// and forwards user intent (scan, preview, apply) to the engine. It imports
// core and model, never fix, history or check.
package tui

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	tea "charm.land/bubbletea/v2"

	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

type mode int

const (
	modeScanning mode = iota
	modeList
	modeDetail
	modePreview
	// modeApplying is shown between confirming a fix or batch and the engine's
	// answer.
	modeApplying
	modeMessage
	modeHistory
	modeRollbackConfirm
	// modeForceConfirm is shown when a rollback was declined because the file
	// changed after the fix wrote it. The answer discards those edits for good.
	modeForceConfirm
	modeTheme
	// modeExportPath is the destination field shown after a format is chosen
	// in modeExport.
	modeExport
	modeExportPath
	// modeAdvice is the whole-scan AI advisory, and modeAIContext is the
	// editor for the host description every AI request reads.
	modeAdvice
	modeAIContext

	// modeCount lets the tests walk every mode. Keep it last.
	modeCount
)

type appModel struct {
	// ctx is cancelled when the process is interrupted. It has to reach
	// Engine.Scan because raw mode delivers Ctrl-C as a key, which leaves the
	// context as the only way to stop a scan. Read it through runCtx.
	ctx    context.Context
	engine *core.Engine
	// aiOK is whether an AI provider answered at startup. "Explain with AI"
	// is offered only then.
	aiOK bool
	// confirmBatch holds the findings `a` would apply while the message on
	// screen asks to confirm them.
	confirmBatch []model.Finding
	// offerActivate is set while the message on screen offers to recreate
	// the containers applied compose fixes wait on (core.Engine.Activate).
	offerActivate bool
	report        model.Report
	active        []model.Finding // report findings after m.filter

	filter   model.Filter    // classification/narrowing (empty = all active)
	selected map[string]bool // finding.Key() → picked for a batch fix

	cursor        int
	offset        int // first visible finding index (list scrolling)
	scroll        int // vertical scroll offset for full-screen prose/preview/confirm/advice views
	width, height int
	mode          mode

	delta         model.Delta // how this scan differs from the previous one
	preview       model.FixPreview
	previewed     model.Finding // what preview shows, wherever the cursor is now
	previewAction int
	status        string

	// scanDone counts the domains that have reached a terminal state this
	// scan, and scanRunning names the ones still working.
	scanDone    int
	scanRunning map[model.Source]bool
	// scanCh is held so Update can wait for the next event after each one.
	scanCh chan model.ScanEvent

	// scanPlan is the domains this scan will run, asked of the engine before it
	// starts: events alone never say what is left. It is empty when there is no
	// engine, and the screen then lists the domains it has heard from.
	scanPlan  []model.Source
	scanState map[model.Source]model.ScanState
	// scanElapsed is stored by the ticker so that View reads no clock and two
	// renders of one state are identical.
	scanStartedAt time.Time
	scanElapsed   time.Duration

	// applyLabel names what is being applied. ApplyFix and ApplyBatch emit
	// nothing while they run, so the elapsed time is the only progress shown.
	applyLabel     string
	applyStartedAt time.Time
	applyElapsed   time.Duration

	// AI explanation of the finding in the detail view, cleared whenever that
	// finding changes.
	aiBusy bool
	aiText string
	aiErr  string

	checkpoints []model.Checkpoint // applied-fix log, newest first
	trend       []model.ScorePoint // score of every retained scan, oldest first
	cpCursor    int
	cpOffset    int
	// historyWarning names checkpoints that could not be read. It is shown
	// above the ones that could.
	historyWarning string

	th          theme.Theme // active color theme; the zero value renders as the default
	st          *styles     // th resolved into lipgloss styles, built on first render
	themeCursor int
	themePrev   theme.Theme        // restored when the picker is cancelled
	saveTheme   func(string) error // nil when there is nowhere to persist to

	// exportCursor indexes core.ExportFormats(). exportPath is a rune buffer
	// because it is edited at exportPathCursor.
	exportCursor     int
	exportFormat     string
	exportPath       []rune
	exportPathCursor int
	exportPrev       mode // modeList or modeDetail, restored on cancel
	saveExport       func(format, path string, data []byte) error

	// advice holds the last whole-scan answer, and aiContextText is the edit
	// buffer for the host description that Engine.SetAIContext saves.
	advice          model.Advice
	adviceBusy      bool
	aiContext       string // cached Engine.AIContext(), so View stays a pure render
	aiContextText   []rune
	aiContextCursor int

	// gl is the symbol set the screen draws from. The zero value is
	// glyph.Plain.
	gl glyph.Set
}

// ThemeOpts carries the color theme into the TUI. Save records a theme chosen
// in the picker. It is a callback because the state directory belongs to
// internal/history, which this package may not import.
type ThemeOpts struct {
	Initial theme.Theme
	Save    func(id string) error
}

// ExportOpts carries the export write path into the TUI. Save is a callback
// because the atomic, ownership-keeping write lives in cmd/hostveil.
type ExportOpts struct {
	Save func(format, path string, data []byte) error
}

// Opts is everything the TUI is told before it starts.
type Opts struct {
	Theme  ThemeOpts
	Export ExportOpts
	// Glyphs is which symbol set to draw from, set with --glyphs or
	// HOSTVEIL_GLYPHS. There is no picker for it, so it has no Save.
	Glyphs glyph.Set
}

// New builds the TUI model around an engine. ctx cancels in-flight scans and
// fixes when the process is interrupted.
func New(ctx context.Context, engine *core.Engine, opts Opts) tea.Model {
	m := &appModel{
		ctx: ctx, engine: engine, mode: modeScanning, status: "Scanning…", selected: map[string]bool{},
		th: opts.Theme.Initial, saveTheme: opts.Theme.Save,
		saveExport: opts.Export.Save, gl: opts.Glyphs,
	}
	return m
}

// runCtx is the context every engine call from the TUI runs under. It falls
// back to Background for a model built as a struct literal, as the tests do.
func (m *appModel) runCtx() context.Context {
	if m.ctx == nil {
		return context.Background()
	}
	return m.ctx
}

// clearAI drops the AI explanation. Call it when the inspected finding changes.
func (m *appModel) clearAI() {
	m.aiBusy = false
	m.aiText, m.aiErr = "", ""
}

// refreshFromEngine re-reads the engine's report. Every message that changes
// the host has to end here, or the list keeps showing findings the engine has
// already marked fixed.
func (m *appModel) refreshFromEngine() {
	if cur, ok := m.engine.Current(); ok {
		m.report = cur
		m.rebuildActive()
	}
}

func (m *appModel) rebuildActive() {
	m.active = m.report.Select(m.filter)
	m.cursor = clamp(m.cursor, 0, len(m.active)-1)
}

// Run starts the TUI event loop.
func Run(ctx context.Context, engine *core.Engine, opts Opts) error {
	_, err := tea.NewProgram(New(ctx, engine, opts)).Run()
	return err
}

// --- messages ---

type scannedMsg struct {
	report model.Report
	delta  model.Delta
}
type previewMsg struct {
	finding model.Finding
	preview model.FixPreview
	err     error
}
type appliedMsg struct {
	outcome model.FixOutcome
	err     error
}

// aiProbedMsg reports whether an AI provider answered.
type aiProbedMsg struct{ ok bool }

// probeAICmd asks the provider in the background, because one that does not
// answer takes the whole timeout.
func probeAICmd(ctx context.Context, e *core.Engine) tea.Cmd {
	return func() tea.Msg {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return aiProbedMsg{ok: e.AIAvailable(probe)}
	}
}

type scanProgressMsg struct{ event model.ScanEvent }

// scanEventBuffer is deep enough that a checker never blocks handing over its
// result to a reader that may be a frame behind.
const scanEventBuffer = 32

// scanCmd runs a scan and feeds progress events into ch. It closes ch, as the
// only writer, which ends waitForScanEvent's chain.
func scanCmd(ctx context.Context, e *core.Engine, ch chan model.ScanEvent) tea.Cmd {
	return func() tea.Msg {
		report := e.Scan(ctx, ch)
		close(ch)
		return scannedMsg{report: report, delta: e.LastDelta()}
	}
}

// waitForScanEvent delivers one event. A bubbletea Cmd yields exactly one
// message, so Update issues this again after each. A closed channel yields nil.
func waitForScanEvent(ch chan model.ScanEvent) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return nil
		}
		return scanProgressMsg{event: ev}
	}
}

// elapsedTickMsg advances the elapsed clock on the scanning and applying screens.
type elapsedTickMsg struct{}

// elapsedTick is a second, the resolution the figure is shown at.
const elapsedTick = time.Second

func tickElapsed() tea.Cmd {
	return tea.Tick(elapsedTick, func(time.Time) tea.Msg { return elapsedTickMsg{} })
}

// startScan starts the scan, the event waiter and the clock.
func (m *appModel) startScan() tea.Cmd {
	m.scanDone, m.scanRunning = 0, map[model.Source]bool{}
	m.scanPlan, m.scanState = nil, map[model.Source]model.ScanState{}
	if m.engine != nil {
		// scanState stays empty until events arrive. Seeding it with the plan
		// would let the screen draw a full list if the plan were lost.
		m.scanPlan = m.engine.PlannedDomains(core.ScanOptions{})
	}
	m.scanStartedAt, m.scanElapsed = time.Now(), 0
	m.scanCh = make(chan model.ScanEvent, scanEventBuffer)
	return tea.Batch(scanCmd(m.runCtx(), m.engine, m.scanCh), waitForScanEvent(m.scanCh), tickElapsed())
}

// noteScanEvent folds one event into the progress state. ScanRunning means a
// checker started; any other state, Skipped and Degraded included, means it
// finished.
func (m *appModel) noteScanEvent(ev model.ScanEvent) {
	if m.scanRunning == nil {
		m.scanRunning = map[model.Source]bool{}
	}
	if m.scanState == nil {
		m.scanState = map[model.Source]model.ScanState{}
	}
	if ev.State == model.ScanRunning {
		m.scanRunning[ev.Source] = true
	} else if m.scanRunning[ev.Source] {
		delete(m.scanRunning, ev.Source)
		m.scanDone++
	}
	// Recorded even for a domain the plan does not name: without an engine
	// the plan is empty and the screen draws from this map.
	m.scanState[ev.Source] = ev.State
	m.status = m.scanStatus()
}

// scanDomains is what the scanning screen draws a row for: the plan when there
// is one, and otherwise the domains that have announced themselves, by label.
func (m *appModel) scanDomains() []model.Source {
	if len(m.scanPlan) > 0 {
		return m.scanPlan
	}
	out := make([]model.Source, 0, len(m.scanState))
	for src := range m.scanState {
		out = append(out, src)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label() < out[j].Label() })
	return out
}

// scanStatus names the domains still working, which is how a user tells a slow
// CVE scan from a hung one. Sorted, because map order would change the line on
// every redraw.
func (m *appModel) scanStatus() string {
	verb := "Scanning"
	if m.scanDone > 0 || len(m.scanRunning) > 0 {
		verb = fmt.Sprintf("Scanning (%d done)", m.scanDone)
	}
	if len(m.scanRunning) == 0 {
		return verb + "…"
	}
	names := make([]string, 0, len(m.scanRunning))
	for src := range m.scanRunning {
		names = append(names, src.Label())
	}
	sort.Strings(names)
	return verb + ": " + strings.Join(names, ", ")
}

func previewCmd(e *core.Engine, f model.Finding) tea.Cmd {
	return func() tea.Msg {
		p, err := e.PreviewFix(f)
		return previewMsg{finding: f, preview: p, err: err}
	}
}

func applyCmd(ctx context.Context, e *core.Engine, f model.Finding, action int) tea.Cmd {
	return func() tea.Msg {
		o, err := e.ApplyFix(ctx, f, action)
		return appliedMsg{outcome: o, err: err}
	}
}

type exportedMsg struct {
	path string
	err  error
}

// exportCmd renders the report in format and hands the bytes to save.
func exportCmd(e *core.Engine, r model.Report, format, path string, save func(string, string, []byte) error) tea.Cmd {
	return func() tea.Msg {
		data, _, _, err := e.Export(r, format)
		if err != nil {
			return exportedMsg{err: err}
		}
		if save != nil {
			err = save(format, path, data)
		}
		return exportedMsg{path: path, err: err}
	}
}

type batchAppliedMsg struct{ outcome model.BatchOutcome }

type activatedMsg struct{ outcome core.ActivateOutcome }

func activateCmd(ctx context.Context, e *core.Engine) tea.Cmd {
	return func() tea.Msg {
		return activatedMsg{outcome: e.Activate(ctx)}
	}
}

func batchCmd(ctx context.Context, e *core.Engine, fs []model.Finding) tea.Cmd {
	return func() tea.Msg {
		return batchAppliedMsg{outcome: e.ApplyBatch(ctx, fs)}
	}
}

type explainedMsg struct {
	key string // Finding.Key() of the finding this answers for
	exp model.Explanation
}

// explainCmd asks the engine for an explanation with AI enabled. An unreachable
// provider comes back as AIError, never as a failure.
func explainCmd(ctx context.Context, e *core.Engine, f model.Finding) tea.Cmd {
	return func() tea.Msg {
		return explainedMsg{key: f.Key(), exp: e.Explain(ctx, f, true)}
	}
}

type advisedMsg struct{ adv model.Advice }

// adviseCmd asks the engine to judge every fixable finding at once. It reports an
// unreachable provider the way explainCmd does.
func adviseCmd(ctx context.Context, e *core.Engine, findings []model.Finding) tea.Cmd {
	return func() tea.Msg {
		return advisedMsg{adv: e.Advise(ctx, findings, true)}
	}
}

type historyMsg struct {
	checkpoints []model.Checkpoint
	// trend is the score of every retained scan, oldest first.
	trend []model.ScorePoint
	// warning is set when some checkpoints could not be read; err is for a
	// history that could not be listed at all.
	warning string
	err     error
}
type rolledBackMsg struct {
	outcome model.RollbackOutcome
	err     error
}

func historyCmd(e *core.Engine) tea.Cmd {
	return func() tea.Msg {
		cps, err := e.ListCheckpoints()
		// Unreadable checkpoints leave a usable list, so the view opens and carries
		// the warning. An unreadable trend costs the trend line only.
		trend, _ := e.ScoreHistory()
		if core.IsIncompleteHistory(err) {
			return historyMsg{checkpoints: cps, trend: trend, warning: err.Error()}
		}
		return historyMsg{checkpoints: cps, trend: trend, err: err}
	}
}

func rollbackCmd(e *core.Engine, id string) tea.Cmd {
	return func() tea.Msg {
		o, err := e.Rollback(id)
		return rolledBackMsg{outcome: o, err: err}
	}
}

// forceRollbackCmd restores over the operator's own later edits. Rollback
// writes no checkpoint of its own, so this cannot be undone. It is reached
// only from modeForceConfirm.
func forceRollbackCmd(e *core.Engine, id string) tea.Cmd {
	return func() tea.Msg {
		o, err := e.RollbackForce(id)
		return rolledBackMsg{outcome: o, err: err}
	}
}

// --- tea.Model ---

func (m *appModel) Init() tea.Cmd {
	if m.engine == nil {
		return m.startScan()
	}
	return tea.Batch(m.startScan(), probeAICmd(m.runCtx(), m.engine))
}

func (m *appModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case aiProbedMsg:
		m.aiOK = msg.ok
		return m, nil

	case scanProgressMsg:
		// Progress arriving after the report would replace the screen the user
		// is now reading.
		if m.mode != modeScanning {
			return m, nil
		}
		m.noteScanEvent(msg.event)
		return m, waitForScanEvent(m.scanCh)

	case elapsedTickMsg:
		// Re-armed only while a screen that shows the clock is up, so a
		// finished run is not redrawn every second.
		switch m.mode {
		case modeScanning:
			m.scanElapsed = time.Since(m.scanStartedAt)
			return m, tickElapsed()
		case modeApplying:
			m.applyElapsed = time.Since(m.applyStartedAt)
			return m, tickElapsed()
		default:
			return m, nil
		}

	case scannedMsg:
		m.report = msg.report
		m.delta = msg.delta
		m.selected = map[string]bool{} // a fresh scan invalidates old picks
		m.clearAI()
		m.rebuildActive()
		m.offset = 0
		m.mode = modeList
		return m, nil

	case explainedMsg:
		m.aiBusy = false
		// Drop an answer for a finding the user has already left.
		if m.mode == modeDetail && len(m.active) > 0 && m.active[m.cursor].Key() == msg.key {
			m.aiText, m.aiErr = msg.exp.AI, msg.exp.AIError
		}
		return m, nil

	case advisedMsg:
		m.adviceBusy = false
		// Drop an answer that lands after the user has left the screen. The
		// context editor returns to it on esc, so it counts as the screen.
		if m.mode == modeAdvice || m.mode == modeAIContext {
			m.advice = msg.adv
		}
		return m, nil

	case previewMsg:
		// The screens that ask for a preview keep taking keys while it is
		// computed. One that arrives later would cover a running apply or an
		// open confirmation, and y would then answer the wrong question.
		if m.mode != modeList && m.mode != modeDetail {
			return m, nil
		}
		if msg.err != nil {
			m.status = "Preview failed: " + msg.err.Error()
			m.mode = modeMessage
			return m, nil
		}
		m.preview = msg.preview
		m.previewed = msg.finding
		m.previewAction = 0
		m.scroll = 0
		m.mode = modePreview
		return m, nil

	case appliedMsg:
		if msg.err != nil {
			m.status = "Fix failed: " + msg.err.Error()
		} else {
			m.status = m.applySummary(msg.outcome)
			m.refreshFromEngine()
		}
		m.mode = modeMessage
		return m, nil

	case exportedMsg:
		if msg.err != nil {
			m.status = "Export failed: " + msg.err.Error()
		} else {
			m.status = "Exported to " + msg.path
		}
		m.mode = modeMessage
		return m, nil

	case batchAppliedMsg:
		m.status = m.batchSummary(msg.outcome)
		m.refreshFromEngine()
		m.selected = map[string]bool{}
		m.offerActivate = false
		if plan := m.engine.PendingActivation(); plan.Fixes > 0 {
			m.status += fmt.Sprintf("\n\n%d of these are in compose files and take effect when their containers are recreated: %s.",
				plan.Fixes, strings.Join(plan.Services, ", "))
			m.offerActivate = true
		}
		m.mode = modeMessage
		return m, nil

	case activatedMsg:
		m.refreshFromEngine()
		if len(msg.outcome.Failed) > 0 {
			cmds := make([]string, 0, len(msg.outcome.Failed))
			for cmd := range msg.outcome.Failed {
				cmds = append(cmds, cmd)
			}
			sort.Strings(cmds)
			errs := make([]string, 0, len(cmds))
			for _, cmd := range cmds {
				errs = append(errs, cmd+": "+msg.outcome.Failed[cmd])
			}
			m.status = "Recreate failed: " + strings.Join(errs, "; ")
			m.mode = modeMessage
			return m, nil
		}
		// The recreated containers close ports other domains reported (see
		// core.linkConsequences), and only a rescan shows it.
		m.mode = modeScanning
		m.status = fmt.Sprintf("%s %d fixes have taken effect. Rescanning…", m.gl.Of(glyph.OK), msg.outcome.InForce)
		return m, m.startScan()

	case historyMsg:
		// As with previewMsg: only the list asks for it.
		if m.mode != modeList {
			return m, nil
		}
		if msg.err != nil {
			m.status = "Could not load history: " + msg.err.Error()
			m.mode = modeMessage
			return m, nil
		}
		if len(msg.checkpoints) == 0 {
			m.status = "No fixes have been applied yet."
			m.mode = modeMessage
			return m, nil
		}
		m.checkpoints = msg.checkpoints
		m.trend = msg.trend
		m.historyWarning = msg.warning
		m.cpCursor, m.cpOffset = 0, 0
		m.mode = modeHistory
		return m, nil

	case rolledBackMsg:
		if msg.err != nil {
			// The file changed after Hostveil wrote it. Restoring the backup
			// would discard those edits with no way back, so ask.
			if core.IsExternalEdit(msg.err) {
				m.status = msg.err.Error()
				m.scroll = 0
				m.mode = modeForceConfirm
				return m, nil
			}
			m.status = "Rollback failed: " + msg.err.Error()
			m.mode = modeMessage
			return m, nil
		}
		m.status = m.rollbackSummary(msg.outcome)
		m.refreshFromEngine()
		m.mode = modeMessage
		return m, nil

	case tea.PasteMsg:
		switch m.mode {
		case modeExportPath:
			insertText(&m.exportPath, &m.exportPathCursor, msg.Content)
		case modeAIContext:
			insertText(&m.aiContextText, &m.aiContextCursor, msg.Content)
		}
		return m, nil

	case tea.KeyPressMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *appModel) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "ctrl+c" {
		return m, tea.Quit
	}

	switch m.mode {
	case modeList:
		return m.keyList(key)
	case modeDetail:
		if m.handleScrollKey(key) {
			return m, nil
		}
		switch key {
		case "esc", "q", "backspace":
			m.clearAI()
			m.mode = modeList
		case "f":
			return m, m.startPreview()
		case "e":
			if m.aiOK && len(m.active) > 0 && !m.aiBusy {
				m.aiBusy = true
				m.aiText, m.aiErr = "", ""
				return m, explainCmd(m.runCtx(), m.engine, m.active[m.cursor])
			}
		}
	case modePreview:
		return m.keyPreview(key)
	case modeHistory:
		return m.keyHistory(key)
	case modeRollbackConfirm:
		return m.keyRollbackConfirm(key)
	case modeForceConfirm:
		return m.keyForceConfirm(key)
	case modeTheme:
		return m.keyTheme(key)
	case modeExport:
		return m.keyExport(key)
	case modeExportPath:
		return m.keyExportPath(key, printableKeyText(msg))
	case modeAdvice:
		return m.keyAdvice(key)
	case modeAIContext:
		return m.keyAIContext(key, printableKeyText(msg))
	case modeMessage:
		if sel := m.confirmBatch; sel != nil {
			m.confirmBatch = nil
			if key == "y" {
				return m, m.runBatch(sel)
			}
			m.mode = modeList
			return m, nil
		}
		if m.offerActivate && key == "y" {
			m.offerActivate = false
			m.applyLabel = "Recreating containers"
			m.applyStartedAt, m.applyElapsed = time.Now(), 0
			m.mode = modeApplying
			return m, tea.Batch(activateCmd(m.runCtx(), m.engine), tickElapsed())
		}
		m.offerActivate = false
		m.mode = modeList
	}
	return m, nil
}

func (m *appModel) keyList(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "q":
		return m, tea.Quit
	case "up", "k":
		m.cursor = clamp(m.cursor-1, 0, len(m.active)-1)
	case "down", "j":
		m.cursor = clamp(m.cursor+1, 0, len(m.active)-1)
	case "pgup":
		m.cursor = clamp(m.cursor-m.pageStep(), 0, len(m.active)-1)
	case "pgdown", "pgdn":
		m.cursor = clamp(m.cursor+m.pageStep(), 0, len(m.active)-1)
	case "home":
		m.cursor = 0
	case "end":
		m.cursor = clamp(len(m.active)-1, 0, len(m.active)-1)
	case "enter":
		if len(m.active) > 0 {
			m.clearAI()
			m.scroll = 0
			m.mode = modeDetail
		}
	case "f":
		return m, m.startPreview()
	case " ", "space":
		m.toggleSelect()
	case "a":
		return m, m.startBatch()
	case "esc":
		m.selected = map[string]bool{}
	case "s":
		m.filter.MinSeverity = cycleSeverity(m.filter.MinSeverity)
		m.rebuildActive()
	case "d":
		m.filter.Source = cycleSource(m.filter.Source, m.presentSources())
		m.rebuildActive()
	case "x":
		m.filter.FixableOnly = !m.filter.FixableOnly
		m.rebuildActive()
	case "c":
		m.filter = model.Filter{}
		m.rebuildActive()
	case "r":
		m.mode = modeScanning
		m.status = "Rescanning…"
		return m, m.startScan()
	case "h":
		return m, historyCmd(m.engine)
	case "t":
		m.openThemePicker()
	case "e":
		m.openExportPicker()
	case "v":
		return m, m.openAdvicePicker()
	}
	return m, nil
}

// openExportPicker starts the export flow. It works on a clean report too,
// which an operator may want to hand on.
func (m *appModel) openExportPicker() {
	m.exportCursor = 0
	m.exportPrev = m.mode
	m.mode = modeExport
}

// keyExport drives the format picker. Enter goes on to modeExportPath.
func (m *appModel) keyExport(key string) (tea.Model, tea.Cmd) {
	formats := core.ExportFormats()
	switch key {
	case "up", "k":
		m.exportCursor = clamp(m.exportCursor-1, 0, len(formats)-1)
	case "down", "j":
		m.exportCursor = clamp(m.exportCursor+1, 0, len(formats)-1)
	case "enter", "y":
		if len(formats) == 0 {
			return m, nil
		}
		f := formats[m.exportCursor]
		m.exportFormat = f.ID
		m.exportPath = []rune(defaultExportPath(f))
		m.exportPathCursor = len(m.exportPath)
		m.mode = modeExportPath
	case "esc", "q", "backspace":
		m.mode = m.exportPrev
	}
	return m, nil
}

// keyExportPath drives the free-text destination field. text is the printable text
// the key carries, or "" for a control key.
func (m *appModel) keyExportPath(key, text string) (tea.Model, tea.Cmd) {
	if text != "" {
		insertText(&m.exportPath, &m.exportPathCursor, text)
		return m, nil
	}
	switch key {
	case "esc":
		m.mode = modeExport
	case "enter":
		if len(m.exportPath) == 0 {
			return m, nil // no default substituted; the field just stays open
		}
		path := string(m.exportPath)
		m.mode = modeApplying
		m.applyLabel = "Exporting " + m.exportFormat + "…"
		m.applyStartedAt, m.applyElapsed = time.Now(), 0
		return m, tea.Batch(exportCmd(m.engine, m.report, m.exportFormat, path, m.saveExport), tickElapsed())
	default:
		editLineKey(&m.exportPath, &m.exportPathCursor, key)
	}
	return m, nil
}

// defaultExportPath is the editable path the field starts with, in the current
// directory.
func defaultExportPath(f core.FormatInfo) string {
	return "hostveil-report-" + time.Now().Format("2006-01-02") + "." + f.Ext
}

// openAdvicePicker starts the whole-scan advisory. It works on a clean report
// too: Advise answers that there is nothing to judge.
func (m *appModel) openAdvicePicker() tea.Cmd {
	m.mode = modeAdvice
	m.scroll = 0
	m.adviceBusy = true
	m.advice = model.Advice{}
	m.aiContext = m.engine.AIContext()
	return adviseCmd(m.runCtx(), m.engine, m.report.Findings)
}

// keyAdvice drives the advisory screen. c opens the context editor.
func (m *appModel) keyAdvice(key string) (tea.Model, tea.Cmd) {
	if m.handleScrollKey(key) {
		return m, nil
	}
	switch key {
	case "esc", "q":
		m.mode = modeList
	case "c":
		m.openAIContextEditor()
	}
	return m, nil
}

// openAIContextEditor prefills the buffer from the saved description.
func (m *appModel) openAIContextEditor() {
	m.aiContextText = []rune(m.aiContext)
	m.aiContextCursor = len(m.aiContextText)
	m.mode = modeAIContext
}

// keyAIContext drives the host-description field, as keyExportPath does its own.
// Enter saves and asks for the advice again; esc discards.
func (m *appModel) keyAIContext(key, text string) (tea.Model, tea.Cmd) {
	if text != "" {
		insertText(&m.aiContextText, &m.aiContextCursor, text)
		return m, nil
	}
	switch key {
	case "esc":
		m.mode = modeAdvice
	case "enter":
		if err := m.engine.SetAIContext(string(m.aiContextText)); err != nil {
			m.status = "Could not save: " + err.Error()
			m.mode = modeMessage
			return m, nil
		}
		return m, m.openAdvicePicker()
	default:
		editLineKey(&m.aiContextText, &m.aiContextCursor, key)
	}
	return m, nil
}

// printableKeyText returns the printable text carried by msg, or "" for
// modified and control keys. An input method can commit a word such as "home"
// or "end", which has to insert as text.
func printableKeyText(msg tea.KeyPressMsg) string {
	k := msg.Key()
	if k.Text == "" || k.Mod&(tea.ModCtrl|tea.ModAlt|tea.ModSuper|tea.ModMeta) != 0 {
		return ""
	}
	if k.Code == 0 || unicode.IsPrint(k.Code) {
		return k.Text
	}
	return ""
}

// editLineKey applies a cursor-editing key or a printable rune to buf at cur.
// Bubble Tea v2 reports Space as the named key "space".
func editLineKey(buf *[]rune, cur *int, key string) {
	*cur = clamp(*cur, 0, len(*buf))
	switch key {
	case "backspace":
		if *cur > 0 {
			*buf = slices.Delete(*buf, *cur-1, *cur)
			*cur--
		}
	case "delete":
		if *cur < len(*buf) {
			*buf = slices.Delete(*buf, *cur, *cur+1)
		}
	case "left":
		*cur = clamp(*cur-1, 0, len(*buf))
	case "right":
		*cur = clamp(*cur+1, 0, len(*buf))
	case "home":
		*cur = 0
	case "end":
		*cur = len(*buf)
	case "space", " ":
		insertText(buf, cur, " ")
	default:
		if r := []rune(key); len(r) == 1 && r[0] >= 0x20 && r[0] != 0x7f {
			insertText(buf, cur, key)
		}
	}
}

// insertText inserts the printable runes of s into buf at cur and advances cur.
func insertText(buf *[]rune, cur *int, s string) {
	var ins []rune
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			ins = append(ins, r)
		}
	}
	if len(ins) == 0 {
		return
	}
	*cur = clamp(*cur, 0, len(*buf))
	*buf = slices.Insert(*buf, *cur, ins...)
	*cur += len(ins)
}

func (m *appModel) pageStep() int {
	m.fitSize()
	return max(1, m.height/2)
}

// handleScrollKey adjusts the full-screen body's scroll offset and reports
// whether the key was consumed.
func (m *appModel) handleScrollKey(key string) bool {
	switch key {
	case "down", "j":
		m.scroll++
		return true
	case "up", "k":
		m.scroll = max(0, m.scroll-1)
		return true
	case "pgdown", "pgdn":
		m.scroll += m.pageStep()
		return true
	case "pgup":
		m.scroll = max(0, m.scroll-m.pageStep())
		return true
	case "home":
		m.scroll = 0
		return true
	default:
		return false
	}
}

// openThemePicker remembers the current theme so cancelling can restore it.
func (m *appModel) openThemePicker() {
	// Resolve the zero value first, so that cancelling restores a real theme.
	m.setTheme(m.th)
	m.themePrev = m.th
	m.themeCursor = 0
	for i, t := range theme.All() {
		if t.ID == m.themePrev.ID {
			m.themeCursor = i
		}
	}
	m.mode = modeTheme
}

// keyTheme drives the picker. Moving the cursor applies the theme at once, so
// the whole interface is the preview.
func (m *appModel) keyTheme(key string) (tea.Model, tea.Cmd) {
	all := theme.All()
	switch key {
	case "up", "k":
		m.themeCursor = clamp(m.themeCursor-1, 0, len(all)-1)
		m.setTheme(all[m.themeCursor])
	case "down", "j":
		m.themeCursor = clamp(m.themeCursor+1, 0, len(all)-1)
		m.setTheme(all[m.themeCursor])
	case "enter", "y":
		if m.saveTheme != nil {
			// A theme that cannot be saved still applies for this session. A lost
			// cosmetic setting is not worth a modal error.
			_ = m.saveTheme(m.th.ID)
		}
		m.mode = modeList
	case "esc", "q", "backspace", "t":
		m.setTheme(m.themePrev)
		m.mode = modeList
	}
	return m, nil
}

func (m *appModel) keyHistory(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "esc", "q", "backspace", "h":
		m.mode = modeList
	case "up", "k":
		m.cpCursor = clamp(m.cpCursor-1, 0, len(m.checkpoints)-1)
	case "down", "j":
		m.cpCursor = clamp(m.cpCursor+1, 0, len(m.checkpoints)-1)
	case "pgup":
		m.cpCursor = clamp(m.cpCursor-m.pageStep(), 0, len(m.checkpoints)-1)
	case "pgdown", "pgdn":
		m.cpCursor = clamp(m.cpCursor+m.pageStep(), 0, len(m.checkpoints)-1)
	case "home":
		m.cpCursor = 0
	case "end":
		m.cpCursor = clamp(len(m.checkpoints)-1, 0, len(m.checkpoints)-1)
	case "enter", "r":
		if len(m.checkpoints) == 0 {
			return m, nil
		}
		if cp := m.checkpoints[m.cpCursor]; !cp.RolledBackAt.IsZero() {
			m.status = "This fix was already rolled back at " +
				cp.RolledBackAt.Local().Format("01-02 15:04") + "."
			m.mode = modeMessage
			return m, nil
		}
		if !m.checkpoints[m.cpCursor].Reversible {
			m.status = "Hostveil has no backup for this fix, so it cannot roll it back. Undo it by hand if you need to."
			m.mode = modeMessage
			return m, nil
		}
		m.scroll = 0
		m.mode = modeRollbackConfirm
	}
	return m, nil
}

// keyForceConfirm answers the declined rollback. Anything but scrolling or an
// explicit yes cancels, so a stray key never overwrites the operator's edits.
func (m *appModel) keyForceConfirm(key string) (tea.Model, tea.Cmd) {
	if m.handleScrollKey(key) {
		return m, nil
	}
	if key != "y" {
		m.mode = modeList
		return m, nil
	}
	if len(m.checkpoints) == 0 {
		m.mode = modeList
		return m, nil
	}
	cp := m.checkpoints[m.cpCursor]
	m.mode = modeApplying
	m.applyLabel = "Rolling back " + cp.Label
	m.applyStartedAt, m.applyElapsed = time.Now(), 0
	return m, tea.Batch(forceRollbackCmd(m.engine, cp.ID), tickElapsed())
}

func (m *appModel) keyRollbackConfirm(key string) (tea.Model, tea.Cmd) {
	if m.handleScrollKey(key) {
		return m, nil
	}
	switch key {
	case "y", "enter":
		if len(m.checkpoints) == 0 {
			m.mode = modeList
			return m, nil
		}
		cp := m.checkpoints[m.cpCursor]
		m.mode = modeApplying
		m.applyLabel = "Rolling back " + cp.Label
		m.applyStartedAt, m.applyElapsed = time.Now(), 0
		return m, tea.Batch(rollbackCmd(m.engine, cp.ID), tickElapsed())
	default:
		m.mode = modeHistory
	}
	return m, nil
}

// toggleSelect marks or unmarks the current finding for a batch fix. Only
// auto-fixable findings can be batched.
func (m *appModel) toggleSelect() {
	if len(m.active) == 0 {
		return
	}
	f := m.active[m.cursor]
	if !f.IsAutoFixable() {
		return
	}
	k := f.Key()
	if m.selected[k] {
		delete(m.selected, k)
	} else {
		m.selected[k] = true
	}
}

// startBatch asks to apply the marked findings, or every active Auto fix when
// nothing is marked.
func (m *appModel) startBatch() tea.Cmd {
	var sel []model.Finding
	if len(m.selected) > 0 {
		for _, f := range m.active {
			if m.selected[f.Key()] {
				sel = append(sel, f)
			}
		}
	} else {
		sel = m.report.AutoFixable(m.filter)
	}
	if len(sel) == 0 {
		m.status = "There are no safe fixes to apply."
		m.mode = modeMessage
		return nil
	}
	m.confirmBatch = sel
	m.status = fmt.Sprintf("Apply %d safe fixes?\n\nEach is backed up first and can be rolled back from history (h).", len(sel))
	if after, ok := m.report.Score.Headroom(); ok && len(m.selected) == 0 && m.filter == (model.Filter{}) {
		m.status += fmt.Sprintf("\nScore: %d now, about %d after.", m.report.Score.Overall, after)
	}
	m.mode = modeMessage
	return nil
}

func (m *appModel) runBatch(sel []model.Finding) tea.Cmd {
	m.mode = modeApplying
	m.applyLabel = fmt.Sprintf("Safe fixes: %d", len(sel))
	m.applyStartedAt, m.applyElapsed = time.Now(), 0
	return tea.Batch(batchCmd(m.runCtx(), m.engine, sel), tickElapsed())
}

// presentSources lists the distinct sources among active findings, sorted.
func (m *appModel) presentSources() []model.Source {
	seen := map[model.Source]bool{}
	var out []model.Source
	for _, f := range m.report.Findings {
		if !f.Active() || seen[f.Source] {
			continue
		}
		seen[f.Source] = true
		out = append(out, f.Source)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// cycleSeverity advances the minimum-severity filter: off, the most severe
// level, each one below it, off.
func cycleSeverity(cur *model.Severity) *model.Severity {
	levels := model.AllSeverities()
	if len(levels) == 0 {
		return nil
	}
	if cur == nil {
		return &levels[0]
	}
	for i, s := range levels {
		if s == *cur && i+1 < len(levels) {
			return &levels[i+1]
		}
	}
	return nil
}

// cycleSource advances the domain filter through the present sources and back
// to "all" (SourceUnset).
func cycleSource(cur model.Source, present []model.Source) model.Source {
	if cur == model.SourceUnset {
		if len(present) > 0 {
			return present[0]
		}
		return model.SourceUnset
	}
	for i, s := range present {
		if s == cur {
			if i+1 < len(present) {
				return present[i+1]
			}
			return model.SourceUnset
		}
	}
	return model.SourceUnset
}

func (m *appModel) keyPreview(key string) (tea.Model, tea.Cmd) {
	if m.handleScrollKey(key) {
		return m, nil
	}
	switch key {
	case "esc", "n", "q":
		m.mode = modeList
	case "y", "enter":
		f := m.previewed
		m.mode = modeApplying
		m.applyLabel = f.Title
		m.applyStartedAt, m.applyElapsed = time.Now(), 0
		return m, tea.Batch(applyCmd(m.runCtx(), m.engine, f, m.previewAction), tickElapsed())
	default:
		// Number keys pick an alternative for Review fixes.
		if len(key) == 1 {
			if n := int(key[0] - '0'); n >= 0 && n < len(m.preview.Actions) {
				m.previewAction = n
				m.scroll = 0
			}
		}
	}
	return m, nil
}

func (m *appModel) startPreview() tea.Cmd {
	if len(m.active) == 0 {
		return nil
	}
	f := m.active[m.cursor]
	if !f.IsFixable() {
		m.status = fmt.Sprintf("%s is %s, so there is no automatic fix. Its detail view says what to do.", f.ID, f.Remediation.Label())
		m.mode = modeMessage
		return nil
	}
	return previewCmd(m.engine, f)
}

func clamp(v, lo, hi int) int {
	if hi < lo {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// The three summaries below return one fact per line: what happened, what it
// cost, how to undo it, what to restart. Joined into a paragraph they would be
// word-wrapped wherever the column fell.

func newScoreLine(s model.ScoreBreakdown) string {
	if !s.Applicable {
		return "New score: N/A"
	}
	return fmt.Sprintf("New score: %d/100", s.Overall)
}

func (m *appModel) applySummary(o model.FixOutcome) string {
	lines := []string{m.gl.Of(glyph.OK) + " Fix applied.", ""}
	lines = append(lines, newScoreLine(o.NewScore))
	if o.CheckpointID != "" {
		lines = append(lines, "Press h to undo it.")
	}
	if o.RestartHint != "" {
		lines = append(lines, "", m.gl.Of(glyph.Warning)+" "+model.RestartNote(o.RestartHint))
	}
	if o.VerifyMessage != "" {
		lines = append(lines, "", o.VerifyMessage)
	}
	return strings.Join(lines, "\n")
}

func (m *appModel) rollbackSummary(o model.RollbackOutcome) string {
	files := "files"
	if len(o.RestoredFiles) == 1 {
		files = "file"
	}
	lines := []string{
		m.gl.Of(glyph.OK) + " Rolled back.", "",
		fmt.Sprintf("Restored %d %s", len(o.RestoredFiles), files),
		newScoreLine(o.NewScore),
	}
	if o.RestartService != "" {
		lines = append(lines, "", m.gl.Of(glyph.Warning)+" "+model.RestartNote(o.RestartService))
	}
	return strings.Join(lines, "\n")
}

// maxNamedFailures bounds the failures a batch names, because the message screen
// does not scroll.
const maxNamedFailures = 5

func (m *appModel) batchSummary(o model.BatchOutcome) string {
	// The wording is the engine's. An interrupted batch leaves fixes on the
	// host, so it points at the history that lists them.
	mark := glyph.OK
	if o.Interrupted || len(o.Failed) > 0 {
		mark = glyph.Failed
	}
	lines := []string{m.gl.Of(mark) + " " + o.Message}
	if len(o.Failed) > 0 {
		lines = append(lines, "")
	}
	for i, id := range slices.Sorted(maps.Keys(o.Failed)) {
		if i == maxNamedFailures {
			lines = append(lines, fmt.Sprintf("and %d more", len(o.Failed)-i))
			break
		}
		lines = append(lines, id+": "+o.Failed[id])
	}
	if o.Interrupted {
		lines = append(lines, "", "Press h to see what was applied.")
	}
	return strings.Join(lines, "\n")
}
