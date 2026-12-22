// Package core is Hostveil's shared engine, the single object every UI (CLI,
// TUI, web) calls. Scanning, scoring and the preview, apply and rollback of
// fixes live here.
package core

import (
	"context"
	"encoding/json"
	"slices"
	"sync"

	"github.com/seolcu/hostveil/internal/ai"
	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/diagnostics"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Config wires an Engine's dependencies.
type Config struct {
	Registry *check.Registry
	Fixes    *fix.Registry          // nil = no fixes; all fixable findings become Manual
	Store    *history.Store         // nil = default per-user dir
	Runner   platform.CommandRunner // nil = platform.DefaultRunner
	AI       ai.Explainer           // nil = ai.Noop (advisory AI disabled)
	// Version is the build version, carried for crash records
	// (internal/diagnostics). It may be empty.
	Version string
	// OptIn names the opt-in domains (model.Source.OptIn) a full scan runs. The
	// others are left out as if they were not registered. ScanOptions.Only can
	// still name one directly.
	OptIn []model.Source
}

// Engine holds the checker registry, fix registry, recovery store, and the
// most recent scan result.
type Engine struct {
	registry *check.Registry
	fixes    *fix.Registry
	store    *history.Store
	runner   platform.CommandRunner
	ai       ai.Explainer
	version  string
	optIn    []model.Source

	// applyMu serializes everything that mutates the host or replaces the
	// current report: scans, fixes and rollbacks. The web dashboard serves
	// requests concurrently, and two edits of one file at once would lose the
	// first while both checkpoints record success.
	//
	// It is always taken outside the report state's own lock.
	applyMu sync.Mutex

	// state is the last scan and everything derived from it. Its own lock is
	// always taken inside applyMu.
	state reportState
}

// New builds an Engine from cfg.
func New(cfg Config) *Engine {
	runner := cfg.Runner
	if runner == nil {
		runner = platform.DefaultRunner{}
	}
	store := cfg.Store
	if store == nil {
		store = history.NewStore(history.DefaultDir())
	}
	explainer := cfg.AI
	if explainer == nil {
		explainer = ai.Noop{}
	}
	return &Engine{registry: cfg.Registry, fixes: cfg.Fixes, store: store, runner: runner, ai: explainer, version: cfg.Version, optIn: cfg.OptIn}
}

// ScanOptions narrows what a scan covers. The zero value is a full scan.
type ScanOptions struct {
	// Only limits the scan to these domains. Empty means every registered
	// checker runs.
	Only []model.Source
}

// Partial reports whether the options describe less than a full scan.
func (o ScanOptions) Partial() bool { return len(o.Only) > 0 }

// PlannedDomains names the domains a scan with these options will run, in
// registry order, so that a progress display knows how many to expect. It shares
// its selection with ScanWith, because a plan that disagrees with the run leaves
// a progress bar short of its end.
func (e *Engine) PlannedDomains(opts ScanOptions) []model.Source {
	planned := e.plannedCheckers(opts)
	out := make([]model.Source, 0, len(planned))
	for _, c := range planned {
		out = append(out, c.Source())
	}
	return out
}

// plannedCheckers applies ScanOptions to the registry.
func (e *Engine) plannedCheckers(opts ScanOptions) []check.Checker {
	all := e.registry.Checkers()
	var subset []check.Checker
	for _, c := range all {
		src := c.Source()
		want := slices.Contains(opts.Only, src)
		if !opts.Partial() {
			want = !src.OptIn() || slices.Contains(e.optIn, src)
		}
		if want {
			subset = append(subset, c)
		}
	}
	return subset
}

// Scan runs every checker concurrently, scores the merged findings, stores the
// result as the current report and returns it. If progress is non-nil it
// receives a ScanEvent as each checker starts and finishes.
func (e *Engine) Scan(ctx context.Context, progress chan<- model.ScanEvent) model.Report {
	return e.ScanWith(ctx, progress, ScanOptions{})
}

// ScanWith is Scan with domain selection.
//
// A partial scan is not persisted and computes no delta. As a baseline it would
// make the next full scan report every finding of the skipped domains as new.
// The in-memory report is still replaced, so a fix in the same process works on
// what was just scanned.
func (e *Engine) ScanWith(ctx context.Context, progress chan<- model.ScanEvent, opts ScanOptions) model.Report {
	// A scan that overlapped a fix would drop the Fixed flag the fix had just
	// set, and could read a file while it is being written.
	e.applyMu.Lock()
	defer e.applyMu.Unlock()

	// Several checkers ask the host the same questions, so they share a cache
	// for this scan. Fixes keep the uncached runner, because they change the
	// host.
	env := platform.Detect(ctx, platform.NewScanCache(e.runner))
	results := check.NewRegistry(e.plannedCheckers(opts)...).Run(ctx, env, progress)

	findings := []model.Finding{}
	states := make(map[model.Source]model.ScanState, len(results))
	domains := make([]model.DomainResult, 0, len(results))

	for _, r := range results {
		states[r.Source] = r.State
		valid := validFindings(r.Findings)
		findings = append(findings, valid...)
		domains = append(domains, model.DomainResult{
			Source:       r.Source,
			State:        r.State,
			Reason:       r.Reason,
			FindingCount: len(valid),
		})
		// The domain has already degraded by now. This keeps the trace for
		// `hostveil diagnostics`.
		if r.Stack != "" {
			diagnostics.RecordCrash(e.store.Dir(),
				diagnostics.NewRecord(e.version, "scan", "checker "+r.Source.String(), r.Reason, []byte(r.Stack)))
		}
	}

	e.classify(findings)
	linkConsequences(findings)
	model.SortFindings(findings)
	report := model.Report{
		Findings: findings,
		Score:    withoutUnaskedOptIn(model.ScoreReport(findings, states), states),
		Domains:  domains,
	}

	// A cancelled scan describes nothing, because its commands were killed.
	// Keeping it would replace a good report, and as the baseline it would make
	// the next scan report every finding as new.
	if err := ctx.Err(); err != nil {
		return report
	}

	// See ScanWith for why a partial scan does neither.
	var delta model.Delta
	if !opts.Partial() {
		delta = e.deltaAgainstLast(report)
		e.persist(report)
	}

	e.state.replace(report, delta)

	return report
}

// withoutUnaskedOptIn drops the axis of every opt-in domain this scan did not
// run. Any other domain that did not run stays as N/A, because the scan could
// not look at it.
func withoutUnaskedOptIn(b model.ScoreBreakdown, states map[model.Source]model.ScanState) model.ScoreBreakdown {
	b.Axes = slices.DeleteFunc(b.Axes, func(a model.ScoreAxis) bool {
		_, ran := states[a.Source]
		return a.Source.OptIn() && !ran
	})
	return b
}

// LastDelta returns how the most recent scan differed from the one before it.
func (e *Engine) LastDelta() model.Delta { return e.state.delta() }

// deltaAgainstLast diffs the report against the previously saved scan. A missing
// or unreadable prior scan yields an empty delta.
func (e *Engine) deltaAgainstLast(curr model.Report) model.Delta {
	data, ok, err := e.store.LastReport()
	if err != nil || !ok {
		return model.Delta{}
	}
	var prev model.Report
	if json.Unmarshal(data, &prev) != nil {
		return model.Delta{}
	}
	return model.ComputeDelta(prev, curr)
}

func (e *Engine) persist(r model.Report) {
	data, err := json.Marshal(r)
	if err != nil {
		return
	}
	_ = e.store.SaveReport(history.NewScanID(), data)
}

// Current returns the last stored report and whether a scan has run. The
// findings are a copy (see reportState).
func (e *Engine) Current() (model.Report, bool) { return e.state.snapshot() }

// classify settles each finding's remediation between its checker and the fix
// registry.
//
// The registry decides whether a fix exists: a fixable finding with none becomes
// Manual, so that no UI offers a fix that is not there. The checker decides how
// much judgment applying it needs, because a fix's shape does not say whether it
// is safe unattended. The standard for each kind is on fix.Default.
//
// It also attaches the reason a finding has no fix, since only this step knows
// both sides.
func (e *Engine) classify(findings []model.Finding) {
	for i := range findings {
		// Through buildFix, so that a malformed fix is demoted here before it can
		// be offered.
		if fx, ok, err := e.buildFix(findings[i]); ok && err == nil && fx.Kind.IsFixable() {
			findings[i].Remediation = resolvedKind(findings[i].Remediation, fx)
			// Actions[0] is the recommendation, which batches apply and UIs
			// preselect. fix.Validate guarantees it exists.
			findings[i].FixBenefit = fx.Actions[0].Benefit
			findings[i].FixSideEffect = fx.Actions[0].Warning
			findings[i].IndividualOnly = fx.IndividualOnly
		} else if findings[i].Remediation.IsFixable() {
			findings[i].Remediation = model.RemediationManual
		}
		if !findings[i].Remediation.IsFixable() {
			// A checker that already said why keeps its own words. fix.WhyNoFix
			// answers by ID, and one finding of a fixable ID can be unfixable: a
			// container started with `docker run` has no compose file to edit.
			if findings[i].WhyNoFix == "" {
				findings[i].WhyNoFix = fix.WhyNoFix(findings[i].ID)
			}
		}
	}
}

// resolvedKind is the remediation a user is shown: the stricter of the
// checker's declared kind and the registered fix's effective one.
//
// RemediationKind is ordered by caution (Unset < Auto < Review < Manual <
// Unavailable), so that is a plain max, and Unset defers to the registry.
func resolvedKind(declared model.RemediationKind, fx fix.Fix) model.RemediationKind {
	registered := fx.EffectiveKind()
	if declared > registered {
		return declared
	}
	return registered
}

// validFindings drops malformed findings before they reach a UI. Checkers that
// build with model.NewFinding never produce one.
func validFindings(in []model.Finding) []model.Finding {
	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		if f.Validate() == nil {
			out = append(out, f)
		}
	}
	return out
}

// ScoreHistory returns the headline score of every retained scan, oldest first.
//
// A snapshot that will not unmarshal is skipped. A scan in which every domain
// was skipped keeps Applicable false, because it has no score and is not a 0.
func (e *Engine) ScoreHistory() ([]model.ScorePoint, error) {
	snaps, err := e.store.ListReports()
	if err != nil {
		return nil, err
	}
	out := make([]model.ScorePoint, 0, len(snaps))
	for _, snap := range snaps {
		var r model.Report
		if json.Unmarshal(snap.Data, &r) != nil {
			continue
		}
		out = append(out, model.ScorePoint{
			At:         snap.At,
			Overall:    r.Score.Overall,
			Applicable: r.Score.Applicable,
		})
	}
	return out, nil
}
