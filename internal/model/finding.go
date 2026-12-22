package model

import "fmt"

// Finding is a single security or hardening issue detected by a checker.
// Construct one with NewFinding, which requires every mandatory field.
type Finding struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	HowToFix    string            `json:"how_to_fix"`
	Severity    Severity          `json:"severity"`
	Source      Source            `json:"source"`
	Service     string            `json:"service"`
	Remediation RemediationKind   `json:"remediation"`
	Evidence    map[string]string `json:"evidence,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Fixed       bool              `json:"fixed"`

	// Pending means a fix for this finding is applied but not in force: the
	// file on disk is correct and whatever reads it has not read it again.
	// Never trust it from a snapshot; the next scan re-derives it. Use Active
	// for whether the risk still stands.
	Pending bool `json:"pending,omitempty"`

	// WhyNoFix is one sentence saying what stops Hostveil fixing this
	// finding. The engine sets it on every finding that has no fix to offer;
	// a checker may set its own with WithWhyNoFix.
	WhyNoFix string `json:"why_no_fix,omitempty"`

	// FixBenefit and FixSideEffect are the Benefit and Warning of the
	// recommended fix action (Actions[0]). Engine.classify sets them, and
	// both are empty when no fix exists.
	FixBenefit    string `json:"fix_benefit,omitempty"`
	FixSideEffect string `json:"fix_side_effect,omitempty"`

	// IndividualOnly is fix.Fix.IndividualOnly, set by Engine.classify: the
	// fix is offered, but no batch applies it, including `fix --all --review`.
	IndividualOnly bool `json:"individual_only,omitempty"`
	// ResolvedBy names, by Key, the findings whose fixes remove this one,
	// such as a datastore port that is open because a compose file publishes
	// it. The scoring projections treat it as fixed once all of them are.
	// Set by the engine (core.linkConsequences), never by a checker.
	ResolvedBy []string `json:"resolved_by,omitempty"`
}

// FindingOption customizes optional fields of a Finding.
type FindingOption func(*Finding)

// WithDescription sets the plain-language description of the problem.
func WithDescription(s string) FindingOption { return func(f *Finding) { f.Description = s } }

// WithHowToFix sets the deterministic, always-available fix guidance.
func WithHowToFix(s string) FindingOption { return func(f *Finding) { f.HowToFix = s } }

// WithService attributes the finding to a specific service (e.g. a
// compose service name); empty means host-level.
func WithService(s string) FindingOption { return func(f *Finding) { f.Service = s } }

// WithWhyNoFix records the checker's own reason a particular finding cannot
// be fixed, for an ID that is fixable elsewhere. Engine.classify keeps it over
// the registry's per-ID answer.
func WithWhyNoFix(s string) FindingOption { return func(f *Finding) { f.WhyNoFix = s } }

// WithEvidence attaches a single key/value piece of evidence. It is
// additive across calls.
func WithEvidence(key, val string) FindingOption {
	return func(f *Finding) {
		if f.Evidence == nil {
			f.Evidence = map[string]string{}
		}
		f.Evidence[key] = val
	}
}

// WithMetadata attaches a single key/value metadata entry (used by fixes
// to locate the artifact). It is additive across calls.
func WithMetadata(key, val string) FindingOption {
	return func(f *Finding) {
		if f.Metadata == nil {
			f.Metadata = map[string]string{}
		}
		f.Metadata[key] = val
	}
}

// NewFinding builds a Finding from its required fields and any options.
func NewFinding(id, title string, sev Severity, src Source, rem RemediationKind, opts ...FindingOption) Finding {
	f := Finding{
		ID:          id,
		Title:       title,
		Severity:    sev,
		Source:      src,
		Remediation: rem,
	}
	for _, opt := range opts {
		opt(&f)
	}
	return f
}

// Validate reports why a finding is malformed, or nil. The engine drops
// findings that fail it.
func (f Finding) Validate() error {
	if f.ID == "" {
		return fmt.Errorf("finding has empty ID")
	}
	if f.Title == "" {
		return fmt.Errorf("finding %q has empty title", f.ID)
	}
	if !f.Source.Valid() {
		return fmt.Errorf("finding %q has unset source", f.ID)
	}
	if !f.Remediation.Valid() {
		return fmt.Errorf("finding %q has unset remediation", f.ID)
	}
	return nil
}

// IsFixable reports whether Hostveil can offer an automated fix.
func (f Finding) IsFixable() bool {
	return f.Remediation.IsFixable()
}

// IsAutoFixable reports whether "fix all safe" would apply this finding now.
// It asks Fixed, not Active: a pending fix is already applied, and offering
// it again would only get it skipped.
func (f Finding) IsAutoFixable() bool {
	return !f.Fixed && f.Remediation == RemediationAuto
}

// Active reports whether the risk still stands on the host: nothing has been
// applied, or something has and it is not in force yet. The score, the exit
// status, the delta and every visible list use this. Fixed alone answers
// whether Hostveil already applied a fix.
func (f Finding) Active() bool { return !f.Fixed || f.Pending }

// Key identifies a finding within a report: source, ID, service.
func (f Finding) Key() string {
	return f.Source.String() + "|" + f.ID + "|" + f.Service
}
