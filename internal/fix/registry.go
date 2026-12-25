// Package fix maps findings to concrete remediations. A Fix is a set of
// Actions; edit actions expose a pure Transform (bytes in, bytes out, no
// disk writes) that preview and apply share, so a preview cannot change the
// live file.
package fix

import (
	"fmt"
	"io/fs"
	"path"
	"time"

	"github.com/seolcu/hostveil/internal/model"
)

// ActionKind distinguishes a file edit from a shell command.
type ActionKind int

const (
	ActionEdit ActionKind = iota // mutate a file via Transform
	ActionExec                   // run a command
	ActionMode                   // change permission bits via Mode
)

// Action is one alternative of a fix. Kind says which group of fields applies.
type Action struct {
	Label   string
	Warning string // shown in preview for risky actions (e.g. may lock out SSH)

	// Benefit is one sentence stating what applying this action gets the
	// operator, shown in preview beside Warning. Required on every action.
	Benefit string

	// CheckFirst is one thing to confirm before applying, written for an
	// operator who is not a security specialist: "log in with your key in a
	// second terminal first". Optional, and filled from the checkFirst table
	// when a builder leaves it empty.
	CheckFirst string

	Kind ActionKind

	// Edit
	Path      string
	Transform func(in []byte) (out []byte, err error)

	// CreateIfMissing lets an edit action target a file that does not exist
	// yet: Transform is handed nil, and the checkpoint records that undoing
	// the fix means deleting the file. It is opt-in because for most fixes a
	// missing target means the finding was stale or the path was wrong.
	CreateIfMissing bool

	// NoFollow refuses to read the target through a symlink. Set it for any
	// path inside a home directory: the audited account could otherwise link
	// its config to a root-only file and have root render it in a preview
	// diff.
	//
	// It is opt-in because a symlinked target is legitimate elsewhere: Ubuntu
	// ships /etc/sysctl.d/99-sysctl.conf as a link to /etc/sysctl.conf, and
	// persistSysctl edits it. The engine then writes the linked file, and
	// keeps the link, unless an unrelated account made it (core.editPath).
	NoFollow bool
	// SafeRoot is the trusted directory under which Path or Paths must live.
	// Every component below it is opened descriptor-relatively without
	// following symlinks. It supersedes NoFollow for user-controlled trees.
	SafeRoot string

	// Activate puts a pending edit in force by disrupting what runs from it,
	// such as recreating a container. The apply never runs it. Engine.Activate
	// runs it for every pending fix, once per distinct command, when the
	// operator asks.
	Activate [][]string

	// recreate is the compose service an edit needs recreated. Registry.Build
	// turns it into Activate, because the command needs every file the
	// project is composed from, and that list is on the finding.
	recreate string

	// ApplyNow puts an edit in force at once when the host allows it, for an
	// action whose file is otherwise read only at TakesEffectOn (a sysctl
	// drop-in, read at boot). It runs after the write and AfterWrite. If it
	// fails, the edit and its checkpoint stay and the fix is pending: a
	// container with a read-only /proc/sys must not undo a correct file.
	ApplyNow [][]string

	// RestoreNow is ApplyNow's counterpart on rollback. Its failure is
	// ignored, because a host that refuses it refused ApplyNow too.
	RestoreNow [][]string

	// TakesEffectOn names what has to happen before this edit reaches the
	// host, such as "a docker daemon restart". Empty means it is in force once
	// written. A re-check that reads the edited file proves only that the file
	// is correct, so with this set it reports VerifyPending, not VerifyGone.
	TakesEffectOn string

	// VerifyCmd is an optional argv that validates an edit action's result
	// before it is written. Exactly one element must be VerifyPathToken; the
	// engine substitutes a temporary file holding the bytes Transform
	// produced. sshd shows why it is needed: a broken sshd_config has no
	// effect until the next restart, when sshd refuses to start and the
	// operator loses the access needed to repair it.
	//
	// Engine.runEditValidator runs it on the original file first and ignores
	// it if that fails: `sshd -t` needs host keys it may not be able to read,
	// and that must not block a good fix.
	VerifyCmd []string

	// AfterWrite is argv run, in order, once an edit is written and its
	// checkpoint saved: the restart or reload that puts the edit in force. If
	// a command fails, the engine restores the original file and runs the
	// commands again, so the daemon comes back under the old configuration.
	// The checkpoint records the commands and a rollback re-runs them.
	AfterWrite [][]string

	// AfterRestore, when set, is what a rollback runs instead of AfterWrite.
	// dockerd needs it: a SIGHUP reload applies only the keys the file has,
	// so turning live-restore on is a reload, while removing the key again
	// takes a restart.
	AfterRestore [][]string

	// Irreversible marks an edit whose effect outlives the file: the history
	// records it, there is no rollback, and a failed AfterWrite is reported
	// where it stopped with nothing undone. After k3s has rewritten Secrets
	// encrypted, restoring the old config leaves the cluster unable to read
	// them.
	Irreversible bool

	// Exec: one or more commands (argv, no shell) run in order as a single
	// action, e.g. "allow SSH" then "enable firewall".
	Commands [][]string
	// Timeout overrides the runner's default deadline for operations such as
	// package upgrades that take minutes. Zero keeps the platform default.
	Timeout time.Duration

	// Mode: the files whose permission bits change, and a pure function from
	// a file's current mode to its desired one, shared by preview and apply.
	// Paths is a slice because one finding can cover several files (the
	// fileperms host-key rule is a glob) and an Auto fix has exactly one action.
	Paths []string
	Mode  func(current fs.FileMode) fs.FileMode
	// ChownUID, on a mode action, also sets each path's owning user to this
	// uid. The checkpoint records the prior owner. The group is left alone
	// because the right one differs by distribution (/etc/shadow is
	// root:shadow on Debian and root:root elsewhere).
	ChownUID *int
}

// VerifyPathToken is the placeholder an Action's VerifyCmd uses for the file
// under test. The engine replaces it with a temporary path, so the check runs
// before the live file is touched.
const VerifyPathToken = "{}"

// Fix is the remediation for one finding. For Review fixes the actions are
// independent alternatives (the user picks one), never sequential steps.
//
// Actions[0] is the recommendation: the TUI and the dashboard preselect it, and
// `fix --all --review` applies it without asking. It must therefore be the one
// that is best unattended, which is why a sysctl fix leads with the drop-in
// that leaves a checkpoint. TestTheFirstAlternativeIsTheRecommendedOne pins it
// for every Review fix.
type Fix struct {
	FindingID string
	Label     string
	Kind      model.RemediationKind
	Actions   []Action

	// IndividualOnly keeps the fix out of every batch, the reviewed one
	// included. It is for a fix that can break a deployment which set
	// something intentionally (removing a Docker socket mount stops
	// Portainer), because in a batch no one reads the Warning.
	IndividualOnly bool
}

// EffectiveKind is Kind with the exec floor applied: an Auto fix that runs a
// command is Review, whatever it declared. An exec action has no checkpoint, so
// an unattended `fix --all` would run a root command that cannot be undone.
func (f Fix) EffectiveKind() model.RemediationKind {
	if f.Kind != model.RemediationAuto {
		return f.Kind
	}
	for _, a := range f.Actions {
		if a.Kind == ActionExec {
			return model.RemediationReview
		}
	}
	return f.Kind
}

// Builder produces a concrete Fix for a specific finding, reading its
// service, evidence, and metadata to target the right artifact.
type Builder func(f model.Finding) (Fix, error)

type registration struct {
	pattern string
	build   Builder
}

// Registry resolves a finding to its Fix. Patterns may be exact finding
// IDs or globs (e.g. "cve.*").
type Registry struct {
	regs []registration
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

// Register associates a finding-ID pattern with a Fix builder.
func (r *Registry) Register(pattern string, b Builder) {
	r.regs = append(r.regs, registration{pattern: pattern, build: b})
}

// Build returns the Fix for a finding, ok=false if none is registered.
func (r *Registry) Build(f model.Finding) (Fix, bool, error) {
	for _, reg := range r.regs {
		if matchPattern(reg.pattern, f.ID) {
			fx, err := reg.build(f)
			if err != nil {
				return Fix{}, true, err
			}
			fx.FindingID = f.ID
			withCheckFirst(&fx, f.ID)
			withActivate(&fx, f)
			return fx, true, nil
		}
	}
	return Fix{}, false, nil
}

// withActivate fills Activate for compose edits: `docker compose -f <each
// file> up -d <service>`, with the project's files in the order docker applies
// them. A finding that does not name its files leaves it empty, and the
// operator recreates the service by hand.
func withActivate(fx *Fix, f model.Finding) {
	for i := range fx.Actions {
		a := &fx.Actions[i]
		if a.recreate == "" || len(a.Activate) > 0 {
			continue
		}
		files, err := composeFiles(f)
		if err != nil || len(files) == 0 {
			continue
		}
		a.Activate = [][]string{composeArgv(files, "up", "-d", a.recreate)}
	}
}

// Patterns returns every registered pattern.
func (r *Registry) Patterns() []string {
	out := make([]string, 0, len(r.regs))
	for _, reg := range r.regs {
		out = append(out, reg.pattern)
	}
	return out
}

// Has reports whether a fix is registered for a finding ID pattern.
func (r *Registry) Has(id string) bool {
	for _, reg := range r.regs {
		if matchPattern(reg.pattern, id) {
			return true
		}
	}
	return false
}

func matchPattern(pattern, id string) bool {
	if pattern == id {
		return true
	}
	ok, err := path.Match(pattern, id)
	return err == nil && ok
}

// Validate checks a Fix's shape against its kind: Auto has exactly one action,
// Review has at least one, and a lone Review action carries a Warning saying why
// it is not Auto. core.Engine.buildFix runs it on every fix it resolves, so a
// malformed registration makes the finding Manual and never reaches a UI.
func Validate(fx Fix) error {
	switch fx.Kind {
	case model.RemediationAuto:
		if len(fx.Actions) != 1 {
			return fmt.Errorf("auto fix %q must have exactly 1 action, has %d", fx.FindingID, len(fx.Actions))
		}
	case model.RemediationReview:
		switch {
		case len(fx.Actions) == 0:
			return fmt.Errorf("review fix %q has no actions", fx.FindingID)
		case len(fx.Actions) == 1 && fx.Actions[0].Warning == "":
			return fmt.Errorf("review fix %q has a single action with no Warning; a lone Review action is offered because it is risky, so it must say how", fx.FindingID)
		}
	default:
		return fmt.Errorf("fix %q has non-fixable kind %v", fx.FindingID, fx.Kind)
	}
	for i, a := range fx.Actions {
		if a.Benefit == "" {
			return fmt.Errorf("fix %q action %d has no Benefit", fx.FindingID, i)
		}
		if a.Kind == ActionEdit && a.Transform == nil {
			return fmt.Errorf("fix %q action %d is an edit with no Transform", fx.FindingID, i)
		}
		if a.Kind == ActionExec && len(a.Commands) == 0 {
			return fmt.Errorf("fix %q action %d is an exec with no command", fx.FindingID, i)
		}
		if a.Kind == ActionMode {
			if len(a.Paths) == 0 {
				return fmt.Errorf("fix %q action %d is a mode change with no paths", fx.FindingID, i)
			}
			if a.Mode == nil {
				return fmt.Errorf("fix %q action %d is a mode change with no Mode function", fx.FindingID, i)
			}
		}
	}
	return nil
}
