// Package checktest scripts the host a checker is tested against.
//
// A scripted argv that no longer matches what the checker runs falls through to
// the unscripted-command error, which a checker reads as a tool that did not
// answer. Take argv from the package that owns it (Docker, Listeners, or
// platform's exported argv) so that a change to it reaches the fixture.
//
// A Runner is safe for concurrent use once built.
package checktest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/platform"
)

// Runner is a platform.CommandRunner that answers from a script. Start from
// New: every binary exists and no command is scripted.
type Runner struct {
	// only, when non-nil, is the complete set of binaries that exist.
	// absent removes names from a host that has everything else.
	only    map[string]bool
	absent  map[string]bool
	outputs map[string]string
	errs    map[string]error
}

// New returns a runner where every binary exists and no command is scripted.
func New() *Runner {
	return &Runner{outputs: map[string]string{}, errs: map[string]error{}}
}

// Only makes these the only binaries that exist.
func (r *Runner) Only(names ...string) *Runner {
	r.only = map[string]bool{}
	for _, n := range names {
		r.only[n] = true
	}
	return r
}

// Without removes binaries from a host that otherwise has everything.
func (r *Runner) Without(names ...string) *Runner {
	if r.absent == nil {
		r.absent = map[string]bool{}
	}
	for _, n := range names {
		r.absent[n] = true
	}
	return r
}

// Script makes argv print out.
func (r *Runner) Script(out string, argv ...string) *Runner {
	r.outputs[key(argv[0], argv[1:])] = out
	return r
}

// Fail makes argv return err.
func (r *Runner) Fail(err error, argv ...string) *Runner {
	r.errs[key(argv[0], argv[1:])] = err
	return r
}

// Unscript removes a scripted command so that running it errors, as a tool that
// is installed but refuses to answer does.
func (r *Runner) Unscript(argv ...string) *Runner {
	delete(r.outputs, key(argv[0], argv[1:]))
	return r
}

// Outputs scripts several commands at once, keyed by the command and its
// arguments joined with single spaces.
func (r *Runner) Outputs(m map[string]string) *Runner {
	for k, v := range m {
		r.outputs[k] = v
	}
	return r
}

// Docker scripts the daemon probe as answering with version, so
// platform.DockerReachable reports the daemon as up.
func (r *Runner) Docker(version string) *Runner {
	return r.Script(version+"\n", platform.DockerProbeArgv()...)
}

// DockerDown scripts the daemon probe as failing with reason.
func (r *Runner) DockerDown(reason string) *Runner {
	return r.Fail(errors.New(reason), platform.DockerProbeArgv()...)
}

// Listeners scripts `ss -tlnp` with the given rows.
func (r *Runner) Listeners(out string) *Runner {
	return r.Script(out, platform.ListenersArgv()...)
}

// Env wraps the runner in a scan environment.
func (r *Runner) Env() platform.Env { return platform.Env{Runner: r} }

// LookPath resolves a binary, honouring Only and Without.
func (r *Runner) LookPath(name string) (string, error) {
	if r.only != nil && !r.only[name] {
		return "", errors.New("not found: " + name)
	}
	if r.absent[name] {
		return "", errors.New("not found: " + name)
	}
	return "/usr/bin/" + name, nil
}

// Run answers from the script. An unscripted command is an error naming itself.
func (r *Runner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	k := key(name, args)
	if err, ok := r.errs[k]; ok {
		return nil, err
	}
	if out, ok := r.outputs[k]; ok {
		return []byte(out), nil
	}
	return nil, errors.New("checktest: no output scripted for: " + k)
}

func key(name string, args []string) string {
	return strings.TrimSpace(name + " " + strings.Join(args, " "))
}

// Also adds binaries to a host built with Only.
func (r *Runner) Also(names ...string) *Runner {
	if r.only == nil {
		r.only = map[string]bool{}
	}
	for _, n := range names {
		r.only[n] = true
		delete(r.absent, n)
	}
	return r
}

// ListenersFail scripts `ss -tlnp` as failing.
func (r *Runner) ListenersFail(err error) *Runner {
	return r.Fail(err, platform.ListenersArgv()...)
}

// IsDockerProbe reports whether a call is platform.DockerReachable's probe, for
// fakes that have to compute their output.
func IsDockerProbe(name string, args []string) bool {
	return key(name, args) == key(platform.DockerProbeArgv()[0], platform.DockerProbeArgv()[1:])
}

// ComposeProjects scripts a reachable Docker daemon with the given compose
// projects (name to config file) and no containers outside them. Projects are
// emitted in name order.
func ComposeProjects(projects map[string]string) *Runner {
	names := make([]string, 0, len(projects))
	for n := range projects {
		names = append(names, n)
	}
	sort.Strings(names)

	rows := make([]composeLS, 0, len(names))
	for _, n := range names {
		rows = append(rows, composeLS{Name: n, ConfigFiles: projects[n]})
	}
	ls, err := json.Marshal(rows)
	if err != nil { // unreachable: the rows are two strings
		panic("checktest: " + err.Error())
	}
	return New().Docker("27.0.3").
		Script(string(ls), "docker", "compose", "ls", "--all", "--format", "json").
		Script("", "docker", "ps", "--quiet", "--no-trunc")
}

// composeLS is the shape `docker compose ls --all --format json` prints.
type composeLS struct {
	Name        string
	ConfigFiles string
}

// ExitStatus is an error carrying an exit status, as a failed command's does.
type ExitStatus int

func (e ExitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// ExitCode is what platform.ExitCode reads.
func (e ExitStatus) ExitCode() int { return int(e) }

// Unreadable puts something at path that exists and that nobody can read, root
// included: a symlink to itself, which fails with ELOOP.
func Unreadable(t testing.TB, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path); err != nil {
		t.Fatal(err)
	}
}

// WantGap fails the test unless err is a partial result whose reason names every
// word.
func WantGap(t testing.TB, err error, words ...string) {
	t.Helper()
	var pe *check.PartialError
	if !errors.As(err, &pe) {
		t.Fatalf("want a coverage gap naming %q, got %v", words, err)
	}
	for _, w := range words {
		if !strings.Contains(pe.Reason, w) {
			t.Errorf("the gap %q does not name %q", pe.Reason, w)
		}
	}
}
