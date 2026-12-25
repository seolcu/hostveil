// Package platform is Hostveil's seam to the host operating system: running
// commands, looking up binaries, reading and writing files safely, and detecting
// the distro. Checkers and fixes reach the OS only through it, so tests can use a
// fake runner.
package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CommandRunner runs external commands and looks up binaries. Implementations
// must be safe for concurrent use: checkers run at the same time, and some call
// the runner from several goroutines of their own.
type CommandRunner interface {
	// Run executes name with args and returns its stdout. A non-zero exit is
	// returned as an error whose message includes the command's stderr.
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	// LookPath reports the absolute path of a binary, or an error if it is not
	// found.
	LookPath(name string) (string, error)
}

// DefaultRunner is the real CommandRunner backed by os/exec.
type DefaultRunner struct {
	// Timeout bounds a command whose caller set no deadline. Zero means
	// DefaultTimeout.
	Timeout time.Duration

	// MaxOutput bounds the stdout of one command. Zero means maxOutput.
	MaxOutput int
}

// DefaultTimeout bounds any command whose caller set no deadline of its own. A
// wedged Docker daemon keeps its socket open and never answers, and every checker
// waiting on the same cached command would wait with it.
const DefaultTimeout = 30 * time.Second

// waitDelay bounds the wait for output after the process is gone. A grandchild
// that inherited the stdout pipe, as `docker compose` can leave, would otherwise
// keep Wait blocked after the timeout has killed the command.
const waitDelay = 2 * time.Second

// Run executes the command and returns its stdout. A caller's own deadline
// replaces the default, because Trivy needs minutes.
//
// LC_ALL=C is set because the parsers match English text, and sudo passes the
// operator's locale through. On a German host apt translates `[upgradable from:
// ...]` and the pending security updates would count as zero. It has to be
// LC_ALL: gettext prefers LANGUAGE over LANG, and ignores it only in the C
// locale.
func (r DefaultRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	limit := r.Timeout
	if limit <= 0 {
		limit = DefaultTimeout
	}
	if d, ok := ctx.Deadline(); ok {
		limit = time.Until(d)
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	// Resolved here so Run finds the same binaries in adminDirs that Has and
	// LookPath do.
	prog := name
	if !strings.ContainsRune(name, os.PathSeparator) {
		if resolved, err := r.LookPath(name); err == nil {
			prog = resolved
		}
	}
	//nolint:gosec // G204: the command seam; argv only, never a shell
	cmd := exec.CommandContext(ctx, prog, args...)
	cmd.WaitDelay = waitDelay
	cmd.Env = append(os.Environ(), "LC_ALL=C")

	// A command that streams without end is held in memory until it stops, which
	// on a small VPS ends in an OOM kill, so both streams are capped. Setting
	// cmd.Stderr means exec no longer fills ExitError.Stderr.
	cap_ := r.MaxOutput
	if cap_ <= 0 {
		cap_ = maxOutput
	}
	stdout := &capped{limit: cap_}
	stderr := &capped{limit: maxStderrBytes}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()

	// No output at all on overflow: the first part of a document could parse to a
	// smaller, wrong answer.
	if stdout.overflow {
		return nil, fmt.Errorf("%s produced more than %d bytes of output and was not read; "+
			"this domain is reported as failed so it is not judged on part of it", name, cap_)
	}
	return stdout.buf, describeContext(ctx, name, limit, withStderr(err, stderr.buf))
}

// maxOutput bounds what one command may return. Trivy's JSON for a large image
// runs to tens of megabytes and has to fit.
const maxOutput = 128 << 20

// maxStderrBytes bounds the captured stderr, which cleanStderr cuts to one line.
const maxStderrBytes = 64 << 10

// capped collects output up to a limit and remembers whether more arrived. Write
// always reports the full length, because a short write makes exec close the pipe
// and the command dies of SIGPIPE.
type capped struct {
	buf      []byte
	limit    int
	overflow bool
}

func (c *capped) Write(p []byte) (int, error) {
	switch room := c.limit - len(c.buf); {
	case room >= len(p):
		c.buf = append(c.buf, p...)
	case room > 0:
		c.buf = append(c.buf, p[:room]...)
		c.overflow = true
	case len(p) > 0:
		c.overflow = true
	}
	return len(p), nil
}

// describeContext turns the "signal: killed" of a cancelled command into an error
// that says whether it timed out or was interrupted.
func describeContext(ctx context.Context, name string, limit time.Duration, err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("%s did not respond within %s (is the daemon it talks to healthy?)",
			name, limit.Round(time.Second))
	case errors.Is(ctx.Err(), context.Canceled):
		return fmt.Errorf("%s was interrupted: %w", name, ctx.Err())
	}
	return err
}

// maxStderr bounds how much of a failed command's stderr reaches the error.
// Domain reasons are built from these errors, shown inline and saved with the
// report.
const maxStderr = 200

// withStderr adds the command's stderr to an *exec.ExitError, whose own message
// is only "exit status 1". The original error is wrapped.
func withStderr(err error, captured []byte) error {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return err
	}
	msg := cleanStderr(captured)
	if msg == "" {
		msg = cleanStderr(exitErr.Stderr)
	}
	if msg == "" {
		return err
	}
	return fmt.Errorf("%w: %s", err, msg)
}

// cleanStderr collapses stderr to a single line without control characters,
// truncated by rune.
func cleanStderr(b []byte) string {
	msg := StripControl(strings.Join(strings.Fields(string(b)), " "))
	if r := []rune(msg); len(r) > maxStderr {
		msg = string(r[:maxStderr]) + "…"
	}
	return msg
}

// adminDirs are the directories a distribution puts administrative binaries in.
// Debian leaves them off a non-root user's PATH, so without them an unprivileged
// scan would read an installed ufw, nft or iptables as missing and report that no
// firewall is active.
var adminDirs = []string{"/usr/local/sbin", "/usr/sbin", "/sbin"}

// LookPath resolves a binary on PATH, then in the administrative directories.
func (DefaultRunner) LookPath(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err == nil {
		return path, nil
	}
	// A name with a separator is a path the caller chose. Its basename under
	// /usr/sbin would be a different program.
	if strings.ContainsRune(name, os.PathSeparator) {
		return "", err
	}
	for _, dir := range adminDirs {
		candidate := filepath.Join(dir, name)
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", err
}

// Has reports whether the runner can find a binary.
func Has(r CommandRunner, name string) bool {
	_, err := r.LookPath(name)
	return err == nil
}

// DockerReachable reports whether the Docker daemon answers, and if not, why.
// Checkers must not settle for Has(r, "docker"): a user without access to the
// socket would see no containers and get a clean result.
func DockerReachable(ctx context.Context, r CommandRunner) (bool, string) {
	if !Has(r, "docker") {
		return false, "Docker not installed"
	}
	argv := DockerProbeArgv()
	if _, err := r.Run(ctx, argv[0], argv[1:]...); err != nil {
		return false, "cannot reach the Docker daemon; add your user to the docker group, or re-run with sudo"
	}
	return true, ""
}

// DockerProbeArgv is the exact command DockerReachable runs. It is exported so
// tests script the same one: a stale argv reaches the fake runner's error path,
// which reads as an unreachable daemon.
func DockerProbeArgv() []string {
	return []string{"docker", "version", "--format", "{{.Server.Version}}"}
}

// ExitCode returns the exit status a command's error carries, if any. Some tools
// answer through it: firewall-cmd --state exits 252 for "not running" and 253 for
// "not authorized". It matches on the method so a test runner can script a
// status.
func ExitCode(err error) (int, bool) {
	var coded interface{ ExitCode() int }
	if errors.As(err, &coded) {
		return coded.ExitCode(), true
	}
	return 0, false
}
