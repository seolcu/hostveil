package core

import (
	"context"
	"testing"
	"time"

	"github.com/seolcu/hostveil/internal/platform"
)

// deadlineRunner records how long each command was given.
type deadlineRunner struct {
	restartRunner
	left []time.Duration
}

func (r *deadlineRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	var left time.Duration
	if d, ok := ctx.Deadline(); ok {
		left = time.Until(d)
	}
	r.left = append(r.left, left)
	return r.restartRunner.Run(ctx, name, args...)
}

// Activate and Rollback pass no deadline, and DefaultRunner then kills a command
// after platform.DefaultTimeout.
func TestServiceCommandsOutlastTheDefaultTimeout(t *testing.T) {
	r := &deadlineRunner{}
	if err := runEach(context.Background(), r, [][]string{{"docker", "compose", "up", "-d", "web"}}); err != nil {
		t.Fatal(err)
	}
	if len(r.left) != 1 || r.left[0] <= 90*time.Second || r.left[0] <= platform.DefaultTimeout {
		t.Errorf("the command was given %v, want longer than systemd's 90 seconds", r.left)
	}
}

func TestServiceCommandsKeepTheCallersDeadline(t *testing.T) {
	r := &deadlineRunner{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	if err := runEach(ctx, r, [][]string{{"docker", "compose", "up", "-d", "web"}}); err != nil {
		t.Fatal(err)
	}
	if len(r.left) != 1 || r.left[0] < 59*time.Minute {
		t.Errorf("the command was given %v, want the caller's hour", r.left)
	}
}
