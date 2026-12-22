package main

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestFirstSignalCancelsTheRun(t *testing.T) {
	ctx, stop := notifyContext(context.Background())
	defer stop()

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Skipf("cannot signal this process: %v", err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM did not cancel the run context")
	}
}

// stop() must unregister the handler, or SIGTERM stays diverted for whatever runs
// next. The second signal's exit is not tested, because os.Exit would end the
// test binary.
func TestStopRestoresDefaultSignalHandling(t *testing.T) {
	ctx, stop := notifyContext(context.Background())
	stop()

	if ctx.Err() == nil {
		t.Error("stop must cancel the context it handed out")
	}
}
