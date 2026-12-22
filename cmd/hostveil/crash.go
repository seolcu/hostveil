package main

import (
	"fmt"
	"os"

	"github.com/seolcu/hostveil/internal/diagnostics"
	"github.com/seolcu/hostveil/internal/history"
)

// reportCrash handles a panic that reached run()'s top-level recover: it prints a
// short message and stores a local crash record for `hostveil diagnostics`. It
// must not panic itself, because it already runs inside a deferred recover.
func reportCrash(args []string, r any, stack []byte) int {
	cmd := "unknown"
	if len(args) > 0 {
		cmd = args[0]
	}
	diagnostics.RecordCrash(history.DefaultDir(), diagnostics.NewRecord(version, cmd, "cli", r, stack))
	fmt.Fprintln(os.Stderr, "hostveil crashed. This is a bug in Hostveil.")
	// The message makes no claim about whether the host was changed: this path
	// can be reached from a panic in the middle of a write.
	fmt.Fprintln(os.Stderr, "Run `hostveil diagnostics` to collect the details for a bug report.")
	return 1
}
