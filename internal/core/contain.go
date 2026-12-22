package core

import (
	"fmt"
	"runtime/debug"

	"github.com/seolcu/hostveil/internal/diagnostics"
	"github.com/seolcu/hostveil/internal/fix"
)

// crashError turns a panic inside a fix into an ordinary error that carries the
// stack, and writes a diagnostics.CrashRecord for `hostveil diagnostics`.
//
// Builders and transforms parse bytes from the host, and an unrecovered panic
// would end a root `serve` process, or a batch before its remaining fixes. As an
// error it takes the path of a fix that could not be built.
func (e *Engine) crashError(what, id string, r any) error {
	stack := debug.Stack()
	diagnostics.RecordCrash(e.store.Dir(), diagnostics.NewRecord(e.version, "fix", "fix "+id, r, stack))
	return fmt.Errorf("the fix for %s crashed while %s: %v\n\n"+
		"This is a bug in Hostveil and the host was not changed. "+
		"Please report it with the trace below.\n\n%s", id, what, r, stack)
}

// safeTransform runs an edit action's transform with a crash contained. It
// returns no bytes on a crash, so that a half-built result never reaches the
// writer.
func (e *Engine) safeTransform(a fix.Action, id string, in []byte) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, e.crashError("rewriting "+a.Path, id, r)
		}
	}()
	return a.Transform(in)
}
