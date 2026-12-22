package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

func cmdRollback(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	force := fs.Bool("force", false, "restore even if the file changed after the fix was applied")

	var id string
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		id, args = args[0], args[1:]
	}
	if code := parseAndElevate(fs, args); code >= 0 {
		return code
	}
	if id == "" {
		id = fs.Arg(0)
	}
	if id == "" {
		fmt.Fprintln(os.Stderr, "usage: hostveil rollback <checkpoint-id> [--force]")
		return 2
	}

	engine := newEngine()
	out, err := engine.Rollback(id)

	// The file changed after Hostveil wrote it. Rollback keeps no checkpoint of
	// its own, so overwriting that edit could not be undone.
	if core.IsExternalEdit(err) {
		if !*force {
			fmt.Fprintf(os.Stderr, "hostveil: %v\n", err)
			fmt.Fprintln(os.Stderr, "  Rolling back would overwrite it with the pre-fix backup and discard those edits.")
			fmt.Fprintln(os.Stderr, "  Rollback keeps no backup of its own, so this cannot be undone.")
			fmt.Fprintf(os.Stderr, "  Save a copy first, then: hostveil rollback %s --force\n", id)
			return 1
		}
		out, err = engine.RollbackForce(id)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil: rollback failed:", err)
		return 1
	}

	fmt.Printf("✓ Rolled back checkpoint %s.\n", out.CheckpointID)
	for _, p := range out.RestoredFiles {
		fmt.Printf("  restored %s\n", p)
	}
	if out.RestartService != "" {
		fmt.Printf("  You may need to restart the '%s' service.\n", out.RestartService)
	}
	return 0
}

// cmdHistory lists the applied fixes, or with --scans the score of every saved
// scan.
func cmdHistory(_ context.Context, args []string) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	scans := fs.Bool("scans", false, "show the score of every past scan instead of the applied-fix log")
	if code := parseAndElevate(fs, args); code >= 0 {
		return code
	}
	if *scans {
		return printScanHistory()
	}
	cps, err := newEngine().ListCheckpoints()
	// The entries that survived still name fixes the operator can roll back, so
	// an unreadable checkpoint is a warning.
	if core.IsIncompleteHistory(err) {
		fmt.Fprintln(os.Stderr, "hostveil: warning:", err)
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	if len(cps) == 0 {
		fmt.Println("No fixes have been applied yet.")
		warnAboutStateDirectory()
		return 0
	}
	fmt.Println("Applied fixes (newest first):")
	for _, cp := range cps {
		reversible := "not reversible"
		switch {
		case !cp.RolledBackAt.IsZero():
			reversible = "rolled back " + cp.RolledBackAt.Local().Format("2006-01-02 15:04:05")
		case cp.Reversible:
			reversible = "rollback: hostveil rollback " + cp.ID
		}
		fmt.Printf("  %s  %s  (%s)  [%s]\n",
			cp.CreatedAt.Format("2006-01-02 15:04:05"), cp.FindingID, cp.Label, reversible)
	}
	return 0
}

// warnAboutStateDirectory explains that an unprivileged run reads
// ~/.local/share/hostveil while fixes applied as root are recorded in
// /var/lib/hostveil, so an empty history may be the wrong one.
func warnAboutStateDirectory() {
	if os.Geteuid() == 0 {
		return
	}
	fmt.Fprintf(os.Stderr,
		"\nhostveil: reading %s because this run is not root.\n"+
			"Fixes applied as root are recorded in /var/lib/hostveil instead; re-run with sudo to see those.\n",
		history.DefaultDir())
}

// printScanHistory lists the score of every saved scan.
func printScanHistory() int {
	points, err := newEngine().ScoreHistory()
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	if len(points) == 0 {
		fmt.Println("No scans have been saved yet. Run `hostveil scan` first.")
		warnAboutStateDirectory()
		return 0
	}

	fmt.Printf("Saved scans (oldest first, %d kept):\n", len(points))
	var prev *model.ScorePoint
	for i := range points {
		p := points[i]
		// A scan where every domain was skipped or failed has no score. Printing
		// 0 would show a drop that never happened.
		score := "  N/A"
		if p.Applicable {
			score = fmt.Sprintf("%3d/100", p.Overall)
		}
		fmt.Printf("  %s  %s %s\n",
			p.At.Local().Format("2006-01-02 15:04"), score, scoreMove(prev, p))
		prev = &points[i]
	}
	return 0
}

// scoreMove renders the change from the previous scan, or nothing when either
// scan has no score.
func scoreMove(prev *model.ScorePoint, cur model.ScorePoint) string {
	if prev == nil || !prev.Applicable || !cur.Applicable {
		return ""
	}
	switch d := int(cur.Overall) - int(prev.Overall); {
	case d > 0:
		return fmt.Sprintf("(+%d)", d)
	case d < 0:
		return fmt.Sprintf("(%d)", d)
	default:
		return "(=)"
	}
}
