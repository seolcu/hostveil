package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/model"
)

// newEngine is how every command obtains its engine. It is a variable so a test
// can supply one with a fake runner and a temp state directory instead of
// scanning the machine running the tests.
var newEngine = func() *core.Engine { return buildEngine() }

// newEngineWithAI is the same seam for the commands that offer the AI explainer.
var newEngineWithAI = func(useAI bool) *core.Engine { return buildEngineWithAI(useAI) }

func cmdFix(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	var (
		service string
		action  int
		yes     bool
		review  bool
		all     bool
	)
	fs.StringVar(&service, "service", "", "choose the service when a finding affects several")
	fs.IntVar(&action, "action", -1, "for Review fixes, the alternative to apply (counted from 0)")
	fs.BoolVar(&yes, "yes", false, "apply without asking")
	fs.BoolVar(&review, "review", false, "with --all, also apply the Review fixes, using the first alternative of each")
	fs.BoolVar(&all, "all", false, "apply every safe (Auto) fix at once")

	// Allow the finding ID to come before flags ("fix <id> --yes"), which
	// Go's flag package would otherwise stop parsing at.
	var findingID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		findingID, args = args[0], args[1:]
	}
	addWithFlag(fs)
	if code := parseAndElevate(fs, args); code >= 0 {
		return code
	}
	if review && !all {
		fmt.Fprintln(os.Stderr, "hostveil: --review works only with --all")
		return 2
	}

	if all {
		if service != "" || action >= 0 {
			fmt.Fprintln(os.Stderr, "hostveil: --service and --action are for a single finding and cannot be used with --all")
			return 2
		}
		if findingID != "" || fs.NArg() > 0 {
			fmt.Fprintln(os.Stderr, "hostveil: give either --all or one finding ID, not both")
			return 2
		}
		return fixAll(ctx, yes, review)
	}
	findingID, ok := oneID(fs, findingID)
	if !ok {
		return 2
	}
	if findingID == "" {
		fmt.Fprintln(os.Stderr, "usage: hostveil fix <finding-id> [--service NAME] [--action N] [--yes]")
		return 2
	}

	engine := newEngine()
	report := scanWithProgress(ctx, engine, core.ScanOptions{})

	if interrupted(ctx) {
		return 1
	}

	finding, err := findFinding(report, findingID, service)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hostveil: %v\n", err)
		return 1
	}
	if !finding.IsFixable() {
		fmt.Fprintf(os.Stderr, "hostveil: %s is %s, so there is no automatic fix.\nHow to fix: %s\n",
			finding.ID, finding.Remediation.Label(), finding.HowToFix)
		return 1
	}

	preview, err := engine.PreviewFix(finding)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}

	chosen, err := resolveAction(preview, action, yes)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}

	printPreview(finding, preview, chosen)

	if !yes && !promptYesNo("Apply this fix?") {
		fmt.Println("Cancelled. Nothing was changed.")
		return 0
	}

	outcome, err := engine.ApplyFix(ctx, finding, chosen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil: fix failed:", err)
		return 1
	}
	printOutcome(outcome)
	return 0
}

// fixAll applies every Auto fix, and with --review the first alternative of every
// Review fix as well. The two lists are printed and counted separately, because a
// Review fix can cut off access or have no checkpoint, and --review is where the
// operator accepts that.
func fixAll(ctx context.Context, yes, review bool) int {
	engine := newEngine()
	report := scanWithProgress(ctx, engine, core.ScanOptions{})

	var auto, reviewed, individual []model.Finding
	for _, f := range report.Findings {
		// Fixed, not !Active: a pending fix is already applied, so neither branch
		// below may apply it again.
		if f.Fixed {
			continue
		}
		switch f.Remediation {
		case model.RemediationAuto:
			auto = append(auto, f)
		case model.RemediationReview:
			switch {
			case f.IndividualOnly:
				individual = append(individual, f)
			case review:
				reviewed = append(reviewed, f)
			}
		}
	}
	// With --yes and something to apply, the batch reports the interruption
	// itself and applies nothing.
	if (!yes || len(auto)+len(reviewed) == 0) && interrupted(ctx) {
		return 1
	}
	// Deferred so it prints even when there is nothing to batch; otherwise
	// "nothing to fix" would hide that these fixes exist.
	defer printIndividual(individual)
	if len(auto)+len(reviewed) == 0 {
		if review {
			fmt.Println("There are no fixes to apply with --all. To read about a finding, run `hostveil explain <id>`.")
		} else {
			fmt.Println("There are no safe (Auto) fixes to apply.")
		}
		return 0
	}

	if len(auto) > 0 {
		fmt.Printf("Will apply %d safe (Auto) fixes:\n", len(auto))
		for _, f := range auto {
			fmt.Printf("  • %s: %s\n", idAndService(f), f.Title)
		}
	}
	if len(reviewed) > 0 {
		fmt.Printf("\nAnd %d Review fixes, using the first alternative of each:\n", len(reviewed))
		for _, f := range reviewed {
			fmt.Printf("  • %s: %s\n", idAndService(f), f.Title)
		}
		fmt.Println("\nA Review fix can cut off your access to this host, or run a command that Hostveil")
		fmt.Println("cannot roll back. Preview each one with `hostveil fix <id>` before you say yes.")
	} else {
		fmt.Println("\nReview and Manual findings are left for you.")
	}
	if !yes && !promptYesNo("Apply all of the above?") {
		fmt.Println("Cancelled. Nothing was changed.")
		return 0
	}

	batch := append(append([]model.Finding{}, auto...), reviewed...)
	apply := engine.ApplyBatch
	if review {
		apply = engine.ApplyBatchWithReviewed
	}
	out := apply(ctx, batch)
	// out.Message comes from the engine, so all three interfaces describe the
	// outcome in the same words.
	mark := "✓"
	if out.Interrupted || len(out.Failed) > 0 {
		mark = "✗"
	}
	fmt.Printf("\n%s %s\n", mark, out.Message)
	// Sorted, so the output of two runs can be diffed.
	for _, id := range slices.Sorted(maps.Keys(out.Failed)) {
		fmt.Printf("  ✗ %s: %s\n", id, out.Failed[id])
	}
	if !activate(ctx, engine, yes) {
		out.Failed["activate"] = "a recreate failed"
	}
	fmt.Println("`hostveil history` lists the applied fixes and how to roll them back.")
	if out.Interrupted || len(out.Failed) > 0 {
		return 1
	}
	return 0
}

// activate offers to recreate the services applied fixes are waiting on. It
// returns false only when a recreate ran and failed.
func activate(ctx context.Context, engine *core.Engine, yes bool) bool {
	plan := engine.PendingActivation()
	if plan.Fixes == 0 {
		return true
	}
	fmt.Printf("\n%d of these are in compose files and take effect when their containers are recreated: %s.\n",
		plan.Fixes, strings.Join(plan.Services, ", "))
	// --yes covers the edits. A restart is a separate outage that an unattended
	// caller has not been asked about.
	if yes || !promptYesNo("Recreate them now? Each service is down for a few seconds.") {
		fmt.Println("Not recreated. Run this when you are ready:")
		for _, argv := range plan.Commands {
			fmt.Println("  " + strings.Join(argv, " "))
		}
		return true
	}
	res := engine.Activate(ctx)
	for _, cmd := range slices.Sorted(maps.Keys(res.Failed)) {
		fmt.Printf("  ✗ %s: %s\n", cmd, res.Failed[cmd])
	}
	mark := "✓"
	if len(res.Failed) > 0 {
		mark = "✗"
	}
	if res.NewScore.Applicable {
		fmt.Printf("%s %d fixes have taken effect. Score: %d/100.\n", mark, res.InForce, res.NewScore.Overall)
	} else {
		fmt.Printf("%s %d fixes have taken effect. Score: N/A.\n", mark, res.InForce)
	}
	return len(res.Failed) == 0
}

// printIndividual lists the fixes no batch applies, with the command that applies
// each one. Each can break a service that set something intentionally.
func printIndividual(fs []model.Finding) {
	if len(fs) == 0 {
		return
	}
	fmt.Printf("\n%d fixes can break a service that relies on the old setting, so --all leaves them out.\n", len(fs))
	fmt.Println("Apply them one by one, after reading the warning in the preview:")
	for _, f := range fs {
		cmd := "hostveil fix " + f.ID
		if f.Service != "" {
			cmd += " --service " + f.Service
		}
		fmt.Printf("  • %s\n    %s\n", cmd, f.Title)
	}
}

// idAndService names a finding the way the command line prints it.
func idAndService(f model.Finding) string {
	if f.Service == "" {
		return f.ID
	}
	return f.ID + " (" + f.Service + ")"
}

func findFinding(r model.Report, id, service string) (model.Finding, error) {
	// Active, not !Fixed: a fix that is written and waiting on a restart can
	// still be asked about.
	var matches []model.Finding
	for _, f := range r.Findings {
		if !f.Active() || f.ID != id {
			continue
		}
		if service == "" || f.Service == service {
			matches = append(matches, f)
		}
	}
	if len(matches) == 0 {
		return model.Finding{}, fmt.Errorf("the scan did not find %q%s", id, serviceSuffix(service))
	}
	if len(matches) > 1 && service == "" {
		var svcs []string
		for _, m := range matches {
			if m.Service != "" && !slices.Contains(svcs, m.Service) {
				svcs = append(svcs, m.Service)
			}
		}
		if len(svcs) > 1 {
			slices.Sort(svcs)
			return model.Finding{}, fmt.Errorf("%s was found in several services (%s). Choose one with --service NAME",
				id, strings.Join(svcs, ", "))
		}
	}
	return matches[0], nil
}

func resolveAction(p model.FixPreview, action int, yes bool) (int, error) {
	if action >= 0 {
		if len(p.Actions) == 1 && action > 0 {
			return 0, fmt.Errorf("there is no alternative %d: this fix has only one, number 0", action)
		}
		if action >= len(p.Actions) {
			return 0, fmt.Errorf("there is no alternative %d (choose 0 to %d)", action, len(p.Actions)-1)
		}
		return action, nil
	}
	if len(p.Actions) == 1 {
		return 0, nil
	}
	// Review fix with multiple alternatives and no explicit choice.
	fmt.Printf("This fix has %d alternatives:\n", len(p.Actions))
	for _, a := range p.Actions {
		fmt.Printf("  [%d] %s\n", a.Index, a.Label)
	}
	if yes {
		return 0, fmt.Errorf("this fix has several alternatives. Choose one with --action N")
	}
	choice := prompt("Choose an alternative [0]: ")
	if choice == "" {
		return 0, nil
	}
	var n int
	if _, err := fmt.Sscanf(choice, "%d", &n); err != nil || n < 0 || n >= len(p.Actions) {
		return 0, fmt.Errorf("invalid choice %q", choice)
	}
	return n, nil
}

func printPreview(f model.Finding, p model.FixPreview, idx int) {
	a := p.Actions[idx]
	fmt.Printf("\nFix for %s: %s\n", idAndService(f), p.Label)
	fmt.Printf("Action: %s\n", a.Label)
	if a.Benefit != "" {
		fmt.Printf("\n✓  %s\n", a.Benefit)
	}
	if a.Warning != "" {
		fmt.Printf("\n⚠  %s\n", a.Warning)
	}
	if a.CheckFirst != "" {
		fmt.Printf("\nBefore you apply: %s\n", a.CheckFirst)
	}
	switch a.Type {
	case "edit", "mode":
		fmt.Printf("\n%s\n", a.Diff)
		if len(a.Commands) > 0 {
			fmt.Println("Then these commands run:")
			for _, cmd := range a.Commands {
				fmt.Printf("  $ %s\n", strings.Join(cmd, " "))
			}
			fmt.Println()
		}
		if a.Irreversible {
			fmt.Print("⚠  Hostveil cannot roll this back.\n\n")
		}
	case "exec":
		fmt.Println("\nThese commands will run. Hostveil cannot roll them back:")
		for _, cmd := range a.Commands {
			fmt.Printf("  $ %s\n", strings.Join(cmd, " "))
		}
		fmt.Println()
	default:
		// An empty preview above a confirmation prompt would read as "this
		// changes nothing".
		fmt.Printf("\n(no preview available for action type %q)\n\n", a.Type)
	}
}

func printOutcome(o model.FixOutcome) {
	if !o.Success {
		fmt.Fprintln(os.Stderr, "The fix was not applied:", o.Error)
		return
	}
	fmt.Println("✓ Fix applied.")
	if o.CheckpointID != "" {
		fmt.Printf("  Roll it back with: hostveil rollback %s\n", o.CheckpointID)
	} else {
		fmt.Println("  Hostveil cannot roll this back.")
	}
	if o.RestartHint != "" {
		fmt.Printf("  %s\n", model.RestartNote(o.RestartHint))
	}
	if o.VerifyMessage != "" {
		fmt.Printf("  %s\n", o.VerifyMessage)
		if o.VerifyNote != "" {
			if o.Verified == model.VerifyPending {
				fmt.Printf("  Takes effect after %s.\n", o.VerifyNote)
			} else {
				fmt.Printf("    %s\n", o.VerifyNote)
			}
		}
	}
	if o.NewScore.Applicable {
		fmt.Printf("  New security score: %d/100\n", o.NewScore.Overall)
	} else {
		fmt.Println("  New security score: N/A")
	}
}

func serviceSuffix(service string) string {
	if service == "" {
		return ""
	}
	return " for service " + service
}

// stdin is the source for prompts, and a variable so tests can script the
// answers. All prompts share the one buffered reader in promptIn, because a
// reader per prompt would read ahead and lose the next answer.
var stdin io.Reader = os.Stdin

var promptIn *bufio.Reader

func prompt(msg string) string {
	fmt.Print(msg)
	if promptIn == nil {
		promptIn = bufio.NewReader(stdin)
	}
	line, err := promptIn.ReadString('\n')
	if line == "" && err != nil {
		return ""
	}
	return strings.TrimSpace(line)
}

func promptYesNo(msg string) bool {
	ans := strings.ToLower(prompt(msg + " [y/N] "))
	return ans == "y" || ans == "yes"
}
