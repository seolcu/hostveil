package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/seolcu/hostveil/internal/core"
)

func cmdExplain(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	var (
		service string
		useAI   bool
		only    string
		skip    string
	)
	fs.StringVar(&service, "service", "", "choose the service when a finding affects several")
	fs.BoolVar(&useAI, "ai", false, "add an AI explanation (Ollama by default; see HOSTVEIL_AI_PROVIDER)")
	fs.StringVar(&only, "only", "", "without a finding ID: scan only these domains (comma-separated)")
	fs.StringVar(&skip, "skip", "", "without a finding ID: scan every domain except these (comma-separated)")

	var findingID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		findingID, args = args[0], args[1:]
	}
	addWithFlag(fs)
	if code := parseAndElevate(fs, args); code >= 0 {
		return code
	}
	findingID, ok := oneID(fs, findingID)
	if !ok {
		return 2
	}
	if findingID != "" && (only != "" || skip != "") {
		fmt.Fprintln(os.Stderr, "hostveil: --only and --skip work only without a finding ID")
		return 2
	}
	if findingID == "" && service != "" {
		fmt.Fprintln(os.Stderr, "hostveil: --service needs a finding ID")
		return 2
	}
	if findingID == "" {
		return explainAll(ctx, useAI, only, skip)
	}

	engine := newEngineWithAI(useAI)
	report := scanWithProgress(ctx, engine, core.ScanOptions{})
	if interrupted(ctx) {
		return 1
	}
	finding, err := findFinding(report, findingID, service)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hostveil: %v\n", err)
		return 1
	}

	exp := engine.Explain(ctx, finding, useAI)
	fmt.Println(exp.Plain)
	if useAI {
		fmt.Println()
		switch {
		case exp.AI != "":
			fmt.Println("── AI explanation (advisory) ──")
			fmt.Println(exp.AI)
		case exp.AIError != "":
			fmt.Println("No AI explanation: " + exp.AIError)
		}
	}
	return 0
}

// explainAll is explain with no finding ID: every finding with a registered
// fix, with what applying it would get and cost, and with --ai a verdict per
// finding weighed against the saved host description.
func explainAll(ctx context.Context, useAI bool, only, skip string) int {
	scanOpts, errMsg := scanSelection(only, skip)
	if errMsg != "" {
		fmt.Fprintln(os.Stderr, "hostveil:", errMsg)
		return 2
	}

	engine := newEngineWithAI(useAI)
	startUpdateCheck(ctx)
	report := scanWithProgress(ctx, engine, scanOpts)

	if interrupted(ctx) {
		return 1
	}

	adv := engine.Advise(ctx, report.Findings, useAI)
	fmt.Println(adv.Plain)
	if useAI {
		fmt.Println()
		switch {
		case adv.AI != "":
			fmt.Println("── AI verdict (advisory) ──")
			fmt.Println(adv.AI)
		case adv.AIError != "":
			fmt.Println("No AI verdict: " + adv.AIError)
		}
	}
	return 0
}
