package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/diagnostics"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
	"github.com/seolcu/hostveil/internal/selfupdate"
)

// cmdDiagnostics collects what a bug report needs and prints it. It never touches
// the network; the operator decides whether to send the result.
func cmdDiagnostics(_ context.Context, args []string) int {
	fs := flag.NewFlagSet("diagnostics", flag.ContinueOnError)
	var (
		trace      string
		unredacted bool
		output     string
	)
	fs.StringVar(&trace, "trace", "", "attach a HOSTVEIL_DEBUG=1 command trace file")
	fs.BoolVar(&unredacted, "unredacted", false, "skip redacting IPs and usernames (local use only)")
	fs.StringVar(&output, "output", "", "write the report to a file instead of printing it")
	if code := parseAndElevate(fs, args); code >= 0 {
		return code
	}

	bundle, err := buildDiagnosticsReport(diagnosticsOptions{trace: trace, redact: !unredacted})
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}

	if output != "" {
		if err := writeReport(output, []byte(bundle)); err != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		}
		fmt.Println("Wrote", output)
		return 0
	}

	fmt.Print(bundle)
	fmt.Fprintf(os.Stderr, "\nAttach this to a new issue at https://github.com/%s/issues/new if you're filing a bug report.\n", selfupdate.Repo)
	return 0
}

type diagnosticsOptions struct {
	trace  string
	redact bool
}

// buildDiagnosticsReport assembles Hostveil's version, recent crash records, the
// last saved scan's score, domain states and finding IDs, and an optional command
// trace. It leaves out finding descriptions and evidence, which can quote the
// host's configuration.
func buildDiagnosticsReport(opts diagnosticsOptions) (string, error) {
	var b strings.Builder
	fmt.Fprintln(&b, "# hostveil diagnostics")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "- hostveil: %s\n", version)
	fmt.Fprintf(&b, "- go: %s\n", runtime.Version())
	fmt.Fprintf(&b, "- os/arch: %s/%s\n", runtime.GOOS, runtime.GOARCH)

	env := platform.Detect(context.Background(), platform.DefaultRunner{})
	distro := env.DistroID
	if distro == "" {
		distro = "unknown"
	}
	fmt.Fprintf(&b, "- distro: %s\n", distro)
	fmt.Fprintf(&b, "- package manager: %s\n", env.PackageManager)
	fmt.Fprintf(&b, "- service manager: %s\n", env.ServiceManager)
	fmt.Fprintln(&b)

	writeCrashes(&b)
	writeScanSummary(&b)

	if opts.trace != "" {
		data, err := os.ReadFile(opts.trace)
		if err != nil {
			return "", fmt.Errorf("reading --trace %s: %w", opts.trace, err)
		}
		fmt.Fprintf(&b, "## Command trace (%s)\n\n```\n%s\n```\n", opts.trace, strings.TrimSpace(string(data)))
	}

	out := b.String()
	if opts.redact {
		out = diagnostics.Redact(out)
	}
	return out, nil
}

func writeCrashes(b *strings.Builder) {
	crashes, _ := diagnostics.Crashes(history.DefaultDir(), 5)
	fmt.Fprintln(b, "## Recent crashes")
	if len(crashes) == 0 {
		fmt.Fprintln(b, "\nNone recorded.")
		fmt.Fprintln(b)
		return
	}
	for _, c := range crashes {
		fmt.Fprintf(b, "\n### %s; %s (%s)\n\n```\n%s\n%s\n```\n",
			c.At.Format(time.RFC3339), c.Command, c.Where, c.Panic, c.Stack)
	}
	fmt.Fprintln(b)
}

func writeScanSummary(b *strings.Builder) {
	fmt.Fprintln(b, "## Last saved scan")
	data, ok, err := history.NewStore(history.DefaultDir()).LastReport()
	if err != nil || !ok {
		fmt.Fprintln(b, "\nNo saved scan yet.")
		fmt.Fprintln(b)
		return
	}
	var r model.Report
	if json.Unmarshal(data, &r) != nil {
		fmt.Fprintln(b, "\n(could not read the last saved scan)")
		fmt.Fprintln(b)
		return
	}

	if r.Score.Applicable {
		fmt.Fprintf(b, "\nScore: %d/100\n", r.Score.Overall)
	} else {
		fmt.Fprintln(b, "\nScore: N/A")
	}

	fmt.Fprintln(b, "\nDomains:")
	for _, d := range r.Domains {
		fmt.Fprintf(b, "- %s: %s", d.Source, d.State)
		if d.Reason != "" {
			fmt.Fprintf(b, " (%s)", d.Reason)
		}
		fmt.Fprintln(b)
	}

	fmt.Fprintln(b, "\nFindings (id, severity, service: no description or evidence):")
	if len(r.Findings) == 0 {
		fmt.Fprintln(b, "- none")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(b, "- %s  %s", f.ID, f.Severity)
		if f.Service != "" {
			fmt.Fprintf(b, "  service=%s", f.Service)
		}
		fmt.Fprintln(b)
	}
	fmt.Fprintln(b)
}
