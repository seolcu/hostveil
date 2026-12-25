package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/seolcu/hostveil/internal/clirender"
	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/notify"
	"github.com/seolcu/hostveil/internal/platform"
)

func cmdScan(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var (
		jsonOut   bool
		sarifOut  bool
		verbose   bool
		noColor   bool
		output    string
		only      string
		skip      string
		sshTarget string
		notifyURL string
		notifyOn  string
	)
	fs.BoolVar(&jsonOut, "json", false, "output the report as JSON")
	fs.BoolVar(&sarifOut, "sarif", false, "output the report as SARIF 2.1.0")
	fs.BoolVar(&verbose, "verbose", false, "show each finding's description and how to fix it")
	fs.BoolVar(&verbose, "v", false, "short for --verbose")
	fs.BoolVar(&noColor, "no-color", false, "disable colored output")
	fs.StringVar(&output, "output", "", "write the report to a file instead of stdout")
	fs.StringVar(&only, "only", "", "scan only these domains (comma-separated); the result is not saved")
	fs.StringVar(&skip, "skip", "", "scan every domain except these (comma-separated); the result is not saved")
	fs.StringVar(&sshTarget, "ssh", "", "scan another host over SSH (e.g. user@host); Hostveil must be installed there")
	fs.StringVar(&notifyURL, "notify", "", "send an alert to a webhook (Discord, Slack, Gotify, ntfy, or JSON) when --notify-on matches")
	fs.StringVar(&notifyOn, "notify-on", "drift", "when to send --notify alerts: drift, high, or always")
	glyphSet := fs.String("glyphs", "", "symbol set ("+glyphList()+")")
	addWithFlag(fs)
	if code := parseAndElevate(fs, args); code >= 0 {
		return code
	}
	if jsonOut && sarifOut {
		fmt.Fprintln(os.Stderr, "hostveil: --json and --sarif cannot be used together")
		return 2
	}
	scanOpts, errMsg := scanSelection(only, skip)
	if errMsg != "" {
		fmt.Fprintln(os.Stderr, "hostveil:", errMsg)
		return 2
	}
	gl, err := resolveGlyphs(*glyphSet)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 2
	}
	notifyMode, err := notify.ParseMode(notifyOn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 2
	}

	var (
		report model.Report
		delta  model.Delta
	)
	if sshTarget != "" {
		if notifyURL != "" && notifyMode == notify.ModeDrift {
			fmt.Fprintln(os.Stderr, "hostveil: --notify-on drift does not work with --ssh, because there is no earlier scan to compare with. No alert will be sent. Use --notify-on high or always.")
		}
		var rerr error
		report, rerr = runRemoteScan(ctx, sshTarget, only, skip)
		if rerr != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", rerr)
			return 1
		}
	} else {
		engine := newEngine()
		// Runs beside the scan. An answer that arrives too late is shown by the
		// next run.
		startUpdateCheck(ctx)
		report = scanWithProgress(ctx, engine, scanOpts)
		delta = engine.LastDelta()
	}

	if interrupted(ctx) {
		return exitIncomplete
	}

	var rendered string
	switch {
	case jsonOut:
		out, err := clirender.JSON(report)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		}
		rendered = out + "\n"
	case sarifOut:
		out, err := clirender.SARIF(report, version)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		}
		rendered = out + "\n"
	default:
		opts := clirender.Options{
			Color: output == "" && !noColor && colorEnabled(), Verbose: verbose, Glyphs: gl,
		}
		rendered = clirender.Text(report, opts)
		if delta.HasChanges() {
			rendered += clirender.DeltaSummary(delta, opts)
		}
		// Human output on a terminal only: --json and --sarif are read by
		// machines, and a file is read later, when the notice may be stale.
		if output == "" {
			if note := updateNotice(); note != "" {
				rendered += "\n" + note + "\n"
			}
		}
	}

	if output != "" {
		if err := writeReport(output, []byte(rendered)); err != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		}
	} else {
		fmt.Print(rendered)
	}
	if notifyURL != "" && notify.ShouldSend(notifyMode, report, delta) {
		host, _ := os.Hostname()
		if sshTarget != "" {
			host = sshTarget
		}
		if err := notify.Send(ctx, nil, notifyURL, host, report, delta); err != nil {
			fmt.Fprintln(os.Stderr, "hostveil: notification failed:", err)
		}
	}
	// The exit code is the CI contract and is the same for every output format.
	return exitCode(report)
}

// interrupted reports whether the scan was cancelled, and says so. Its commands
// were killed, so the report describes nothing and must not replace an earlier
// one in --output or be sent to --notify.
func interrupted(ctx context.Context) bool {
	if ctx.Err() == nil {
		return false
	}
	fmt.Fprintln(os.Stderr, "hostveil: the scan was interrupted, so there is no report")
	return true
}

func writeReport(path string, data []byte) error {
	mode := os.FileMode(0o600)
	creating := true
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file, so the report was not written", path)
		}
		creating = false
		mode = fi.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := platform.WriteFileAtomic(path, data, mode); err != nil {
		return err
	}
	uid, uidErr := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, gidErr := strconv.Atoi(os.Getenv("SUDO_GID"))
	if creating && os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" && uidErr == nil && gidErr == nil && uid >= 0 && gid >= 0 {
		if err := platform.ChownNoFollow(path, uid, gid); err != nil {
			return fmt.Errorf("the report was written, but its owner could not be changed to you: %w", err)
		}
	}
	return nil
}

// scanWithProgress runs a scan and shows on stderr which domains are still
// working, when stderr is a terminal.
func scanWithProgress(ctx context.Context, engine *core.Engine, opts core.ScanOptions) model.Report {
	if !isCharDevice(os.Stderr) {
		return engine.ScanWith(ctx, nil, opts)
	}

	events := make(chan model.ScanEvent, clirender.ProgressBufferSize)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// A panic while drawing must not end the scan. No caller of this
		// goroutine could catch it.
		defer func() { _ = recover() }()
		clirender.Progress(os.Stderr, events, terminalWidth(os.Stderr))
	}()

	report := engine.ScanWith(ctx, events, opts)
	close(events)
	<-done // let the renderer clear its line before the report is printed
	return report
}

// terminalWidth returns the columns of the terminal f is, or 0 when it has none
// to report.
func terminalWidth(f *os.File) int {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0
	}
	return int(ws.Col)
}

// scanSelection turns --only/--skip into ScanOptions, or returns a usage error.
func scanSelection(only, skip string) (core.ScanOptions, string) {
	if only != "" && skip != "" {
		return core.ScanOptions{}, "--only and --skip cannot be used together"
	}
	list := only
	if skip != "" {
		list = skip
	}
	if list == "" {
		return core.ScanOptions{}, ""
	}

	byName := map[string]model.Source{}
	var names []string
	for _, s := range model.AllSources() {
		byName[s.String()] = s
		names = append(names, s.String())
	}

	selected := map[model.Source]bool{}
	for _, name := range strings.Split(list, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		src, ok := byName[name]
		if !ok {
			return core.ScanOptions{}, fmt.Sprintf("unknown domain %q (valid: %s)", name, strings.Join(names, ", "))
		}
		selected[src] = true
	}
	if len(selected) == 0 {
		return core.ScanOptions{}, "no domain was named"
	}

	var out []model.Source
	for _, s := range model.AllSources() {
		// A full scan leaves out the opt-in domains --with did not name, so
		// --skip does too.
		if only == "" && s.OptIn() && !slices.Contains(withDomains, s) {
			continue
		}
		if selected[s] == (only != "") {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return core.ScanOptions{}, "--skip leaves no domain to scan"
	}
	return core.ScanOptions{Only: out}, ""
}

// Exit codes for scan. They are the contract with CI and cron.
const (
	exitClean      = 0 // the scan ran and found nothing serious
	exitFindings   = 1 // unfixed High findings
	exitIncomplete = 3 // a domain failed completely, or the scan was interrupted; the result describes less than the host
)

// exitCode is what a CI or cron gate reads. An unfixed High finding comes first.
// A domain in ScanError is next, because it contributes no findings and the host
// would otherwise look clean.
//
// Skipped does not count: it is normal on a host without Docker or Trivy. Neither
// does Degraded, whose findings are real and scored, and which the output
// reports.
func exitCode(r model.Report) int {
	for _, f := range r.Findings {
		// Active, not !Fixed: a fix that is written and not yet in force has not
		// removed the exposure.
		if !f.Active() {
			continue
		}
		if f.Severity == model.SeverityHigh {
			return exitFindings
		}
	}
	for _, d := range r.Domains {
		if d.State == model.ScanError {
			return exitIncomplete
		}
	}
	return exitClean
}

// colorEnabled reports whether stdout is a terminal and NO_COLOR is unset.
func colorEnabled() bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
