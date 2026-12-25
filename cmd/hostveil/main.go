// Command hostveil is a guided hardening tool for self-hosted Linux servers. It
// scans the host, explains what it finds, and applies fixes with preview, backup
// and rollback.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
)

// version is the build version, overridden via -ldflags at release time.
var version = "v4-dev"

func main() {
	ctx, stop := notifyContext(context.Background())
	// Not deferred: os.Exit does not run deferred functions.
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// notifyContext returns a context that is cancelled on Ctrl-C or SIGTERM, which
// stops the docker and trivy processes a scan has running. A second signal exits
// at once with 130 (128+SIGINT).
//
// signal.NotifyContext cannot do the second part: it keeps the handler registered
// after the first signal, so later ones are dropped and anything that ignores the
// context could only be stopped with SIGKILL.
func notifyContext(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-ch
		cancel()
		<-ch
		fmt.Fprintln(os.Stderr, "\nhostveil: interrupted again, exiting now")
		os.Exit(130)
	}()

	return ctx, func() {
		signal.Stop(ch)
		cancel()
	}
}

func run(ctx context.Context, args []string) (code int) {
	// The last recover: check.runOne contains a panic in a checker and
	// internal/core/contain.go one in a fix, and this catches the rest.
	// debug.Stack() has to be called here, or the stack would start at
	// reportCrash's frame.
	defer func() {
		if r := recover(); r != nil {
			code = reportCrash(args, r, debug.Stack())
		}
	}()

	// Handled before dispatch, or a leading flag would go to scan and `hostveil
	// --help` would print scan's usage.
	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help":
			printUsage(os.Stdout)
			return 0
		case "-V", "--version":
			fmt.Println("hostveil", version)
			return 0
		}
	}

	cmd, args := resolveCommand(args, isInteractive())

	switch cmd {
	case "scan":
		return cmdScan(ctx, args)
	case "tui":
		return cmdTUI(ctx, args)
	case "fix":
		return cmdFix(ctx, args)
	case "serve", "web":
		return cmdServe(ctx, args)
	case "explain":
		return cmdExplain(ctx, args)
	case "export":
		return cmdExport(ctx, args)
	case "ai-context":
		return cmdAIContext(ctx, args)
	case "rollback":
		return cmdRollback(ctx, args)
	case "history":
		return cmdHistory(ctx, args)
	case "triage":
		return cmdTriage(args)
	case "addon":
		return cmdAddon(ctx, args)
	case "diagnostics":
		return cmdDiagnostics(ctx, args)
	case "update":
		return cmdUpdate(ctx, args)
	case "uninstall":
		return cmdUninstall(ctx, args)
	case "version":
		fmt.Println("hostveil", version)
		return 0
	case "help":
		printUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "hostveil: unknown command %q\n\n", cmd)
		printUsage(os.Stderr)
		return 2
	}
}

// resolveCommand decides which subcommand to run and what arguments it receives.
// A bare word is the subcommand. A leading flag means scan, whose parser accepts
// or rejects it. Nothing at all opens the TUI on a terminal, or prints a scan
// when piped.
func resolveCommand(args []string, interactive bool) (string, []string) {
	switch {
	case len(args) > 0 && !strings.HasPrefix(args[0], "-"):
		return args[0], args[1:]
	case len(args) > 0:
		return "scan", args
	case interactive:
		return "tui", args
	default:
		return "scan", args
	}
}

func printUsage(w *os.File) {
	fmt.Fprint(w, `Hostveil: guided hardening for self-hosted Linux servers

Usage:
  hostveil                       Open the interactive TUI (on a terminal)
  hostveil scan [flags]          Scan the host and report security findings
  hostveil tui [--theme]         Open the interactive TUI
  hostveil fix <id> [flags]      Preview the fix for a finding and apply it
  hostveil fix --all             Apply every safe (Auto) fix at once
  hostveil fix --all --review    Apply the Review fixes too
  hostveil explain <id> [flags]  Explain a finding
  hostveil explain [--ai]        List every finding Hostveil can fix, with what
                                 each fix improves and what it can break
  hostveil export --format FMT   Export the scan report: json, sarif or markdown
  hostveil ai-context [TEXT]     Show, set or clear the description of this host
                                 that --ai uses
  hostveil serve [flags]         Serve the web dashboard locally (alias: web)
  hostveil rollback <id> [flags] Undo an applied fix
  hostveil history [--scans]     List applied fixes and their rollback IDs, or
                                 with --scans the score of every saved scan
  hostveil addon [list]          List add-ons and whether they are installed
  hostveil addon install <name>  Install or update an add-on
  hostveil addon remove <name>   Remove an add-on
  hostveil triage [args]         Check whether this host has been compromised
                                 (needs the triage add-on)
  hostveil diagnostics [flags]   Collect version, system, crash and scan details
                                 to attach to a bug report
  hostveil update [flags]        Update Hostveil and its installed add-ons
  hostveil uninstall [--yes]     Remove Hostveil and its add-ons, but keep the
                                 saved scans and backups
  hostveil version               Print the version (also: --version, -V)
  hostveil help                  Show this help (also: --help, -h)

Scan flags:
  -v, --verbose   Show each finding's description and how to fix it
  --json          Output the report as JSON
  --sarif         Output the report as SARIF 2.1.0, a format that CI systems
                  and GitHub code scanning read
  --output FILE   Write the report to FILE instead of stdout. The exit
                  status is the same.
  --only LIST     Scan only these domains (comma-separated, e.g.
                  --only ssh,firewall). The result is not saved and not
                  compared with the last scan.
  --skip LIST     Scan every domain except these. Not saved either.
  --ssh TARGET    Scan another host over SSH (e.g. user@host). Hostveil must be
                  installed there.
  --notify URL    Send an alert to a webhook (Discord, Slack, Gotify, ntfy, or
                  any URL that accepts JSON) when --notify-on matches
  --notify-on M   When to send --notify alerts: drift (default), high, or always
  --with LIST     Also run these opt-in domains (today: forensic). tui,
                  serve, fix, explain and export take it too.
  --no-color      Disable colored output

Export flags:
  --format FMT    json, sarif or markdown (required). json and sarif are the
                  same as scan --json and --sarif. markdown is a report for
                  people, with each finding and its fix explained.
  --output FILE   Write to FILE instead of stdout
  --only LIST     Scan only these domains (comma-separated)
  --skip LIST     Scan every domain except these (comma-separated)

Fix flags:
  --all           Apply every safe (Auto) fix
  --review        With --all, also apply the Review fixes, using the first
                  alternative of each. Fixes that can break a service relying
                  on the old setting are listed for you to apply one by one.
  --service NAME  Choose the service when a finding affects several
  --action N      For Review fixes, choose alternative N (counted from 0)
  --yes           Apply without asking

Update and uninstall flags:
  --check         update only: say whether a newer release exists, and stop
  --yes           Do not ask first

Explain flags:
  --service NAME  Choose the service when a finding affects several
  --ai            Add an explanation written by an AI model: Ollama on this
                  host, unless HOSTVEIL_AI_PROVIDER says otherwise. Without a
                  finding ID, the AI says for each fix whether to apply it.
  --only LIST     Without a finding ID: scan only these domains
  --skip LIST     Without a finding ID: scan every domain except these

Ai-context flags:
  --clear         Remove the saved description

Rollback flags:
  --force         Restore the backup even if the file changed after the fix.
                  Those later changes are lost.

Diagnostics flags:
  --trace FILE    Attach a command trace made with HOSTVEIL_DEBUG=1
  --unredacted    Keep IP addresses and home-directory usernames. Do not
                  share this output.
  --output FILE   Write the report to FILE instead of printing it

TUI and dashboard flags:
  --theme NAME    Color theme: hostveil (default), onedark, gruvbox, nord,
                  catppuccin, tokyonight. The TUI remembers the theme you pick
                  with t; --theme and HOSTVEIL_THEME override it.
  --glyphs NAME   Symbols for status markers: plain (default), or nerd if your
                  terminal uses a Nerd Font. scan takes it too.
  --addr ADDR     serve only: the host:port to listen on (default
                  127.0.0.1:8787). The dashboard answers only requests for
                  localhost. To open it from another computer, forward the port
                  over SSH.

serve prints a URL with an access token that is new on every run. Every request
needs the token, because other accounts on this machine can reach the port too.
Open the URL once, and the browser keeps the token as a session cookie.

Exit status:
  hostveil scan:
    0  no HIGH finding
    1  at least one HIGH finding that is not fixed
    3  no HIGH finding, but a domain failed and was not checked, or the scan
       was interrupted and there is no report
  A domain that was skipped or checked only in part does not change the status.
  The output lists it.
  hostveil update --check: 10 when a newer release is available.
  Everything else: 0 on success, 1 on failure, 2 on a usage error. fix --all
  exits 1 if a fix failed or the run was interrupted.

Environment:
  HOSTVEIL_DEBUG=1     Print every command Hostveil runs to stderr, with how
                       long it took and whether it failed. Attach this to a bug
                       report about a skipped domain or a wrong finding. The
                       output of the commands is left out, because it can
                       contain secrets.
  HOSTVEIL_NO_SUDO=1   Never run again with sudo (for scripts and CI)
  HOSTVEIL_NO_UPDATE_CHECK
                       Set to any value to turn off the daily check for a new
                       release, which scan, tui and serve make on GitHub
  HOSTVEIL_THEME=NAME  Color theme for the TUI and the dashboard
  HOSTVEIL_GLYPHS=SET  Symbols for the TUI and scan: plain or nerd
  NO_COLOR=1           Disable colored output

  HOSTVEIL_AI_PROVIDER=NAME    The AI that explain --ai and the AI buttons use:
                               ollama (default; runs locally, so nothing leaves
                               the host), anthropic (the Claude API), or openai
                               (OpenAI, or a service with a compatible API such
                               as OpenRouter, Groq or Together)
  HOSTVEIL_OLLAMA_HOST=URL     ollama: the server's address
                               (default http://127.0.0.1:11434)
  HOSTVEIL_OLLAMA_MODEL=NAME   ollama: the model (default llama3.2)
  ANTHROPIC_API_KEY=KEY        anthropic: the API key
  HOSTVEIL_ANTHROPIC_MODEL=NAME
                               anthropic: the model (default claude-opus-5)
  HOSTVEIL_OPENAI_BASE_URL=URL openai: the API address
                               (default https://api.openai.com/v1)
  HOSTVEIL_OPENAI_API_KEY=KEY  openai: the API key
  HOSTVEIL_OPENAI_MODEL=NAME   openai: the model (required)
  AI only adds explanations. Findings, scores and fixes never depend on it. It
  receives the finding's title, description, fix and service name, and your
  description of this host. It never receives the evidence.
`)
}
