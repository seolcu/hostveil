package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// needsRoot reports whether a subcommand should auto-elevate.
func needsRoot(cmd string) bool {
	switch cmd {
	case "scan", "tui", "fix", "serve", "web", "explain", "export", "ai-context", "rollback", "history",
		"diagnostics", "update", "uninstall", "addon":
		return true
	}
	return false
}

// maybeElevate re-executes Hostveil under sudo when a command that benefits from
// root is run without it. On success the process is replaced and this does not
// return. When it cannot elevate it returns, and the command runs unprivileged.
func maybeElevate(cmd string) {
	if os.Geteuid() == 0 {
		return // already root (includes the re-executed sudo child)
	}
	if os.Getenv("HOSTVEIL_NO_SUDO") != "" {
		return // explicit opt-out for scripts/CI
	}
	if alreadyElevated() {
		return // sudo has already run; a second attempt would loop
	}
	if !needsRoot(cmd) {
		return
	}
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil: there is no sudo on PATH, so this runs as "+
			"the current user. The checks that need root will report what they could not read.")
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	// On stderr, so `--json` on stdout stays clean.
	fmt.Fprintln(os.Stderr, "Hostveil needs root to read files such as /etc/shadow and the firewall rules, so it is running again with sudo.")
	fmt.Fprintln(os.Stderr, "A scan changes none of them. Set HOSTVEIL_NO_SUDO=1 to run without root. Some checks are then skipped.")

	argv := append(elevatedArgv(exe, os.Getenv), os.Args[1:]...)
	//nolint:gosec // G204: re-execs this binary's own argv, by design
	_ = syscall.Exec(sudo, argv, os.Environ())
	// If Exec returns, it failed; fall through and run unprivileged.
}

// carriedThroughSudo are the variables that have to survive the re-exec, because
// sudo's env_reset drops everything env_keep does not name. TERM, LANG and LC_*
// are in sudo's own env_keep. A variable missing here stops working under sudo
// with no error, so TestEveryReadVariableIsCarriedOrExcusedOnPurpose checks the
// list against the source.
var carriedThroughSudo = []string{
	"HOSTVEIL_DEBUG",
	"HOSTVEIL_THEME",
	"HOSTVEIL_GLYPHS",
	"HOSTVEIL_AI_PROVIDER",
	"HOSTVEIL_OLLAMA_HOST",
	"HOSTVEIL_OLLAMA_MODEL",
	"ANTHROPIC_API_KEY",
	"HOSTVEIL_ANTHROPIC_MODEL",
	"HOSTVEIL_OPENAI_BASE_URL",
	"HOSTVEIL_OPENAI_API_KEY",
	"HOSTVEIL_OPENAI_MODEL",
	"HOSTVEIL_NO_UPDATE_CHECK",
	// Set by sshd. serve elevates, and the child needs it to print the SSH tunnel
	// command.
	"SSH_CONNECTION",
	"NO_COLOR",
}

// elevatedArgv builds the sudo command line up to and including the executable.
// Variables are passed by name with --preserve-env, so values such as API keys
// never appear in a process listing or in sudo's audit log.
func elevatedArgv(exe string, getenv func(string) string) []string {
	argv := []string{"sudo"}
	var keep []string
	for _, name := range carriedThroughSudo {
		if getenv(name) != "" {
			keep = append(keep, name)
		}
	}
	if len(keep) > 0 {
		argv = append(argv, "--preserve-env="+strings.Join(keep, ","))
	}
	return append(argv, exe)
}

// alreadyElevated reports whether sudo has already run, so that elevating again
// would loop. sudo sets SUDO_USER in the child even when the target account is
// not root, as with a non-root runas_default. HOSTVEIL_ELEVATED cannot pass
// through sudo's env_reset; it is there for wrapper scripts.
//
// A stray SUDO_USER only means an unprivileged scan, with the domains that need
// root reported as Skipped.
func alreadyElevated() bool {
	return os.Getenv("HOSTVEIL_ELEVATED") != "" || os.Getenv("SUDO_USER") != ""
}
