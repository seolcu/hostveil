package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
)

// takesArgs names the commands that read positional arguments and check their
// number themselves.
var takesArgs = map[string]bool{
	"fix": true, "explain": true, "rollback": true, "ai-context": true, "addon": true,
}

// parseFlags parses a subcommand's flags and returns the exit code, or -1 to
// carry on. flag.ErrHelp means usage was printed on request, so it exits 0. The
// flag package stops at the first positional argument, so one that is let
// through would also drop every flag after it.
func parseFlags(fs *flag.FlagSet, args []string) int {
	err := fs.Parse(args)
	switch {
	case err == nil:
		if fs.NArg() > 0 && !takesArgs[fs.Name()] {
			fmt.Fprintf(os.Stderr, "hostveil: unexpected argument %q: %s takes only flags\n", fs.Arg(0), fs.Name())
			return 2
		}
		return -1
	case errors.Is(err, flag.ErrHelp):
		return 0
	default:
		return 2 // flag already printed the error and the usage
	}
}

// parseAndElevate is parseFlags followed by the re-exec under sudo. Elevation
// comes second so that a usage error does not cost a password.
// TestNoCommandParsesFlagsWithoutElevating holds the commands to this.
func parseAndElevate(fs *flag.FlagSet, args []string) int {
	if code := parseFlags(fs, args); code >= 0 {
		return code
	}
	if f := fs.Lookup("ssh"); f != nil && f.Value.String() != "" {
		return -1
	}
	maybeElevate(fs.Name())
	return -1
}

// oneID returns the one ID a command takes. lead is the ID given
// before the flags, or "". It returns false after reporting an extra argument.
func oneID(fs *flag.FlagSet, lead string) (string, bool) {
	rest := fs.Args()
	if lead == "" && len(rest) > 0 {
		lead, rest = rest[0], rest[1:]
	}
	if len(rest) > 0 {
		fmt.Fprintf(os.Stderr, "hostveil: unexpected argument %q: %s takes one ID, with flags before or after it\n", rest[0], fs.Name())
		return "", false
	}
	return lead, true
}
