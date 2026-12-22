package main

import (
	"errors"
	"flag"
)

// parseFlags parses a subcommand's flags and returns the exit code, or -1 to
// carry on. flag.ErrHelp means usage was printed on request, so it exits 0.
func parseFlags(fs *flag.FlagSet, args []string) int {
	err := fs.Parse(args)
	switch {
	case err == nil:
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
