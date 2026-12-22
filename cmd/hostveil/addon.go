package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/seolcu/hostveil/internal/addon"
	"github.com/seolcu/hostveil/internal/platform"
	"github.com/seolcu/hostveil/internal/selfupdate"
)

const addonUsage = "usage: hostveil addon [list]\n" +
	"       hostveil addon install <name> [--yes]\n" +
	"       hostveil addon remove <name>\n"

func cmdAddon(ctx context.Context, args []string) int {
	verb := "list"
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		verb, args = args[0], args[1:]
	}
	// The name may come before the flags, where the flag package would stop.
	name := ""
	if verb != "list" && len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		name, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("addon", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "do not ask before installing")
	fs.Usage = func() { fmt.Fprint(fs.Output(), addonUsage) }
	if code := parseFlags(fs, args); code >= 0 {
		return code
	}
	if verb == "list" && fs.NArg() == 0 {
		return listAddons(ctx)
	}
	if (verb != "install" && verb != "remove") || name == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	a, ok := addon.ByName(name)
	if !ok {
		fmt.Fprintf(os.Stderr, "hostveil: there is no add-on called %q. `hostveil addon list` shows them all.\n", name)
		return 2
	}
	maybeElevate("addon")

	if verb == "remove" {
		removed, err := addon.Remove(a)
		switch {
		case err != nil:
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		case !removed:
			fmt.Printf("%s is not installed.\n", a.Name)
		default:
			fmt.Printf("✓ %s removed.\n", a.Name)
		}
		return 0
	}

	rel, err := selfupdate.LatestOf(ctx, resolveClient(), a.Product)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	fmt.Printf("%s %s: %s.\nIt is downloaded from github.com/%s and installed in %s.\n",
		a.Name, rel.Version, a.Summary, a.Product.Repo, addon.Dir)
	if !*yes && !promptYesNo("Install it?") {
		return 1
	}
	if err := installAddon(ctx, updateRunner(), a, rel); err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	fmt.Printf("✓ %s %s installed. Run it with: hostveil %s\n", a.Name, rel.Version, a.Name)
	return 0
}

func updateRunner() platform.CommandRunner { return platform.DefaultRunner{Timeout: 5 * time.Minute} }

func listAddons(ctx context.Context) int {
	for _, a := range addon.All {
		state := "not installed"
		path, err := addon.Find(a)
		switch {
		case err == nil:
			state = "installed"
			if v, verr := addon.Version(ctx, updateRunner(), path); verr == nil {
				state += ", " + v
			}
		case !errors.Is(err, addon.ErrNotInstalled):
			state = err.Error()
		}
		fmt.Printf("%-10s %s (%s)\n", a.Name, a.Summary, state)
	}
	return 0
}

// installAddon downloads, verifies and writes an add-on, then checks that the
// file on disk runs and reports the version that was asked for.
func installAddon(ctx context.Context, r platform.CommandRunner, a addon.Addon, rel selfupdate.Release) error {
	data, _, cleanup, err := fetchVerified(ctx, r, a.Product, rel)
	if err != nil {
		return err
	}
	defer cleanup()
	bin, err := selfupdate.BinaryFromArchive(a.Product, data)
	if err != nil {
		return err
	}
	if err := addon.Install(a, bin); err != nil {
		return err
	}
	path, err := addon.Find(a)
	if err != nil {
		return err
	}
	switch v, err := addon.Version(ctx, r, path); {
	case err != nil:
		return fmt.Errorf("%s was installed but does not run: %w", path, err)
	case !selfupdate.SameVersion(v, rel.Version):
		return fmt.Errorf("%s reports %s after installing %s", path, v, rel.Version)
	}
	return nil
}

// updateAddons brings every installed add-on to its latest release. It
// reports whether all of them are current afterwards.
func updateAddons(ctx context.Context, r platform.CommandRunner) bool {
	ok := true
	for _, a := range addon.All {
		path, err := addon.Find(a)
		if errors.Is(err, addon.ErrNotInstalled) {
			continue
		}
		if err == nil {
			err = updateAddon(ctx, r, a, path)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "hostveil: the %s add-on was not updated: %v\n", a.Name, err)
			ok = false
		}
	}
	return ok
}

func updateAddon(ctx context.Context, r platform.CommandRunner, a addon.Addon, path string) error {
	rel, err := selfupdate.LatestOf(ctx, resolveClient(), a.Product)
	if err != nil {
		return err
	}
	// An add-on that cannot say its version is replaced like an old one.
	if v, verr := addon.Version(ctx, r, path); verr == nil && !selfupdate.IsNewer(rel.Version, v) {
		return nil
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("version %s is available, but installing it needs root. Run `sudo hostveil addon install %s`", rel.Version, a.Name)
	}
	fmt.Printf("Updating the %s add-on to %s.\n", a.Name, rel.Version)
	return installAddon(ctx, r, a, rel)
}

// cmdTriage runs the triage add-on with the arguments it was given.
func cmdTriage(args []string) int { return runAddon("triage", args) }

// runAddon replaces this process with the add-on. The add-on parses its own
// arguments and decides for itself whether it needs root, because reading an
// evidence bundle does not. HOSTVEIL_BIN tells it which Hostveil started it.
func runAddon(name string, args []string) int {
	a, ok := addon.ByName(name)
	if !ok {
		return 2
	}
	path, err := addon.Find(a)
	if errors.Is(err, addon.ErrNotInstalled) {
		fmt.Fprintf(os.Stderr, "hostveil: the %s add-on is not installed. Install it with:\n  hostveil addon install %s\n", name, name)
		return 1
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	env := os.Environ()
	env = slices.DeleteFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "HOSTVEIL_BIN=") })
	if exe, err := os.Executable(); err == nil {
		env = append(env, "HOSTVEIL_BIN="+exe)
	}
	//nolint:gosec // G204: a fixed path that Find has checked
	err = syscall.Exec(path, append([]string{a.Product.Name}, args...), env)
	fmt.Fprintf(os.Stderr, "hostveil: running %s: %v\n", path, err)
	return 1
}
