package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/seolcu/hostveil/internal/addon"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/platform"
	"github.com/seolcu/hostveil/internal/selfupdate"
)

// resolveClient must not follow redirects: Latest reads the version from the
// Location header of /releases/latest. downloadClient must follow them, because a
// release asset URL answers 302.
func resolveClient() *http.Client {
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func downloadClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Minute}
}

func cmdUpdate(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	var (
		check bool
		yes   bool
	)
	fs.BoolVar(&check, "check", false, "say whether a newer release exists, and stop")
	fs.BoolVar(&yes, "yes", false, "do not ask before installing")
	// Elevation depends on the flags here: --check makes one HTTP request and
	// writes nothing, so it must not ask for a password.
	if code := parseFlags(fs, args); code >= 0 {
		return code
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil: cannot find the path of this binary:", err)
		return 1
	}
	runner := platform.DefaultRunner{Timeout: 5 * time.Minute}
	origin := selfupdate.DetectOrigin(ctx, runner, exe)
	if !check && origin != selfupdate.OriginGoInstall {
		maybeElevate("update")
	}

	rel, err := selfupdate.Latest(ctx, resolveClient())
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	if selfupdate.SameVersion(version, rel.Version) {
		fmt.Printf("Hostveil %s is the latest version.\n", version)
		return addonUpdateCode(ctx, runner, check)
	}
	if selfupdate.IsNewer(version, rel.Version) {
		fmt.Printf("Hostveil %s is newer than the latest release (%s).\n", version, rel.Version)
		return addonUpdateCode(ctx, runner, check)
	}
	fmt.Printf("Hostveil %s is installed, and %s is available.\n", version, rel.Version)
	if check {
		// A distinct status, so a cron job can branch on it.
		return 10
	}
	if origin == selfupdate.OriginUnknown {
		fmt.Fprintln(os.Stderr, "\nhostveil: "+origin.Advice())
		return 1
	}
	fmt.Printf("It was installed with %s and will be updated the same way.\n", origin)
	if !yes && !promptYesNo("Update now?") {
		return 1
	}
	if err := runUpdate(ctx, runner, origin, exe, rel); err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	if origin == selfupdate.OriginGoInstall {
		// A build from source carries the development version, so there is no
		// release number to compare.
		fmt.Println("✓ Hostveil was rebuilt from the main branch.")
		return addonUpdateCode(ctx, runner, false)
	}
	// Ask the binary: `apt-get install` on a version dpkg already records exits
	// 0 without changing it.
	switch now, err := selfupdate.InstalledVersion(ctx, runner, exe); {
	case err != nil:
		fmt.Printf("Hostveil %s was installed, but its version could not be checked: %v\n", rel.Version, err)
		return 1
	case !selfupdate.SameVersion(now, rel.Version):
		fmt.Fprintf(os.Stderr, "hostveil: the install reported success, but %s is still version %s.\n", exe, now)
		fmt.Fprintln(os.Stderr, "This happens when the package manager already records the new version, "+
			"or when the file was replaced by hand.")
		return 1
	}
	selfupdate.SaveCache(stateDir(), selfupdate.Cache{CheckedAt: time.Now(), Latest: rel.Version})
	fmt.Printf("✓ Hostveil %s installed.\n", rel.Version)
	return addonUpdateCode(ctx, runner, false)
}

// addonUpdateCode updates the installed add-ons unless this is only a check,
// and returns the exit code.
func addonUpdateCode(ctx context.Context, r platform.CommandRunner, check bool) int {
	if check || updateAddons(ctx, r) {
		return 0
	}
	return 1
}

// runUpdate does the origin's own kind of update.
func runUpdate(ctx context.Context, r platform.CommandRunner, o selfupdate.Origin, exe string, rel selfupdate.Release) error {
	if o == selfupdate.OriginGoInstall {
		fmt.Println("  · rebuilding from source with the Go toolchain")
		return selfupdate.Rebuild(ctx, r)
	}

	if o == selfupdate.OriginDeb || o == selfupdate.OriginRPM {
		asset, err := selfupdate.PackageAsset(o, rel.Version)
		if err != nil {
			return err
		}
		if rel, err = rel.WithAsset(asset); err != nil {
			return err
		}
	}

	data, path, cleanup, err := fetchVerified(ctx, r, selfupdate.Hostveil, rel)
	if err != nil {
		return err
	}
	defer cleanup()

	switch o {
	case selfupdate.OriginDeb, selfupdate.OriginRPM:
		return selfupdate.InstallPackage(ctx, r, o, path)
	default:
		bin, err := selfupdate.BinaryFromArchive(selfupdate.Hostveil, data)
		if err != nil {
			return err
		}
		return selfupdate.Replace(exe, bin)
	}
}

// fetchVerified downloads a release file, checks it against the release's
// checksums and, where gh is available, its build provenance. The file is also
// left at path, for a package tool, until cleanup is called.
func fetchVerified(ctx context.Context, r platform.CommandRunner, p selfupdate.Product, rel selfupdate.Release) (data []byte, path string, cleanup func(), err error) {
	fmt.Printf("  · downloading %s\n", rel.Asset)
	data, err = selfupdate.Download(ctx, downloadClient(), rel)
	if err != nil {
		return nil, "", nil, err
	}
	fmt.Println("  ✓ checksum matches the release")
	path, cleanup, err = selfupdate.WriteTemp(rel.Asset, data)
	if err != nil {
		return nil, "", nil, err
	}
	switch checked, err := selfupdate.Provenance(ctx, r, p, path); {
	case err != nil:
		cleanup()
		return nil, "", nil, err
	case checked:
		fmt.Println("  ✓ built by the official release workflow")
	default:
		fmt.Println("  · where it was built was not checked (that needs the GitHub CLI)")
	}
	return data, path, cleanup, nil
}

func cmdUninstall(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "do not ask before removing")
	if code := parseAndElevate(fs, args); code >= 0 {
		return code
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil: cannot find the path of this binary:", err)
		return 1
	}
	runner := platform.DefaultRunner{Timeout: 5 * time.Minute}
	origin := selfupdate.DetectOrigin(ctx, runner, exe)
	if origin == selfupdate.OriginUnknown {
		fmt.Fprintln(os.Stderr, "hostveil: "+origin.Advice())
		return 1
	}

	fmt.Printf("This will remove Hostveil %s, installed with %s.\n", version, origin)
	if note := selfupdate.StateNote(history.DefaultDir()); note != "" {
		fmt.Println("\n" + note)
	}
	if !*yes && !promptYesNo("\nRemove Hostveil?") {
		return 1
	}

	switch origin {
	case selfupdate.OriginDeb, selfupdate.OriginRPM:
		err = selfupdate.RemovePackage(ctx, runner, origin)
	default:
		err = selfupdate.Remove(exe)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	fmt.Println("✓ Hostveil removed.")
	for _, a := range addon.All {
		switch removed, err := addon.Remove(a); {
		case err != nil:
			fmt.Fprintf(os.Stderr, "hostveil: the %s add-on was not removed: %v\n", a.Name, err)
			return 1
		case removed:
			fmt.Printf("✓ The %s add-on was removed.\n", a.Name)
		}
	}
	return 0
}

// noUpdateCheckEnv turns the background check off entirely.
const noUpdateCheckEnv = "HOSTVEIL_NO_UPDATE_CHECK"

// startUpdateCheck refreshes the cached answer to "is there a newer release", at
// most once a day, without the scan waiting for it. HOSTVEIL_NO_UPDATE_CHECK
// turns it off.
func startUpdateCheck(ctx context.Context) {
	if os.Getenv(noUpdateCheckEnv) != "" {
		return
	}
	selfupdate.CheckInBackground(ctx, resolveClient(), stateDir(), time.Now())
}

// updateNotice is the one line to append to human output, or "".
func updateNotice() string {
	if os.Getenv(noUpdateCheckEnv) != "" {
		return ""
	}
	return selfupdate.LoadCache(stateDir()).Notice(version)
}
