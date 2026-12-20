package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/seolcu/hostveil/internal/platform"
	"github.com/seolcu/hostveil/internal/triage"
)

// cmdTriage collects a read-only evidence bundle and says whether it shows
// a compromise. Subcommands:
//   - `triage verify [--pub-key PUB] [--tsa-ca PEM] [--json] DIR` re-hashes a bundle and checks its signature and timestamp
//   - `triage seal [--sign-key KEY] [--tsa URL] DIR` signs or timestamps a bundle after collection, on another machine
//   - `triage analyze [--json] DIR` re-derives conclusions offline
//   - `triage diff [--json] BASE CURR` compares two bundles offline
//   - `triage keygen [--out PREFIX]` generates an Ed25519 signing keypair
//   - `triage export [--format case-uco] [--out FILE] DIR` exports CASE/UCO JSON-LD
func cmdTriage(ctx context.Context, args []string) int {
	if len(args) > 0 && (args[0] == "verify" || args[0] == "analyze") {
		sub := args[0]
		fs := flag.NewFlagSet("triage "+sub, flag.ContinueOnError)
		var asJSON bool
		var pubKey, tsaCA string
		fs.BoolVar(&asJSON, "json", false, "output structured JSON")
		if sub == "verify" {
			fs.StringVar(&pubKey, "pub-key", "", "Ed25519 public key PEM to verify manifest.sig")
			fs.StringVar(&tsaCA, "tsa-ca", "", "PEM root certificate of the timestamp authority (default: the system's roots)")
		}
		fs.SetOutput(os.Stderr)
		fs.Usage = func() {
			if sub == "verify" {
				fmt.Fprintf(fs.Output(), "usage: hostveil triage verify [--pub-key <pub.pem>] [--tsa-ca <ca.pem>] [--json] <bundle-dir>\n")
			} else {
				fmt.Fprintf(fs.Output(), "usage: hostveil triage %s [--json] <bundle-dir>\n", sub)
			}
		}
		if len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
			if sub == "verify" {
				fmt.Println("usage: hostveil triage verify [--pub-key <pub.pem>] [--tsa-ca <ca.pem>] [--json] <bundle-dir>")
			} else {
				fmt.Printf("usage: hostveil triage %s [--json] <bundle-dir>\n", sub)
			}
			return 0
		}
		if err := fs.Parse(args[1:]); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if fs.NArg() != 1 {
			fs.Usage()
			return 2
		}
		dir := fs.Arg(0)
		if sub == "verify" {
			return triageVerify(dir, pubKey, tsaCA, asJSON)
		}
		res, m, err := triage.Analyze(dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		}
		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(struct {
				Manifest *triage.Manifest `json:"manifest"`
				Result   *triage.Result   `json:"result"`
			}{Manifest: m, Result: res})
			return 0
		}
		fmt.Print(triage.Report(res, m))
		return 0
	}

	if len(args) > 0 && args[0] == "diff" {
		return cmdTriageDiff(args[1:])
	}
	if len(args) > 0 && args[0] == "keygen" {
		return cmdTriageKeygen(args[1:])
	}
	if len(args) > 0 && args[0] == "seal" {
		return cmdTriageSeal(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "export" {
		return cmdTriageExport(args[1:])
	}

	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	var out, since, signKey, tsaURL string
	var asJSON bool
	fs.StringVar(&out, "out", "", "write the evidence bundle to DIR (default ./hostveil-triage-<host>-<time>); put it on another disk if you can")
	fs.StringVar(&since, "since", "30d", "how far back to read logs and file changes, e.g. 7d, 90d, 48h")
	fs.StringVar(&signKey, "sign-key", "", "Ed25519 private key PEM to sign manifest.json (writes manifest.sig)")
	fs.StringVar(&tsaURL, "tsa", "", "RFC 3161 Time Stamping Authority URL to timestamp manifest.json (writes manifest.tsr)")
	fs.BoolVar(&asJSON, "json", false, "output summary as structured JSON")
	if code := parseAndElevate(fs, args); code >= 0 {
		return code
	}
	if ok, why := platform.AuditableOS(); !ok {
		fmt.Fprintln(os.Stderr, "hostveil:", why)
		return 2
	}
	window, err := parseSince(since)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 2
	}
	now := time.Now()
	if out == "" {
		h, _ := os.Hostname()
		out = fmt.Sprintf("hostveil-triage-%s-%s", h, now.UTC().Format("20060102T150405Z"))
	}
	if sameFilesystem(out, "/") {
		fmt.Fprintln(os.Stderr, "hostveil: note: the bundle is being written to the filesystem under examination. "+
			"That is fine for a first look; for evidence you may need to show someone, write it to another disk with --out.")
	}

	// Collection runs commands that read the whole system, so they get
	// minutes, and room for large outputs.
	runner := platform.DefaultRunner{Timeout: 10 * time.Minute, MaxOutput: 512 << 20}
	env := platform.Detect(ctx, runner)
	exe, _ := os.Executable()
	fmt.Fprintln(os.Stderr, "Collecting evidence (read-only)… this reads every installed file once and can take a few minutes.")
	res, m, seal, err := triage.Run(ctx, triage.Options{
		Out: out, Since: window, Root: "/", Version: version, Exe: exe,
		SignKey: signKey, TSAURL: tsaURL, Now: time.Now,
	}, env)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	c := res.Counts()
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			Bundle       string           `json:"bundle"`
			ManifestHash string           `json:"manifest_sha256"`
			Artifacts    int              `json:"artifacts"`
			Result       *triage.Result   `json:"result"`
			Manifest     *triage.Manifest `json:"manifest"`
		}{Bundle: out, ManifestHash: seal, Artifacts: len(m.Artifacts), Result: res, Manifest: m})
		if c[triage.Compromise] > 0 {
			return 3
		}
		return 0
	}
	fmt.Printf("Bundle: %s (%d artifacts)\n", out, len(m.Artifacts))
	fmt.Printf("Compromise: %d   Suspicious: %d   Attempt: %d   Evidence gaps: %d\n",
		c[triage.Compromise], c[triage.Suspicious], c[triage.Attempt], len(res.Gaps))
	for _, in := range res.Indicators {
		if in.Verdict != triage.Attempt {
			fmt.Printf("  %-10s %s (%s)\n", in.Verdict, in.Title, in.ID)
		}
	}
	fmt.Printf("\nRead %s/report.md for the evidence behind each.\n", out)
	fmt.Printf("Manifest SHA-256: %s\n", seal)
	fmt.Println("Write that hash down somewhere this host cannot reach: it is what proves later that the bundle was not changed.")
	if c[triage.Compromise] > 0 {
		return 3
	}
	return 0
}

func cmdTriageDiff(args []string) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Println("usage: hostveil triage diff [--json] <baseline-dir> <current-dir>")
		return 0
	}
	fs := flag.NewFlagSet("triage diff", flag.ContinueOnError)
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, "output structured JSON")
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: hostveil triage diff [--json] <baseline-dir> <current-dir>")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return 2
	}
	res, err := triage.Diff(fs.Arg(0), fs.Arg(1))
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Print(triage.DiffReport(res))
	}
	if res.Counts()[triage.Compromise] > 0 {
		return 3
	}
	return 0
}

func cmdTriageKeygen(args []string) int {
	fs := flag.NewFlagSet("triage keygen", flag.ContinueOnError)
	var outPrefix string
	fs.StringVar(&outPrefix, "out", "hostveil-triage", "output path prefix (<prefix>.key and <prefix>.pub)")
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: hostveil triage keygen [--out <prefix>]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	priv, pub := outPrefix+".key", outPrefix+".pub"
	fp, err := triage.GenerateKeyPair(priv, pub)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	fmt.Printf("Private key: %s (0600)\nPublic key:  %s (0644)\nFingerprint: %s\n", priv, pub, fp)
	return 0
}

// cmdTriageSeal signs or timestamps a bundle that was collected earlier. The
// private key then never has to be on the host under examination.
func cmdTriageSeal(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("triage seal", flag.ContinueOnError)
	var signKey, tsaURL string
	fs.StringVar(&signKey, "sign-key", "", "Ed25519 private key PEM to sign manifest.json (writes manifest.sig)")
	fs.StringVar(&tsaURL, "tsa", "", "RFC 3161 Time Stamping Authority URL to timestamp manifest.json (writes manifest.tsr)")
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: hostveil triage seal [--sign-key <key>] [--tsa <url>] <bundle-dir>")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 || (signKey == "" && tsaURL == "") {
		fs.Usage()
		return 2
	}
	dir := fs.Arg(0)
	v, err := triage.Verify(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	if !v.OK() {
		fmt.Fprintln(os.Stderr, "hostveil: the bundle does not match its manifest, so it was not sealed; see `hostveil triage verify`")
		return 1
	}
	if signKey != "" {
		sig, err := triage.SignBundle(dir, signKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		}
		fmt.Printf("Signed with key %s\n", sig.KeyFingerprint)
	}
	if tsaURL != "" {
		info, err := triage.TimestampBundle(ctx, dir, tsaURL)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		}
		fmt.Printf("Timestamped %s by %s\n", info.GenTimeUTC.Format(time.RFC3339), info.Signer)
	}
	fmt.Printf("Manifest SHA-256: %s\n", v.Seal)
	fmt.Println("Compare it with the hash printed when the bundle was collected: sealing proves nothing about changes made before it.")
	return 0
}

func cmdTriageExport(args []string) int {
	fs := flag.NewFlagSet("triage export", flag.ContinueOnError)
	var format, outPath string
	fs.StringVar(&format, "format", "case-uco", "export format (case-uco)")
	fs.StringVar(&outPath, "out", "", "write output to FILE (default stdout)")
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: hostveil triage export [--format case-uco] [--out <file>] <bundle-dir>")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 || format != "case-uco" {
		fs.Usage()
		return 2
	}
	data, err := triage.ExportCASEUCO(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, data, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "hostveil:", err)
			return 1
		}
		return 0
	}
	_, _ = os.Stdout.Write(data)
	return 0
}

func triageVerify(dir, pubKey, tsaCA string, asJSON bool) int {
	v, err := triage.Verify(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 1
	}
	var sigOK *bool
	var sigErr string
	if pubKey != "" {
		ok := true
		if _, err := triage.VerifySignature(dir, pubKey); err != nil {
			ok = false
			sigErr = err.Error()
		}
		sigOK = &ok
	}
	var tsaOK *bool
	var tsaInfo *triage.TimestampInfo
	var tsaErr string
	if _, err := os.Stat(filepath.Join(dir, triage.TimestampFile)); err == nil { //nolint:gosec // bundle directory chosen by CLI caller
		ok := true
		info, err := triage.VerifyTimestamp(dir, tsaCA)
		if err != nil {
			ok = false
			tsaErr = err.Error()
		} else {
			tsaInfo = info
		}
		tsaOK = &ok
	}
	overallOK := v.OK() && (sigOK == nil || *sigOK) && (tsaOK == nil || *tsaOK)
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			OK             bool                  `json:"ok"`
			Checked        int                   `json:"checked"`
			Seal           string                `json:"manifest_sha256"`
			SignatureOK    *bool                 `json:"signature_ok,omitempty"`
			SignatureError string                `json:"signature_error,omitempty"`
			TSAOK          *bool                 `json:"tsa_ok,omitempty"`
			TSAInfo        *triage.TimestampInfo `json:"tsa_info,omitempty"`
			TSAError       string                `json:"tsa_error,omitempty"`
			Mismatch       []string              `json:"mismatch,omitempty"`
			Missing        []string              `json:"missing,omitempty"`
			Extra          []string              `json:"extra,omitempty"`
		}{OK: overallOK, Checked: v.Checked, Seal: v.Seal, SignatureOK: sigOK, SignatureError: sigErr, TSAOK: tsaOK, TSAInfo: tsaInfo, TSAError: tsaErr, Mismatch: v.Mismatch, Missing: v.Missing, Extra: v.Extra})
		if !overallOK {
			return 1
		}
		return 0
	}
	fmt.Printf("Checked %d files. Manifest SHA-256: %s\n", v.Checked, v.Seal)
	for _, p := range v.Mismatch {
		fmt.Println("  CHANGED  " + p)
	}
	for _, p := range v.Missing {
		fmt.Println("  MISSING  " + p)
	}
	for _, p := range v.Extra {
		fmt.Println("  EXTRA    " + p)
	}
	if sigOK != nil {
		if *sigOK {
			fmt.Println("Ed25519 signature verified against " + pubKey)
		} else {
			fmt.Println("SIGNATURE FAILED: " + sigErr)
		}
	}
	if tsaOK != nil {
		if *tsaOK {
			fmt.Printf("RFC 3161 timestamp verified: %s, signed by %s (host clock skew %.2fs)\n", tsaInfo.GenTimeUTC.Format(time.RFC3339), tsaInfo.Signer, tsaInfo.ClockSkewSec)
		} else {
			fmt.Println("TIMESTAMP FAILED: " + tsaErr)
		}
	}
	if !overallOK {
		fmt.Println("The bundle failed integrity verification.")
		return 1
	}
	fmt.Println("Every file matches its manifest. Compare the manifest hash with the one recorded at collection.")
	return 0
}

// parseSince reads "30d", "2w" or a Go duration.
func parseSince(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	for suffix, unit := range map[string]time.Duration{"d": 24 * time.Hour, "w": 7 * 24 * time.Hour} {
		if n, ok := strings.CutSuffix(s, suffix); ok {
			v, err := strconv.Atoi(n)
			if err != nil || v <= 0 {
				return 0, fmt.Errorf("--since %q: want a positive number of days or weeks, e.g. 30d", s)
			}
			return time.Duration(v) * unit, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("--since %q: want e.g. 30d, 2w or 48h", s)
	}
	return d, nil
}

// sameFilesystem reports whether path (or the directory it will be made
// in) is on the same device as ref.
func sameFilesystem(path, ref string) bool {
	dir := filepath.Clean(path)
	for {
		if _, err := os.Stat(dir); err == nil {
			break
		}
		next := filepath.Dir(dir)
		if next == dir {
			return false
		}
		dir = next
	}
	var a, b syscall.Stat_t
	if syscall.Stat(dir, &a) != nil || syscall.Stat(ref, &b) != nil {
		return false
	}
	return a.Dev == b.Dev
}
