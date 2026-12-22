# AGENTS.md

Rules for AI coding agents working on Hostveil. Claude Code, OpenCode and Codex all read this file; do not add a tool-specific copy. The reason for a rule is in the doc comment or test it names.

Hostveil is a single-binary hardening tool for self-hosted Linux servers. It scans a host, merges findings into one 0–100 score, explains them, and applies fixes with preview, backup and rollback. Go 1.26, GPL-3.0, no config file, no cloud.

## Read when relevant

- Building, the demo VM, screenshots, the website generator, the measurement harness: `docs/DEVELOPMENT.md`
- Cutting a release: `docs/RELEASING.md`
- Which fixes may be Auto, and which findings have no fix: the doc comment on `fix.Default()` in `internal/fix/register.go`

## Commands

```bash
go build ./cmd/hostveil                      # produces ./hostveil
go test ./internal/check/ssh -run TestName   # single test
go run ./cmd/sitegen                         # regenerate site/, the counts and the READMEs
scripts/gate.sh                              # the full CI gate; -fast skips race and cross-compile
scripts/e2e/vm.sh run <scenario>             # one e2e scenario in a local KVM guest
```

- Run `scripts/gate.sh` before every push. Do not hand-chain its steps: `gofmt -l .` exits 0 either way.
- Never run the binary against your own machine. Use `cd demo && ./run.sh up` or `scripts/e2e/vm.sh`.
- golangci-lint must be the released binary, which gate.sh fetches. `go run` refuses this toolchain and lints nothing.
- If `go version` carries a distro suffix, a local govulncheck skips the standard library. Trust CI's result.
- If touched, also run: `actionlint` for workflows, `shellcheck` for shell scripts, `goreleaser check` for `.goreleaser.yaml`. Regenerate `scripts/install.sh.sha256` after editing `install.sh`.

## Architecture

`internal/core.Engine` owns scanning, scoring, classification, preview, apply and rollback. The CLI, TUI and web dashboard only render it. UIs may import `core`, `model`, `internal/ui/theme` and `internal/glyph`, never `fix`, `history`, `check`, `compose` or `report` (`uitest.AssertThinUI`).

`cmd/hostveil/app.go` builds the engine from every checker and `fix.Default()`. `Engine.Scan` detects `platform.Env`, runs checkers concurrently behind `platform.NewScanCache`, validates and classifies findings, scores, diffs against the last scan and persists.

### Seams

- **`internal/platform`** is the only door to the OS. Inject `CommandRunner`; never call `os/exec` in a checker or fix. Runners must be concurrency-safe. `DefaultRunner` pins `LC_ALL=C` and a default timeout. Any parser that matches words assumes C locale.
- **`internal/check`**: a `Checker` is `Source()` / `Available()` / `Check()` and is strictly read-only. A missing dependency means `Available() = (false, reason)`, which marks the domain Skipped. Test against `internal/check/checktest`; hand-written fakes drift from it.
  - Adding a domain: one package under `internal/check/`, a `model.Source` const plus its row in `sourceDefs` (`internal/model/source.go`, caps must still sum to 100), registration in `cmd/hostveil/app.go` in `AllSources()` order, the README and both `checks.html` files, then `go run ./cmd/sitegen`.
- **`internal/fix`**: a `Fix` is a set of `Action`s.
  - Edit actions carry a **pure** `Transform(in []byte) ([]byte, error)` used by both preview and apply. Keep it pure.
  - Exec actions are argv lists, never a shell.
  - Shape: Auto has exactly one action. Review has ≥1 independent alternatives, and a single-action Review carries a `Warning`.
  - `EffectiveKind` floors any exec fix to Review.
- **`internal/model`** holds pure value types. Build findings with `NewFinding(...)`. Every enum is a table keyed by constant value, never slice position. Wire enums marshal as names and still unmarshal legacy integers; `legacySeverities` keeps every name ever written to a snapshot.
- **`internal/ui/theme`** is the only place a color is written. Never put a hex in `internal/ui/tui` or `app.css`. Check palette changes against `internal/ui/tui/quantize_test.go`, because SSH sessions render in 256 colours.

### Invariants

- **Remediation is a plain max** over Unset < Auto < Review < Manual < Unavailable, between the checker's declaration and the registered fix (`Engine.classify`). A fixable finding with no registered fix becomes Manual. Every UI path uses the same resolution.
- **Auto means safe unattended**: reversible (a file edit with a checkpoint), cannot sever operator access, and unambiguous. Exec is never Auto. The standard and the declined list are the doc comment on `fix.Default()` in `internal/fix/register.go`, pinned by `TestKnownUnregisteredFindings`.
- **Finding IDs are namespaced** by `Source.String()` (`ssh.rootlogin`, `compose.ds016`). `Finding.Key()` is `source|id|service`.
- **Scoring**
  - Axis caps sum to 100, and scoring renormalizes over domains that ran. A skipped domain is N/A, never 100. `ScoreBreakdown.Applicable` is false when nothing ran, and every UI shows N/A.
  - A cap is a weight. Findings erode an axis multiplicatively, with one High costing half. Repeats of one ID on one axis are damped harmonically. Keep `Score` derived from `remaining`.
  - The overall is the cap-weighted geometric mean of the axes' `remaining` (`weightedGeometricMean`), so a collapsed axis is a weakest link. A finding the engine links to the fixes that remove it (`Finding.ResolvedBy`, `core.linkConsequences`) counts as fixed in the projections once they are.
  - `RemediationUnavailable` findings are charged in full.
  - `ScoreBreakdown.AfterFixes` is the same function with offered fixes (Auto and Review) treated as applied; `AfterSafeFixes` with Auto alone, which is what `Headroom()` returns and every UI shows. UIs hide it when it equals the score.
- **Severity is urgency**:
  - `high`: reachable now, from off-host, with nothing held.
  - `medium`: needs a foothold, a credential or a local account.
  - `low`: no known path.
  - `high` equals the old Critical ∪ High (`TestTheGateStillMeansWhatItMeant`). Checkers must not enumerate the scale themselves.
- **Applied is not in force.** `Finding.Pending` keeps a finding charged until the change takes effect (`fix.Action.TakesEffectOn`, upgraded only by `VerifyStillPresent`). Use `Finding.Active()` and `IsAutoFixable()`, not `.Fixed` (`internal/docs/pending_test.go`).
- **"Couldn't look" never passes for "nothing there."**
  - `Available()` probes the capability (`platform.DockerReachable`). A binary on `PATH` proves nothing.
  - Partial coverage returns findings plus `check.PartialError`, which marks the domain Degraded. Degraded axes are scored and every UI shows the flag. Total failure is an ordinary error, and the axis is excluded.
  - Report every blind spot with `check.Coverage`. Match with `errors.As`.
  - Exit 0 is not an answer: require `LoadState=loaded` from systemctl.
  - Ask the owning tool for effective layered config (`docker compose config`), and treat an unresolvable merge as a coverage gap.
- **OS gate**: `platform.AuditableOS` is the one place that asks whether this is Linux. The checkers that probe things existing on macOS consult it (`internal/docs/auditableos_test.go`).
- **Edit the highest-precedence file.** Resolve layered config precedence before editing (`internal/check/ssh` resolves `Include`; `internal/check/sysctl/origin.go` replays systemd-sysctl order, used by `persistSysctl`). Decline to edit package-owned (`/usr/lib`) or boot (`/run`) files.
- **Validators run before the write.** `fix.Action.VerifyCmd` (with `fix.VerifyPathToken`) runs on both the original and the transformed bytes, and is trusted only if it accepts the original. Every SSH fix carries `sshd -t`.
- **Apply order**
  - Validate, back up (blobs, then metadata), then write via `platform.WriteFileAtomic`, keeping ownership.
  - A failed write discards its checkpoint (`applyEdit`). `applyMode` keeps a partial one. `applyExec` records after running.
  - `fix.Action.AfterWrite` commands run after the write. If they fail, the original is restored and the commands rerun.
  - `fix.Action.Irreversible` records no files and cannot roll back.
  - Home-directory paths set `fix.Action.NoFollow`.
- **`Engine.applyMu` serializes** apply, batch, rollback and scan. `ApplyFix` locks; `applyFix` is the unlocked body. `Engine.Current()` returns a clone.
- **Fixes use the uncached runner.** Only checkers go through the scan cache.
- **History** (`internal/history`)
  - Every write is atomic, and metadata is written last.
  - Blobs are verified (`BackedFile.BlobSHA256`) before any restore.
  - `Store.Rollback` refuses when the file's hash matches no checkpoint's `AppliedSHA256`, which means an external edit (`core.IsExternalEdit`).
  - `Store.List` returns `*DamagedError` alongside readable checkpoints (`core.IsIncompleteHistory`) and skips directories with no metadata.
  - Pruning is by count and age (`maxCheckpoints`, `minRetention`), oldest first, by directory name.
- **Config editors**: `internal/compose/edit.go` does text surgery and keeps the yaml.v3 re-encode fallback. `internal/json5` has no fallback (it would delete comments), only replaces existing keys, and is the only JSON5 parser.
- **Dashboard security**: mutating routes are `POST /api/…`, every route needs `Server.token`, and Origin is compared by parsed URL.
- **Dashboard language**: only the web dashboard is translated; the TUI and the CLI stay English. English stays in the code. `internal/ui/web/assets/i18n/<lang>.json` maps it: `messages` for `t("…")` in app.js, `server` for text the engine sends (a `{name}` in a key matches any run of text), `findings` by finding ID. A new UI string, finding or fix sentence needs a row in every catalog (`internal/docs/i18n_test.go`).
- **Elevation**: `cmd/hostveil/elevate.go` re-execs under sudo. The loop guard keys on `SUDO_USER`. `HOSTVEIL_NO_SUDO=1` opts out.
- State lives in `/var/lib/hostveil` as root, `~/.local/share/hostveil` otherwise.
- `internal/ai` is optional and advisory. Everything must work with `ai.Noop`.

## Website and docs

- `site/**/*.html` is generated. Edit `cmd/sitegen/` and commit the regenerated output. CSS, JS and `site/assets/` are edited directly.
- Counts are computed by `cmd/sitegen/counts.go`. Never type one into the READMEs or the site.
- After editing Korean copy, run sitegen, then `scripts/korean-subset.py`.
- After a palette, mark or slogan change, rerun `scripts/social-preview.py` and `scripts/ansi2png.py`.
- Never edit `docs/measurements/`. Published figures are pinned to it by `internal/docs/measurements_test.go`.

## Code comments

- Comment what the code cannot show: a constraint, an ordering requirement, a surprising external behaviour. Skip comments that restate the code.
- Describe the code as it is now. Past bugs, earlier designs and issue numbers belong in the commit message.
- Two or three lines is the usual maximum. A package or invariant that needs more gets one doc comment, and other places refer to it by name.

## Writing rules

These cover everything in the repository: docs, site, UI text, findings, comments, commits, PR bodies and release notes. `internal/docs/aipatterns_test.go` checks the mechanical part. Finished CHANGELOG entries stay as published.

- Say what is true and give the reason. No contrast built for effect ("not A but B", "A, not B", "rather than A", "A가 아니라 B", "A라기보다 B").
- No em dashes, arrows in prose, emoji or curly quotes. An en dash in a number range and a lone dash in an empty table cell are fine.
- No groups of three for rhythm, no trailing "-ing" commentary (", ensuring that…"), no question answered in the next sentence, no closing summary or moral.
- Write "is" and "has", never "serves as" or "acts as" ("~의 역할을 합니다").
- No metaphor or personification. Name the thing and what it does.
- No emphasis words: deliberately, honestly, quietly, plainly, genuinely, truly, actually, outright, crucial, key, robust, seamless, comprehensive, leverage, notably, "worth noting"; 일부러, 정직하게, 솔직히, 조용히, 사실상, 핵심은, 이처럼, 결론적으로, 종합하면.
- Headings are noun phrases in sentence case. Bold is for a defined term or a UI label, at most once per paragraph, with no bold run-in labels on list items.
- Numbers sit in a sentence or a table at body size.
- Introduce a name, number or label before relying on it. Use one term per thing.
- Write Korean directly in Korean, in 합니다체, with short sentences and active verbs. Do not open with 그리고 or 그런데.

### Terms

Severity and remediation names are labels and are never translated (`TestTermsAreNotTranslated`):

- Severity: `HIGH`, `MEDIUM`, `LOW`. `MED` only in a four-character column. Trivy's levels are written as Trivy writes them.
- Remediation: `Auto`, `Review`, `Manual`, `Unavailable`. `N/A` is the four-character form of Unavailable, and `PEND` is the TUI's for a pending fix.
- In Korean they take particles directly: `Auto로`, `HIGH 항목`.

## Pull requests

- **Titles are conventional and become the squashed commit subject**, which drives the version and the changelog. Put the component in the scope: `fix(check): …`. The scope must be one of `.github/workflows/pr-title.yml`'s allowlist (package names, never paths like `check/ssh`).
- Land a PR before starting the next one that touches the same files. To move a stacked branch, use `git rebase --onto origin/main <old base tip>`.
- The version string lives only in `cmd/hostveil/main.go` and is overwritten by goreleaser ldflags.
- Repository topics come from `CITATION.cff` `keywords` and are applied by hand with `gh repo edit`. The social preview image (`site/assets/social-preview.png`) is uploaded by hand in Settings.
