# Developing Hostveil

This page covers building and testing Hostveil, the website generator, the demo
VM, the screenshots and the measurements. To install Hostveil on a server, see
the [README](../README.md).

## Build and test

You need git and Go, in the version named in [`go.mod`](../go.mod) or newer.

```bash
git clone https://github.com/seolcu/hostveil.git
cd hostveil
go build ./cmd/hostveil     # produces ./hostveil
go test ./...
```

Before you push, run the same checks as CI:

```bash
scripts/gate.sh             # -fast skips the race detector and cross-compile
```

Hostveil builds and passes its tests on Linux, macOS and Windows, but a scan
needs Linux. Do not run the binary on your own machine, because it changes system
files. Use the [demo VM](#demo-vm).

## Repository layout

```
AGENTS.md            architecture and rules
cmd/hostveil/        entry point + subcommand wiring
cmd/sitegen/         static-site generator for site/ (templates + content + pages.json)
internal/
  core/              the shared engine (the only thing the UIs call)
  check/             detection domains (compose, ssh, firewall, updates, cve,
                     ports, accounts, fileperms, agent, sysctl, dockerd,
                     systemd, proxy, proxmox, kube, forensic, backup)
  fix/ compose/ history/   fix registry, YAML editing, backup/rollback
  json5/             the JSON5 reader and editor for agent configs
  model/ platform/   pure value types; the OS/command seam
  clirender/ report/ the CLI's report rendering; export formats
  addon/ ai/         installs and runs add-ons; the optional AI explainer
  docs/              tests that compare the docs and the site with the code
  ui/{theme,tui,web}/  the three packages behind the UIs: colors, terminal, web
demo/                the demo VM with weak settings (Vagrant)
scripts/measure/     the harness that measures Hostveil with other tools
site/                the website (generated; see below)
docs/                this page, RELEASING.md, and results in measurements/
```

[`AGENTS.md`](../AGENTS.md) describes the architecture: how the UIs, the engine,
the checkers and the fixes fit together, and the rules for scoring. It is written
for coding agents, but it is also the shortest introduction for people.

The UIs depend on `core` only. A test fails if a package under `ui/` imports
`fix`, `history`, `check`, `compose` or `report`.

## Editing the website

The HTML in `site/` is generated, so do not edit `site/**/*.html`. The source is
in `cmd/sitegen/`:

```
cmd/sitegen/
  pages.json         title, description and sidebar label of each page
  templates/*.tmpl   shared head, nav, sidebar, footer, and the two layouts
  content/{en,ko}/   text of each page
  main.go            renders the pages
```

Text in `pages.json` is plain text, so write `Fixing & rollback` without HTML
entities. The files under `content/` are HTML.

After an edit, regenerate the site and commit the result. CI fails if `site/`
does not match its source.

```bash
go run ./cmd/sitegen      # writes into site/
git diff site/            # review, then commit the regenerated HTML
```

CSS, JavaScript and `site/assets/` are not generated. Edit them directly in
`site/`.

The site loads nothing from another host, so that a visit does not give the
reader's IP address to anyone else. `internal/docs/webfont_test.go` fails when a
page, stylesheet or script would. The fonts are in `site/assets/fonts/`;
`sources.txt` there lists the origin, version and license of each one and how to
update it.

## Demo VM

`demo/` builds an Ubuntu server with weak settings and installs Hostveil in it
from your working tree. You need
[Vagrant](https://developer.hashicorp.com/vagrant/install) and a provider:
libvirt on Linux, VirtualBox on macOS and Windows.

```bash
cd demo
./run.sh up        # start the VM and its services
./run.sh scan      # scan the server
./run.sh web       # dashboard; open the URL it prints
./run.sh shell     # a shell on the server
./run.sh halt      # shut it down
```

[demo/README.md](../demo/README.md) covers the setup on each platform, how to
rebuild after an edit, and how to reset the VM.

### Looking at a UI change

These commands run against the demo VM:

```bash
# TUI: start it in tmux, press a key and print the screen (-e keeps the colors)
vagrant ssh -c 'tmux -f /dev/null new-session -d -x 100 -y 34 "sudo hostveil tui"'
vagrant ssh -c 'tmux send-keys -t 0 t; sleep 1; tmux capture-pane -p -t 0'

# Web: Firefox hangs without a separate profile if it is already open.
# Use the URL that `./run.sh web` prints, including the ?t= token.
firefox --headless --no-remote --profile "$(mktemp -d)" \
        --window-size=1400,900 --screenshot out.png "<the URL>"

# Raw terminal output. Without stty the terminal is 0x0 and nothing is drawn,
# and without the "q" key the command runs until it times out.
vagrant ssh -c '(sleep 90; printf q) | script -qfc "stty rows 45 cols 200; sudo -E env TERM=xterm-256color hostveil" /tmp/raw.log'
vagrant ssh -c "grep -o '38;5;[0-9]*' /tmp/raw.log | sort | uniq -c | sort -rn"
```

The raw output shows which palette colors were used. Over SSH the terminal gets
256 colors instead of the 24-bit theme colors, and
`internal/ui/tui/quantize_test.go` checks every theme for that.

### Capturing every screen

These tests draw the TUI, the CLI and the dashboard with the same example host.
They are skipped unless the environment variable is set.

```bash
# TUI: one .ans per screen into a directory (a file path gets the site frame)
HOSTVEIL_SNAPSHOT=/tmp/frames go test ./internal/ui/tui -run TestSnapshotDump

# CLI: the four shapes `hostveil scan` prints
HOSTVEIL_SNAPSHOT=/tmp/cli go test ./internal/clirender -run TestSnapshotDump

# Dashboard: serves the fixture, prints a URL, exits after 45s
HOSTVEIL_SCREENSHOT_ADDR=127.0.0.1:8788 go test ./internal/ui/web -run TestScreenshotServe -v
```

To use another theme, add `HOSTVEIL_SNAPSHOT_THEME=nord` for the TUI or
`HOSTVEIL_SCREENSHOT_THEME=nord` for the dashboard.

`scripts/ansi2png.py` turns an `.ans` file into a PNG. For any theme other than
the default, pass it the background and text color:

| theme | `HOSTVEIL_ANSI2PNG_BG` | `HOSTVEIL_ANSI2PNG_FG` |
| --- | --- | --- |
| `hostveil` (default) | `#111113` | `#f5f5f7` |
| `onedark` | `#282c34` | `#c8ccd4` |
| `gruvbox` | `#1d2021` | `#ebdbb2` |
| `nord` | `#22262e` | `#eceff4` |
| `catppuccin` | `#1e1e2e` | `#cdd6f4` |
| `tokyonight` | `#1a1b26` | `#c0caf5` |

### The two screenshots on the website

`site/assets/tui.png` is made from `internal/ui/tui/testdata/site-frame.ans`.
`TestSiteFrameIsCurrent` fails when the TUI no longer matches that file. Check
the difference it prints, then update both:

```bash
HOSTVEIL_SNAPSHOT="$PWD/internal/ui/tui/testdata/site-frame.ans" \
  go test ./internal/ui/tui -run TestSnapshotDump
python3 scripts/ansi2png.py internal/ui/tui/testdata/site-frame.ans site/assets/tui.png
```

`ansi2png.py` needs the font DejaVu Sans Mono (`apt install fonts-dejavu-core` or
`dnf install dejavu-sans-mono-fonts`).

`site/assets/web.png` is a browser screenshot.
`TestDashboardScreenshotStampIsCurrent` stores a hash of the example host and the
dashboard's assets, and fails when one of them changes. To take the screenshot
again:

```bash
HOSTVEIL_SCREENSHOT_ADDR=127.0.0.1:8788 HOSTVEIL_SCREENSHOT_SECONDS=120 \
  go test ./internal/ui/web -run TestScreenshotServe -v      # prints a URL
chromium --headless --hide-scrollbars --lang=en-US --virtual-time-budget=10000 \
         --window-size=1440,900 --force-device-scale-factor=2 \
         --screenshot="$PWD/site/assets/web.png" "<the URL>"
```

The pages declare the image as 1440x900, and
`TestDashboardScreenshotSizeMatchesThePages` fails on another shape. The binary
may be named `chromium-browser` or `google-chrome`. Then update the hash:

```bash
HOSTVEIL_UPDATE_STAMP=1 go test ./internal/ui/web -run TestDashboardScreenshotStampIsCurrent
```

## Measurements

`scripts/measure/` checks the fixes with tools other than Hostveil: Lynis,
docker-bench-security, a TCP port scan from a container on the Docker bridge and
the kernel's list of sockets. It measures before the fixes, after the Auto fixes,
after a restart of the services, after the Review fixes and another restart, and
after rollback.

Use the VMs from `scripts/measure/Vagrantfile`, with a new one for each run. The
demo VM does not have all the tools.

```bash
# Inside the fixes/rollback VM, from /hostveil:
sudo scripts/measure/seed.sh
sudo scripts/measure/run.sh -c -p seeded /tmp/fixes.json

# Inside a separate fresh control VM, from /hostveil:
sudo scripts/measure/seed.sh
sudo scripts/measure/run.sh -c -C -p control /tmp/control.json
```

`run.sh -C` measures the server first and then hardens it with `control.sh`. Do
not run `control.sh` yourself beforehand, because that spoils the first
measurement.

With `-c`, `check.py` fails the run if the score does not improve, if no watched
file changes, or if a fix or rollback fails. The control run must improve the
score without any Hostveil fix. If a Review fix that cannot be rolled back was
applied, `-c` accepts leftover changes, so exit code 0 does not mean that every
file was restored. Publish the measured share and the paths that kept changes.

To publish a result:

1. Commit it under `docs/measurements/`.
2. Register its profile in `internal/docs/measurements_test.go`, which picks the
   newest seeded run by `measured_at`. Do not register control runs or summaries
   as the default source.
3. Update both READMEs, both landing pages and both
   [Measured results](https://hostveil.seolcu.com/docs/measurements) pages.
   Figures from a control run use `data-measured-run`.
