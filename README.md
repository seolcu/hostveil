<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/assets/banner-dark.png">
    <img src="site/assets/banner-light.png" width="640" alt="Hostveil">
  </picture>
</h1>

**English** · [한국어](README.ko.md)

Hostveil checks a self-hosted Linux server for insecure settings, explains each
one and fixes the ones it can. You see every change before it is made, and file
changes can be rolled back. It is one binary, with no config file and no
account.

[![CI](https://github.com/seolcu/hostveil/actions/workflows/ci.yml/badge.svg)](https://github.com/seolcu/hostveil/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/seolcu/hostveil)](https://github.com/seolcu/hostveil/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/seolcu/hostveil)](go.mod)
[![License: GPL-3.0](https://img.shields.io/github/license/seolcu/hostveil)](LICENSE)

[Website](https://hostveil.seolcu.com/) · [Docs](https://hostveil.seolcu.com/docs/) · [Changelog](CHANGELOG.md) · [Latest release](https://github.com/seolcu/hostveil/releases/latest)

> Winner of the Grand Prize (Development) at the 2026-1 Ajou University SoftCon.

<p align="center">
  <img src="site/assets/web.png" width="900"
       alt="Hostveil's web dashboard: a 0–100 security score, per-domain meters, and findings grouped by severity">
</p>

---

Home servers that run Jellyfin, Nextcloud, a game server or an AI agent often
keep the settings their installer chose, and some of those leave the server open
to anyone who can reach it. Hostveil finds these settings, gives the server a
score from 0 to 100 and offers a fix for each problem.

## What it does to your server

- A scan only reads. It opens configuration files and runs tools such as
  `docker`, `ss` and `systemctl` to ask about the host.
- A fix first shows the exact diff or command and waits for you to accept it.
- Before a file changes, Hostveil saves a copy, and `hostveil rollback` puts it
  back. A fix that runs a command, such as a package upgrade, cannot be rolled
  back and is marked `[not reversible]`.
- `fix --all` leaves out every fix that could lock you out. `fix --all --review`
  includes some of them, such as turning off SSH password login or turning on
  the firewall. Read the list before you accept it, and check that you can log
  in with an SSH key.

## Install

```bash
curl -fsSL https://hostveil.seolcu.com/install.sh | bash
```

Or install the package from the
[latest release](https://github.com/seolcu/hostveil/releases/latest):

```bash
sudo apt install ./hostveil_<version>_linux_amd64.deb   # or dnf install ./hostveil-<version>.x86_64.rpm
```

With Go 1.26 or later you can also build the current `main` branch:

```bash
go install github.com/seolcu/hostveil/cmd/hostveil@main
```

Docker, `iproute2` and Trivy are optional. Trivy adds the scan for known
vulnerabilities. Checks that need a missing tool are skipped. To upgrade or
remove Hostveil, run `hostveil update` or `hostveil uninstall`.

Releases have checksums, an SBOM and a signed build provenance attestation.
[Installation](https://hostveil.seolcu.com/docs/installation) shows how to
verify a download.

## Three interfaces

<p align="center">
  <img src="site/assets/tui.png" width="820"
       alt="Hostveil's terminal UI: the same score and per-domain meters over a keyboard-driven findings list">
</p>

- Web dashboard (`hostveil serve`): the easiest place to start. Open the exact
  URL it prints, because it contains an access token. The dashboard runs as root
  and listens on localhost only. To open it from another computer, forward the
  port over SSH.
- TUI (`hostveil`): for working in a terminal, including over SSH.
- CLI (`scan`, `fix`, `rollback` and others): for scripts, cron and CI.
  `scan --json` prints the result as JSON.

A fix applied in one can be rolled back from another. The dashboard is available
in English and Korean, and the TUI and the CLI are in English.

The TUI and the dashboard have six color themes: `hostveil` (the default),
`onedark`, `gruvbox`, `nord`, `catppuccin` and `tokyonight`. Press `t` in the
TUI, use the picker in the dashboard, or set `--theme` or `HOSTVEIL_THEME`.

If your terminal uses a patched [Nerd Font](https://www.nerdfonts.com/), set
`--glyphs nerd` or `HOSTVEIL_GLYPHS=nerd` to get icons in the TUI and in `scan`.
The default is `plain`.
[Interfaces](https://hostveil.seolcu.com/docs/interfaces) shows the themes and
the keys.

## Usage

```bash
hostveil                     # open the TUI
hostveil scan                # print a report (-v for details, --json for JSON)
hostveil explain <id>        # explain a finding (--ai adds an AI explanation)
hostveil fix <id>            # preview the fix for one finding, then apply it
hostveil fix --all           # apply every Auto fix
hostveil fix --all --review  # apply the Review fixes as well
hostveil history             # list applied fixes and their rollback IDs
hostveil history --scans     # list the score of every saved scan
hostveil rollback <id>       # undo a fix
hostveil serve               # web dashboard on 127.0.0.1:8787
hostveil export --format markdown --output report.md  # or json, sarif
hostveil ai-context "a personal media server"  # describe this host for AI explanations
hostveil addon install triage  # add-on that checks for signs of a break-in
hostveil diagnostics         # save version, OS and scan details for a bug report
hostveil update              # update Hostveil
hostveil uninstall           # remove Hostveil and keep the backups
```

Some checks and all fixes to system files need root, so Hostveil runs itself
again under `sudo` and asks for your password. Set `HOSTVEIL_NO_SUDO=1` to
prevent that in a script. The checks that need root are then skipped.

### Exit codes for CI and cron

| Code | Meaning of `hostveil scan` |
| --- | --- |
| `0` | No unfixed HIGH finding. |
| `1` | At least one unfixed HIGH finding. |
| `3` | A domain could not be checked at all, so the result is incomplete. |

```bash
HOSTVEIL_NO_SUDO=1 hostveil scan --json > report.json || echo "action needed"
```

Other commands exit 0 on success, 1 on failure and 2 on a usage error.
`--sarif` writes SARIF 2.1.0 for GitHub code scanning, and `--only` and `--skip`
choose the domains. The [CLI reference](https://hostveil.seolcu.com/docs/cli)
lists every flag.

### Troubleshooting

`HOSTVEIL_DEBUG=1 hostveil scan` prints every command Hostveil runs, how long it
took and whether it failed. The output of those commands is left out, because it
can contain passwords.
[Troubleshooting](https://hostveil.seolcu.com/docs/troubleshooting) explains the
messages you may see.

## Fix kinds

| Kind | Meaning | Hostveil can apply it |
| --- | --- | --- |
| Auto | One safe change to a file, which can be rolled back and cannot lock you out. | Yes |
| Review | A fix with a side effect or several options. You read the warning and choose. | Yes |
| Manual | You make the change yourself. Hostveil explains how. | No |
| Unavailable | No fix has been published, for example for a CVE without a patch. | No |

`fix --all` applies the Auto fixes. `fix --all --review` also applies the first
option of each Review fix, except for those that must be applied one at a time
by ID.

Some changes need a restart before they take effect. Until then the finding
still counts toward the score and is marked `PEND`, and Hostveil names the
command to run. [Fixing & rollback](https://hostveil.seolcu.com/docs/fixing) has
the details.

## Scoring

Each domain starts at 100, and every finding takes a share of what is left.

| Level | Meaning | Share |
| --- | --- | --- |
| HIGH | Someone outside the host can use it right now without a password or account. | One half |
| MEDIUM | The attacker first needs a password, a local account or access to one service. | One eighth |
| LOW | No known attack uses it directly. Fixing it limits what a break-in can reach. | One sixteenth |

The overall score is a weighted average that a weak domain pulls down strongly.
A domain that did not run is shown as N/A and left out. A score of 80 or more is
*in good shape*, 50 to 79 is *middling*, 25 to 49 is *exposed* and below 25 is
*wide open*.

A finding without a fix counts in full, so a host with an unpatched CVE may
never reach 100. The dashboard and `hostveil scan` show what holds the missing
points. [Scoring](https://hostveil.seolcu.com/docs/scoring) has the formula and
the weight of each domain.

## What it checks

Each finding ID starts with its domain, as in `ssh.rootlogin`. You pass that ID
to `hostveil fix` and `hostveil explain`.

| Domain | Findings | What it looks at | Needs |
| --- | --- | --- | --- |
| Docker / Compose | `compose.*` | Exposed databases and admin panels, privileged containers, Docker socket mounts, unsafe bind mounts and hardcoded secrets, in Compose projects, Podman Quadlet units and `docker run` containers | Docker, or Podman Quadlet files |
| SSH | `ssh.*` | Root and password login, empty passwords, login limits, port and agent forwarding. Settings after the first `Match` line are not read, and the domain is then marked partial | — |
| Firewall | `firewall.*` | Whether a firewall is active, and whether published container ports bypass it | — |
| Auto-updates | `updates.*` | Whether security updates install automatically (apt and dnf), and which are waiting | — |
| Exposed services | `ports.*` | Services outside Docker that listen on the network, such as databases and admin panels | `ss` |
| Accounts | `accounts.*` | Other accounts with UID 0, empty passwords, and sudo rules that give root without a password | root |
| File permissions | `fileperms.*` | System files, such as `/etc/shadow` and SSH host keys, that too many accounts can read or change | — |
| AI agent runtimes | `agent.*` | OpenClaw, Hermes Agent and Goose: gateways open to the network, commands without approval, and readable API keys | one of them installed |
| Kernel hardening | `sysctl.*` | Kernel settings and unused kernel modules that make it easier for a local account to gain root | — |
| Docker daemon | `dockerd.*` | A Docker API open over TCP, who can use the Docker socket, and the daemon's defaults | Docker |
| Service hardening | `systemd.*` | What systemd services you installed yourself can write to and read. Units from distribution packages are left out | systemd |
| Reverse proxy | `proxy.*` | nginx, Caddy and Traefik: open admin pages, old TLS versions and directory listing | nginx, Caddy or Docker |
| Proxmox VE host | `proxmox.*` | Web interface open to any address, no second factor for root, a repository without updates, and weakly isolated containers | a Proxmox VE host |
| Single-node Kubernetes | `kube.*` | k3s and k0s: readable admin credentials and join tokens, anonymous access and unencrypted Secrets | k3s or k0s |
| Forensic readiness *(opt-in)* | `forensic.*` | Whether the logs needed to investigate a break-in are kept for 90 days | `--with forensic` |
| Backup readiness | `backup.*` | Whether a backup tool is set up, and whether other accounts can read its credentials. It does not test the backups | — |
| Vulnerabilities *(optional)* | `cve.*` | Known vulnerabilities in the images of your Compose services and in host packages | Trivy |

<!-- hostveil:counts -->
Hostveil can report 202 findings across those domains. 183 of them carry a
fix: Hostveil applies 78 unattended and 105 only after you have read the diff.
<!-- /hostveil:counts -->

The rest are Manual or Unavailable.
[What it checks](https://hostveil.seolcu.com/docs/checks) lists every finding.

## Measured results

On September 11, 2026 the fixes were tested on an Ubuntu VM that ran Nextcloud,
Jellyfin and Portainer with insecure settings. Lynis, Docker's CIS benchmark and
a TCP port scan from a container on the Docker bridge measured it before and
after.

| Measured by | Before | After Auto and Review fixes and restarts |
| --- | --- | --- |
| Ports answering from the Docker bridge | 6 | 1 |
| CIS Docker Benchmark (pass / warn) | 17 / 15 | 20 / 12 |
| Lynis hardening index | 57 | 79 |
| Hostveil's SSH domain | 10/100 | 100/100 |
| Hostveil score | 28 | 58 |

The last column includes the Review fixes, so `fix --all` alone gives a smaller
improvement. The container score stayed near zero and the CVE score did not
improve.

Rollback restored 25 of the 28 changed paths (89%). Commands had locked an
account and upgraded packages, which left changes in `/etc/shadow`, `/etc/issue`
and `/etc/issue.net`. Of the 40 Review fixes applied, 16 cannot be rolled back.

[Measured results](https://hostveil.seolcu.com/docs/measurements) has the method,
a comparison with a server hardened by hand, and the limits of the test. The
[run record](docs/measurements/2026-09-11-cisc-w2026.md) links the raw output.

## Related tools

- [Lynis](https://github.com/CISOfy/lynis) audits a host in more depth and is
  written for administrators. It suggests changes and does not make them.
- [docker-bench-security](https://github.com/docker/docker-bench-security)
  checks a Docker host against the CIS benchmark and does not fix what it finds.
- [Trivy](https://github.com/aquasecurity/trivy) finds known vulnerabilities in
  images and packages. Hostveil runs it for its Vulnerabilities domain.

## Testing

- Every pull request runs scan, fix, history and rollback in a Debian container
  with weak settings.
- 5 fuzz targets run every night on the code that parses and edits your files.
- Tests in [`internal/docs/`](internal/docs) compare the documentation with the
  code.

To see Hostveil change a server before you use it on your own, start the
[demo VM](demo/README.md).

## AI (optional)

`hostveil explain <id> --ai` adds an explanation from an AI model. By default it
uses Ollama on your own machine, so nothing leaves the host. To use an external
API, set `HOSTVEIL_AI_PROVIDER` to `anthropic` or `openai` and set
`ANTHROPIC_API_KEY` or `HOSTVEIL_OPENAI_API_KEY`. The provider then receives the
finding's title, service name, description, fix guidance and the fix's benefit
and side effect, plus the host description if you saved one. These can name a
path, a port or an image on your host. The evidence behind a finding is never sent, and the AI cannot apply
changes. [AI explanations](https://hostveil.seolcu.com/docs/ai) has the setup.

## Network use

Once a day Hostveil asks GitHub whether a newer version exists. The request
contains nothing about your host, and `HOSTVEIL_NO_UPDATE_CHECK=1` turns it off.
Trivy downloads its vulnerability data during a CVE scan. Hostveil uses the
network for anything else only if you ask it to: `update`, `addon install`, a
`--notify` webhook, `scan --ssh`, or an AI model on another machine.

## Roadmap

Solid boxes are released, dashed boxes are planned without a date, and the group
at the bottom is not planned.

```mermaid
graph TD
    v1["3.1.0: AI agent runtimes"] --> v2["3.6.0: Kernel hardening"]
    v2 --> v3["3.8.0: Docker daemon"]
    v3 --> v4["3.9.0: Service hardening"]
    v4 --> v5["3.22.0: Reverse proxy"]
    v5 --> v6["3.30.0: Proxmox VE host"]
    v6 --> v7["3.31.0: Single-node Kubernetes"]
    v7 --> v8["3.36.0: Forensic readiness (opt-in)"]
    v8 --> v9["3.40.0: Backup readiness"]
    v9 -.-> n1["More agent runtimes"]
    n1 -.-> n2["More reverse proxies"]
    n2 -.-> n3["Wider distro coverage"]
    n3 -.-> e4(["More languages"])

    subgraph np["Not planned"]
        x1["Plugin / rule system"]
        x2["AI applies fixes alone"]
        x3["Hosted dashboard"]
        x4["Automatically fixing Manual findings"]
    end

    classDef shipped fill:#16231f,stroke:#d2bc74,stroke-width:2px,color:#f5ead2
    classDef next fill:#101816,stroke:#d2bc74,stroke-width:2px,stroke-dasharray:6 3,color:#f5ead2
    classDef exploring fill:#0b1512,stroke:#9aa89f,stroke-width:1px,stroke-dasharray:2 3,color:#c8bea7
    classDef notplanned fill:#101816,stroke:#516057,stroke-width:1px,stroke-dasharray:4 3,color:#9aa89f
    classDef npTitle fill:#07100f,stroke:#31413b,color:#9aa89f

    class v1,v2,v3,v4,v5,v6,v7,v8,v9 shipped
    class n1,n2,n3 next
    class e4 exploring
    class x1,x2,x3,x4 notplanned
    class np npTitle
```

The [Roadmap](https://hostveil.seolcu.com/docs/roadmap) page describes each item.

## Build from source

```bash
go build ./cmd/hostveil
go test ./...
```

[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) covers the demo VM and
the repository layout, and [CONTRIBUTING.md](CONTRIBUTING.md) covers pull
requests.

## License

[GPL-3.0](LICENSE)

> Team 내컴퓨터누가해킹했어 ([@gkdms04](https://github.com/gkdms04), [@seolcu](https://github.com/seolcu))
