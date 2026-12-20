# Forensics testbed

Measures the forensic-readiness domain (`forensic.*`) and `hostveil triage`
against tools that already exist, on a throwaway Ubuntu 24.04 web server.

```bash
./run.sh up      # cross-compile Hostveil, boot + provision the VM, snapshot "clean"
./run.sh e1      # experiment 1: detection, false positives, time, footprint
./run.sh e2      # experiment 2: what a stock vs. a readied host can still answer after a reboot
./run.sh score   # results/summary.json and results/summary.md
./run.sh destroy
```

Needs Vagrant with vagrant-libvirt and the `cloud-image/ubuntu-24.04` box,
and Go on the host.

`lab.sh` runs the same two experiments and six more on QEMU/KVM alone:

```bash
./lab.sh images  # download the Ubuntu cloud image and prepare the two disks
./lab.sh all     # every experiment, each from a fresh copy of its disk, then both scorers
./lab.sh e7      # or one of them
```

It needs `qemu-kvm`, `genisoimage`, `podman` (experiment 4), PyYAML
(experiment 3) and Go. `web` is the disk of experiments 1, 2, 3 and 6.
`stack.sh` adds nginx, MariaDB, fail2ban and Docker with three containers for
experiments 5, 7 and 8.

## Experiment 1

`seed.sh all` plants the traces of six scenarios, eighteen elements in all,
listed with what each should be detected as in `truth.json`:

| | Scenario | Modelled on |
|---|---|---|
| S1 | Web scanning, one probe answered | ~36k 404 probes for `/.env`, `/.git/config` on a public wiki |
| S2 | A PHP file in the upload directory runs a command as www-data | a PHP remote-code-execution disclosure the same wiki was exposed to for six days |
| S3 | SSH password guessing, then a success; a key added, used, removed | ~13.6k guesses against a forwarded SSH port |
| S4 | Persistence: cron, a systemd unit, ld.so.preload, a setuid file, a second UID 0 account, a program in /dev/shm | standard post-exploitation persistence |
| S5 | One client bulk-downloading every export | a register-then-export probe against the wiki |
| S6 | Anti-forensics: history to /dev/null, wtmp emptied, a backdated file, a modified package file | covering tracks |

The traces are inert. Log lines are written with `logger` exactly as sshd
writes them; the cron file's name has a dot, which cron ignores; the unit is
never enabled; the preloaded library is an ordinary system one; the setuid
file is a copy of `/bin/true`; the extra UID 0 account is locked with no
shell. What is measured is whether each tool *finds the trace*, which does
not need the attack to have worked.

Every tool runs on the clean VM (false positives) and on the seeded one
(detection). rkhunter's file-property baseline is recorded on the clean VM
first, as it is meant to be. UAC is a collector and makes no judgement; it
is in the comparison for time, output size and footprint.

**Footprint** is the set of host files whose content or inode changed while
a tool ran, from `find -newer/-cnewer` against a marker, minus the system's
own logging and timers (the `NOISE` list in `score.py`, which prints what it
excluded).

## Experiment 2

Two arms from the same clean snapshot: the stock VM, and the VM after
`readiness.sh` applies every forensic.* fix Hostveil offers plus the two
Manual steps one host can carry out (installing auditd, adding `%I %D` to
the Apache log format). Each arm gets the S2 + S3 scenarios, is rebooted,
and is triaged. `score.py` asks ten investigation questions of each bundle
and counts how many the evidence answers.

## Experiments 3 to 8

| | What runs | Script |
|---|---|---|
| 3 | Atomic Red Team's own Linux tests for nineteen persistence and hiding techniques, at a pinned commit, each from the same live snapshot | `atomic.py` |
| 4 | Triage inside the base images of four distributions, which checks the dpkg, rpm and apk rules | `distros.py` |
| 5 | A preloaded library that hides a process, memory-only and deleted programs, then four ways to forge the bundle | `tamper.sh` |
| 6 | Time and memory against web logs of up to a million lines | `scale.py` |
| 7 | An attack on a container service, with real Docker | `containers.sh` |
| 8 | A server in use, then the same server broken into over the network | `workload.sh` |

`score2.py` scores them. In 7 and 8 the elements are fixed in `truth2.json`,
and a tool finds one when a line it printed after the attack, and did not
print on the clean host, names it. Every alarm on the clean host counts
against the tool that raised it. Some elements have no Hostveil rule, and
stay in the table as misses.

## Measured results

`measurements/2026-12-20-summary.{json,md}` holds experiments 1 and 2, and
`measurements/2026-12-20-summary2.json` experiments 3 to 8, all with v3.41.1.
`2026-12-20-first-run.json` holds experiments 7 and 8 before the two reporting
fixes they led to. `measurements/2026-10-25-summary.{json,md}` is the older run, scored by `score.py` against `truth.json`.
