#!/usr/bin/env python3
"""Assemble one measurement run into the JSON that gets committed.

run.sh leaves every phase and every hash table in a working directory, and this
turns them into one document.

Usage: report.py <workdir> <profile>
"""
import datetime
import json
import os
import subprocess
import sys

ABSENT = "ABSENT"


def read_json(path):
    """A phase file that is missing or unparseable is reported."""
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError) as err:
        return {"error": str(err)}


def read_hashes(path):
    """path -> sha256 hex, or ABSENT for a path that does not exist."""
    out = {}
    try:
        with open(path) as fh:
            for line in fh:
                digest, _, name = line.strip().partition("  ")
                if name:
                    out[name] = digest
    except OSError:
        pass
    return out


def read_lines(path):
    try:
        with open(path) as fh:
            return [ln.strip() for ln in fh if ln.strip()]
    except OSError:
        return []


def first_int(path):
    """The single number a counting subcommand printed, or 0."""
    lines = read_lines(path)
    try:
        return int(lines[0])
    except (IndexError, ValueError):
        return 0


def rollback_failures(path):
    """Checkpoint IDs whose rollback command failed."""
    return [line.removeprefix("FAIL ") for line in read_lines(path) if line.startswith("FAIL ")]


def host():
    out = {}
    try:
        with open("/etc/os-release") as fh:
            for line in fh:
                key, _, value = line.strip().partition("=")
                if key in ("ID", "VERSION_ID", "PRETTY_NAME"):
                    out[key.lower()] = value.strip('"')
    except OSError:
        pass
    out["kernel"] = os.uname().release
    out["arch"] = os.uname().machine
    return out


def rollback_verdict(work):
    """Did undoing every fix put the watched paths back byte for byte?

    The before table was taken off the live filesystem before Hostveil wrote
    anything, so a checkpoint cannot influence it.

    A path that only appears after the fixes ran is a file a fix created. Its
    absence beforehand is known only in the directories run.sh enumerates
    whole. Anywhere else the before-state was never observed, and the run
    reports that.
    """
    before = read_hashes(os.path.join(work, "hash.before"))
    after = read_hashes(os.path.join(work, "hash.after"))
    restored = read_hashes(os.path.join(work, "hash.restored"))
    enumerated = tuple(read_lines(os.path.join(work, "dirs")))

    changed, restored_ok, not_restored, unknown_before = [], [], [], []
    for path in sorted(after):
        if path in before:
            was = before[path]
        elif enumerated and path.startswith(tuple(d.rstrip("/") + "/" for d in enumerated)):
            was = ABSENT  # the directory was listed whole; it was not there
        else:
            unknown_before.append(path)
            continue
        if after[path] == was:
            continue  # the fixes did not touch this one
        changed.append(path)
        (restored_ok if restored.get(path, ABSENT) == was else not_restored).append(path)

    return {
        "paths_watched": len(set(before) | set(after)),
        "paths_changed_by_fixes": len(changed),
        "paths_restored_exactly": len(restored_ok),
        "paths_not_restored": not_restored,
        "paths_with_unobserved_before_state": unknown_before,
        "fidelity": (round(100 * len(restored_ok) / len(changed)) if changed else None),
        "checkpoints_before": first_int(os.path.join(work, "checkpoints.before")),
        "checkpoints_rolled_back": first_int(os.path.join(work, "undone")),
        "checkpoint_failures": rollback_failures(os.path.join(work, "undone")),
        "changed": changed,
    }


# The report diffs the sets of identifiers each instrument reports, because one
# check clearing while another appears leaves a count unchanged. The labels carry
# no dots: the documentation test addresses a figure by dotted path.
#
# PHASE_ORDER is the order phases happen in. A run carries a subset: Hostveil
# runs take before, after, restarted, reviewed, restored, and a control run takes
# before, controlled.
PHASE_ORDER = ("before", "controlled", "after", "restarted", "reviewed", "restored")

SETS = [
    ("lynis_suggestions", "lynis", "suggestion_ids"),
    ("lynis_warnings", "lynis", "warning_ids"),
    ("docker_bench_warnings", "docker_bench", "warn_ids"),
    ("external_scan_reachable_tcp", "external_scan", "reachable_tcp"),
    ("listeners_public_tcp", "listeners", "wildcard_or_routable_tcp"),
]


def deltas(phases):
    """What moved, per instrument, against the before-state.

    `after` is the host with the files changed and nothing restarted, which is
    what `hostveil fix --all` leaves behind. `restarted` is the same host once
    the services have read those files. An instrument that moves only in the
    second is reading a fix that was not in force yet.
    """
    out = {}
    if "before" not in phases:
        return out
    for label, instrument, field in SETS:
        base = phases["before"].get(instrument, {})
        if not isinstance(base.get(field), list):
            continue
        before = set(base[field])
        row = {"before": len(before)}
        for phase in PHASE_ORDER:
            if phase == "before" or phase not in phases:
                continue
            values = phases[phase].get(instrument, {}).get(field)
            if not isinstance(values, list):
                continue
            now = set(values)
            row[phase] = {
                "cleared": sorted(before - now),
                "appeared": sorted(now - before),
                "total": len(now),
            }
        out[label] = row
    return out


def failed_fixes(path):
    """What a batch printed about the fixes that failed."""
    return [line[2:] for line in read_lines(path) if line.startswith("✗ ")]


def fix_phase(work):
    """What `fix --all --yes` said it did.

    Read from the CLI's output, because a fix that failed leaves no checkpoint.
    """
    log = os.path.join(work, "fix.log")
    attempted = 0
    for line in read_lines(log):
        if line.startswith("Will apply ") and "fixes" in line:
            try:
                attempted = int(line.split()[2])
            except (IndexError, ValueError):
                pass
    return {"attempted": attempted, "failed": failed_fixes(log)}


def version():
    try:
        return subprocess.run(
            ["hostveil", "version"], capture_output=True, text=True, check=False
        ).stdout.strip()
    except OSError:
        return ""


# Where seed.sh records what it was able to make true of this host.
SEED_MANIFEST = os.environ.get(
    "SEED_MANIFEST", "/var/lib/hostveil-measure/seeded.json"
)


def seeded_manifest():
    """What the fixture managed to seed, and what this distribution could not.

    A distribution may be unable to express a weakness (Alpine has no
    unattended upgrades to switch off), which raises its score. A missing
    manifest is reported as an error, because "nothing was recorded" and
    "nothing was missing" are different.
    """
    if not os.path.exists(SEED_MANIFEST):
        return {"error": "no seed manifest at " + SEED_MANIFEST}
    return read_json(SEED_MANIFEST)


def main():
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    work, profile = sys.argv[1], sys.argv[2]

    phases = {}
    for phase in PHASE_ORDER:
        # Only the phases that ran, so a report has no error object for a phase
        # that does not belong to this kind of run.
        if not os.path.exists(os.path.join(work, phase + ".hostveil.json")):
            continue
        phases[phase] = {
            "hostveil": read_json(os.path.join(work, phase + ".hostveil.json")),
            "lynis": read_json(os.path.join(work, phase + ".lynis.json")),
            "docker_bench": read_json(os.path.join(work, phase + ".dockerbench.json")),
            "external_scan": read_json(os.path.join(work, phase + ".extscan.json")),
            "listeners": read_json(os.path.join(work, phase + ".listeners.json")),
        }

    doc = {
        "profile": profile,
        "seeded": seeded_manifest(),
        "measured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(
            timespec="seconds"
        ),
        "host": host(),
        "hostveil_version": version(),
        "phases": phases,
        "deltas": deltas(phases),
    }
    # Omitted when nothing applied a fix. "attempted: 0" would say Hostveil tried
    # and had nothing to do.
    if os.path.exists(os.path.join(work, "fix.log")):
        doc["fixes"] = fix_phase(work)
    if os.path.exists(os.path.join(work, "reviewed.json")):
        doc["reviewed"] = read_json(os.path.join(work, "reviewed.json"))
        doc["reviewed"]["failed"] = failed_fixes(os.path.join(work, "fix.reviewed.log"))
    if os.path.exists(os.path.join(work, "hash.restored")):
        doc["rollback"] = rollback_verdict(work)
    json.dump(doc, sys.stdout, indent=2, sort_keys=False)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
