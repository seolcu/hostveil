#!/usr/bin/env python3
"""Fail when a measurement breaks one of the claims Hostveil makes.

Everything else the harness records is an observation, which can move with a
Lynis release or a new base image. These fail:

  The fixes changed no file. Without this, "every changed file was restored"
  would pass on a host where `fix --all` did nothing.

  Rollback did not restore every file the fixes changed.

  Hostveil's own score did not move. By how much is a judgement about
  weighting and is not checked.

A control run has nothing to roll back and keeps only the last one: the score
has to move when the host is hardened by another standard.

Usage: check.py <measurement.json>
"""
import json
import sys


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    try:
        with open(sys.argv[1]) as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as err:
        print("measure: cannot read the measurement:", err, file=sys.stderr)
        return 2

    rollback = doc.get("rollback") or {}
    phases = doc.get("phases") or {}
    before = (phases.get("before") or {}).get("hostveil") or {}

    # A Review fix marked "not reversible" (installing a package, upgrading the
    # distribution) has no checkpoint, and the packages it pulls in can rewrite
    # files no finding named. A run with none of those is held to a complete
    # restore.
    residue_expected = (doc.get("reviewed") or {}).get("not_reversible", 0) > 0

    # "after" is the host with Hostveil's fixes on disk, and "controlled" is the
    # host hardened without it. Keyed off the phase that exists, so a wrong -p
    # cannot select the wrong claim.
    control = "controlled" in phases
    later = "controlled" if control else "after"
    after = (phases.get(later) or {}).get("hostveil") or {}

    failures = []

    # The rollback claims apply only to a run that applied fixes.
    if not control:
        if not rollback.get("paths_changed_by_fixes"):
            failures.append(
                "fix --all changed none of the watched files, so nothing here was measured"
            )
        if rollback.get("paths_not_restored") and not residue_expected:
            failures.append(
                "rollback did not restore: %s" % ", ".join(rollback["paths_not_restored"])
            )
        if rollback.get("paths_with_unobserved_before_state") and not residue_expected:
            failures.append(
                "no before-state was recorded for: %s"
                % ", ".join(rollback["paths_with_unobserved_before_state"])
            )
        if rollback.get("checkpoint_failures"):
            failures.append(
                "checkpoint rollback commands failed: %s"
                % ", ".join(rollback["checkpoint_failures"])
            )
        if failed := (doc.get("fixes") or {}).get("failed"):
            failures.append("fixes failed: %s" % ", ".join(failed))
        if failed := (doc.get("reviewed") or {}).get("failed"):
            failures.append("Review fixes failed: %s" % ", ".join(failed))

    b, a = before.get("overall"), after.get("overall")
    if not isinstance(b, int) or not isinstance(a, int):
        failures.append("hostveil did not report a score in both phases: %r -> %r" % (b, a))
    elif a <= b:
        if control:
            failures.append(
                "hostveil's score did not respond to hardening it had no part in: %d -> %d"
                % (b, a)
            )
        else:
            failures.append("hostveil's own score did not improve: %d -> %d" % (b, a))

    summary = {"profile": "control" if control else "fixes", "score": [b, a]}
    if not control:
        summary.update(
            {
                "changed": rollback.get("paths_changed_by_fixes"),
                "restored": rollback.get("paths_restored_exactly"),
                "fidelity": rollback.get("fidelity"),
                "residue_expected": residue_expected,
            }
        )
    print(json.dumps(summary))
    for line in failures:
        print("FAIL:", line, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
