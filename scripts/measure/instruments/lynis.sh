#!/usr/bin/env bash
# Lynis: an independent host auditor. Its hardening index is the headline.
#
# --quick skips the tests that wait for input, and --quiet drops the running
# commentary. The report file is the machine-readable output.
#
# The index is one rounded number over 245 tests, so a real change can leave it
# where it was. The test IDs behind every warning and suggestion are reported
# too, because a set can be diffed.
set -euo pipefail

# Without this, a missing lynis would produce zero warnings and zero suggestions,
# the same JSON as a perfectly hardened host.
command -v lynis >/dev/null || { echo '{"error":"lynis not installed"}'; exit 0; }

lynis audit system --quick --quiet --no-colors >/dev/null 2>&1 || true

python3 - <<'PY'
import json
report = "/var/log/lynis-report.dat"
idx, tests = None, 0
warnings, suggestions = set(), set()
try:
    with open(report, errors="replace") as f:
        for line in f:
            key, _, value = line.rstrip("\n").partition("=")
            if key == "hardening_index":
                idx = int(value)
            elif key == "warning[]":
                warnings.add(value.split("|")[0])
            elif key == "suggestion[]":
                suggestions.add(value.split("|")[0])
            elif key == "tests_executed":
                tests = len([t for t in value.split("|") if t])
except FileNotFoundError:
    print(json.dumps({"error": "lynis left no report at " + report}))
    raise SystemExit(0)
print(json.dumps({
    "hardening_index": idx,
    "tests_executed": tests,
    "warnings": len(warnings),
    "suggestions": len(suggestions),
    "warning_ids": sorted(warnings),
    "suggestion_ids": sorted(suggestions),
}))
PY
