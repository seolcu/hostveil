#!/usr/bin/env bash
# docker-bench-security: Docker's own CIS Docker Benchmark script.
#
# Only the sections about images and running containers are run. The host and
# daemon sections cover things this measurement does not change.
set -euo pipefail

BENCH=${DOCKER_BENCH_DIR:-/opt/docker-bench-security}
[ -x "$BENCH/docker-bench-security.sh" ] || { echo '{"error":"docker-bench-security not installed"}'; exit 0; }

work=$(mktemp -d /tmp/dbench-XXXXXX)
trap 'rm -rf "$work"' EXIT
log=$work/dbench
(cd "$BENCH" && ./docker-bench-security.sh -l "$log" -c container_images,container_runtime >/dev/null 2>&1) || true

python3 - "$log.json" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as f:
        d = json.load(f)
except Exception as e:
    print(json.dumps({"error": str(e)})); raise SystemExit
# The check IDs behind the counts: 4.1 clearing while 5.25 appears leaves the
# total unchanged.
counts, warned = {}, []
for section in d.get("tests", []):
    for r in section.get("results", []):
        result = r.get("result", "?")
        counts[result] = counts.get(result, 0) + 1
        if result == "WARN":
            warned.append(r.get("id"))
print(json.dumps({
    "version": d.get("dockerbenchsecurity"),
    "checks": d.get("checks"),
    "score": d.get("score"),
    "results": counts,
    "warn_ids": sorted(i for i in warned if i),
}))
PY
