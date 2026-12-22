#!/usr/bin/env bash
# Rollback fidelity: does undoing every fix put the host back byte for byte?
#
# The hashes are not taken from the checkpoints, which record what Hostveil
# believes it backed up. The paths come from the scan (every file a finding
# points at) and are hashed on the live filesystem before anything is applied.
#
#   rollback.sh candidates  → the paths any finding points at
#   rollback.sh dirs        → directories enumerated whole by `candidates`
#   rollback.sh hash        → sha256 each path on stdin, absent marked ABSENT
#   rollback.sh mark        → record which checkpoints existed before
#   rollback.sh new         → the checkpoints created since the mark
#   rollback.sh undo        → roll those back, newest first
set -euo pipefail

MARK=${MEASURE_MARK:-/tmp/hostveil-measure-mark}

# Directories listed entry by entry. No finding points at a file a fix is about
# to create, such as sysctl's 60-hostveil-*.conf, so its absence beforehand has
# to be recorded by listing the directory.
ENUMERATED_DIRS=${MEASURE_ENUMERATED_DIRS:-/etc/sysctl.d}

# `|| true` because grep exits 1 when it matches nothing, which is the case on a
# host that has never applied a fix.
ids() { hostveil history 2>/dev/null | grep -oE 'rollback [0-9]{8}-[0-9.]+-[0-9a-f]+-[0-9a-f]+' | awk '{print $2}' || true; }

case "${1:-}" in
candidates)
  # Every absolute path a finding carries, plus every entry of the enumerated
  # directories. Hashing a file no fix touches costs nothing, and a missed one
  # would narrow what "restored" claims.
  #
  # `scan` exits 1 whenever it finds anything exposed, so capture before piping.
  scan=$(hostveil scan --json 2>/dev/null || true)
  printf '%s' "$scan" | ENUMERATED_DIRS="$ENUMERATED_DIRS" python3 -c '
import json, os, sys
paths = set()
for f in json.load(sys.stdin).get("findings") or []:
    for src in (f.get("metadata") or {}, f.get("evidence") or {}):
        for v in src.values():
            for part in str(v).replace("\x1f", ",").split(","):
                part = part.strip()
                if part.startswith("/"):
                    paths.add(part)
for d in os.environ["ENUMERATED_DIRS"].split(":"):
    if os.path.isdir(d):
        for n in os.listdir(d):
            p = os.path.join(d, n)
            if os.path.isfile(p):
                paths.add(p)
for p in sorted(paths):
    print(p)'
  ;;
dirs) printf '%s\n' "$ENUMERATED_DIRS" | tr ':' '\n' ;;
hash)
  sort -u | while read -r f; do
    [ -n "$f" ] || continue
    if [ -f "$f" ]; then printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"
    else printf '%s  %s\n' ABSENT "$f"; fi
  done
  ;;
mark)  ids > "$MARK"; wc -l < "$MARK" | tr -d ' ' ;;
new)   comm -23 <(ids | sort) <(sort "$MARK" 2>/dev/null || true) ;;
undo)
  n=0
  failures=()
  # Newest first: two fixes to one file leave the second's content in place,
  # and a rollback verifies against what it wrote.
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    if hostveil rollback "$id" >/dev/null 2>&1; then
      n=$((n+1))
    else
      failures+=("$id")
      echo "rollback failed: $id" >&2
    fi
  done < <("$0" new | sort -r)
  printf '%d\n' "$n"
  if [ "${#failures[@]}" -gt 0 ]; then
    printf 'FAIL %s\n' "${failures[@]}"
  fi
  ;;
*) echo "usage: $0 {candidates|dirs|hash|mark|new|undo}" >&2; exit 2 ;;
esac
