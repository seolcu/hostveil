#!/usr/bin/env bash
# Measure what Hostveil changes, with instruments that are not Hostveil: Lynis,
# the CIS Docker Benchmark, a TCP connect scan from off the host, and the
# kernel's list of listening sockets.
#
#   scripts/measure/run.sh [-c] [-p profile] [output.json]
#
# Five phases: before the fixes, after them, after the services have been
# restarted into them, after every Review fix has been accepted as well, and
# after every one has been rolled back. It applies fixes to the host it runs on,
# so point it at a disposable one. Requires root.
#
# -C measures the control group instead: before and after control.sh hardens the
# host without Hostveil. No fix, no rollback, and the profile defaults to
# "control".
#
# -c exits non-zero when a claim check.py tests does not hold.
#
# A missing Lynis or docker-bench-security is recorded as absent. Rollback is
# judged against hashes taken before the fixes ran.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PROFILE=
CHECK=0
CONTROL=0
while getopts ":cCp:" opt; do
  case "$opt" in
    c) CHECK=1 ;;
    C) CONTROL=1 ;;
    p) PROFILE=$OPTARG ;;
    *) echo "usage: $0 [-c] [-C] [-p profile] [output.json]" >&2; exit 2 ;;
  esac
done
# The docs tests select the published run by profile, so a control run must not
# land under "seeded".
if [ -z "$PROFILE" ]; then
  if [ "$CONTROL" = 1 ]; then PROFILE=control; else PROFILE=seeded; fi
fi
shift $((OPTIND - 1))
OUT=${1:-/dev/stdout}
if [ "$CHECK" = 1 ] && [ "$OUT" = /dev/stdout ]; then
  echo "measure: -c needs an output file to read back" >&2
  exit 2
fi

[ "$(id -u)" = 0 ] || { echo "measure: needs root; it reads /etc/shadow and edits system files" >&2; exit 1; }
command -v hostveil >/dev/null || { echo "measure: hostveil is not on PATH" >&2; exit 1; }

export HOSTVEIL_NO_SUDO=1

WORK=$(mktemp -d /tmp/hostveil-measure-XXXXXX)
trap 'rm -rf "$WORK"' EXIT
export MEASURE_MARK=${MEASURE_MARK:-"$WORK/checkpoints.mark"}

say() { printf '==> %s\n' "$*" >&2; }
rb() { "$HERE/instruments/rollback.sh" "$@"; }

instrument() {
  local name=$1
  if [ -x "$HERE/instruments/$name.sh" ]; then
    "$HERE/instruments/$name.sh" 2>/dev/null || echo '{"error":"instrument failed"}'
  else
    echo '{"error":"instrument missing"}'
  fi
}

# Each phase runs every instrument and writes one file apiece. A failing
# instrument records its failure in place, because a missing number and one that
# did not move are different results.
measure_all() {
  local phase=$1
  for i in hostveil lynis dockerbench extscan listeners; do
    say "$phase: $i"
    instrument "$i" > "$WORK/$phase.$i.json"
  done
}

# An Auto fix is a file edit, and is not in force until whatever reads that file
# reads it again. So the harness measures twice: with the files changed, and
# after the services have been restarted.
restart_services() {
  # Auto sysctl fixes write a drop-in and leave the running kernel alone, so this
  # applies them.
  sysctl --system >/dev/null 2>&1 || say "  sysctl --system could not apply every persisted value"
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    say "  docker compose -f $f up -d"
    docker compose -f "$f" up -d >/dev/null 2>&1 || true
  done < <(hostveil scan --json 2>/dev/null |
    python3 -c '
import json, sys
try:
    r = json.load(sys.stdin)
except ValueError:
    raise SystemExit
seen = set()
for f in r.get("findings") or []:
    for src in (f.get("metadata") or {}, f.get("evidence") or {}):
        for v in src.values():
            v = str(v)
            if v.endswith((".yml", ".yaml")) and v.startswith("/") and v not in seen:
                seen.add(v)
                print(v)' || true)
  # A reload keeps established sessions, including the one running this.
  systemctl reload ssh >/dev/null 2>&1 ||
    systemctl reload sshd >/dev/null 2>&1 ||
    say "  no systemd ssh unit to reload"
}

say "profile $PROFILE: recording where the fix history stands"
rb mark > "$WORK/checkpoints.before"
rb dirs > "$WORK/dirs"

say "hashing the before-state of every path a finding points at"
rb candidates > "$WORK/paths.before"
rb hash < "$WORK/paths.before" > "$WORK/hash.before"
say "$(wc -l < "$WORK/paths.before" | tr -d ' ') paths watched"

say "BEFORE"
measure_all before

# The control group applies no fixes, so there is nothing to roll back.
if [ "$CONTROL" = 1 ]; then
  say "hardening the host from the CIS Benchmarks, without hostveil"
  "$HERE/control.sh" >&2

  # sshd keeps serving from the config it already loaded.
  restart_services

  say "CONTROLLED"
  measure_all controlled

  "$HERE/report.py" "$WORK" "$PROFILE" > "$OUT"
  say "wrote $OUT"

  if [ "$CHECK" = 1 ]; then
    "$HERE/check.py" "$OUT"
  fi
  exit 0
fi

say "applying every Auto fix"
hostveil fix --all --yes > "$WORK/fix.log" 2>&1 || true
tail -3 "$WORK/fix.log" >&2 || true

say "AFTER (files changed, nothing restarted)"
measure_all after

say "restarting the services into their new configuration"
restart_services

say "RESTARTED"
measure_all restarted

# `fix --all` applies Auto fixes only. This phase runs `fix --all --review`, the
# command an operator would run, for the fixes that need a decision, such as the
# SSH ones that could lock the operator out.
#
# An exec fix writes no checkpoint, so the rollback phase cannot undo it.
# Counting the checkpoints tells the report how many of those there were.
checkpoint_count() { hostveil history 2>/dev/null | grep -cE 'rollback [0-9]{8}-' || true; }

apply_reviewed() {
  local cp_before cp_after applied
  cp_before=$(checkpoint_count)
  hostveil fix --all --review --yes > "$WORK/fix.reviewed.log" 2>&1 || true
  cp_after=$(checkpoint_count)
  # The log also lists the individual-only fixes, which no batch applies, as
  # commands to run. Neither those nor a fix that failed was applied.
  applied=$(grep -E '^  • ' "$WORK/fix.reviewed.log" | grep -cv '^  • hostveil fix ' || true)
  applied=$((applied - $(grep -cE '^  ✗ ' "$WORK/fix.reviewed.log" || true)))
  local reversible=$((cp_after - cp_before))
  local irreversible=$((applied - reversible))
  [ "$irreversible" -ge 0 ] || irreversible=0
  printf '{"applied":%d,"left_a_checkpoint":%d,"not_reversible":%d}\n' \
    "$applied" "$reversible" "$irreversible" > "$WORK/reviewed.json"
  say "  $applied fixes applied, $reversible reversible, $irreversible with no checkpoint"
}

say "hostveil fix --all --review: everything the tool can do, the way an operator who read it would"
apply_reviewed
restart_services

say "REVIEWED"
measure_all reviewed

# The union, because a fix may create a file, or clear a finding whose file is
# then no longer named.
say "hashing what the fixes left"
rb candidates > "$WORK/paths.after"
sort -u "$WORK/paths.before" "$WORK/paths.after" > "$WORK/paths.union"
rb hash < "$WORK/paths.union" > "$WORK/hash.after"

say "rolling every checkpoint back"
rb undo > "$WORK/undone"
rb hash < "$WORK/paths.union" > "$WORK/hash.restored"

# The files are restored, but the services still run the fixed configuration.
say "restarting the services back out of it"
restart_services

say "RESTORED"
measure_all restored

"$HERE/report.py" "$WORK" "$PROFILE" > "$OUT"
say "wrote $OUT"

if [ "$CHECK" = 1 ]; then
  "$HERE/check.py" "$OUT"
fi
