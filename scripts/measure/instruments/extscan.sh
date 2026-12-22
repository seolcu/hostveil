#!/usr/bin/env bash
# What is reachable from off the host.
#
# It runs in a container on the default bridge and connects back to the bridge
# address, so it reaches a service bound to 0.0.0.0 and nothing bound to
# loopback. That is a different network namespace, subject to the host firewall.
#
# A port that refuses and one whose packets vanish are reported separately: the
# first means nothing listens, the second means the firewall drops it.
set -euo pipefail

IMAGE=${EXTSCAN_IMAGE:-alpine:3.21}
# SSH, the Docker API, datastores, dashboards, and the two agent gateways (11434
# Ollama, 18789 OpenClaw).
PORTS=${EXTSCAN_PORTS:-"22 80 443 2375 2376 3306 5432 6379 6380 8080 8086 8096 9000 9090 11211 11434 18789 27017"}

gw=$(ip -4 addr show docker0 2>/dev/null | awk '/inet / { sub(/\/.*/, "", $2); print $2; exit }')
[ -n "$gw" ] || { echo '{"error":"no docker0 bridge to scan from"}'; exit 0; }

# busybox nc's -w bounds only the connect, so a port that accepts and says
# nothing would hang. The outer `timeout` bounds that. Together they separate the
# outcomes:
#
#   rc 0 or 143   connected: open
#                 (0 = the peer closed, 143 = still open when timeout ended it)
#   rc != 0, fast ECONNREFUSED: refused, nothing is listening
#   rc != 0, ~2s  nc's own -w expired: filtered
raw=$(docker run --rm --network bridge "$IMAGE" sh -c "
  for p in $PORTS; do
    s=\$(date +%s)
    timeout 3 nc -w 2 $gw \$p >/dev/null 2>&1
    rc=\$?
    d=\$(( \$(date +%s) - s ))
    if [ \$rc = 0 ] || [ \$rc -ge 124 ]; then echo \"open \$p\"
    elif [ \$d -ge 2 ]; then echo \"filtered \$p\"
    else echo \"refused \$p\"; fi
  done" 2>/dev/null)

printf '%s\n' "$raw" | python3 -c '
import json, sys
state = {"open": [], "refused": [], "filtered": []}
for line in sys.stdin:
    parts = line.split()
    if len(parts) == 2 and parts[0] in state:
        state[parts[0]].append(int(parts[1]))
print(json.dumps({
    "from": "container on the docker bridge",
    "target": sys.argv[1],
    "reachable_tcp": sorted(state["open"]),
    "refused_tcp": sorted(state["refused"]),
    "filtered_tcp": sorted(state["filtered"]),
    "count": len(state["open"]),
}))' "$gw"
