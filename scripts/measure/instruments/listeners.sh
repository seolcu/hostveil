#!/usr/bin/env bash
# What the kernel says is listening, and on which address.
#
# A port bound to 0.0.0.0 whose backend is not serving refuses a connection, so
# the external scan reads it as closed while the binding is still open. The
# compose port-binding fixes change the binding, which only this sees.
set -euo pipefail

command -v ss >/dev/null || { echo '{"error":"ss (iproute2) not installed"}'; exit 0; }

ss -ltnH 2>/dev/null | python3 -c '
import json, sys
public, loopback = [], []
for line in sys.stdin:
    cols = line.split()
    if len(cols) < 4:
        continue
    addr, _, port = cols[3].rpartition(":")
    addr = addr.strip("[]")
    try:
        port = int(port)
    except ValueError:
        continue
    # A wildcard bind is reachable on every interface; "*" is how ss writes the
    # v6 one.
    if addr in ("0.0.0.0", "::", "*", ""):
        public.append(port)
    elif addr.startswith("127.") or addr == "::1":
        loopback.append(port)
    else:
        public.append(port)
print(json.dumps({
    "wildcard_or_routable_tcp": sorted(set(public)),
    "loopback_only_tcp": sorted(set(loopback)),
    "count": len(set(public)),
}))'
