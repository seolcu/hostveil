#!/usr/bin/env python3
"""Experiment 4: `hostveil triage` on the official base image of four
distributions. A base image has no services, logs or users, so this checks
the package-manager rules (dpkg, rpm, apk) and nothing about a busy host."""
import json
import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGES = [("Ubuntu 24.04", "docker.io/library/ubuntu:24.04", "dpkg"), ("Debian 12", "docker.io/library/debian:12", "dpkg"),
          ("Fedora 41", "registry.fedoraproject.org/fedora:41", "rpm"), ("Alpine 3.21", "docker.io/library/alpine:3.21", "apk")]
SCRIPT = """export HOSTVEIL_NO_SUDO=1
a=$(cut -d' ' -f1 /proc/uptime); /hv triage --out /b --json >/o.json 2>/dev/null; b=$(cut -d' ' -f1 /proc/uptime)
/hv triage verify /b >/dev/null 2>&1; echo "$? $a $b $(du -sk /b | cut -f1)"; cat /o.json"""
rows = []
for name, image, pkg in IMAGES:
    p = subprocess.run(["podman", "run", "--rm", "-v", f"{HERE}/.bin/hostveil:/hv:ro,z", image, "sh", "-c", SCRIPT],
                       capture_output=True, text=True, check=True)
    head, body = p.stdout.split("\n", 1)
    verify, a, b, kib = head.split()
    d = json.loads(body)
    rows.append({"distro": name, "image": image, "package_manager": pkg, "seconds": round(float(b) - float(a), 2),
                 "artifacts": d["artifacts"], "bundle_kib": int(kib), "verify_ok": verify == "0",
                 **{v: [i["id"] for i in d["result"]["indicators"] or [] if i["verdict"] == v] for v in ("compromise", "suspicious", "attempt")}})
os.makedirs(f"{HERE}/results/e4", exist_ok=True)
with open(f"{HERE}/results/e4/distros.json", "w") as f:
    json.dump(rows, f, indent=2, ensure_ascii=False)
for r in rows:
    print(r)
