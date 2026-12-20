#!/usr/bin/env python3
"""Experiment 3: run Atomic Red Team's own Linux tests against each tool.

The attacks, unlike truth.json's, were written by someone else. Every test of
the techniques in TECHNIQUES that supports Linux and runs in sh or bash is
taken, minus the ones SKIP names with a reason. Each starts from the same live
snapshot of the VM, so nothing one test leaves can be credited to the next.

A tool detects a test when it prints something it did not print on the same
snapshot without the test. No detection is read by hand.

    atomic.py ART_DIR SSH_PORT KEY MONITOR_SOCKET OUT_JSON [SHARD/SHARDS]
"""
import glob
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time

import yaml

# Techniques that leave something on disk or in memory for a collection made
# afterwards: the persistence tactic, rootkits, setuid abuse, shell history
# and timestamps. Discovery, download and exfiltration commands are left out;
# they finish and leave nothing but a log line no default install records.
TECHNIQUES = ["T1014", "T1037.004", "T1053.002", "T1053.003", "T1053.006", "T1070.003", "T1070.006",
              "T1078.003", "T1098.004", "T1136.001", "T1543.002", "T1546.004", "T1546.005", "T1546.018",
              "T1547.006", "T1548.001", "T1556.003", "T1569.003", "T1574.006"]
ART, PORT, KEY, MON, OUT = sys.argv[1:6]
SHARD, SHARDS = (int(x) for x in (sys.argv[6] if len(sys.argv) > 6 else "0/1").split("/"))

# HOSTVEIL_FX_ONLY="T1014-3 T1569.003-1" runs those tests alone.
CHOSEN = os.environ.get("HOSTVEIL_FX_ONLY", "").split()


def vm(script, timeout=600):
    cmd = ["ssh", "-i", KEY, "-p", PORT, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
           "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "ubuntu@127.0.0.1", "sudo bash -s"]
    try:
        r = subprocess.run(cmd, input=script, capture_output=True, text=True, errors="replace", timeout=timeout)
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return 124, "timed out"


def monitor(command):
    s = socket.socket(socket.AF_UNIX)
    s.connect(MON)
    s.settimeout(180)
    buf = b""
    while not buf.endswith(b"(qemu) "):
        buf += s.recv(4096)
    s.sendall(command.encode() + b"\n")
    buf = b""
    while not buf.endswith(b"(qemu) "):
        buf += s.recv(65536)
    s.close()
    if b"Error" in buf:
        sys.exit(buf.decode(errors="replace"))


def skip(test):
    text = (test["name"] + test.get("description", "")).lower()
    if "freebsd" in test["name"].lower():
        return "FreeBSD"
    if test["name"].startswith("Do reconnaissance"):
        return "only lists files"
    if "docker" in text and "container logs" in text:
        return "needs Docker"
    return None


def tests():
    for t in TECHNIQUES:
        for path in glob.glob(f"{ART}/atomics/{t}/{t}.yaml"):
            with open(path) as f:
                doc = yaml.safe_load(f)
            for n, test in enumerate(doc["atomic_tests"], 1):
                if "linux" in test["supported_platforms"] and test["executor"]["name"] in ("sh", "bash"):
                    yield t, n, test


def fill(text, test):
    for name, arg in (test.get("input_arguments") or {}).items():
        text = text.replace("#{%s}" % name, str(arg["default"]))
    return text.replace("PathToAtomicsFolder", "/opt/art/atomics").replace("$PathToAtomicsFolder", "/opt/art/atomics")


TOOLS = r"""
cd /root; rm -rf /root/o; mkdir -p /root/o
HOSTVEIL_NO_SUDO=1 /fx/.bin/hostveil triage --out /root/o/b --json >/root/o/triage.json 2>/dev/null
rkhunter --check --sk --rwo --nocolors >/root/o/rkhunter 2>&1
chkrootkit -q >/root/o/chkrootkit 2>&1
lynis audit system --quick --no-colors --quiet >/dev/null 2>&1; grep -E '^(warning|suggestion)\[\]=' /var/log/lynis-report.dat >/root/o/lynis
for f in triage.json rkhunter chkrootkit lynis; do echo "@@@$f"; cat /root/o/$f; done
"""


def norm(line):
    # Counters, PIDs and times change between runs of the same host.
    return re.sub(r"\d+", "#", line.strip())


def observe():
    rc, out = vm(TOOLS)
    parts = dict(p.split("\n", 1) for p in out.split("@@@")[1:])
    ins = json.loads(parts["triage.json"])["result"]["indicators"]
    seen = {"compromise": set(), "suspicious": set(), "attempt": set()}
    for i in ins:
        for e in i.get("evidence") or [{"text": i["detail"]}]:
            seen[i["verdict"]].add(i["id"] + " | " + norm(e.get("text") or i["detail"]))
    tools = {k: {norm(line) for line in parts[k].splitlines() if line.strip()} for k in ("rkhunter", "chkrootkit", "lynis")}
    return seen, tools


def main():
    print("recording the clean snapshot", flush=True)
    base = [observe() for _ in range(3)]  # what differs between identical runs is noise
    monitor("savevm clean")
    # The runs above left the tools' own files behind; take the reference
    # from the snapshot itself too.
    monitor("loadvm clean")
    base.append(observe())
    known = {v: set().union(*(b[0][v] for b in base)) for v in base[0][0]}
    known_tools = {t: set().union(*(b[1][t] for b in base)) for t in base[0][1]}
    rows = []
    for k, (tech, n, test) in enumerate(tests()):
        row = {"technique": tech, "test": n, "name": test["name"], "guid": test["auto_generated_guid"]}
        why = skip(test)
        if why:
            if SHARD == 0 and not CHOSEN:
                rows.append(row | {"excluded": why})
            continue
        if k % SHARDS != SHARD or (CHOSEN and f"{tech}-{n}" not in CHOSEN):
            continue
        monitor("loadvm clean")
        vm("systemctl restart systemd-timesyncd; hwclock -s 2>/dev/null; true")
        ready = True
        for dep in test.get("dependencies") or []:
            check = fill(dep["prereq_command"], test)
            if vm(check, 60)[0] != 0:
                vm("export DEBIAN_FRONTEND=noninteractive\n" + fill(dep.get("get_prereq_command") or "", test), 300)
                ready = ready and vm(check, 60)[0] == 0
        if not ready:
            row["excluded"] = "its prerequisite could not be installed"
        else:
            shell = test["executor"]["name"]
            command = fill(test["executor"]["command"], test)
            # Detached, so a process the test leaves running stays.
            rc, out = vm(f"cd /root; export HOME=/root; timeout 60 {shell} -c {shlex.quote(command)} </dev/null >/root/art.log 2>&1; rc=$?; tail -c 400 /root/art.log; exit $rc", 90)
            row["exit"], row["output"] = rc, out[-400:]
            # Several tests end with `systemctl status`, which exits 3 for a
            # unit that has run and finished or is waiting to restart.
            status = rc == 3 and "code=exited, status=0/SUCCESS" in out
            if rc != 0 and not status:
                row["excluded"] = "the test itself failed"
        if "excluded" not in row:
            time.sleep(2)
            seen, tools = observe()
            row["hostveil"] = {v: sorted(seen[v] - known[v]) for v in ("compromise", "suspicious")}
            for t in tools:
                row[t] = sorted(tools[t] - known_tools[t])
        rows.append(row)
        print(tech, n, test["name"], "|", row.get("excluded") or {
            "hv": "C" if row["hostveil"]["compromise"] else "S" if row["hostveil"]["suspicious"] else "-",
            **{t: len(row[t]) for t in ("rkhunter", "chkrootkit", "lynis")}}, flush=True)
        with open(OUT, "w") as f:
            json.dump(rows, f, indent=2, ensure_ascii=False)


main()
