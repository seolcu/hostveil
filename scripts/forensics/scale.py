#!/usr/bin/env python3
"""Experiment 6: time and memory against the size of the web log, on the
2 GB VM. Addresses, paths and agents vary; two attack lines close each log."""
import json
import os
import random
import re
import shutil
import subprocess
import time

OUT = "/root/results/e6"
LOG = "/var/log/apache2/access.log"
os.makedirs(OUT, exist_ok=True)
random.seed(1)
AGENTS = ["Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/145.0", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143.0", "curl/8.5.0", "python-requests/2.32"]


def line(t, ip, method, path, status, size, agent, req):
    stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(t))
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}" {req} {random.randint(200, 90000)}\n'


def write(n):
    now = time.time()
    with open(LOG, "w") as f:
        if n:
            for i in range(n - 2):
                ip = f"198.51.100.{random.randint(1, 254)}"
                page, status = random.choice([(f"/wiki/page-{random.randint(1, 5000)}", 200), (f"/static/{random.randint(1, 400)}.css", 304), (f"/missing-{random.randint(1, 900)}", 404)])
                f.write(line(now - 86400 * 10 * (1 - i / n), ip, "GET", page, status, random.randint(200, 60000), random.choice(AGENTS), random.randint(150, 900)))
            f.write(line(now - 5, "203.0.113.77", "POST", "/uploads/cmd.php", 200, 256, "curl/8.5.0", 131072))
            f.write(line(now - 4, "203.0.113.77", "GET", "/uploads/cmd.php?c=id", 200, 64, "curl/8.5.0", 210))


rows = []
for n in (0, 10_000, 100_000, 500_000, 1_000_000):
    write(n)
    runs = []
    for _ in range(3):
        shutil.rmtree("/root/b", ignore_errors=True)
        p = subprocess.run(["/usr/bin/time", "-v", "/fx/.bin/hostveil", "triage", "--out", "/root/b", "--json"],
                           capture_output=True, text=True, env=os.environ | {"HOSTVEIL_NO_SUDO": "1"})
        h, m, s = ("0:" + re.search(r"Elapsed.*: ([\d:.]+)", p.stderr).group(1)).split(":")[-3:]
        runs.append((int(h) * 3600 + int(m) * 60 + float(s), int(re.search(r"Maximum resident.*: (\d+)", p.stderr).group(1)) / 1024))
    ids = {i["id"] for i in json.loads(p.stdout)["result"]["indicators"]}
    runs.sort()
    size = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk("/root/b") for f in fs)
    rows.append({"lines": n, "log_mib": round(os.path.getsize(LOG) / 2**20, 2), "seconds": runs[1][0], "rss_mib": round(max(r[1] for r in runs), 1),
                 "bundle_mib": round(size / 2**20, 2), "webshell": "triage.web.script-in-upload-dir" in ids, "large_request": "triage.web.large-request" in ids})
    print(rows[-1], flush=True)
with open(f"{OUT}/scale.json", "w") as f:
    json.dump(rows, f, indent=2)
