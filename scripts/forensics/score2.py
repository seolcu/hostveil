#!/usr/bin/env python3
"""Score experiments 3 to 8 from results/ into results/summary2.json. Every
tool is held to the same two questions: which elements did it name after the
attack and not before, and how many alarms did it raise on the clean host."""
import glob
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "results")
TOOLS = ("rkhunter", "chkrootkit", "lynis")
# The lab's own files on the VM. The clean run's bundle is one of them and
# holds copies of the files an attack touches, so a line about it is no find.
LAB = ("/root/results/", "/fx/")


def load(*p, default=None):
    try:
        with open(os.path.join(RES, *p)) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def alarms(run, tool):
    name = "report.dat" if tool == "lynis" else "stdout.txt"
    with open(os.path.join(run, tool, name), errors="replace") as f:
        text = f.read()
    if tool == "rkhunter":  # a warning and the indented lines under it are one alarm
        return [w for w in re.split(r"(?m)^(?=Warning:)", text) if w.startswith("Warning:")]
    if tool == "lynis":
        return [w for w in text.splitlines() if w.startswith("warning[]=")]
    return [w for w in text.splitlines() if w.strip()]


def indicators(run):
    with open(os.path.join(run, "triage", "bundle", "indicators.json")) as f:
        return json.load(f)


def prf(found, total, false_alarms):
    p = found / (found + false_alarms) if found + false_alarms else 0.0
    r = found / total
    return {"found": found, "missed": total - found, "false_alarms": false_alarms, "precision": round(p, 3),
            "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0}


def scenario(name):
    clean, attacked = os.path.join(RES, name, "clean"), os.path.join(RES, name, "attacked")
    if not os.path.isdir(attacked):
        return None
    with open(os.path.join(HERE, "truth2.json")) as f:
        truth = json.load(f)[name]
    before, after = indicators(clean), indicators(attacked)
    # An indicator is compared without its counts, so one that only grew is
    # not a new one unless its evidence names something new.
    def facts(res):
        out = {}
        for i in res["indicators"]:
            for text in [i["detail"]] + [e.get("text", "") for e in i.get("evidence") or []]:
                if any(p in text for p in LAB):
                    continue
                out.setdefault((i["id"], text), i["verdict"])
        return out
    old = facts(before)
    new = [(i, t, v) for (i, t), v in facts(after).items() if (i, t) not in old]
    rows = []
    for e in truth:
        hit = [(i, v) for i, t, v in new if any(k in t for k in e["tokens"])]
        level = "compromise" if any(v == "compromise" for _, v in hit) else "suspicious" if any(v == "suspicious" for _, v in hit) else ""
        row = e | {"hostveil": level, "hostveil_rules": sorted({i for i, v in hit if v != "attempt"})}
        for t in TOOLS:
            seen = set(alarms(clean, t))
            row[t] = any(k in w for w in alarms(attacked, t) if w not in seen and not any(p in w for p in LAB) for k in e["tokens"])
        rows.append(row)
    n = len(rows)
    count = {v: sum(i["verdict"] == v for i in before["indicators"]) for v in ("compromise", "suspicious", "attempt")}
    out = {"elements": rows, "clean_indicators": count,
           "clean_indicator_ids": [(i["id"], i["verdict"]) for i in before["indicators"]],
           "hostveil_compromise_only": prf(sum(r["hostveil"] == "compromise" for r in rows), n, count["compromise"]),
           "hostveil_all": prf(sum(bool(r["hostveil"]) for r in rows), n, count["compromise"] + count["suspicious"]),
           "chains": after.get("chains") or []}
    for t in TOOLS:
        out[t] = prf(sum(r[t] for r in rows), n, len(alarms(clean, t)))
    for t in ("triage",) + TOOLS:
        with open(os.path.join(attacked, t, "seconds")) as f:
            out.setdefault("seconds", {})[t] = float(f.read())
    return out


def atomic():
    # A redo-*.json holds tests run again by name, and replaces their rows.
    by = {}
    for p in sorted(glob.glob(os.path.join(RES, "e3", "shard-*.json"))) + sorted(glob.glob(os.path.join(RES, "e3", "redo-*.json"))):
        by |= {(r["technique"], r["test"]): r for r in load("e3", os.path.basename(p))}
    rows = [by[k] for k in sorted(by)]
    if not rows:
        return None
    ran = [r for r in rows if "excluded" not in r]
    out = {"selected": len(rows), "run": len(ran), "excluded": {}, "tests": rows,
           "hostveil_compromise": sum(bool(r["hostveil"]["compromise"]) for r in ran),
           "hostveil_any": sum(bool(r["hostveil"]["compromise"] or r["hostveil"]["suspicious"]) for r in ran)}
    for r in rows:
        if "excluded" in r:
            out["excluded"][r["excluded"]] = out["excluded"].get(r["excluded"], 0) + 1
    for t in TOOLS:
        out[t] = sum(bool(r[t]) for r in ran)
    tech = {}
    for r in ran:
        c = tech.setdefault(r["technique"], {"run": 0, "hostveil": 0, "compromise": 0} | dict.fromkeys(TOOLS, 0))
        c["run"] += 1
        c["hostveil"] += bool(r["hostveil"]["compromise"] or r["hostveil"]["suspicious"])
        c["compromise"] += bool(r["hostveil"]["compromise"])
        for t in TOOLS:
            c[t] += bool(r[t])
    out["techniques"] = dict(sorted(tech.items()))
    return out


def tamper():
    if not os.path.isdir(os.path.join(RES, "e5")):
        return None
    base = os.path.join(RES, "e5")
    read = lambda p: open(os.path.join(base, p), errors="replace").read()  # noqa: E731
    res = json.loads(read("bundle/indicators.json"))
    man = json.loads(read("bundle/manifest.json"))
    deleted = "".join(read("bundle/" + a["path"]) for a in man["artifacts"] if a["name"] == "proc-deleted-exe")
    want = read("sleep.sha256").strip()
    out = {"ps_lists_hidden": int(read("ps-sees-hidden").strip() or 0),
           "indicators": [(i["id"], i["verdict"]) for i in res["indicators"]],
           "memfd_hash_kept": any("memfd:" in r and want in r for r in deleted.splitlines()),
           "deleted_hash_kept": any("fxdeleted" in r and want in r for r in deleted.splitlines()),
           "intact": json.loads(read("verify-intact.json")), "openssl": "Verification: OK" in read("openssl.txt"),
           "case_nodes": len(json.loads(read("case.jsonld"))["@graph"]), "forgeries": {}}
    for f in ("F1", "F2", "F3", "F4"):
        h, k, t = (json.loads(read(f"{f}-{m}.json")) for m in ("hash-only", "key", "tsa"))
        out["forgeries"][f] = {"refused_by_hashes": bool(h["mismatch"]) if "mismatch" in h else False,
                               "refused_by_key": k.get("signature_ok") is False, "refused_by_tsa": t.get("tsa_ok") is False,
                               "key_error": k.get("signature_error", ""), "tsa_error": t.get("tsa_error", "")}
    return out


def main():
    out = {"e3": atomic(), "e4": load("e4", "distros.json"), "e5": tamper(), "e6": load("e6", "scale.json"),
           "e7": scenario("e7"), "e8": scenario("e8")}
    with open(os.path.join(RES, "summary2.json"), "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    for name in ("e7", "e8"):
        if out[name]:
            print(name, "clean", out[name]["clean_indicator_ids"])
            for r in out[name]["elements"]:
                print("  ", r["id"], r["what"], "|", r["hostveil"] or "-", r["hostveil_rules"], *(t for t in TOOLS if r[t]))
            for k in ("hostveil_compromise_only", "hostveil_all") + TOOLS:
                print("  ", k, out[name][k])
    if out["e3"]:
        print("e3", {k: v for k, v in out["e3"].items() if k != "tests"})
    if out["e5"]:
        print("e5", json.dumps(out["e5"], indent=1, ensure_ascii=False))
    print("e4", out["e4"], "\ne6", out["e6"])


main()
