#!/usr/bin/env python3
"""Resume des essais : python3 summarize.py results/<un_essai>   |   python3 summarize.py results  (tableau moyenne/min/max)."""
import json, re, sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean
K = "192.168.122.10"

def size(s):  # RES de top : 123456, 12m, 1.2g
    m = re.match(r"([\d.]+)([kmg]?)", s); return float(m[1]) * {"": 1 / 1024, "k": 1 / 1024, "m": 1, "g": 1024}[m[2]]

def top(d):  # {nom: [(cpu, res_Mo)]} ; 1re iteration ignoree (moyenne depuis le demarrage)
    pids = dict(l.split()[::-1] for l in (d / "pids.txt").read_text().splitlines() if l.strip())
    out, it = defaultdict(list), 0
    for l in (d / "top.txt").read_text().splitlines():
        if l.startswith("top - "): it += 1
        f = l.split()
        if it > 1 and len(f) > 9 and f[0] in pids:
            out[pids[f[0]]].append((float(f[8].replace(",", ".")), size(f[5])))
    return out

def one(d):
    meta = d.name.rsplit("_", 1); sc_mode = d.name.rsplit("_", 2)
    t0s = (d / "t0.txt").read_text().split()
    t0 = float(t0s[0]) if t0s else None
    ev = [json.loads(l) for l in (d / "responder.jsonl").read_text().splitlines() if l.strip()]
    ev = [e for e in ev if e["action"] not in ("sensor_start",)]  # lignes sans source
    mine = [e for e in ev if e.get("ip") in (K, None)]
    first = min(mine, key=lambda e: e["ts"], default=None)
    blocks = [e for e in ev if e["action"] == "block"]
    b = min((e for e in blocks if e["ip"] == K), key=lambda e: e["ts"], default=None)
    contaminated = t0 is not None and any(e["ts"] < t0 - 1 and e.get("ip") == K for e in ev)  # evenement avant le 1er paquet : attaquant de l'essai precedent
    r = dict(contaminated=contaminated, scenario=sc_mode[0], mode=sc_mode[1], n=sc_mode[2], t0=t0,
             first_guard=first and first.get("source"), first_action=first and first["action"],
             first_delay=first and t0 and round(first["ts"] - t0, 2),
             blocked=b is not None, block_guard=b and b.get("source"), block_delay=b and t0 and round(b["ts"] - t0, 2),
             block_label=b and b.get("label"), conf=b and b.get("confidence"),
             actions=dict(Counter(f'{e.get("source", "-")}:{e["action"]}' for e in ev)),
             pw_found=bool(re.search(r"login: \S+\s+password: ", (d / "attack.log").read_text(errors="ignore"))),
             false_blocks=sum(e["ip"] != K for e in blocks), duration=b and b.get("duration"))
    for k, v in top(d).items():
        r[k + "_cpu_mean"] = round(mean(c for c, _ in v), 1); r[k + "_cpu_max"] = max(c for c, _ in v); r[k + "_ram_mb"] = round(max(m for _, m in v))
    return r

def agg(rs):
    f = lambda xs: "-" if not xs else f"{mean(xs):.1f} ({min(xs):.1f}-{max(xs):.1f})"
    print("| scenario | mode | blocages | 1re garde | delai bloc. s moy (min-max) | faux blocs | suricata CPU moy / RAM Mo | capteur CPU moy / RAM Mo |\n|---|---|---|---|---|---|---|---|")
    g = defaultdict(list)
    bad = [f'{r["scenario"]} {r["mode"]} {r["n"]}' for r in rs if r["contaminated"]]
    if bad: print("ESSAIS A REFAIRE (contamines, exclus du tableau):", *bad, sep="\n  ")
    for r in rs:
        if not r["contaminated"]: g[r["scenario"], r["mode"]].append(r)
    for (sc, m), x in sorted(g.items()):
        guards = Counter(r["first_guard"] or "aucune" for r in x)
        res = lambda p: f'{f([r[p + "_cpu_mean"] for r in x if p + "_cpu_mean" in r])} / {max([r[p + "_ram_mb"] for r in x if p + "_ram_mb" in r], default="-")}'
        print(f'| {sc} | {m} | {sum(r["blocked"] for r in x)}/{len(x)} | {dict(guards)} | {f([r["block_delay"] for r in x if r["block_delay"] is not None])} | {sum(r["false_blocks"] for r in x)} | {res("suricata")} | {res("sensor")} |')

if __name__ == "__main__":
    p = Path(sys.argv[1])
    if (p / "meta.txt").exists(): print(json.dumps(one(p), ensure_ascii=False))
    else: agg([one(d) for d in sorted(p.iterdir()) if (d / "meta.txt").exists()])
