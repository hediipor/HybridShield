#!/usr/bin/env python3
"""Distribution des scores du trafic normal : python3 scores_report.py scores.csv [IP_source]   (scores.csv = option --scores du capteur)"""
import csv, sys
from statistics import median
rows = list(csv.DictReader(open(sys.argv[1])))
if len(sys.argv) > 2:
    rows = [r for r in rows if r["src_ip"] == sys.argv[2]]
cols = [c for c in rows[0] if c.startswith("p_") and c != "p_Normal"]
q = lambda xs, p: sorted(xs)[min(len(xs) - 1, int(p * len(xs)))]
print(f"{len(rows)} flux ; etiquettes : { {l: sum(r['label'] == l for r in rows) for l in sorted({r['label'] for r in rows})} }")
print("| score | max | p99 | p95 | mediane | >=0.7 | >=0.8 | >=0.9 |\n|---|---|---|---|---|---|---|---|")
for c in cols:
    x = [float(r[c]) for r in rows]
    print(f"| {c} | {max(x):.3f} | {q(x, .99):.3f} | {q(x, .95):.3f} | {median(x):.3f} | " + " | ".join(str(sum(v >= t for v in x)) for t in (.7, .8, .9)) + " |")
ssh = [float(r["p_BruteForceSSH"]) for r in rows if r["dst_port"] == "22"]
if ssh: print(f"\nflux SSH (port 22) : {len(ssh)}, p_BruteForceSSH max {max(ssh):.3f}, mediane {median(ssh):.3f}, marge sous 0,9 = {0.9 - max(ssh):.3f}")
