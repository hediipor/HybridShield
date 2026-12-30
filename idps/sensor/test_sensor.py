#!/usr/bin/env python3
"""Auto-test de l'agregation, sans modele ni reseau : python3 idps/sensor/test_sensor.py (venv du capteur)"""
import csv
import os
import sys
import tempfile
from types import SimpleNamespace

import pandas as pd
from sensor import ROOT, Aggregator, Sensor, responder

calls, logs = [], []
a = Aggregator(lambda *x, **k: calls.append(x[:2]), lambda action, **f: logs.append((action, f["label"])))
ip = "10.0.0.1"
a.detect(ip, "PortScan", 0.9, 0, 100)
a.detect(ip, "PortScan", 0.9, 0, 101)
assert not calls and len(logs) == 2                # pas encore agrege : "alert"
a.detect(ip, "PortScan", 0.9, 0, 102)
assert calls == [(ip, "PortScan")] and len(logs) == 2
for t in range(103, 109):                           # silence pendant 10 s (flood)
    a.detect(ip, "PortScan", 0.9, 0, t)
assert len(calls) == 1 and len(logs) == 2
a.detect("10.0.0.2", "BruteForceSSH", 0.79, 0, 200)  # sous le seuil 0,8
a.detect("10.0.0.2", "BruteForceSSH", 0.79, 0, 201)
a.detect("10.0.0.2", "BruteForceSSH", 0.79, 0, 202)
assert len(calls) == 1 and len(logs) == 5
a.detect("10.0.0.2", "BruteForceSSH", 0.69, 0, 203)   # plancher d'alerte 0,7 : rien
a.detect("10.0.0.2", "BruteForceSSH", 0.57, 0, 204)
assert len(logs) == 5
for t in (300, 311, 322):                           # 3 flux mais hors fenetre de 10 s
    a.detect("10.0.0.3", "PortScan", 0.9, 0, t)
assert len(calls) == 1
for t in (500, 580, 660):                           # BruteForceSSH : fenetre de 180 s, 3 flux espaces de 80 s
    a.detect("10.0.0.4", "BruteForceSSH", 0.9, 0, t)
assert calls[-1] == ("10.0.0.4", "BruteForceSSH")
n = len(calls)
for t in (700, 750, 800):                           # PortScan : fenetre de 10 s, memes ecarts -> pas de decision
    a.detect("10.0.0.5", "PortScan", 0.95, 0, t)
assert len(calls) == n
a.detect("10.0.0.6", "PortScan", 0.89, 0, 900)       # seuil PortScan 0,9 : 0,89 ne compte pas
a.detect("10.0.0.6", "PortScan", 0.89, 0, 901)
a.detect("10.0.0.6", "PortScan", 0.89, 0, 902)
assert len(calls) == n
a.blocked = {"10.0.0.9"}                         # deja bloquee : ni alert ni decide
n, c = len(logs), len(calls)
for t in (400, 401, 402):
    a.detect("10.0.0.9", "PortScan", 0.9, 0, t)
assert len(calls) == c and len(logs) == n
a.expire(1000)
assert not a.mute and not a.recent

# flood usurpe : 5000 sources differentes -> 10 lignes + 1 resume ; le blocage d'un vrai scan n'est pas limite
calls, logs = [], []
a = Aggregator(lambda *x, **k: calls.append(x[:2]), lambda action, **f: logs.append((f["ip"], f.get("count"))))
for i in range(5000):
    a.detect(f"10.9.{i // 250}.{i % 250}", "DoS", 0.75, 0, 2000)
    a.detect(f"10.8.{i // 250}.{i % 250}", "PortScan", 0.95, 0, 2000)
for t in (2001, 2002, 2003):
    a.detect("10.0.0.7", "PortScan", 0.95, 0, t)
assert calls == [("10.0.0.7", "PortScan")] and len(logs) == 20
a.expire(2005)
assert len(logs) == 20                             # fenetre pas finie
a.expire(2010)
assert logs[20:] == [(None, 4990), (None, 4992)]
a.detect("10.0.0.8", "DoS", 0.75, 0, 2011)
assert len(logs) == 23                             # nouvelle fenetre

# option --scores : une ligne par flux, Normal compris, probabilites qui somment a 1
out = os.path.join(tempfile.mkdtemp(), "scores.csv")
flows = pd.read_csv(ROOT / "models" / "sample_flows.csv").drop(columns="expected")
flows["src_ip"], flows["dst_ip"], flows["_start"] = "10.1.1.1", responder.SERVER, 1.8e9
sensor = Sensor(lambda *a, **k: None, lambda *a, **k: None, scores=out)
sensor.handle(flows.to_dict("records"), 1.8e9)
rows = list(csv.DictReader(open(out)))
assert len(rows) == len(flows) == 40
assert {r["label"] for r in rows} == {"Normal", "PortScan", "BruteForceSSH", "DoS"}
assert all(abs(sum(float(r["p_" + c]) for c in sensor.classes) - 1) < 0.01 for r in rows)

# thread de capture mort : le capteur doit s'arreter (systemd le relance), pas continuer a l'aveugle
import sensor as sensor_module
errors = []
responder.log = lambda action, **f: errors.append(action)
Sensor.sniffer = lambda self, **k: SimpleNamespace(start=lambda: None, stop=lambda: None, thread=SimpleNamespace(is_alive=lambda: False))
sys.argv = ["sensor.py"]
try:
    sensor_module.main()
    raise AssertionError("SystemExit attendu")
except SystemExit as e:
    assert e.code == 1 and errors[-1] == "error"
print("OK")
