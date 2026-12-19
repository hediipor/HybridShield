#!/usr/bin/env python3
"""Rejoue les PCAP du labo dans exactement le meme code que le capteur (seule l'horloge change : temps des paquets).
Usage depuis la racine : python idps/sensor/replay.py [--idle S] pcaps/01_normal.pcap Normal ...   (paires fichier classe)"""
import resource
import sys
import time
from collections import Counter

from sensor import Sensor, responder

THRESHOLDS = (0.5, 0.7, 0.8, 0.9, 0.95)  # memes colonnes que models/model_card.md


def replay(path, expected, idle=5):
    calls, alerts, preds, hits = [], [], Counter(), Counter()
    sensor = Sensor(lambda ip, label, conf, *a, **k: calls.append((ip, label)),
                    lambda action, **f: alerts.append(action), idle=idle, offline=True)
    n = 0

    def observe(label, probas):
        nonlocal n
        n += 1
        preds[label] += 1
        # Normal : le flux declencherait une alerte ; attaque : proba de la bonne classe
        score = probas[expected] if expected != "Normal" else (max(v for c, v in probas.items() if c != "Normal"))
        for t in THRESHOLDS:
            hits[t] += score >= t and (expected != "Normal" or label != "Normal")
    sensor.on_flow = observe
    t0, s = time.time(), sensor.sniffer(pcap=path)
    s.start()
    s.join()
    sensor.tick(None)
    print(f"\n{path} ({expected}) : {n} flux, predits {dict(preds)}")
    print("  % flux avec p >= " + " | ".join(f"{t}: {100 * hits[t] / max(n, 1):.2f}" for t in THRESHOLDS))
    print(f"  duree {time.time() - t0:.0f} s, RAM max {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} Mo")
    print(f"  decide() appele {len(calls)} fois {dict(Counter(calls))} ; {len(alerts)} alert journalisees")


if __name__ == "__main__":
    args, idle = sys.argv[1:], 5.0
    if args[:1] == ["--idle"]:
        idle, args = float(args[1]), args[2:]
    for path, expected in zip(args[::2], args[1::2]):
        replay(path, expected, idle)
