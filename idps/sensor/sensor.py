#!/usr/bin/env python3
"""HybridShield : capteur ML temps reel. cicflowmeter 0.4.0 (+ cfm_patch) -> Random Forest -> decide().

Usage : sensor.py [--iface enp1s0] [--idle 5] [--scores scores.csv]   (la relecture d'un PCAP est dans replay.py)
"""
import argparse
import csv
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "idps" / "responder")]  # dataset/ et responder.py (python -I ignore PYTHONPATH)

import joblib                                   # noqa: E402
import pandas as pd                             # noqa: E402
import dataset.cfm_patch                        # noqa: E402,F401  AVANT toute creation de flux
from cicflowmeter.flow_session import FlowSession  # noqa: E402
from scapy.sendrecv import AsyncSniffer         # noqa: E402
from dataset.feature_mapping import to_model_frame  # noqa: E402
import responder                                # noqa: E402

META = json.loads((ROOT / "models" / "features.json").read_text(encoding="utf-8"))
FEATURES = META["features_order"]
ID_TO_CLASS = {int(k): v for k, v in META["id_to_class"].items()}
MIN_FLOWS = 3  # flux suspects (meme IP, meme label) avant decide(), dans la fenetre de la classe (s) :
WINDOWS = {"PortScan": 10, "BruteForceSSH": 180, "DoS": 10}  # hydra -W 10 : un flux toutes les 80 s, donc 3 flux en 160 s
ALERT_FLOOR = 0.7  # sous ce score, rien n'est journalise : le SSH normal sort BruteForceSSH vers 0,57 (66 flux sur 81)
ALERT_MAX, ALERT_WINDOW = 10, 10  # au plus 10 lignes "alert" par label en 10 s, toutes IP confondues, puis une ligne de resume (flood usurpe)


class Session(FlowSession):
    """cicflowmeter n'emet un flux qu'apres 240 s d'inactivite : inutilisable en temps reel.
    On ne change que la regle d'emission (inactivite courte), pas le calcul des features."""
    idle = 5

    def __init__(self):
        super().__init__(output_mode="csv", output=os.devnull)
        self.out = []
        self.output_writer = SimpleNamespace(write=self.out.append)

    def garbage_collect(self, latest_time):  # appele par process() (FIN, 1000 paquets) et par tick()
        for k, flow in list(self.flows.items()):
            if (latest_time is None or float(latest_time) - float(flow.latest_timestamp) >= self.idle
                    or flow.duration >= 90):
                data = flow.get_data()
                data["_start"] = float(flow.start_timestamp)
                self.out.append(data)
                del self.flows[k]


class Aggregator:
    """Seuil par classe + 3 flux dans la fenetre de la classe avant decide(). Le reste est journalise "alert" des 0,7."""

    def __init__(self, decide, log):
        self.decide, self.log = decide, log
        self.recent = defaultdict(deque)  # (ip, label) -> instants des flux suspects
        self.blocked = set()              # IP deja dans le set nftables : le capteur voit encore ses paquets, on se tait
        self.mute = {}                    # (ip, label) -> pas de nouvel appel avant (evite 300 000 lignes pendant un flood)
        self.burst = {}                   # label -> [debut de la fenetre, nombre d'alertes]

    def detect(self, ip, label, conf, start, now):
        key = (ip, label)
        if ip in self.blocked or now < self.mute.get(key, 0):
            return
        info = dict(flow_start=datetime.fromtimestamp(start).astimezone().isoformat())
        reason = f"ML {label} p={conf:.2f}"
        window = WINDOWS[label]
        if conf >= responder.ML_THRESHOLDS[label]:
            q = self.recent[key]
            q.append(now)
            while q[0] < now - window:
                q.popleft()
            if len(q) >= MIN_FLOWS:
                q.clear()
                self.mute[key] = now + window
                return self.decide(ip, label, conf, "ml", f"{reason} ({MIN_FLOWS} flux en {window} s)", **info)
        if conf < ALERT_FLOOR:
            return
        burst = self.burst.setdefault(label, [now, 0])
        burst[1] += 1
        if burst[1] > ALERT_MAX:  # seul le journal est limite : decide() a deja ete evalue plus haut
            return
        self.log("alert", ip=ip, label=label, confidence=round(conf, 4), source="ml", reason=reason, sid=None, **info)

    def expire(self, now):  # memoire bornee meme sous flood avec IP usurpees
        for k in [k for k, t in self.mute.items() if t < now]:
            del self.mute[k]
        for k in [k for k, q in self.recent.items() if not q or q[-1] < now - WINDOWS[k[1]]]:
            del self.recent[k]
        for label, (start, n) in list(self.burst.items()):
            if now - start >= ALERT_WINDOW:
                del self.burst[label]
                if n > ALERT_MAX:
                    self.log("alert", ip=None, label=label, confidence=None, source="ml", sid=None, count=n - ALERT_MAX,
                             reason=f"ML {label} : {n - ALERT_MAX} autres alertes en {now - start:.0f} s (journal limite)")


def blocked_ips():
    """IP actuellement dans le set `blacklist` (un appel nft par seconde)."""
    try:
        out = subprocess.run(["nft", "list", "set", *responder.SET], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return set(re.findall(r"\d+\.\d+\.\d+\.\d+", out))


class Sensor:
    def __init__(self, decide, log, idle=5, offline=False, blocked=set, scores=None):
        self.pipe = joblib.load(ROOT / "models" / "hybridshield_pipeline.joblib")
        self.agg, self.get_blocked = Aggregator(decide, log), blocked
        self.session = Session()
        self.session.idle = idle
        self.offline, self.lock, self.last = offline, threading.Lock(), 0
        self.on_flow = None  # replay.py : observe chaque flux (label, probas)
        self.scores = None
        if scores:  # option de test : score de TOUS les flux, Normal compris (pour regler les seuils)
            new = not os.path.exists(scores) or os.path.getsize(scores) == 0
            self.scores = open(scores, "a", newline="")
            self.scores_csv = csv.writer(self.scores)
            self.classes = [ID_TO_CLASS[int(c)] for c in self.pipe.classes_]
            if new:
                self.scores_csv.writerow(["time", "src_ip", "src_port", "dst_port", "label", *("p_" + c for c in self.classes)])

    def on_packet(self, pkt):
        with self.lock:
            self.session.process(pkt)
        if self.offline and pkt.time - self.last >= 1:  # horloge = temps des paquets, comme time.time() en direct
            self.last = float(pkt.time)
            self.tick(float(pkt.time))

    def tick(self, now):
        """Emet les flux termines, les classe, applique les regles. now=None : vide tout (fin de PCAP)."""
        with self.lock:
            self.session.garbage_collect(now)
            flows, self.session.out = self.session.out, []
        self.agg.blocked = self.get_blocked()
        if flows:
            self.handle(flows, now if now is not None else time.time())
        self.agg.expire(now if now is not None else time.time())

    def handle(self, flows, now):
        df = pd.DataFrame(flows)
        df = df[df["dst_ip"] == responder.SERVER]  # comme le responder : seulement le trafic vers le serveur
        if df.empty:
            return
        proba = self.pipe.predict_proba(to_model_frame(df, FEATURES))  # == predict() : argmax, comme models/test_pipeline.py
        best = proba.argmax(1)
        for ip, sport, dport, start, i, p in zip(df["src_ip"], df["src_port"], df["dst_port"], df["_start"], best, proba):
            label = ID_TO_CLASS[int(self.pipe.classes_[i])]
            if self.scores:
                self.scores_csv.writerow([datetime.fromtimestamp(start).astimezone().isoformat(), ip, sport, dport, label, *(f"{x:.4f}" for x in p)])
            if self.on_flow:
                self.on_flow(label, {ID_TO_CLASS[int(c)]: x for c, x in zip(self.pipe.classes_, p)})
            if label != "Normal":
                self.agg.detect(ip, label, float(p[i]), start, now)
        if self.scores:
            self.scores.flush()

    def sniffer(self, iface=None, pcap=None):
        kw = dict(offline=pcap) if pcap else dict(iface=iface)
        return AsyncSniffer(filter="ip and (tcp or udp)", prn=self.on_packet, store=False, **kw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="enp1s0")
    ap.add_argument("--idle", type=float, default=5, help="s sans paquet avant d'emettre un flux")
    ap.add_argument("--scores", help="TEST : ajoute le score de chaque flux (Normal compris) a ce fichier CSV")
    a = ap.parse_args()
    sensor = Sensor(responder.decide, responder.log, idle=a.idle, blocked=blocked_ips, scores=a.scores)
    sniffer = sensor.sniffer(iface=a.iface)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    responder.log("sensor_start", iface=a.iface, idle=a.idle)
    sniffer.start()
    try:
        while True:
            time.sleep(1)
            if not sniffer.thread.is_alive():  # sinon le service reste "active" mais aveugle ; systemd relance
                responder.log("error", error="capteur ML : capture arretee")
                sys.exit(1)
            sensor.tick(time.time())
    finally:
        sniffer.stop()


if __name__ == "__main__":
    main()
