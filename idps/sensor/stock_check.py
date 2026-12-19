#!/usr/bin/env python3
"""Diagnostic : meme PCAP, flux emis a la facon d'origine de cicflowmeter (tout vide a la fin), meme modele.
Si les % different de replay.py, c'est la regle d'emission (--idle) qui change les features.
Usage : python idps/sensor/stock_check.py pcaps/02_portscan.pcap PortScan ..."""
import os
import sys
import tempfile

import pandas as pd
from sensor import FEATURES, ID_TO_CLASS, ROOT, to_model_frame  # importe cfm_patch avant cicflowmeter
import joblib
from cicflowmeter.sniffer import create_sniffer

pipe = joblib.load(ROOT / "models" / "hybridshield_pipeline.joblib")
for path, expected in zip(sys.argv[1::2], sys.argv[2::2]):
    out = tempfile.mktemp(suffix=".csv")
    sniffer, session = create_sniffer(path, None, "csv", out)
    sniffer.start()
    sniffer.join()
    session.flush_flows()
    df = pd.read_csv(out)
    os.remove(out)
    df = df[df["dst_ip"] == "192.168.122.50"]
    proba = pipe.predict_proba(to_model_frame(df, FEATURES))
    names = [ID_TO_CLASS[int(c)] for c in pipe.classes_]
    col = names.index(expected) if expected != "Normal" else None
    score = proba[:, col] if col is not None else proba[:, [i for i, n in enumerate(names) if n != "Normal"]].max(1)
    print(f"\n{path} ({expected}) : {len(df)} flux (emission d'origine)")
    print("  % p >= " + " | ".join(f"{t}: {100 * (score >= t).mean():.2f}" for t in (0.5, 0.7, 0.8, 0.9, 0.95)))
