#!/usr/bin/env python3
"""Resume des lignes ML de responder.jsonl des N dernieres secondes : python3 ml_report.py 300
Delai = 1re decision (block / skip_*) moins le debut du 1er flux (flow_start) de la meme IP et du meme label."""
import json
import sys
import time
from collections import Counter
from datetime import datetime

since = time.time() - float(sys.argv[1])
rows = [e for e in map(json.loads, open("/var/log/hybridshield/responder.jsonl"))
        if e["ts"] >= since and e.get("source") == "ml"]
print(dict(Counter((e["action"], e.get("label")) for e in rows)))
alerts = [e for e in rows if e["action"] == "alert"]
decisions = [e for e in rows if e["action"] != "alert"]
ts = lambda e: datetime.fromisoformat(e["flow_start"]).timestamp()
if decisions:
    first = min(decisions, key=lambda e: e["ts"])
    same = [ts(e) for e in rows if e["ip"] == first["ip"] and e["label"] == first["label"] and e.get("flow_start")]
    print(f"1re decision : {first['action']} {first['ip']} {first['label']} p={first['confidence']:.2f} "
          f"-> delai {first['ts'] - min(same):.1f} s apres le 1er flux de cette IP/label")
else:
    print("aucune decision (seulement des alert)")
for e in (alerts[:3] + decisions[:3]):
    print(e["time"][11:19], e["action"], e["ip"], e["label"], e["confidence"], e.get("duration", ""))
