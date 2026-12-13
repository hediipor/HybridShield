#!/usr/bin/env python3
"""Auto-test sans root ni nftables : python3 test_responder.py"""
import json
import os
import tempfile
from types import SimpleNamespace

import responder as r

tmp = tempfile.mkdtemp()
r.LOG = os.path.join(tmp, "log.jsonl")
blocked = set()


def fake_nft(verb, element):
    ip = element.split()[0]
    if verb == "add":
        blocked.add(ip)
        return SimpleNamespace(returncode=0, stderr="")
    return SimpleNamespace(returncode=0 if ip in blocked else 1, stderr="")


r.nft = fake_nft


def alert(sid, src="192.168.122.10", dst=r.SERVER):
    r.handle(json.dumps({"event_type": "alert", "src_ip": src, "dest_ip": dst,
                         "alert": {"signature_id": sid, "signature": "x"}},
                        separators=(",", ":")).encode())


def entries(action):
    with open(r.LOG) as f:
        return [e for e in map(json.loads, f) if e["action"] == action]


r.log("start")
alert(2400004, "1.2.3.4")          # reputation ET : ignoree
alert(2010935, "1.2.3.4")          # ET port unique : ignoree
alert(1000005, "5.6.7.8")          # sources usurpees : pas de blocage
alert(1000001, "192.168.122.1")    # liste blanche
alert(1000001, dst="8.8.8.8")      # pas vers le serveur
r.decide("192.168.122.10", "DoS", 0.99, "ml", "x")
r.decide("192.168.122.10", "PortScan", 0.5, "ml", "x")
r.decide("192.168.122.10; flush ruleset", "PortScan", 0.99, "ml", "x")
r.handle(b'{"event_type":"alert", broken')
assert not blocked, blocked

for expected in (600, 3600, 86400, 86400):
    alert(1000003)
    alert(1000003)                 # deja bloquee : ignoree
    assert entries("block")[-1]["duration"] == expected
    blocked.clear()                # expiration du blocage
assert len(entries("block")) == 4
r.decide("10.0.0.9", "PortScan", 0.95, "ml", "x")
alert(2006546, "10.0.0.8")
assert {"10.0.0.8", "10.0.0.9"} <= blocked
assert "10.0.0.9" in blocked

# suivi du fichier : rotation par renommage puis troncature
eve = os.path.join(tmp, "eve.json")


def write(data, mode="ab"):
    with open(eve, mode) as f:
        f.write(data)


write(b"ancienne ligne tres longue\n")
lines = r.follow(eve, poll=0)
import threading, time
threading.Timer(0.2, write, [b"a\n"]).start()
assert next(lines) == b"a\n"
os.rename(eve, eve + ".1")
write(b"b\n")
assert next(lines) == b"b\n"
write(b"c\n", "wb")
write(b"", "ab")
os.truncate(eve, 0)
threading.Timer(0.2, write, [b"d\n"]).start()
assert next(lines) == b"d\n"
print("OK")
