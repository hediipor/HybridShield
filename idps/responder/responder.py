#!/usr/bin/env python3
"""HybridShield : lit eve.json et bloque les attaquants dans le set nftables `blacklist`."""
import ipaddress
import json
import os
import subprocess
import time

EVE = "/var/log/suricata/eve.json"
LOG = "/var/log/hybridshield/responder.jsonl"
SERVER = "192.168.122.50"
NEVER = {"192.168.122.1", SERVER}  # doublon volontaire de la liste blanche nftables
SET = ["inet", "hybridshield", "blacklist"]
DURATIONS = [600, 3600, 86400]     # 1re, 2e, 3e infraction et suivantes (s)
MEMORY = 86400                     # une infraction est oubliee apres 24 h
ML_THRESHOLD = 0.9

# sid -> classe du contrat ML. Une regle absente d'ici ne bloque jamais (ex. ET DROP/CINS :
# elles se declenchent sur les sources usurpees d'un SYN flood).
BLOCK_SIDS = {2001219: "BruteForceSSH", 2006546: "BruteForceSSH", 1000001: "PortScan", 1000002: "PortScan", 1000003: "BruteForceSSH", 1000004: "DoS"}
SPOOFABLE_SIDS = {1000005}         # volume par destination : limite nftables, aucune IP bloquee


def nft(verb, element):
    return subprocess.run(["nft", verb, "element", *SET, "{ %s }" % element],
                          capture_output=True, text=True, timeout=5)


def log(action, **fields):
    entry = {"ts": time.time(), "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "action": action, **fields}
    with open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


def offences(ip):
    """Blocages passes de cette IP, relus dans le journal (survit aux redemarrages)."""
    count = 0
    try:
        with open(LOG) as f:
            for line in f:
                try:
                    e = json.loads(line)
                    count += e["action"] == "block" and e["ip"] == ip and time.time() - e["ts"] < MEMORY
                except (ValueError, KeyError):
                    continue
    except FileNotFoundError:
        pass
    return count


def decide(ip, label, confidence, source, reason, sid=None, **extra):
    """Point d'entree unique, pour Suricata comme pour le futur module ML."""
    if label == "Normal":
        return
    try:
        ip = str(ipaddress.IPv4Address(ip))
    except ValueError:
        return
    info = dict(ip=ip, label=label, confidence=confidence, source=source, reason=reason, sid=sid, **extra)
    if source == "ml":
        if label not in ("PortScan", "BruteForceSSH", "DoS") or not confidence >= ML_THRESHOLD:
            return
        if label == "DoS":  # un flux SYN seul ne prouve pas l'adresse source
            return log("skip_spoofable", **info)
    if ip in NEVER:
        return log("skip_whitelist", **info)
    # Suricata voit encore les paquets bloques : pas une nouvelle infraction.
    if nft("get", ip).returncode == 0:
        return
    duration = DURATIONS[min(offences(ip), len(DURATIONS) - 1)]
    result = nft("add", "%s timeout %ds" % (ip, duration))
    if result.returncode:
        return log("error", error=result.stderr.strip(), **info)
    log("block", duration=duration, **info)


def handle(line):
    if b'"event_type":"alert"' not in line:  # evite de parser les flux pendant un flood
        return
    try:
        e = json.loads(line)
        sid, src, dst = e["alert"]["signature_id"], e["src_ip"], e["dest_ip"]
        reason = e["alert"]["signature"]
    except (ValueError, KeyError, TypeError):
        return
    if dst != SERVER:
        return
    if sid in SPOOFABLE_SIDS:
        return log("rate_limit_only", ip=None, source="suricata", reason=reason, sid=sid)
    if sid in BLOCK_SIDS:
        decide(src, BLOCK_SIDS[sid], 1.0, "suricata", reason, sid=sid,
               alert_time=e.get("timestamp"), flow_start=e.get("flow", {}).get("start"))


def follow(path, poll=0.1):
    """tail -F : part de la fin, suit les rotations (renommage ou copytruncate)."""
    f, buf, from_end = None, b"", True
    while True:
        if f is None:
            try:
                f = open(path, "rb")
                if from_end:  # ne pas rejouer les anciennes alertes
                    f.seek(0, os.SEEK_END)
            except FileNotFoundError:
                pass
            from_end = False
        chunk = f.readline() if f else b""
        if chunk:
            buf += chunk
            if buf.endswith(b"\n"):
                yield buf
                buf = b""
            continue
        time.sleep(poll)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            continue
        if f and st.st_ino != os.fstat(f.fileno()).st_ino:
            f.close()
            f, buf = None, b""
        elif f and st.st_size < f.tell():
            # shortcut: si le fichier tronque redepasse la position en < 0,1 s, des lignes sont sautees
            f.seek(0)
            buf = b""


if __name__ == "__main__":
    log("start")
    for line in follow(EVE):
        try:
            handle(line)
        except (OSError, subprocess.TimeoutExpired) as err:
            log("error", error=str(err))
