#!/usr/bin/env python3
"""HybridShield : lit eve.json et bloque les attaquants dans le set nftables `blacklist`."""
import fcntl
import ipaddress
import json
import os
import subprocess
import tempfile
import time
from contextlib import contextmanager

EVE = "/var/log/suricata/eve.json"
LOG = "/var/log/hybridshield/responder.jsonl"
STATE = "/var/lib/hybridshield/offences.json"  # {ip: [horodatages des blocs]}, independant de la rotation du journal
SERVER = "192.168.122.50"
NEVER = {"192.168.122.1", SERVER}  # doublon volontaire de la liste blanche nftables
SET = ["inet", "hybridshield", "blacklist"]
DURATIONS = [600, 3600, 86400]     # 1re, 2e, 3e infraction et suivantes (s)
MEMORY = 86400                     # une infraction est oubliee apres 24 h
# Seuil de predict_proba par classe, partage par decide() et le capteur ML. Decision du 2026-12-19 revue apres les
# tests de bout en bout (2026-12-22) : deux seuils. PortScan 0,9 (scans 0,98-0,99). BruteForceSSH 0,8, PROVISOIRE : hydra lent
# 0,803-1,0, mais un SSH normal a atteint 0,788 (2026-12-19) ; a confirmer avec plus de trafic normal.
# DoS : ne bloque jamais, le seuil ne sert qu'a journaliser skip_spoofable.
ML_THRESHOLDS = {"PortScan": 0.9, "BruteForceSSH": 0.8, "DoS": 0.7}

# sid -> classe du contrat ML. Une regle absente d'ici ne bloque jamais (ex. ET DROP/CINS :
# elles se declenchent sur les sources usurpees d'un SYN flood).
BLOCK_SIDS = {2006546: "BruteForceSSH", 1000001: "PortScan", 1000002: "PortScan", 1000003: "BruteForceSSH", 1000004: "DoS"}
ALERT_SIDS = {2001219: "BruteForceSSH"}  # 5 SYN en 120 s : un client normal l'atteint (2 scp + 1 ssh, 2026-12-22), alerte sans blocage
SPOOFABLE_SIDS = {1000005}         # volume par destination : limite nftables, aucune IP bloquee


def nft(verb, element):
    return subprocess.run(["nft", verb, "element", *SET, "{ %s }" % element],
                          capture_output=True, text=True, timeout=5)


def log(action, **fields):
    entry = {"ts": time.time(), "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "action": action, **fields}
    with open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


def _load():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}  # shortcut: un fichier corrompu remet la memoire a zero, a durcir si ca arrive


def offences(ip):
    """Blocages de cette IP dans les dernieres 24 h (lecture sans verrou : l'ecriture est atomique)."""
    return sum(time.time() - t < MEMORY for t in _load().get(ip, []))


@contextmanager
def locked():
    """Verrou inter-processus (responder + capteur) : fichier a part, car os.replace change l'inode de STATE."""
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE + ".lock", "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def record(ip):
    """Ajoute un blocage, purge ce qui a plus de 24 h, ecrit en atomique (a appeler sous locked())."""
    now = time.time()
    state = {k: [t for t in v if now - t < MEMORY] for k, v in _load().items()}
    state = {k: v for k, v in state.items() if v}
    state.setdefault(ip, []).append(now)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(STATE))
    with os.fdopen(fd, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE)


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
        if not confidence >= ML_THRESHOLDS.get(label, 2.0):  # classe inconnue : jamais atteint
            return
        if label == "DoS":  # un flux SYN seul ne prouve pas l'adresse source
            return log("skip_spoofable", **info)
    if ip in NEVER:
        return log("skip_whitelist", **info)
    with locked():  # lecture du compteur + blocage + enregistrement : un seul processus a la fois
        # Suricata voit encore les paquets bloques : pas une nouvelle infraction.
        if nft("get", ip).returncode == 0:
            return
        duration = DURATIONS[min(offences(ip), len(DURATIONS) - 1)]
        result = nft("add", "%s timeout %ds" % (ip, duration))
        if result.returncode:
            return log("error", error=result.stderr.strip(), **info)
        record(ip)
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
    if sid in ALERT_SIDS:
        return log("alert", ip=src, label=ALERT_SIDS[sid], confidence=1.0, source="suricata", reason=reason, sid=sid)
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
