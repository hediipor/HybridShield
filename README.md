# HybridShield

> **Status: working in the lab.** Suricata and the ML sensor run side by side and block attackers through the same responder, tested end to end with real attacks.

Hybrid intrusion detection and prevention system (IDS/IPS) for a Linux server. Suricata signatures catch known attack patterns, a machine-learning flow classifier adds a second opinion, and a Python responder blocks attackers automatically with nftables.

![Port scan seen from the attacker side](screenshots/portscan_attacker_conversation.png)

## How it works

```
attacker -> Suricata (IDS, alerts in eve.json) -> responder.py -> nftables blacklist -> attacker's packets dropped
                         flows -> ML classifier --^
```

- **Detection (Suricata 7, IDS mode):** custom rules for fast and slow port scans, SSH brute force and SYN floods from a single or spoofed sources, on top of ET Open. Thresholds and their reasoning are in [idps/suricata/README.md](idps/suricata/README.md).
- **Response (Python + nftables):** `responder.py` tails `eve.json` and adds the source IP to an nftables blacklist with escalating bans (10 min, 1 h, 24 h). A whitelist and in-code safeguards protect the gateway and the server, and floods with spoofed sources are rate-limited instead of blocked by IP. Details in [idps/responder/README.md](idps/responder/README.md).
- **Machine learning (scikit-learn):** a Random Forest pipeline classifies flows as Normal, DoS, PortScan or BruteForceSSH; `sensor.py` runs it live on the server. A One-Class SVM was also trained for unknown traffic, but it is not used live (3.5% detection on unseen attacks). Model card: [models/model_card.md](models/model_card.md).

## Results so far

| Evaluation | Metric |
|---|---|
| CIC-IDS2017 test set | 99.3% macro F1, 0.33% false-positive rate |
| Lab attacks (port scan, SSH brute force, SYN flood) | 94% or more recall on each attack |
| Live fast attacks (full scan, parallel SSH brute force, single-source flood) | blocked in 0.1 to 0.4 s by Suricata |
| Live slow SSH brute force (4 s and 10 s pauses) | blocked in 129 s and 164 s by the ML sensor, no Suricata alert |
| Live normal SSH traffic | 0 blocks over 63 connections |

The lab test set comes from the same captures as part of the training data, so the lab numbers are optimistic. The model card lists every known limit.

## Lab

Two VMs on libvirt: a Debian 13 server running Suricata, and a Kali Linux attacker using Nmap, Hydra and hping3. The recorded captures are in `pcaps/` (normal traffic, port scan, SSH brute force, SYN flood) and can be replayed to check the rules.

## Repository layout

| Folder | Contents |
|---|---|
| `idps/suricata/` | Suricata override config, local rules, test script |
| `idps/responder/` | Blocking service, systemd unit, self-test |
| `idps/nftables/` | nftables table: whitelist, blacklist, SYN rate limit |
| `idps/sensor/` | Live ML sensor, systemd unit, self-test |
| `idps/e2e/` | End-to-end test scripts and results |
| `dashboard/` | Streamlit dashboard reading the responder log |
| `notebooks/` | CIC-IDS2017 exploration, preprocessing, synthetic data, model training |
| `dataset/` | Feature mapping from cicflowmeter to the model's features |
| `models/` | Exported pipeline, feature list, model card, pipeline test |
| `pcaps/`, `screenshots/` | Lab captures and traffic views |

## Getting started

Install Suricata, the rules and the responder on the server by following [idps/suricata/README.md](idps/suricata/README.md), then [idps/responder/README.md](idps/responder/README.md).

Check the responder logic without root:

```sh
python3 -B idps/responder/test_responder.py   # prints OK
```

Check the exported model:

```sh
pip install -r models/requirements.txt
python -m models.test_pipeline
```

The notebooks in `notebooks/` run in order, from `01_exploration_cicids2017.ipynb` to `04_modeles.ipynb`.

## Roadmap

- Faster blocking of slow port scans (60 s window)
- More normal traffic to confirm the thresholds
- More attack types beyond the current four classes

## Tech

Suricata, nftables, Python, scikit-learn, pandas, Jupyter, cicflowmeter, Kali Linux, Debian.

## License

No license yet.
