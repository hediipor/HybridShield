# Capteur ML temps réel

`sensor.py` capture les flux sur `enp1s0` avec **cicflowmeter 0.4.0 + `dataset/cfm_patch.py`** (importé avant tout flux, dans le même processus), les convertit avec `dataset.feature_mapping.to_model_frame` (même prétraitement qu'à l'entraînement), puis classe chaque flux avec le Random Forest (`models/`). Les décisions passent par `responder.decide()`, comme Suricata.

## Choix de conception
- **Émission des flux** : cicflowmeter 0.4.0 n'émet un flux qu'après 240 s d'inactivité (inutilisable en direct). `Session.garbage_collect` émet un flux après `--idle` s sans paquet (5 par défaut) ou 90 s de durée. Les features ne changent pas. Mesuré sur le PCAP brute force : à 2 s les connexions hydra sont coupées à leurs pauses (48,8 % des flux >= 0,7) ; à 5 s on retrouve exactement l'émission d'origine (97,7 %), et au-delà rien ne change. Le délai de détection inclut ces 5 s. Le double comptage du 1er paquet n'est **pas** corrigé : le modèle a été entraîné avec.
- **Prédiction** : `predict_proba` puis argmax (identique à `predict()`, comme `models/test_pipeline.py`) : un seul passage dans la forêt.
- **Règles** : seuils PortScan 0,9 et BruteForceSSH 0,8, provisoire (2026-12-22 : l'hydra lent score dès 0,803, le SSH normal a atteint 0,788) dans `responder.ML_THRESHOLDS` (utilisé par `decide()` et le capteur) ; un DoS ML ne bloque jamais (`skip_spoofable`, seuil 0,7 seulement pour le journal). `decide()` n'est appelé qu'après 3 flux suspects de la même IP et du même label dans la fenêtre de la classe : PortScan 10 s, BruteForceSSH 180 s (`WINDOWS` dans `sensor.py` ; hydra produit peu de flux, longs). Les autres détections (sous le seuil, ou pas encore agrégées) sont écrites `alert` dans `responder.jsonl` à partir de 0,7 (`ALERT_FLOOR`, décision du 2026-12-19 amendée) ; en dessous, rien n'est journalisé : le SSH normal est étiqueté BruteForceSSH vers 0,57 et remplirait le journal de fausses alertes.
- **Anti-spam** : après un appel à `decide()`, la paire (IP, label) est muette pendant la fenêtre de sa classe (sinon un SYN flood écrirait ~300 000 lignes). Contre un flood à sources usurpées (une IP par paquet), les lignes `alert` sont aussi limitées à 10 par label en 10 s, toutes IP confondues, suivies d'une ligne de résumé (`ip` vide, `count` = alertes non écrites). Le blocage n'est pas concerné.
- Seul le trafic vers 192.168.122.50 est analysé (comme le responder).

## Installation (srv-cible)
```bash
sudo apt install -y python3-venv libpcap-dev tcpdump     # tcpdump : filtre BPF de scapy
python3 -m venv ~/hs-venv && ~/hs-venv/bin/pip install -r ~/HybridShield/models/requirements.txt
cd ~/HybridShield && PYTHONPATH=. ~/hs-venv/bin/python models/test_pipeline.py
~/hs-venv/bin/python idps/sensor/test_sensor.py                    # agrégation, sans réseau
sudo cp idps/responder/responder.py /opt/hybridshield/responder.py && sudo systemctl restart hybridshield-responder
sudo cp idps/sensor/hybridshield-sensor.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now hybridshield-sensor
```
Le service lit le dépôt dans `/home/srv/HybridShield` et le venv `/home/srv/hs-venv` (chemins à adapter dans l'unité).

## Scores de tous les flux (réglage des seuils)
`sensor.py --scores /var/log/hybridshield/scores.csv` ajoute une ligne par flux, Normal compris (`time, src_ip, src_port, dst_port, label, p_<classe>...`). À activer seulement pour mesurer (ajouter l'option à `ExecStart`, ou lancer à la main service arrêté) : le fichier grossit sans limite. Sert à mesurer la distribution des scores des sessions SSH normales.

## Procédure de test
1. **Hors ligne** (même code, horloge = temps des paquets) :
   `cd ~/HybridShield && ~/hs-venv/bin/python idps/sensor/replay.py pcaps/01_normal.pcap Normal pcaps/02_portscan.pcap PortScan pcaps/03_bruteforce_ssh.pcap BruteForceSSH pcaps/04_synflood.pcap DoS`
   Comparer avec le tableau « Pipeline exporté » de `models/model_card.md` (mêmes colonnes p >= 0,5 ... 0,95 ; Normal = flux qui déclencheraient une alerte).
2. **En direct** : vider/noter `responder.jsonl`, lancer chaque attaque depuis Kali (nmap -sS -p-, hydra, hping3 -S -p 80 -i u100), puis trafic normal depuis l'hôte (curl, ssh, scp) et une vraie session SSH depuis une machine non blanchie. Relever les lignes `alert` / `block` / `skip_*` (`jq -c 'select(.source=="ml")' /var/log/hybridshield/responder.jsonl`).
3. **Délai** : `ts` de la 1re ligne ML − premier paquet de l'attaque (`flow_start` = début du 1er flux détecté).
4. **Ressources** : `top -b -n 30 -d 1 -p $(pgrep -d, -f "sensor.py|suricata")` pendant chaque attaque.

## Mesures (2026-12-19, srv-cible 2 Go, capteur `--idle 5`)
**Prises avec les anciens réglages** (seuils PortScan 0,7 / BruteForceSSH 0,8, 3 flux en 10 s pour toutes les classes) ; à refaire avec seuil 0,9 et fenêtre SSH de 120 s, surtout le délai hydra.
Hors ligne (`replay.py`, % de flux avec p >= seuil) : Normal 211 flux, 1,42 % >= 0,7 et 0 % >= 0,8 (carte : 1,46 / 0) ; PortScan 65 644 flux (comme la carte), 99,99 % >= 0,7 ; BruteForceSSH 43 flux, 97,7 % >= 0,8 ; DoS 1 007 641 flux, 100 %. Les colonnes >= 0,8 de la carte pour PortScan et DoS (0,10 % et 1,5 %) ne sont pas reproduites, ni par le capteur ni par cicflowmeter d'origine (`stock_check.py`) : à vérifier avec Zeineb.

En direct (Kali 192.168.122.10, hôte 192.168.122.1 blanchi) :

| Test | Détection | Fausses alertes | Délai 1er flux -> décision ML | Capteur CPU moy/max, RAM | Suricata CPU moy/max, RAM |
|---|---|---|---|---|---|
| PortScan `-p-`, Suricata arrêté | block ML p=0,99 | 0 | 6 s | non mesuré | - |
| PortScan `-p-`, Suricata actif | Suricata bloque en ~1 s (ML jamais appelé) | 0 | ML : 5,6 s (alerts seulement) | 7 % / 28 %, 241 Mo | 2 % / 14 %, 564 Mo |
| BruteForceSSH (hydra -t 4), Suricata arrêté | block ML p=1,0, mot de passe non trouvé (~40/201 essais) | 0 | 27 s (la connexion doit se terminer) | 1 % / 8 %, 216 Mo | - |
| SYN flood (496 042 SYN en 60 s, ~8 300/s), Suricata actif | Suricata bloque (22:07:04) | 0 | - | 78 % / 103 %, 336 Mo | 8 % / 14 %, 621 Mo |
| SYN flood 30 s, Suricata arrêté | 3 `skip_spoofable` DoS, aucun blocage (voulu) | 0 | 6,1 s | 53 % / 104 %, 335 Mo | - |
| Normal depuis l'hôte (150 curl, ssh, scp) | aucun blocage | 3 `alert` sur 192.168.122.1 (0,70 SSH, 0,66 SSH, 0,62 DoS), 0 blocage | - | 4 % / -, 226 Mo | - |
| Vraie session SSH depuis Kali (non blanchi) | aucun blocage | 1 `alert` BruteForceSSH p=0,788 (seuil 0,8) | - | 9 % / 77 %, 338 Mo | 1 % / 3 %, 622 Mo |

## Scores du SSH normal (option `--scores`, 81 flux vers le port 22, sessions courtes depuis Kali)
| p_BruteForceSSH, SSH normal | Valeur |
|---|---|
| Maximum | 0,730 |
| Médiane | 0,565 |
| Flux > 0,7 / > 0,8 / > 0,9 | 4 / 0 / 0 |
| Étiquetés BruteForceSSH / Normal | 66 / 15 |

Marge de 0,17 entre le pire flux normal et le seuil 0,9 (hydra : 1,0 en direct, 93,0 % des flux du PCAP >= 0,9). Échantillon limité : un seul client, un seul type de session (3 commandes courtes avec pauses), ni saisie interactive ni gros `scp`. Les mesures de détection ci-dessus restent celles des anciens réglages ; à refaire dans les tests de bout en bout.

## Limites constatées
- **Saturation** : le capteur (scapy, Python pur) traite ~560 paquets/s (PCAP DoS : 1 785 s pour 164 s de trafic) ; face à ~8 300 SYN/s il sature un cœur et le noyau perd des paquets. Le SYN flood reste du ressort de Suricata + nftables.
- **Délai** : >= 5 s (inactivité) et le flux doit être terminé ; 27 s pour hydra. L'IPS en < 5 s repose sur Suricata ; le ML est une seconde ligne.
- **Faux positifs** : la première session SSH mesurée a atteint 0,788 (seuil de l'époque : 0,8), mais 81 flux SSH normaux ont ensuite donné au plus 0,730 (voir ci-dessus). Aucun flux normal n'a atteint le seuil, donc l'agrégation n'a rien arrêté dans ces tests : le seul garde-fou mesuré est le seuil (marge de 0,012 avec 0,8, 0,11 avec 0,9).
- Après un blocage, nmap retransmet ses SYN : ces flux sont étiquetés DoS (p ~ 0,7) ; le capteur se tait pour les IP déjà dans le set `blacklist`.
