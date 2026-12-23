# IPS : blocage automatique (nftables + responder Python)

Suricata détecte (IDS), `responder.py` lit `eve.json` et ajoute l'IP source au set nftables `blacklist` (timeout). Le serveur n'est jamais en coupure : Suricata reste en IDS, le blocage est un filtre nftables séparé.

```
Kali -> Suricata (alerte dans eve.json) -> responder.py -> nft add element ... blacklist -> paquets de Kali rejetés
```

## Fichiers

| Fichier | Rôle |
|---|---|
| `../nftables/hybridshield.nft` | table `inet hybridshield` : set `whitelist` (192.168.122.1), set `blacklist` (timeout 10 min), limite de SYN sur le port 80 |
| `responder.py` | service Python ; point d'entrée unique `decide()` |
| `hybridshield-responder.service` | unité systemd |
| `test_responder.py` | auto-test sans root (`python3 -B test_responder.py` doit afficher `OK`) |

## Règles de décision

- Bloquent (IP source réelle) : sid locaux 1000001, 1000002 (scan), 1000003 (brute force SSH), 1000004 (SYN flood, source unique) et, en renfort, ET 2006546 (SSH, client libssh). ET 2001219 (5 SYN SSH en 120 s) est journalisée `alert` sans bloquer : un client normal l'a déclenchée (2 allers-retours scp + 1 ssh en 75 s). Toute autre règle ET est ignorée (les ET DROP/CINS se déclenchent sur les adresses usurpées d'un flood).
- sid 1000005 (flood, sources usurpées) : aucune IP bloquée ; la limite nftables de SYN sur le port 80 absorbe le flood.
- Durées : 10 min, puis 1 h, puis 24 h (infractions dans les dernières 24 h, mémoire dans `/var/lib/hybridshield/offences.json`, verrouillée par flock, indépendante de la rotation du journal).
- Jamais bloqués : 192.168.122.1 (set nftables, avant la liste noire) et 192.168.122.50 (garde-fou dans le code).
- Journal JSON : `/var/log/hybridshield/responder.jsonl` (champs `time`, `action`, `ip`, `reason`, `sid`, `duration`, `label`, `confidence`, `source`).

## Interface pour le futur module ML

Le module ML appelle la même fonction que Suricata :

```python
from responder import decide
decide(ip, label, confidence, "ml", "raison")   # label : Normal | PortScan | BruteForceSSH | DoS
```

`source="ml"` : bloque seulement si `confidence >= ML_THRESHOLDS[label]` (PortScan 0,9, BruteForceSSH 0,8 (provisoire) : deux seuils depuis les tests de bout en bout du 2026-12-22, car l'hydra lent score dès 0,803 ; le SSH normal a atteint 0,788 au maximum ; DoS 0,7 sert seulement à journaliser `skip_spoofable`) et `label` ∈ {PortScan, BruteForceSSH}. Un label `DoS` venant du ML n'est jamais bloqué par IP (journalisé `skip_spoofable`) : un flux SYN ne prouve pas l'adresse source.

## Installation (srv-cible)

```bash
sudo install -m 644 idps/nftables/hybridshield.nft /etc/hybridshield.nft
echo 'include "/etc/hybridshield.nft"' | sudo tee -a /etc/nftables.conf
sudo nft -c -f /etc/nftables.conf && sudo nft -f /etc/hybridshield.nft
sudo install -D -m 755 idps/responder/responder.py /opt/hybridshield/responder.py
sudo install -m 644 idps/responder/hybridshield-responder.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now hybridshield-responder
```

Secours si on se coupe de SSH (console virt-manager) : `sudo nft delete table inet hybridshield`.

## Rotation de eve.json

`/etc/logrotate.d/suricata` (Debian) utilise `copytruncate` : le responder détecte la troncature (et aussi un renommage) et reprend au début. Vérifié avec `logrotate -f` puis une nouvelle attaque (bloquée normalement). Limite : si le fichier tronqué redépasse la position lue en moins de 0,1 s, quelques lignes sont sautées.

## Procédure de test

Avant chaque test, sur srv-cible : `sudo nft -f /etc/hybridshield.nft` (vide la liste noire et les compteurs), `sudo truncate -s 0 /var/log/hybridshield/responder.jsonl`. Suricata n'alerte qu'une fois par fenêtre de seuil pour une même source : entre deux tests identiques, `sudo systemctl restart suricata`.

Temps de blocage = (horodatage `ts` de l'entrée `block` du journal) − (premier SYN de Kali, relevé sur srv-cible avec
`sudo tcpdump -ni enp1s0 -tt -c1 'src 192.168.122.10 and tcp[tcpflags] & tcp-syn != 0'`) : même horloge, pas de décalage.

| Attaque | Commande (Kali) | Blocage attendu | Mesuré (1 mesure, 2026-12-13) |
|---|---|---|---|
| Brute force SSH | `hydra -l admin -P liste.txt -t 4 ssh://192.168.122.50` | sid 1000003, 10 min | **0,42 s** |
| Scan complet | `sudo timeout 40 nmap -sS -n -p- 192.168.122.50` | sid 1000001, 10 min ; nmap bloqué vers 5 % | **0,04 s** (812 sondes rejetées) |
| Scan par défaut (1000 ports) | `sudo nmap -sS -n 192.168.122.50` | bloqué, mais le scan est déjà fini (0,13 s) | 0,04 s |
| Scan lent | `sudo timeout 360 nmap -sS -n -T1 -p 20-40 192.168.122.50` | sid 1000002, 10 min | **150,26 s** (hors objectif : 10 sondes à 15 s) |
| SYN flood, source unique | `sudo timeout 30 hping3 -S -p 80 -i u100 192.168.122.50` | sid 1000004, 10 min | **0,15 s** (242 319 paquets rejetés ensuite) |
| SYN flood `--rand-source` | `sudo timeout 30 hping3 -S -p 80 -i u100 --rand-source 192.168.122.50` | aucune IP bloquée ; limite nftables | liste noire vide, 219 402 SYN rejetés |
| Récidive | 2 scans `-p-` (Suricata redémarré entre les deux) | 600 s puis 3600 s | confirmé |

SYN flood : `sudo sysctl -w net.ipv4.tcp_syncookies=0` avant, `=1` après.

### Trafic légitime de l'hôte jamais bloqué

Depuis l'hôte (192.168.122.1) : 50 `curl` pendant et hors flood, `scp`, 8 connexions SSH en rafale (`ssh -o BatchMode=yes ... true`).
Résultat : 25/25 réponses 200 pendant le flood `--rand-source` (0,4 à 0,8 ms), `scp` et SSH normaux, 0 entrée `block` ; les alertes 1000003 et 2001219 déclenchées exprès par la rafale SSH sont journalisées `skip_whitelist`.

## Limites connues

- Un scan par défaut (1000 ports) sur un LAN à 0,2 ms se termine avant toute réaction possible ; seul un scan plus long est coupé.
- Le scan lent n'est détecté qu'après ~150 s (seuil de la règle 1000002).
- Les règles sur des SYN seuls peuvent être déclenchées avec une adresse usurpée : un tiers pourrait faire bloquer une IP innocente (sauf 192.168.122.1, protégée).
- La limite de SYN sur le port 80 (200/s, rafale 400) s'applique à tous les clients hors liste blanche, aussi pendant un vrai pic légitime.
- `responder.jsonl` n'est pas pivoté (quelques lignes par blocage) et est relu en entier à chaque décision ; à pivoter si le fichier grossit.
- Alertes dont la destination n'est pas 192.168.122.50 : ignorées.
