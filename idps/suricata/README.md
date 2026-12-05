# Suricata (mode IDS) sur srv-cible

Debian 13, Suricata 7, af-packet sur `enp1s0`. `hybridshield.yaml` surcharge la configuration Debian, `local.rules` contient nos signatures.

## Installation

Sur srv-cible, depuis le dossier contenant ces fichiers :

```bash
sudo apt update && sudo apt install -y suricata suricata-update jq
sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.orig
sudo install -m 644 hybridshield.yaml /etc/suricata/
sudo install -D -m 644 local.rules /etc/suricata/rules/local.rules
grep -q hybridshield /etc/suricata/suricata.yaml || echo 'include: /etc/suricata/hybridshield.yaml' | sudo tee -a /etc/suricata/suricata.yaml
sudo suricata-update                      # ET Open
sudo suricata -T -c /etc/suricata/suricata.yaml -v
sudo systemctl enable suricata && sudo systemctl restart suricata
sudo tail -n 20 /var/log/suricata/suricata.log
```

## Faux positif connu

La boucle `curl` du test normal déclenche la règle ET Open 2002825 (`ET INFO POSSIBLE Web Crawl using Curl`). Elle est supprimée pour l'hôte seulement ; depuis Kali elle alerte toujours.

```bash
echo 'suppress gen_id 1, sig_id 2002825, track by_src, ip 192.168.122.1' | sudo tee -a /etc/suricata/threshold.config
sudo systemctl restart suricata
```

## Choix (rapport 4.2)

- **IDS af-packet, host-based** : écoute `enp1s0` sans toucher au trafic, aucun risque de coupure pendant la mise au point.
- **Fichier de surcharge** : une seule ligne ajoutée au `suricata.yaml` d'origine, changements lisibles et versionnés.
- **HOME_NET = 192.168.122.50/32** : seul le serveur est protégé ; Kali et l'hôte sont externes.
- **EVE JSON (alert + flow)** + `fast.log` pour la lecture rapide ; `community-id` pour corréler avec les flux du module ML.
- **checksum désactivé** : les paquets venant de l'hôte via virtio peuvent avoir un checksum partiel.
- **2 Go de RAM** : profil de détection `medium`, memcaps flow 128 Mo (64 Mo saturait sous flood usurpé), stream 64 Mo, réassemblage 128 Mo (ce sont des plafonds par composant, pas la consommation totale).

## Seuils

`threshold: type both` = une alerte par fenêtre, dès que le compte est atteint. Tous les motifs comptent les SYN (`flags:S,CE`).

| sid | Détection | Seuil | Justification |
|---|---|---|---|
| 1000001 | Scan rapide, ports autres que 22/80 | 20 SYN / 60 s / source | `nmap -sS` envoie ~1000 SYN en quelques secondes ; un client légitime ne vise que 22/80 |
| 1000002 | Scan lent | 10 SYN / 300 s / source | `-T1` = une sonde / 15 s, soit 20 par fenêtre ; alerte après ~150 s |
| 1000003 | Brute force SSH | 5 SYN vers 22 / 60 s / source | capture hydra `-t 4` : 5 connexions en 0,34 s, la 8e après 19 s ; test normal : environ 4 connexions par minute |
| 1000004 | SYN flood, source unique | 500 SYN vers 80 / 10 s / source | `-i u100` ≈ 10 000 SYN/s ; très au-dessus d'un navigateur |
| 1000005 | SYN flood, sources usurpées | 2000 SYN vers 80 / 10 s / destination | couvre `--rand-source` ; l'IP source ne doit pas être bloquée |

Limites : un scan rapide déclenche aussi 1000002 ; un scan plus lent que ~1 sonde / 30 s (`-T0`) passe sous le seuil ; 5 connexions SSH en une minute depuis l'hôte alerteraient (marge d'une seule connexion : l'hôte doit être en liste blanche dans nftables) ; un brute force `-t 1` serait détecté plus tard.

## Tests

Sur srv-cible, remettre à zéro puis suivre :

```bash
sudo systemctl restart suricata          # remet les compteurs de seuil à zéro (attendre "Engine started")
sudo truncate -s 0 /var/log/suricata/fast.log /var/log/suricata/eve.json
sudo tail -f /var/log/suricata/fast.log
```

| Test | Commande (Kali) | sid attendus |
|---|---|---|
| Scan rapide | `sudo nmap -sS -n 192.168.122.50` | 1000001, 1000002 |
| Scan lent (~5 min) | `sudo nmap -sS -n -T1 -p 20-40 192.168.122.50` | 1000002 seul |
| Brute force | `hydra -l admin -P liste.txt -t 4 ssh://192.168.122.50` | 1000003 |
| SYN flood | `sudo timeout 30 hping3 -S -p 80 -i u100 192.168.122.50` | 1000004, 1000005 |

SYN flood : sur srv-cible, `sudo sysctl -w net.ipv4.tcp_syncookies=0` avant, `=1` après.

Trafic normal (depuis l'hôte), aucune alerte attendue :

```bash
for i in $(seq 50); do curl -s -o /dev/null http://192.168.122.50/; sleep 0.2; done
for i in 1 2 3; do ssh srv@192.168.122.50 true; sleep 15; done
scp README.md srv@192.168.122.50:/tmp/
```

Lecture des résultats (srv-cible) :

```bash
E=/var/log/suricata/eve.json
# alertes par signature et source
sudo jq -r 'select(.event_type=="alert") | "\(.alert.signature_id) \(.src_ip) \(.alert.signature)"' $E | sort | uniq -c
# détail horodaté de nos règles
sudo jq -c 'select(.event_type=="alert" and .alert.signature_id>=1000001 and .alert.signature_id<=1000005) | {timestamp,src_ip,dest_port,sid:.alert.signature_id}' $E
# alertes impliquant l'hôte (faux positifs)
sudo jq -c 'select(.event_type=="alert" and (.src_ip=="192.168.122.1" or .dest_ip=="192.168.122.1"))' $E
# flux par source
sudo jq -r 'select(.event_type=="flow") | .src_ip' $E | sort | uniq -c
# paquets perdus
sudo grep -E 'capture.kernel_(packets|drops)' /var/log/suricata/stats.log | tail -2
```

Rejouer les captures du labo (hors service, résultats dans un dossier séparé) :

```bash
mkdir -p /tmp/replay && sudo suricata -r 03_bruteforce_ssh.pcap -c /etc/suricata/suricata.yaml -l /tmp/replay -k none && cat /tmp/replay/fast.log
```

## Résultats mesurés (srv-cible, Suricata 7.0.10, 53 632 règles, 2026-12-04)

Logs remis à zéro avant chaque test (`source test.sh`, puis `fresh` et `result`).

| Test | Alertes locales | Alertes ET Open |
|---|---|---|
| Trafic normal (hôte) | 0 | 0 |
| Scan rapide | 1000001 ×1, 1000002 ×1 | 5 |
| Scan lent `-T1` | 1000002 ×1 | 0 |
| Brute force SSH | 1000003 ×3 | 7 |
| SYN flood, source unique | 1000004 ×3, 1000005 ×3 | 0 |
| SYN flood `--rand-source` | 1000005 ×2 | 430 |

Aucune perte de paquets signalée (`capture.kernel_drops` absent). Délai de détection du brute force : environ 0,45 s (une mesure).

Points ouverts : `eve.json` grossit vite sous flood (130 Mo observés après les tests de flood) ; avec des sources usurpées, ne jamais bloquer par IP source.

## Passage en IPS (tâche suivante)

La section `nfq` est déjà prête (`fail-open: yes`). Il restera à lancer Suricata avec `-q 0` (override systemd) et à ajouter une règle nftables `queue num 0 bypass` qui exempte 192.168.122.1.
