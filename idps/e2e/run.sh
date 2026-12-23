#!/bin/bash
# Banc de test de bout en bout. A lancer depuis l'HOTE (192.168.122.1, en liste blanche), cles SSH deja en place vers srv-cible et Kali.
#   ./run.sh prep                      verifie les prerequis (ssh, sudo sans mot de passe, outils, services)
#   ./run.sh run <scenario> <mode> <n> un essai ; scenario: scan_full scan_T1 hydra_t4 hydra_t1 hydra_t1_w10 flood flood_rand ; mode: both | ml | suri
#   ./run.sh series <scenario> <mode>  3 essais (n=1..3)
#   ./run.sh repeat [n]                recidive (600 s -> 3600 s -> 86400 s) avec rotation de journal entre les deux
#   ./run.sh normal [n]                ~12 min de trafic SSH/HTTP normal depuis Kali, score de chaque flux dans results/normal_<n>/scores.csv
#   ./run.sh all                       tous les scenarios x les 3 modes x 3 essais
# Sortie : results/<scenario>_<mode>_<n>/ ; puis python3 summarize.py results
set -u
SRV=${SRV:-srv@192.168.122.50}; KALI=${KALI:-kali@192.168.122.10}
T=192.168.122.50; K=192.168.122.10; WORDLIST=${WORDLIST:-/usr/share/wordlists/liste.txt}
OUT=${OUT:-$(dirname "$0")/results}
# connexion SSH reutilisee : sinon le sondage toutes les 2 s declenche la regle Suricata 1000003 (hote en liste blanche, mais bruit)
SSH="ssh -o BatchMode=yes -o ConnectTimeout=5 -o ControlMaster=auto -o ControlPath=/tmp/hs-ssh-%r@%h -o ControlPersist=900"
srv()  { $SSH "$SRV" "$@"; }
kali() { $SSH "$KALI" "$@"; }

attack() { case $1 in
  scan_full)  echo "sudo timeout 120 nmap -sS -n -p- $T";;
  scan_T1)    echo "sudo timeout 400 nmap -sS -n -T1 -p 20-40 $T";;
  hydra_t4)   echo "timeout 120 hydra -l admin -P $WORDLIST -t 4 ssh://$T";;
  hydra_t1)   echo "timeout 400 hydra -l admin -P $WORDLIST -t 1 ssh://$T";;
  hydra_t1_w[0-9]*) echo "timeout 400 hydra -I -l admin -P $WORDLIST -t 1 -W ${1##*_w} ssh://$T";;  # variante : -W N s entre essais (~6 essais par connexion), pour sonder la zone entre le seuil Suricata et la fenetre ML
  flood)      echo "sudo timeout 30 hping3 -S -p 80 -i u100 $T";;
  flood_rand) echo "sudo timeout 30 hping3 -S -p 80 -i u100 --rand-source $T";;
  *) echo "scenario inconnu: $1" >&2; return 1;; esac; }
maxwait() { case $1 in scan_T1|hydra_t1|hydra_t1_w[0-9]*) echo 400;; scan_full|hydra_t4) echo 120;; *) echo 30;; esac; }

prep() {
  srv 'echo srv-ok; sudo -n true && echo sudo-ok; systemctl is-active suricata hybridshield-sensor hybridshield-responder nftables; ls /etc/hybridshield.nft; which tcpdump top' || return 1
  kali "echo kali-ok; sudo -n true && echo sudo-ok; which nmap hydra hping3; ls $WORDLIST; wc -l < $WORDLIST"
}

reset() {  # tout arreter, vider (liste noire, offences.json, journal), puis ne demarrer que ce que le mode demande
  local mode=$1
  srv 'sudo systemctl stop hybridshield-sensor suricata; sleep 2; sudo nft -f /etc/hybridshield.nft && echo {} | sudo tee /var/lib/hybridshield/offences.json >/dev/null && sudo truncate -s0 /var/log/hybridshield/responder.jsonl' || return 1
  case $mode in
    both) srv 'sudo systemctl start hybridshield-sensor'; suri_up;;
    ml)   srv 'sudo systemctl start hybridshield-sensor';;
    suri) suri_up;;
  esac
  sleep 15  # chargement du modele + debut de la capture du capteur
}
suri_up() { srv 'sudo truncate -s0 /var/log/suricata/suricata.log /var/log/suricata/eve.json /var/log/suricata/fast.log; sudo systemctl restart suricata; until sudo grep -q "Engine started" /var/log/suricata/suricata.log; do sleep 2; done'; }

# SIGKILL + attente : hydra laisse des processus fils apres SIGTERM, qui rebloquent l'essai suivant
killatk() { kali 'for i in 1 2 3 4 5; do sudo pkill -9 -x nmap; sudo pkill -9 -x hydra; sudo pkill -9 -x hping3; pgrep -x "nmap|hydra|hping3" >/dev/null || exit 0; sleep 1; done; echo ATTAQUANT-ENCORE-VIVANT >&2; exit 1'; }

run() {
  local sc=$1 mode=$2 n=$3 d="$OUT/${1}_${2}_${3}" cmd filt
  cmd=$(attack "$sc") || return 1; mkdir -p "$d"
  echo "$sc $mode $n" > "$d/meta.txt"
  killatk || { echo "attaquant encore actif sur Kali" >&2; return 1; }
  reset "$mode" || { echo "reset a echoue" >&2; return 1; }
  [[ $sc == flood* ]] && srv 'sudo sysctl -qw net.ipv4.tcp_syncookies=0'
  filt="src $K and tcp[tcpflags] & tcp-syn != 0"; [[ $sc == flood_rand ]] && filt="dst port 80 and tcp[tcpflags] & tcp-syn != 0"
  srv "pgrep -f idps/sensor/sensor.py | head -1 | sed 's/^/sensor /'; pgrep -x Suricata-Main | sed 's/^/suricata /'" > "$d/pids.txt"
  local one=-c1; [[ $sc == hydra* ]] && one=   # hydra : tous les SYN, pour les compter (summarize.py ne lit que le premier)
  local P; P=$(awk '{print $2}' "$d/pids.txt" | paste -sd,)
  srv "sudo timeout 700 tcpdump -ni enp1s0 -tt -l $one '$filt' 2>/dev/null" > "$d/t0.txt" &  local tp=$!
  srv "timeout 700 top -b -d1 -p $P" > "$d/top.txt" & local tt=$!
  sleep 3
  kali "$cmd" > "$d/attack.log" 2>&1 & local ta=$!
  local end=$((SECONDS + $(maxwait "$sc")))   # arret anticipe des qu'une IP est en liste noire
  while kill -0 $ta 2>/dev/null && ((SECONDS < end)); do
    srv "sudo nft list set inet hybridshield blacklist" 2>/dev/null | grep -q "$K" && break; sleep 2
  done
  sleep 20  # laisse l'autre garde finir de decider/journaliser (capteur : 5 s d'inactivite)
  killatk; wait $ta 2>/dev/null
  srv 'sudo cat /var/log/hybridshield/responder.jsonl' > "$d/responder.jsonl"
  srv 'sudo nft list set inet hybridshield blacklist; sudo cat /var/lib/hybridshield/offences.json' > "$d/state.txt"
  [[ $mode != ml ]] && srv 'sudo grep "\"event_type\":\"alert\"" /var/log/suricata/eve.json' > "$d/alerts.json"   # tous les sid, pas seulement celui qui a bloque
  kill $tt $tp 2>/dev/null; srv 'sudo pkill -x top; sudo pkill -x tcpdump' 2>/dev/null
  [[ $sc == flood* ]] && srv 'sudo sysctl -qw net.ipv4.tcp_syncookies=1'
  echo "fait: $d"; python3 "$(dirname "$0")/summarize.py" "$d"
}

repeat() {  # recidive : 1er blocage (600 s), attente reelle de l'expiration, rotation des journaux, 2e blocage (3600 s), 3e (86400 s, expiration forcee)
  local d="$OUT/repeat_${1:-1}"; mkdir -p "$d"; killatk; reset both || return 1
  hit() {  # un scan, attend le blocage, affiche la ligne block du journal
    kali "sudo timeout 60 nmap -sS -n -p- $T" >/dev/null 2>&1 & local e=$((SECONDS + 60))
    until srv 'sudo nft list set inet hybridshield blacklist' 2>/dev/null | grep -q "$K" || ((SECONDS > e)); do sleep 1; done
    killatk; sleep 2; srv 'sudo jq -c "select(.action==\"block\") | {time,source,duration}" /var/log/hybridshield/responder.jsonl | tail -1'; }
  { echo "== blocage 1 (attendu 600 s)"; hit
    echo "== attente de l'expiration reelle (~10 min)"; local t=$SECONDS
    until ! srv 'sudo nft list set inet hybridshield blacklist' | grep -q "$K"; do sleep 5; done; echo "expire apres $((SECONDS - t)) s d'attente"
    echo "== rotation : logrotate suricata + responder.jsonl vide (copytruncate)"
    srv 'sudo logrotate -f /etc/logrotate.d/suricata; sudo truncate -s0 /var/log/hybridshield/responder.jsonl; echo "offences.json:"; sudo cat /var/lib/hybridshield/offences.json'
    sleep 5; echo "== blocage 2 (attendu 3600 s)"; hit
    echo "== blocage 3 (attendu 86400 s ; expiration FORCEE a la main, pas d'attente d'1 h)"
    srv 'sudo nft delete element inet hybridshield blacklist "{ '$K' }"'; sleep 2; hit
    echo "== etat final"; srv 'sudo nft list set inet hybridshield blacklist; sudo cat /var/lib/hybridshield/offences.json'
  } 2>&1 | tee "$d/repeat.log"
}

normal() {  # client legitime : aucun blocage attendu ; capteur lance a la main avec --scores, Suricata actif
  local d="$OUT/normal_${1:-1}"; mkdir -p "$d"
  killatk; reset suri || return 1
  kali "ssh -o BatchMode=yes -o ConnectTimeout=5 $SRV true" || { echo "Kali ne peut pas se connecter a $SRV par cle SSH" >&2; return 1; }   # apres reset : Kali peut etre encore bannie par l'essai precedent
  srv 'sudo rm -f /var/log/hybridshield/scores.csv; sudo systemd-run -q --collect --unit=hs-scores /home/srv/hs-venv/bin/python -I /home/srv/HybridShield/idps/sensor/sensor.py --iface enp1s0 --scores /var/log/hybridshield/scores.csv' || return 1
  sleep 15
  kali "SRV=$SRV T=$T bash -s" > "$d/client.log" 2>&1 <<'CLIENT'
S="ssh -o BatchMode=yes -o ConnectTimeout=8 $SRV"; C="scp -q -o BatchMode=yes -o ConnectTimeout=8"
say() { echo "$(date +%T) $*"; }
head -c 200000 /dev/urandom > /tmp/petit; head -c 30000000 /dev/urandom > /tmp/gros
for tour in 1 2 3; do
  say "commande courte";            $S uptime </dev/null; sleep 25
  say "session, pauses > 5 s";      (for c in ls 'df -h' 'ps aux' 'cat /etc/hosts' uptime; do echo "$c"; sleep $((RANDOM % 8 + 4)); done; echo exit) | $S -tt >/dev/null 2>&1; sleep 20
  say "frappe au clavier";          (for c in l s ' ' - l a '
' d f '
' w '
' e x i t '
'; do printf '%s' "$c"; sleep 0.$((RANDOM % 5 + 2)); done; sleep 1) | $S -tt >/dev/null 2>&1; sleep 20
  say "petit scp aller-retour";     $C /tmp/petit $SRV:/tmp/petit; $C $SRV:/tmp/petit /tmp/petit2; sleep 35
  say "gros scp";                   $C /tmp/gros $SRV:/tmp/gros; sleep 25
  say "navigation web";             for i in 1 2 3 4 5 6; do curl -s -m 5 -o /dev/null -w '%{http_code}\n' http://$T/; sleep 2; done
  say "refus d'authentification";   ssh -o BatchMode=yes -o PubkeyAuthentication=no -o ConnectTimeout=8 $SRV true </dev/null; sleep 25
done
rm -f /tmp/petit /tmp/petit2 /tmp/gros; say fin
CLIENT
  sleep 10; srv 'sudo systemctl stop hs-scores; rm -f /tmp/petit /tmp/gros'
  srv 'sudo cat /var/log/hybridshield/scores.csv' > "$d/scores.csv"
  srv 'sudo cat /var/log/hybridshield/responder.jsonl' > "$d/responder.jsonl"
  srv 'sudo grep "\"event_type\":\"alert\"" /var/log/suricata/eve.json' > "$d/alerts.json"
  echo "blocages (attendu 0) : $(grep -c '"action": "block"' "$d/responder.jsonl")"; python3 "$(dirname "$0")/scores_report.py" "$d/scores.csv" $K
}

case ${1:-} in
  prep) prep;;
  repeat) repeat "${2:-1}";;
  normal) normal "${2:-1}";;
  run) run "$2" "$3" "$4";;
  series) for n in 1 2 3; do run "$2" "$3" $n; done;;
  all) for sc in scan_full scan_T1 hydra_t4 hydra_t1 flood flood_rand; do for m in both ml suri; do for n in 1 2 3; do run $sc $m $n; done; done; done;;
  *) sed -n 2,9p "$0";;
esac
