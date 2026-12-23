#!/bin/bash
# Campagne de tests sans surveillance (~1 h 45), a lancer depuis l'HOTE :  bash idps/e2e/campagne.sh
# Deploie responder.py et sensor.py sur srv-cible (sauvegarde .bak), puis 3 tours : trafic normal + hydra de plus en plus lent.
# Suivi : results_v2/campagne.log. Arret propre entre deux essais : creer le fichier results_v2/STOP
set -u
cd "$(dirname "$0")/../.." || exit 1
[[ ${INHIBE:-} ]] || INHIBE=1 exec systemd-inhibit --what=sleep:idle:handle-lid-switch --why="tests HybridShield" bash idps/e2e/campagne.sh   # le PC ne doit pas se mettre en veille
export OUT=idps/e2e/results_v2; mkdir -p "$OUT"; exec > >(tee -a "$OUT/campagne.log") 2>&1
S=srv@192.168.122.50; O="-o BatchMode=yes -o ConnectTimeout=8"
say() { echo "### $(date '+%F %T') $*"; }

say "deploiement"
ssh $O $S 'for f in idps/responder/responder.py idps/sensor/sensor.py; do cp -np ~/HybridShield/$f ~/HybridShield/$f.bak; done; sudo -n cp -np /opt/hybridshield/responder.py /opt/hybridshield/responder.py.bak' || { say "ECHEC ssh ou sudo sur srv-cible"; exit 1; }
scp -q $O idps/responder/responder.py $S:HybridShield/idps/responder/ && scp -q $O idps/sensor/sensor.py $S:HybridShield/idps/sensor/ || { say "ECHEC scp"; exit 1; }
ssh $O $S 'sudo -n install -m 755 ~/HybridShield/idps/responder/responder.py /opt/hybridshield/responder.py && sudo -n systemctl restart hybridshield-responder hybridshield-sensor; sleep 10; systemctl is-active hybridshield-responder hybridshield-sensor' || { say "ECHEC : un service ne demarre pas"; exit 1; }
voulu=$(cat idps/responder/responder.py idps/responder/responder.py idps/sensor/sensor.py | sha256sum)
obtenu=$(ssh $O $S 'sudo -n cat /opt/hybridshield/responder.py ~/HybridShield/idps/responder/responder.py ~/HybridShield/idps/sensor/sensor.py' | sha256sum)
[[ $voulu == "$obtenu" ]] || { say "ECHEC : fichiers deployes differents"; exit 1; }
bash idps/e2e/run.sh prep || { say "ECHEC prerequis"; exit 1; }

for n in 1 2 3; do
  for t in normal hydra_t1 hydra_t1_w1 hydra_t1_w2 hydra_t1_w4 hydra_t1_w10; do
    [[ -e $OUT/STOP ]] && { say "arret demande (STOP)"; break 2; }
    say "tour $n : $t"
    if [[ $t == normal ]]; then bash idps/e2e/run.sh normal $n; else bash idps/e2e/run.sh run $t both $n; fi || say "ECHEC de l'essai $t $n (on continue)"
  done
done
say "resume"; python3 idps/e2e/summarize.py "$OUT"
ssh $O $S 'sudo -n systemctl start suricata hybridshield-sensor; systemctl is-active suricata hybridshield-responder hybridshield-sensor nftables'
say "TERMINE"
