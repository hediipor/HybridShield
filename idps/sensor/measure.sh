#!/bin/sh
# CPU / RAM du capteur et de Suricata pendant N secondes : sh measure.sh 90   (lancer juste avant l'attaque)
N=${1:-60}
S=$(pgrep -f idps/sensor/sensor.py | head -1); U=$(pgrep -x Suricata-Main || pgrep -f /usr/bin/suricata | head -1)
echo "demarre $(date +%T) pendant ${N}s : capteur pid=$S, suricata pid=${U:-arrete}"
top -b -d 1 -n "$N" -p "$S${U:+,$U}" | awk -v s="$S" -v u="$U" '
  $1==s||$1==u {k=($1==s)?"capteur":"suricata"; c[k]+=$9; n[k]++; if($9>m[k])m[k]=$9; r[k]=$6; if($6+0>rm[k])rm[k]=$6+0}
  END {for(k in n) printf "%s : CPU moy %.0f%% max %.0f%%, RES dernier %s (max %s)\n", k, c[k]/n[k], m[k], r[k], rm[k]}'
