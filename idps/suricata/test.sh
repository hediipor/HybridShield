L=/var/log/suricata
fresh() { sudo systemctl stop suricata; sudo rm -f $L/fast.log $L/eve.json $L/stats.log $L/suricata.log; sudo systemctl start suricata
  until sudo grep -q 'Engine started' $L/suricata.log 2>/dev/null; do sleep 5; done; echo PRET; }
result() { sleep 15
  echo "== nos regles";  sudo jq -r 'select(.event_type=="alert" and .alert.signature_id>=1000001 and .alert.signature_id<=1000005).alert.signature_id' $L/eve.json | sort | uniq -c
  echo "== alertes ET";  sudo jq -r 'select(.event_type=="alert" and .alert.signature_id>1000005).alert.signature_id' $L/eve.json | wc -l
  echo "== depuis l'hote"; sudo jq -r 'select(.event_type=="alert" and .src_ip=="192.168.122.1").alert.signature' $L/eve.json | sort | uniq -c
  echo "== pertes et memoire"; sudo grep -E 'kernel_(packets|drops)|memcap|emerg' $L/stats.log | awk -F'|' '{v[$1]=$0} END{for(k in v) print v[k]}'; }
