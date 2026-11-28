#!/usr/bin/env bash
# QuantumSOC normal client traffic generator (internal segment, label: normal)
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
T=${1:-10.10.2.10}
SITES=(cloudflare.com www.google.com www.wikipedia.org github.com www.amazon.com)
LOG=/gt/client_activity.csv
SRC=$(hostname -i | awk '{print $1}')
[ -f "$LOG" ] || echo "ts_utc,src_ip,dst,dst_port,profile,groups_offered,result,label" > "$LOG"
while true; do
  r=$((RANDOM % 100))
  if   [ $r -lt 35 ]; then DST=$T; P=4435; G="X25519MLKEM768:x25519"; PROF=modern-to-hybrid
  elif [ $r -lt 55 ]; then DST=$T; P=4434; G="mlkem768";              PROF=pqc-only-app
  elif [ $r -lt 70 ]; then DST=$T; P=4436; G="X25519MLKEM768:x25519"; PROF=modern-to-mixed
  elif [ $r -lt 90 ]; then DST=$T; P=4433; G="x25519";                PROF=legacy-to-classical
  else DST=${SITES[$((RANDOM % ${#SITES[@]}))]}; P=443; G="X25519MLKEM768:x25519"; PROF=real-site
  fi
  if echo Q | timeout 8 openssl s_client -connect "$DST:$P" -servername "$DST" -groups "$G" -provider default -provider oqsprovider > /dev/null 2>&1; then RES=OK; else RES=FAILED; fi
  echo "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ),$SRC,$DST,$P,$PROF,$G,$RES,normal" >> "$LOG"
  sleep $((2 + RANDOM % 7))
done
