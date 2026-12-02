#!/usr/bin/env bash
# QuantumSOC benign client personas (internal segment, label: normal)
#   office : modern browser-like user - hybrid-first to every server (incl. classical ones),
#            small uploads, real websites, bursty activity with idle gaps
#   legacy : old classical-only systems - x25519 to classical servers, occasional TLS 1.2,
#            occasional misdirected classical attempt at a PQC server, periodic classical backup (HNDL exposure)
# Usage: client_personas.sh <office|legacy> [target]
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
PERSONA=${1:-office}; T=${2:-10.10.2.10}
SITES=(cloudflare.com www.google.com www.wikipedia.org github.com www.amazon.com)
LOG=/gt/client_${PERSONA}.csv
SRC=$(hostname -i | awk '{print $1}')
[ -f "$LOG" ] || echo "ts_utc,src_ip,dst,dst_port,profile,groups_offered,bytes_sent,result,label" > "$LOG"

req() {  # dst port groups bytes profile [extra openssl options]
  local DST=$1 P=$2 G=$3 B=$4 PROF=$5 X=${6:-} rc
  if [ "$B" -gt 0 ]; then
    head -c "$B" /dev/urandom | timeout 30 openssl s_client -connect "$DST:$P" -servername "$DST" -groups "$G" $X \
      -provider default -provider oqsprovider -quiet -no_ign_eof > /dev/null 2>&1; rc=$?
  else
    echo Q | timeout 8 openssl s_client -connect "$DST:$P" -servername "$DST" -groups "$G" $X \
      -provider default -provider oqsprovider > /dev/null 2>&1; rc=$?
  fi
  [ $rc -eq 0 ] && RES=OK || RES=FAILED
  echo "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ),$SRC,$DST,$P,$PROF,$G,$B,$RES,normal" >> "$LOG"
}

office() {
  for i in $(seq 1 $((3 + RANDOM % 4))); do          # a burst of 3-6 requests
    r=$((RANDOM % 100)); CL=(4433 4437 4438)
    if   [ $r -lt 30 ]; then req $T 4435 "X25519MLKEM768:x25519" 0 browse-hybrid
    elif [ $r -lt 45 ]; then req $T 4436 "X25519MLKEM768:x25519" 0 browse-mixed
    elif [ $r -lt 55 ]; then req $T 4434 "mlkem768" 0 pqc-app
    elif [ $r -lt 80 ]; then req $T ${CL[$((RANDOM % 3))]} "X25519MLKEM768:x25519" 0 browse-classical-server
    elif [ $r -lt 90 ]; then D=${SITES[$((RANDOM % ${#SITES[@]}))]}; req $D 443 "X25519MLKEM768:x25519" 0 real-site
    else req $T 4435 "X25519MLKEM768:x25519" $((2000 + RANDOM % 28000)) upload-hybrid
    fi
    sleep $((1 + RANDOM % 3))
  done
  sleep $((15 + RANDOM % 46))                       # idle 15-60 s
}

LAST_BACKUP=0
legacy() {
  r=$((RANDOM % 100)); CL=(4433 4437 4438)
  if   [ $r -lt 80 ]; then req $T ${CL[$((RANDOM % 3))]} "x25519" 0 legacy-classical
  elif [ $r -lt 90 ]; then req $T 4437 "x25519" 0 legacy-tls12 "-tls1_2"
  elif [ $r -lt 95 ]; then req $T 4433 "secp256r1:x25519" 0 legacy-old-group-order
  else req $T 4435 "x25519" 0 legacy-misdirected-to-pqc
  fi
  if [ $((SECONDS - LAST_BACKUP)) -ge 600 ]; then    # nightly-style backup every ~10 min
    req $T 4438 "x25519" 1500000 legacy-backup; LAST_BACKUP=$SECONDS
  fi
  sleep $((5 + RANDOM % 16))
}

while true; do "$PERSONA"; done
