#!/usr/bin/env bash
# QuantumSOC active certificate inventory (TLS 1.3 encrypts the Certificate message, so a passive
# sensor cannot see it). Connects to every TLS asset in qsoc_assets.csv, pulls the full chain and
# writes one JSON line per certificate to $OUT (forwarded to Splunk as sourcetype qsoc:cert).
# Run in a throwaway qsoc-testbed container on the internal network (see the command log):
#   docker run --rm --network qsoc-internal --ip 10.10.3.40 -v /vagrant/testbed/cbom:/cbom:ro \
#     -v /vagrant/splunk/TA-qsoc/lookups:/assets:ro -v /home/vagrant/qsoc-logs/cbom:/out qsoc-testbed bash /cbom/cert_scan.sh
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
ASSETS=${1:-/assets/qsoc_assets.csv}; HOST=${2:-10.10.2.10}; OUT=${OUT:-/out/certs.log}
PROV="-provider default"; openssl list -providers -provider oqsprovider >/dev/null 2>&1 && PROV="$PROV -provider oqsprovider"
GRP=${GRP:-"X25519MLKEM768:mlkem768:x25519"}          # PQC-capable scanner; still reaches classical servers
TS=$(date -u +%Y-%m-%dT%H:%M:%SZ); W=$(mktemp -d); mkdir -p "$(dirname "$OUT")"
esc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
pq()  { printf '%s' "$1" | grep -qiE 'ml-?dsa|slh-?dsa|falcon|dilithium|sphincs' && echo true || echo false; }
tail -n +2 "$ASSETS" | tr -d '\r' | while IFS=, read -r port service role policy expected sig; do
  [ "$service" = tls ] || continue
  rm -f "$W"/*
  echo Q | timeout 8 openssl s_client -connect "$HOST:$port" -groups "$GRP" -showcerts $PROV > "$W/s.txt" 2>&1
  awk -v d="$W" '/BEGIN CERTIFICATE/{n++; f=d"/c"n".pem"} f{print > f} /END CERTIFICATE/{f=""}' "$W/s.txt"
  n=$(ls "$W"/c*.pem 2>/dev/null | wc -l)
  proto=$(grep -m1 -oE 'Protocol *: *TLSv[0-9.]+|New, TLSv[0-9.]+' "$W/s.txt" | grep -oE 'TLSv[0-9.]+')
  if [ "$n" -eq 0 ]; then
    echo "{\"ts\":\"$TS\",\"host\":\"$HOST\",\"port\":$port,\"role\":\"$(esc "$role")\",\"status\":\"no_certificate\"}" >> "$OUT"
    echo "$port  no certificate (handshake failed)"; continue
  fi
  for i in $(seq 1 "$n"); do
    c="$W/c$i.pem"
    t=$(openssl x509 -in "$c" -noout -text $PROV 2>/dev/null)
    sigalg=$(printf '%s\n' "$t" | grep -m1 'Signature Algorithm:' | sed 's/.*Signature Algorithm: *//')
    keyalg=$(printf '%s\n' "$t" | grep -m1 'Public Key Algorithm:' | sed 's/.*Public Key Algorithm: *//')
    bits=$(printf '%s\n' "$t" | grep -m1 -oE 'Public-Key: \([0-9]+ bit\)' | grep -oE '[0-9]+')
    curve=$(printf '%s\n' "$t" | grep -m1 -oE 'NIST CURVE: [A-Z0-9-]+|ASN1 OID: [a-z0-9]+' | awk '{print $NF}')
    subj=$(openssl x509 -in "$c" -noout -subject -nameopt RFC2253 $PROV 2>/dev/null | sed 's/^subject= *//')
    iss=$(openssl x509 -in "$c" -noout -issuer -nameopt RFC2253 $PROV 2>/dev/null | sed 's/^issuer= *//')
    nb=$(openssl x509 -in "$c" -noout -startdate $PROV 2>/dev/null | sed 's/notBefore=//')
    na=$(openssl x509 -in "$c" -noout -enddate $PROV 2>/dev/null | sed 's/notAfter=//')
    fp=$(openssl x509 -in "$c" -noout -fingerprint -sha256 $PROV 2>/dev/null | sed 's/.*=//; s/://g')
    self=false; [ "$subj" = "$iss" ] && self=true
    printf '{"ts":"%s","host":"%s","port":%s,"role":"%s","status":"ok","tls_version":"%s","depth":%s,"chain_length":%s,"subject":"%s","issuer":"%s","self_signed":%s,"sig_alg":"%s","key_alg":"%s","key_bits":%s,"key_curve":"%s","not_before":"%s","not_after":"%s","sha256":"%s","pqc_sig":%s,"pqc_key":%s}\n' \
      "$TS" "$HOST" "$port" "$(esc "$role")" "${proto:-unknown}" "$((i-1))" "$n" "$(esc "$subj")" "$(esc "$iss")" "$self" \
      "$(esc "$sigalg")" "$(esc "$keyalg")" "${bits:-null}" "$curve" "$nb" "$na" "$fp" "$(pq "$sigalg")" "$(pq "$keyalg")" >> "$OUT"
    printf '%-5s depth %s  sig=%-28s key=%-22s bits=%-5s pqc_sig=%s  %s\n' "$port" "$((i-1))" "$sigalg" "$keyalg" "${bits:--}" "$(pq "$sigalg")" "$subj"
  done
done
rm -rf "$W"
