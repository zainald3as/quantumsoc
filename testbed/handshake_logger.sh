#!/usr/bin/env bash
# =====================================================================
# QuantumSOC - TLS handshake logger (E1/E2)
# Runs classical, post-quantum and hybrid TLS 1.3 handshakes in a loop
# and prints one log line per handshake. The output is written to a log
# file on the VM, which the Splunk Universal Forwarder sends to Splunk.
# Usage: ./handshake_logger.sh [seconds_between_rounds]   (default 5)
# =====================================================================

# Use the custom OpenSSL 3.3 + oqs-provider build (not Ubuntu's OpenSSL)
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
cd /opt/oqs-provider || exit 1

INTERVAL=${1:-5}
PQ="-provider default -provider oqsprovider"
CL="-provider default"

# start one server per configuration (ports 4433-4435)
pkill -f "s_server -accept 443" 2>/dev/null; sleep 0.5
start_srv() { openssl s_server -accept "$1" -cert "$2" -key "$3" -tls1_3 -groups "$4" $5 < <(tail -f /dev/null) > /dev/null 2>&1 & }
start_srv 4433 rsa_srv.crt     rsa_srv.key     x25519         "$CL"
start_srv 4434 mldsa65_srv.crt mldsa65_srv.key mlkem768       "$PQ"
start_srv 4435 mldsa65_srv.crt mldsa65_srv.key X25519MLKEM768 "$PQ"
start_srv 4436 mldsa65_srv.crt mldsa65_srv.key x25519:X25519MLKEM768 "$PQ -serverpref"
start_srv 4437 ecdsa_srv.crt   ecdsa_srv.key   x25519         "$CL"
start_srv 4438 rsa3072_srv.crt rsa3072_srv.key x25519         "$CL"
sleep 1

# profile | port | key-exchange group | providers
CONFIGS=(
  "Classical|4433|x25519|$CL"
  "Post-Quantum|4434|mlkem768|$PQ"
  "Hybrid|4435|X25519MLKEM768|$PQ"
  "Mixed|4436|X25519MLKEM768|$PQ"
  "Classical-ECDSA|4437|x25519|$CL"
  "Classical-RSA3072|4438|x25519|$CL"
)

while true; do
  for c in "${CONFIGS[@]}"; do
    IFS='|' read -r NAME PORT GROUP PROV <<< "$c"
    out=$(openssl s_client -connect 127.0.0.1:$PORT -tls1_3 -groups "$GROUP" $PROV < /dev/null 2>&1)
    ts=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
    proto=$(echo "$out" | grep -o 'New, TLSv1\.[0-9]' | head -1 | cut -d' ' -f2)
    cipher=$(echo "$out" | grep -o 'Cipher is [A-Z0-9_]*' | head -1 | awk '{print $3}')
    sig=$(echo "$out" | grep 'Peer signature type' | head -1 | awk -F': ' '{print $2}')
    hs=$(echo "$out" | grep 'SSL handshake has read')
    rd=$(echo "$hs" | awk '{print $5}'); wr=$(echo "$hs" | awk '{print $9}')
    if [ -n "$proto" ]; then st=OK; else st=FAILED; fi
    echo "$ts qsoc-testbed tls-handshake profile:$NAME version:${proto:-none} group:$GROUP sigalg:${sig:-none} cipher:${cipher:-none} server:127.0.0.1:$PORT bytes_in:${rd:-0} bytes_out:${wr:-0} status:$st"
  done
  sleep "$INTERVAL"
done
