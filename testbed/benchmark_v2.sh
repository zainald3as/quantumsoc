#!/usr/bin/env bash
# =====================================================================
# QuantumSOC - TLS 1.3 handshake benchmark v2 (answers review point E)
# v1 timed one `openssl s_client` process per handshake, so ~15-18 ms of
# process start-up was inside every measurement. v2 separates the two:
#   1. in-process cost: `openssl s_time -new` performs back-to-back full
#      handshakes inside ONE process; ms/handshake = seconds / handshakes
#   2. start-up cost:  time of `openssl version` (exec + library + provider load)
#   3. end-to-end:     one s_client process per handshake (the v1 method)
# Each measurement is repeated REPS times -> mean and 95 % CI.
# Usage (inside the testbed container):  bash benchmark_v2.sh [reps] [seconds]
# =====================================================================
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
cd /opt/oqs-provider || exit 1
REPS=${1:-5}; SECS=${2:-10}
OUT=/tmp/benchmark_v2_$(date -u +%Y%m%dT%H%M%SZ).csv
PQ="-provider default -provider oqsprovider"; CL="-provider default"

# name | port | cert | key | group | providers   (dedicated ports, not used by the logger)
CONFIGS=(
  "Classical RSA-2048|4451|rsa_srv.crt|rsa_srv.key|x25519|$CL"
  "Classical ECDSA P-256|4452|ecdsa_srv.crt|ecdsa_srv.key|x25519|$CL"
  "Post-quantum ML-KEM-768 + ML-DSA-65|4453|mldsa65_srv.crt|mldsa65_srv.key|mlkem768|$PQ"
  "Hybrid X25519MLKEM768 + ML-DSA-65|4454|mldsa65_srv.crt|mldsa65_srv.key|X25519MLKEM768|$PQ"
)

mkcnf() {   # client config: load providers and offer ONLY the tested group (no HelloRetryRequest)
  local f=/tmp/bench_$2.cnf
  cat > "$f" <<CNF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
ssl_conf = ssl_sect
[provider_sect]
default = default_sect
$( [ "$1" = pq ] && echo "oqsprovider = oqs_sect" )
[default_sect]
activate = 1
[oqs_sect]
activate = 1
[ssl_sect]
system_default = sys_sect
[sys_sect]
MinProtocol = TLSv1.3
Groups = $2
CNF
  echo "$f"
}

echo "QuantumSOC benchmark v2 - $(date -u)  $(openssl version)  reps=$REPS secs=$SECS"
echo "config,measure,rep,handshakes,seconds,ms_per_handshake,bytes_read,bytes_written" > "$OUT"

# start-up cost of the openssl binary itself (no network, no handshake)
for r in $(seq 1 "$REPS"); do
  s=$(date +%s%N); for i in $(seq 1 50); do openssl version >/dev/null; done; e=$(date +%s%N)
  echo "openssl process start-up,startup,$r,50,$(awk -v s=$s -v e=$e 'BEGIN{printf "%.4f",(e-s)/1e9}'),$(awk -v s=$s -v e=$e 'BEGIN{printf "%.3f",(e-s)/1e6/50}'),," >> "$OUT"
done

for c in "${CONFIGS[@]}"; do
  IFS='|' read -r NAME PORT CERT KEY GROUP PROV <<< "$c"
  kind=cl; [ "$PROV" = "$PQ" ] && kind=pq
  CNF=$(mkcnf $kind "$GROUP")
  openssl s_server -accept "$PORT" -cert "$CERT" -key "$KEY" -tls1_3 -groups "$GROUP" $PROV -quiet < <(tail -f /dev/null) > /dev/null 2>&1 &
  SRV=$!; sleep 1
  hs=$(openssl s_client -connect 127.0.0.1:$PORT -tls1_3 -groups "$GROUP" $PROV < /dev/null 2>&1)
  rd=$(echo "$hs" | grep 'SSL handshake has read' | awk '{print $5}'); wr=$(echo "$hs" | grep 'SSL handshake has read' | awk '{print $9}')
  neg=$(echo "$hs" | grep -m1 -o 'Negotiated TLS1.3 group: [A-Za-z0-9]*\|Server Temp Key: [^,]*')
  echo "== $NAME  (port $PORT, $neg, read $rd / written $wr bytes)"
  for r in $(seq 1 "$REPS"); do
    line=$(OPENSSL_CONF=$CNF openssl s_time -connect 127.0.0.1:$PORT -new -time "$SECS" 2>&1 | grep -m1 'connections in .* real seconds')
    n=$(echo "$line" | awk '{print $1}'); t=$(echo "$line" | awk '{print $4}')
    ms=$(awk -v n="$n" -v t="$t" 'BEGIN{ if (n>0) printf "%.3f", 1000*t/n; else print "NaN"}')
    echo "$NAME,in-process,$r,$n,$t,$ms,$rd,$wr" >> "$OUT"; echo "   in-process rep $r: $n handshakes in ${t}s = $ms ms/handshake"
  done
  for r in $(seq 1 "$REPS"); do
    s=$(date +%s%N)
    for i in $(seq 1 20); do openssl s_client -connect 127.0.0.1:$PORT -tls1_3 -groups "$GROUP" $PROV < /dev/null > /dev/null 2>&1; done
    e=$(date +%s%N)
    echo "$NAME,end-to-end,$r,20,$(awk -v s=$s -v e=$e 'BEGIN{printf "%.4f",(e-s)/1e9}'),$(awk -v s=$s -v e=$e 'BEGIN{printf "%.3f",(e-s)/1e6/20}'),$rd,$wr" >> "$OUT"
  done
  kill $SRV 2>/dev/null; wait $SRV 2>/dev/null
done

echo; echo "Summary (mean and 95% CI over $REPS reps)"
awk -F, 'NR>1 && $6!="NaN" {k=$1" | "$2; n[k]++; s[k]+=$6; q[k]+=$6*$6}
  END {for (k in n){m=s[k]/n[k]; v=(n[k]>1)?(q[k]-n[k]*m*m)/(n[k]-1):0; if(v<0)v=0; h=(n[k]>1)?2.776*sqrt(v/n[k]):0;
       printf "%-60s %8.3f ms  (95%% CI %.3f-%.3f)\n", k, m, m-h, m+h}}' "$OUT" | sort
echo "CSV: $OUT"
