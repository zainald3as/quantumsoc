#!/usr/bin/env bash
# =====================================================================
# QuantumSOC - TLS 1.3 Handshake Benchmark  (UC-203 / Test T-05)
# Compares Classical, Post-Quantum and Hybrid handshakes in the testbed.
# Usage:  ./benchmark.sh [runs]      (default: 100 runs per configuration)
# Output: results/benchmark_<timestamp>.csv  + summary printed at the end
# =====================================================================

RUNS=${1:-100}
PORT=4433
P_PQ="-provider default -provider oqsprovider"
P_CL="-provider default"
if [ ! -x /usr/bin/time ]; then
  echo "Missing /usr/bin/time. Install it first:  apt-get update && apt-get install -y time"; exit 1
fi
mkdir -p results
OUT="results/benchmark_$(date +%Y%m%d_%H%M%S).csv"

# name | server cert | server key | key-exchange group | providers
CONFIGS=(
  "Classical|rsa_srv.crt|rsa_srv.key|x25519|$P_CL"
  "Post-Quantum|mldsa65_srv.crt|mldsa65_srv.key|mlkem768|$P_PQ"
  "Hybrid|mldsa65_srv.crt|mldsa65_srv.key|X25519MLKEM768|$P_PQ"
)

echo "QuantumSOC - Zain Alda'as & Zahra Ibrahim"
echo "Benchmark started: $(date)"
echo "OpenSSL: $(openssl version)"
echo "Runs per configuration: $RUNS"
echo

echo "config,run,latency_ms,cpu_user_s,cpu_sys_s,max_rss_kb,hs_bytes_read,hs_bytes_written,success" > "$OUT"

for c in "${CONFIGS[@]}"; do
  IFS='|' read -r NAME CERT KEY GROUP PROV <<< "$c"

  # start a fresh server for this configuration
  pkill -9 -f s_server 2>/dev/null; sleep 0.5
  openssl s_server -accept $PORT -cert "$CERT" -key "$KEY" -tls1_3 -groups "$GROUP" $PROV < <(tail -f /dev/null) > /dev/null 2>&1 &
  SRV=$!   # stdin kept open so the server does not exit
  sleep 1

  for i in $(seq 1 "$RUNS"); do
    start=$(date +%s%N)
    /usr/bin/time -f "%U %S %M" -o /tmp/qs_time \
      openssl s_client -connect 127.0.0.1:$PORT -tls1_3 -groups "$GROUP" $PROV < /dev/null > /tmp/qs_out 2>&1
    end=$(date +%s%N)

    lat=$(awk -v s="$start" -v e="$end" 'BEGIN{printf "%.3f", (e-s)/1000000}')
    read -r u s m < <(tail -n 1 /tmp/qs_time)
    hs=$(grep "SSL handshake has read" /tmp/qs_out)
    rd=$(echo "$hs" | awk '{print $5}')
    wr=$(echo "$hs" | awk '{print $9}')
    if grep -q "TLSv1.3" /tmp/qs_out; then ok=1; else ok=0; fi

    echo "$NAME,$i,$lat,$u,$s,$m,$rd,$wr,$ok" >> "$OUT"
    printf "\r%-13s run %3d/%d" "$NAME" "$i" "$RUNS"
  done
  echo
  kill $SRV 2>/dev/null; wait $SRV 2>/dev/null
  pkill -f "tail -f /dev/null" 2>/dev/null
done

echo
echo "===================== SUMMARY ($RUNS runs each) ====================="
awk -F, 'NR>1 {
    n[$1]++; l[$1]+=$3; l2[$1]+=$3*$3; c[$1]+=($4+$5)*1000;
    m[$1]+=$6; r[$1]+=$7; w[$1]+=$8; ok[$1]+=$9 }
  END {
    printf "%-13s %9s %7s %9s %8s %9s %9s %6s\n","Config","Lat(ms)","SD","CPU(ms)","RAM(MB)","Read(B)","Sent(B)","OK%";
    split("Classical,Post-Quantum,Hybrid", order, ",");
    for (j=1; j<=3; j++) { k=order[j]; if (!(k in n)) continue;
      mu=l[k]/n[k]; v=l2[k]/n[k]-mu*mu; sd=(v>0)?sqrt(v):0;
      printf "%-13s %9.2f %7.2f %9.2f %8.2f %9.0f %9.0f %5.0f%%\n",
        k, mu, sd, c[k]/n[k], m[k]/n[k]/1024, r[k]/n[k], w[k]/n[k], ok[k]*100/n[k] } }' "$OUT"

echo
echo "===================== KEY & CERTIFICATE SIZES ====================="
for f in rsa_srv mldsa65_srv; do
  cert=$(openssl x509 -in $f.crt -outform DER $P_PQ | wc -c)
  pub=$(openssl x509 -in $f.crt -pubkey -noout $P_PQ | openssl pkey -pubin -outform DER $P_PQ | wc -c)
  printf "%-12s certificate: %6d bytes   public key: %6d bytes\n" "$f" "$cert" "$pub"
done

echo
echo "Results saved to: $OUT"
