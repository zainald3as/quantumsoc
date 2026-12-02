#!/usr/bin/env bash
# QuantumSOC A3 round 2: handshake flood across five server profiles,
# matched to Lee et al. 2026 (ECDSA P-256 + X25519 baseline vs X25519MLKEM768 + ML-DSA-65).
# Run on the VM with sudo.  Usage: sudo bash a3r2_handshake_flood.sh [parallel] [seconds]
N=${1:-8}; D=${2:-30}; T=10.10.2.10
DIR=/home/vagrant/qsoc-logs/attacks; GT=$DIR/ground_truth.csv; PH=/tmp/a3_phase
TS=$(date -u +%Y%m%d_%H%M%S)
CPU=$DIR/a3r2_cpu_$TS.csv; RES=$DIR/a3r2_results_$TS.csv
echo "ts_utc,phase,cpu_pct,mem_usage" > "$CPU"; : > "$RES"; echo baseline > $PH
( while [ -f $PH ]; do echo "$(date -u +%FT%T.%3NZ),$(cat $PH 2>/dev/null),$(docker stats --no-stream --format '{{.CPUPerc}},{{.MemUsage}}' testbed)" >> "$CPU"; done ) &
phase() {  # $1 name  $2 port  $3 group
  echo "$1" > $PH; start=$(date -u +%FT%T.%3NZ)
  n=$(docker exec attacker bash /attacks/a3r2_stime_worker.sh $T $2 $3 $N $D)
  end=$(date -u +%FT%T.%3NZ)
  echo "$start,$end,A3R2,handshake-flood-$1,10.10.1.66,$T,$2,$n,attack" >> "$GT"
  echo "$1,$2,$n" >> "$RES"
  echo "A3R2 $1 (port $2): $n handshakes in ${D}s"
  echo "cooldown-$1" > $PH; sleep 20
}
echo "Baseline 30s..."; sleep 30
phase ecdsa-p256  4437 x25519
phase rsa-2048    4433 x25519
phase rsa-3072    4438 x25519
phase hybrid      4435 X25519MLKEM768
phase pqc-mlkem   4434 mlkem768
rm -f $PH; sleep 3
echo; echo "CPU samples: $CPU"; echo "Results:     $RES"; echo
awk -F, -v D=$D 'FNR==NR {n[$1]=$3; p[$1]=$2; next}
  FNR>1 {gsub("%","",$3); s[$2]+=$3; c[$2]++}
  END {
    printf "%-12s %5s %9s %8s %9s %12s\n", "profile","port","handshks","hs/sec","avg CPU","CPU ms/hs"
    printf "%-12s %5s %9s %8s %8.1f%% %12s\n", "baseline","-","-","-", (c["baseline"]? s["baseline"]/c["baseline"] : 0), "-"
    for (k in n) { a = c[k] ? s[k]/c[k] : 0
      printf "%-12s %5s %9d %8.1f %8.1f%% %12.3f\n", k, p[k], n[k], n[k]/D, a, (n[k] ? a/100*D*1000/n[k] : 0) }
  }' "$RES" "$CPU"
