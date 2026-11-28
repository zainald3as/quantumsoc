#!/usr/bin/env bash
# QuantumSOC A3: TLS handshake flood, classical vs hybrid (after Lee et al. 2026). Run on the VM with sudo.
# Usage: sudo bash a3_handshake_flood.sh [concurrency] [seconds]
C=${1:-20}; D=${2:-60}; T=10.10.2.10
DIR=/home/vagrant/qsoc-logs/attacks; GT=$DIR/ground_truth.csv; PH=/tmp/a3_phase
CPU=$DIR/a3_cpu_$(date -u +%Y%m%d_%H%M%S).csv
echo "ts_utc,phase,cpu_pct,mem_usage" > "$CPU"; echo baseline > $PH
( while [ -f $PH ]; do echo "$(date -u +%FT%T.%3NZ),$(cat $PH 2>/dev/null),$(docker stats --no-stream --format '{{.CPUPerc}},{{.MemUsage}}' testbed)" >> "$CPU"; done ) &
phase() {  # $1 name  $2 port  $3 groups
  echo "$1" > $PH; start=$(date -u +%FT%T.%3NZ)
  n=$(docker exec attacker bash /attacks/a3_flood_worker.sh $T $2 $3 $C $D)
  end=$(date -u +%FT%T.%3NZ)
  echo "$start,$end,A3,handshake-flood-$1,10.10.1.66,$T,$2,$n,attack" >> "$GT"
  echo "A3 $1 flood on port $2: $n handshakes attempted in ${D}s ($((n / D))/s)"
  echo "cooldown-$1" > $PH; sleep 30
}
echo "Baseline 30s..."; sleep 30
phase classical 4433 x25519
phase hybrid 4435 X25519MLKEM768
rm -f $PH; sleep 3
echo "CPU samples saved: $CPU"
awk -F, 'NR>1 {gsub("%","",$3); s[$2]+=$3; c[$2]++; if ($3>m[$2]) m[$2]=$3}
  END {for (p in s) printf "%-18s avg CPU %6.1f%%   max %6.1f%%   (%d samples)\n", p, s[p]/c[p], m[p], c[p]}' "$CPU"
