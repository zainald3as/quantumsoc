#!/usr/bin/env bash
# QuantumSOC A3 on production nginx (OpenSSL 3.5.9, 4 workers): same server, same ECDSA certificate,
# only the key exchange differs -> isolates the cost of hybrid ML-KEM vs classical X25519.
# Run on the VM with sudo.  Usage: sudo bash a3_nginx_flood.sh [parallel] [seconds]
N=${1:-8}; D=${2:-30}; T=10.10.2.10; P=4439
DIR=/home/vagrant/qsoc-logs/attacks; GT=$DIR/ground_truth.csv; PH=/tmp/a3n_phase
TS=$(date -u +%Y%m%d_%H%M%S); CPU=$DIR/a3n_cpu_$TS.csv; RES=$DIR/a3n_results_$TS.csv
echo "ts_utc,phase,cpu_pct,mem_usage" > "$CPU"; : > "$RES"; echo baseline > $PH
( while [ -f $PH ]; do echo "$(date -u +%FT%T.%3NZ),$(cat $PH 2>/dev/null),$(docker stats --no-stream --format '{{.CPUPerc}},{{.MemUsage}}' nginx-pqc)" >> "$CPU"; done ) &
phase() {  # $1 name  $2 group
  echo "$1" > $PH; start=$(date -u +%FT%T.%3NZ)
  n=$(docker exec attacker bash /attacks/a3r2_stime_worker.sh $T $P $2 $N $D)
  end=$(date -u +%FT%T.%3NZ)
  echo "$start,$end,A3N,nginx-flood-$1,10.10.1.66,$T,$P,$n,attack" >> "$GT"
  echo "$1,$P,$n" >> "$RES"
  echo "A3N $1 (nginx :$P, group $2): $n handshakes in ${D}s"
  echo "cooldown-$1" > $PH; sleep 20
}
echo "Baseline 30s..."; sleep 30
phase classical x25519
phase hybrid    X25519MLKEM768
rm -f $PH; sleep 3
echo; echo "CPU samples: $CPU"; echo
awk -F, -v D=$D 'FNR==NR {n[$1]=$3; next}
  FNR>1 {gsub("%","",$3); s[$2]+=$3; c[$2]++}
  END {
    printf "%-10s %9s %8s %10s %12s\n", "profile","handshks","hs/sec","avg CPU","CPU ms/hs"
    printf "%-10s %9s %8s %9.1f%% %12s\n", "baseline","-","-", (c["baseline"]? s["baseline"]/c["baseline"] : 0), "-"
    for (k in n) { a = c[k] ? s[k]/c[k] : 0
      printf "%-10s %9d %8.1f %9.1f%% %12.3f\n", k, n[k], n[k]/D, a, (n[k] ? a/100*D*1000/n[k] : 0) }
  }' "$RES" "$CPU"
