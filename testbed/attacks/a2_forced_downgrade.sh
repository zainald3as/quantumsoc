#!/usr/bin/env bash
# QuantumSOC attack A2: forced classical downgrade against PQC-only and hybrid TLS ports
# MITRE ATT&CK T1562.010. Usage: a2_forced_downgrade.sh <target_ip> [attempts]
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
T=${1:-10.10.2.10}; N=${2:-10}
GT=/gt/ground_truth.csv
SRC=$(hostname -i | awk '{print $1}')
[ -f "$GT" ] || echo "start_utc,end_utc,attack_id,technique,src_ip,dst_ip,dst_port,attempts,label" > "$GT"
for PORT in 4434 4435; do
  for VER in -tls1_3 -tls1_2; do
    start=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
    for i in $(seq 1 "$N"); do
      echo Q | timeout 5 openssl s_client -connect "$T:$PORT" -groups x25519 $VER -provider default > /dev/null 2>&1
    done
    end=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
    echo "$start,$end,A2,forced-classical$VER,$SRC,$T,$PORT,$N,attack" >> "$GT"
    echo "A2 x25519 $VER -> $T:$PORT  ($N attempts) done"
  done
done
