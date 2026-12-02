#!/usr/bin/env bash
# QuantumSOC attacks A1 + A9 against the mixed server (4436)
#  A1 downgrade probe:  client offers ONLY classical  -> server accepts classical
#  A9 config drift:     PQC-capable client, classical listed first -> server picks classical
# MITRE ATT&CK T1562.010. Usage: [GT=file] [SRC=ip] a1_a9_mixed_downgrade.sh <target_ip> [attempts]
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
T=${1:-10.10.2.10}; N=${2:-10}; PORT=4436
# Works in the attacker container and on Kali: GT and SRC can be overridden, e.g.
#   GT=~/qsoc/gt/ground_truth_kali.csv SRC=192.168.56.101 bash a2_forced_downgrade.sh 192.168.56.10
GT=${GT:-/gt/ground_truth.csv}; mkdir -p "$(dirname "$GT")"
SRC=${SRC:-$(hostname -i | awk '{print $1}')}
# oqs-provider exists only in the lab containers; Kali's OpenSSL 3.5+ has ML-KEM built in
PROV="-provider default"; openssl list -providers -provider oqsprovider >/dev/null 2>&1 && PROV="$PROV -provider oqsprovider"
[ -f "$GT" ] || echo "start_utc,end_utc,attack_id,technique,src_ip,dst_ip,dst_port,attempts,label" > "$GT"
run() {  # $1=attack id  $2=technique  $3=groups offered
  start=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
  for i in $(seq 1 "$N"); do
    echo Q | timeout 5 openssl s_client -connect "$T:$PORT" -groups "$3" -tls1_3 $PROV > /dev/null 2>&1
  done
  end=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
  echo "$start,$end,$1,$2,$SRC,$T,$PORT,$N,attack" >> "$GT"
  echo "$1 $2 (groups $3) -> $T:$PORT  ($N attempts) done"
}
run A1 classical-only-probe "x25519"
sleep 2
run A9 classical-first-drift "x25519:X25519MLKEM768"
