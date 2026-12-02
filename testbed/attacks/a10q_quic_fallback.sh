#!/usr/bin/env bash
# QuantumSOC A10-Q: PQC classical fallback over QUIC / HTTP/3 (nginx 4439/udp vs 4440/udp)
# Client: curl --http3-only. Same three client behaviours as the TCP A10 test, but the TLS handshake now travels inside
# QUIC Initial packets (encrypted with keys derived from the connection ID).
#  hybrid-first    : offers X25519MLKEM768 first (normal modern client)
#  classical-first : offers both, but sends only an X25519 key share (fallback trigger)
#  classical-only  : offers only X25519 (legacy client, not an attack on its own)
# Usage (Kali): GT=~/qsoc/gt/ground_truth_kali.csv SRC=192.168.56.101 bash a10q_quic_fallback.sh 192.168.56.10 [attempts]
T=${1:-192.168.56.10}; N=${2:-5}
GT=${GT:-/gt/ground_truth.csv}; mkdir -p "$(dirname "$GT")"
SRC=${SRC:-$(hostname -I | awk '{print $1}')}
[ -f "$GT" ] || echo "start_utc,end_utc,attack_id,technique,src_ip,dst_ip,dst_port,attempts,label" > "$GT"

run() {  # $1=port  $2=technique  $3=groups  $4=label
  start=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
  res=""
  for i in $(seq 1 "$N"); do
    # curl (ngtcp2 + OpenSSL 3.6): openssl s_client -quic failed on every hybrid handshake in this setup
    g=$(curl --http3-only -skv -m 8 --curves "$3" "https://$T:$1/" -o /dev/null 2>&1 \
        | grep -m1 'SSL connection using' | awk -F' / ' '{print $3}')
    res="$res ${g:-FAIL}"
    sleep 1
  done
  end=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
  echo "$start,$end,A10Q,$2,$SRC,$T,$1,$N,$4" >> "$GT"
  printf "%-5s udp  %-16s groups=%-22s ->%s\n" "$1" "$2" "$3" "$res"
}

for P in 4439 4440; do
  run $P hybrid-first    "X25519MLKEM768:x25519" benign
  run $P classical-first "x25519:X25519MLKEM768" attack
  run $P classical-only  "x25519"                benign
  sleep 2
done

echo; echo "Real HTTP/3 request (curl):"
for P in 4439 4440; do
  curl --http3-only -sk -m 8 -w "  %{http_version} via %{remote_ip}:%{remote_port}\n" "https://$T:$P/"
done
