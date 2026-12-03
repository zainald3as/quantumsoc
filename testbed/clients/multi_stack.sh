#!/usr/bin/env bash
# =====================================================================
# QuantumSOC - benign clients on other TLS stacks (review point B)
# Two extra internal clients connect to every DMZ TLS server:
#   10.10.3.30  Go crypto/tls (Go 1.25)   - independent TLS implementation
#   10.10.3.31  OpenSSL 3.5 native ML-KEM - Debian 13, no oqs-provider
# Zeek/Suricata/Splunk see them like any user. Questions answered:
#   - is post-quantum key exchange recognised for clients that are not oqs-provider?
#   - do legitimate modern clients trigger QSOC alerts (false positives)?
# Usage on the VM:  bash /vagrant/testbed/clients/multi_stack.sh [rounds] [pause_s]
# Ground truth is written to ~/qsoc-logs/attacks/benign_multistack.csv
# =====================================================================
ROUNDS=${1:-20}; PAUSE=${2:-3}
PORTS="4433 4434 4435 4436 4437 4438 4439 4440"
GT=~/qsoc-logs/attacks/benign_multistack.csv; mkdir -p "$(dirname "$GT")"
[ -f "$GT" ] || echo "client,src_ip,stack,start_utc,end_utc,rounds" > "$GT"
echo "QuantumSOC - Zain Alda'as & Zahra Ibrahim"; date -u

s=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker run --rm --name qsoc-goclient --network qsoc-internal --ip 10.10.3.30 \
  -v /vagrant/testbed/clients:/src -w /src golang:1.25-alpine \
  sh -c "go run tlsprobe.go 10.10.2.10 $ROUNDS $PAUSE $PORTS" | tee ~/qsoc-logs/attacks/goclient.log
echo "go-client,10.10.3.30,Go crypto/tls,$s,$(date -u +%Y-%m-%dT%H:%M:%SZ),$ROUNDS" >> "$GT"

s=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker run --rm --name qsoc-ossl35 --network qsoc-internal --ip 10.10.3.31 debian:trixie-slim bash -c "
  apt-get update -qq >/dev/null && apt-get install -y -qq openssl >/dev/null 2>&1
  echo \"client stack: \$(openssl version)\"
  for r in \$(seq 1 $ROUNDS); do for p in $PORTS; do
    out=\$(timeout 6 openssl s_client -connect 10.10.2.10:\$p -brief < /dev/null 2>&1)
    g=\$(echo \"\$out\" | grep -m1 -E 'Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key' | sed 's/^ *//')
    v=\$(echo \"\$out\" | grep -m1 -o 'Protocol version: [^ ]*')
    if [ -n \"\$v\" ]; then st=OK; else st=FAILED; fi
    echo \"\$(date -u +%FT%TZ) openssl-3.5 round=\$r port=\$p status=\$st \$v \$g\"
  done; sleep $PAUSE; done" | tee ~/qsoc-logs/attacks/ossl35client.log
echo "openssl35-client,10.10.3.31,OpenSSL 3.5 native,$s,$(date -u +%Y-%m-%dT%H:%M:%SZ),$ROUNDS" >> "$GT"

echo; echo "== summary (client view)"
for f in goclient ossl35client; do
  echo "-- $f"; awk '{for(i=1;i<=NF;i++){if($i~/^port=/)p=$i; if($i~/^status=/)s=$i}; print p, s}' ~/qsoc-logs/attacks/$f.log | sort | uniq -c
done
