#!/usr/bin/env bash
# QuantumSOC A11: does a TLS-inspecting proxy strip post-quantum protection?
# A PQC-capable client (offers X25519MLKEM768 first) connects to each server directly and through
# each proxy (HTTP CONNECT + ssl-bump). Run in a throwaway qsoc-testbed container on qsoc-internal:
#   docker run --rm --network qsoc-internal --ip 10.10.3.41 -v /vagrant/testbed:/tb:ro -v /home/vagrant/qsoc-logs/attacks:/gt qsoc-testbed bash /tb/proxy/a11_tls_proxy.sh
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
T=${T:-10.10.2.10}; N=${N:-3}; GT=${GT:-/gt/ground_truth.csv}; SRC=10.10.3.41
PROV="-provider default"; openssl list -providers -provider oqsprovider >/dev/null 2>&1 && PROV="$PROV -provider oqsprovider"
G="X25519MLKEM768:x25519"
[ -f "$GT" ] || echo "start_utc,end_utc,attack_id,technique,src_ip,dst_ip,dst_port,attempts,label" > "$GT"
declare -A PROXY=( [direct]="" [squid-old]="10.10.3.50:3128" [squid-new]="10.10.3.51:3128" )
for path in direct squid-old squid-new; do
  for port in 4433 4435 4436 4439; do
    start=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ); ok=0
    for i in $(seq 1 "$N"); do
      px=""; [ -n "${PROXY[$path]}" ] && px="-proxy ${PROXY[$path]}"
      out=$(echo Q | timeout 8 openssl s_client -connect "$T:$port" $px -groups "$G" $PROV 2>&1)
      grep -q 'BEGIN CERTIFICATE\|Server certificate' <<<"$out" && grep -qE 'Cipher is [A-Z]' <<<"$out" && ok=$((ok+1))
      issuer=$(grep -m1 -oE 'i:.*' <<<"$out" | cut -c1-48)
      sleep 1
    done
    end=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
    echo "$start,$end,A11,tls-proxy-$path,$SRC,$T,$port,$N,$([ $path = direct ] && echo benign || echo attack)" >> "$GT"
    printf '%-10s -> %s  ok %s/%s   cert issuer %s\n' "$path" "$port" "$ok" "$N" "${issuer:-none}"
  done
done
echo "Compare the negotiated groups in Zeek: client->proxy leg on sensor-internal, proxy->server leg on the DMZ sensor."
