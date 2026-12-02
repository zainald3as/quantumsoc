#!/usr/bin/env bash
# QuantumSOC weekly egress PQC measurement (Finding 14: real sites change, so measure continuously).
# Three probes per site from the internal network (scan_version 2):
#   classical : x25519/P-256 only            -> is the site reachable at all, TLS version
#   pqc       : TLS 1.3 + ONLY X25519MLKEM768 -> succeeds only if the site supports hybrid PQC
#               (v1 did not force TLS 1.3, so TLS 1.2 servers looked PQC-capable: fixed)
#   pqc_first : hybrid listed first, classical as fallback (HelloRetryRequest path)
#               -> does the site still work for a PQC-first client
# Writes one JSON line per site to $OUT (forwarded to Splunk as sourcetype qsoc:egress).
#   docker run --rm --network qsoc-internal --ip 10.10.3.42 -v /vagrant/testbed/egress:/eg:ro \
#     -v /home/vagrant/qsoc-logs/egress:/out qsoc-testbed bash /eg/egress_scan.sh
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
SITES=${1:-/eg/sites.txt}; OUT=${OUT:-/out/pqc_scan.log}; mkdir -p "$(dirname "$OUT")"
PROV="-provider default"; openssl list -providers -provider oqsprovider >/dev/null 2>&1 && PROV="$PROV -provider oqsprovider"
RUN=$(date -u +%Y-%m-%dT%H:%M:%SZ)
probe() {  # $1=host $2=groups [$3=extra option] -> prints "ok|fail <tls-version> <group-or-empty>"
  local o; o=$(echo Q | timeout 8 openssl s_client -connect "$1:443" -servername "$1" -groups "$2" $3 $PROV 2>&1)
  if grep -qE 'Cipher is [A-Z]' <<<"$o" && ! grep -q 'Cipher is (NONE)' <<<"$o"; then
    printf 'ok %s %s' "$(grep -m1 -oE 'TLSv1\.[0-3]' <<<"$o")" \
      "$(grep -m1 -oE '(Negotiated TLS1.3 group|Server Temp Key): [A-Za-z0-9_-]+' <<<"$o" | awk '{print $NF}')"
  else echo fail; fi
}
n=0; p=0
grep -vE '^\s*(#|$)' "$SITES" | tr -d '\r' | while read -r h; do
  read -r ok ver grp <<<"$(probe "$h" x25519:secp256r1)"
  read -r pq_ok _ _ <<<"$(probe "$h" X25519MLKEM768 -tls1_3)"
  read -r pf_ok _ _ <<<"$(probe "$h" X25519MLKEM768:x25519:secp256r1)"
  b() { [ "$1" = ok ] && echo true || echo false; }
  [ "$ok" = ok ] || ver=""
  printf '{"ts":"%s","run":"%s","scan_version":2,"site":"%s","reachable":%s,"pqc_hybrid":%s,"pqc_first_ok":%s,"tls_version":"%s","group":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$RUN" "$h" "$(b $ok)" "$(b $pq_ok)" "$(b $pf_ok)" "$ver" "$grp" >> "$OUT"
  printf '%-28s reachable=%-5s pqc_hybrid=%-5s pqc_first_ok=%-5s %s %s\n' "$h" "$(b $ok)" "$(b $pq_ok)" "$(b $pf_ok)" "$ver" "$grp"
done
echo "run $RUN done -> $OUT"
