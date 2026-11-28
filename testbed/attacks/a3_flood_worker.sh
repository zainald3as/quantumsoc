#!/usr/bin/env bash
# A3 worker: C parallel TLS handshakes per round, for D seconds. Prints total attempted.
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
T=$1; P=$2; G=$3; C=$4; D=$5
end=$((SECONDS + D)); n=0
while [ $SECONDS -lt $end ]; do
  for i in $(seq 1 "$C"); do
    echo Q | timeout 3 openssl s_client -connect "$T:$P" -groups "$G" -provider default -provider oqsprovider > /dev/null 2>&1 &
  done
  wait; n=$((n + C))
done
echo $n
