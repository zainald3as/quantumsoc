#!/usr/bin/env bash
# A3 round 2 worker (runs inside the attacker container).
# N parallel "openssl s_time" loops: each loop does handshakes in-process
# (no new process per handshake), so the attacker is no longer the bottleneck.
# Usage: a3r2_stime_worker.sh <target> <port> <group> <parallel> <seconds>
export PATH=/opt/oqs-provider/.local/bin:$PATH
export LD_LIBRARY_PATH=/opt/oqs-provider/.local/lib64:/opt/oqs-provider/.local/lib
export OPENSSL_MODULES=/opt/oqs-provider/_build/lib
T=$1; P=$2; G=$3; N=$4; D=$5
W=$(mktemp -d)
# s_time has no -groups option, so the key-exchange group is set in a config file
cat > "$W/ssl.cnf" <<CNF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
ssl_conf = ssl_sect
[provider_sect]
default = default_sect
oqsprovider = oqs_sect
[default_sect]
activate = 1
[oqs_sect]
activate = 1
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Groups = $G
CNF
for i in $(seq 1 "$N"); do
  OPENSSL_CONF="$W/ssl.cnf" openssl s_time -connect "$T:$P" -new -time "$D" 2>/dev/null \
    | awk '/real seconds/ {print $1}' > "$W/r$i" &
done
wait
cat "$W"/r* 2>/dev/null | awk '{s += $1} END {print s + 0}'
rm -rf "$W"
