#!/usr/bin/env bash
# Starts Squid with TLS inspection (ssl-bump). The interception CA lives in /etc/squid/ca (a volume
# OUTSIDE the repo) and is created on first start.
set -e
mkdir -p /etc/squid/ca /var/log/squid
if [ ! -f /etc/squid/ca/ca.pem ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -subj "/CN=QuantumSOC Inspection CA ($(hostname))" -keyout /etc/squid/ca/ca.key -out /etc/squid/ca/ca.pem
fi
CERTGEN=$(ls /usr/lib/squid/security_file_certgen /usr/lib/squid*/security_file_certgen 2>/dev/null | head -1)
rm -rf /var/spool/squid/ssl_db
"$CERTGEN" -c -s /var/spool/squid/ssl_db -M 4MB
chown -R proxy:proxy /var/spool/squid /var/log/squid /etc/squid/ca
sed "s#@CERTGEN@#$CERTGEN#" /etc/squid/qsoc/squid.conf > /etc/squid/squid.conf
echo "$(openssl version) | $(squid -v | head -1)"
exec squid -N -f /etc/squid/squid.conf
