#!/usr/bin/env bash
# =====================================================================
# QuantumSOC edge firewall policy
# The qsoc-server VM routes between the Docker segments and enforces this policy.
# Run after the containers are started:  sudo bash /vagrant/testbed/firewall.sh
# =====================================================================
INET=10.10.1.0/24        # internet segment (attackers)
INTERNAL=10.10.3.0/24    # internal segment (clients)
DMZ_HOST=10.10.2.10      # testbed TLS servers
PORTS=4433:4436          # public TLS services

# --- 1. Filter policy (DOCKER-USER): start clean, then rebuild in order ---
iptables -F DOCKER-USER
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A DOCKER-USER -s $INET     -d $DMZ_HOST -p tcp -m multiport --dports $PORTS -m conntrack --ctstate NEW -j ACCEPT
iptables -A DOCKER-USER -s $INTERNAL -d $DMZ_HOST -p tcp -m multiport --dports $PORTS -m conntrack --ctstate NEW -j ACCEPT
iptables -A DOCKER-USER -s $INET -j DROP
iptables -A DOCKER-USER -j RETURN

# --- 2. Exceptions to Docker's direct-access protection (raw table) ---
RAW_RULES=(
  "-s $INET     -d $DMZ_HOST -p tcp -m multiport --dports $PORTS -j ACCEPT"
  "-s $DMZ_HOST -d $INET     -p tcp -m multiport --sports $PORTS -j ACCEPT"
  "-s $INTERNAL -d $DMZ_HOST -p tcp -m multiport --dports $PORTS -j ACCEPT"
  "-s $DMZ_HOST -d $INTERNAL -p tcp -m multiport --sports $PORTS -j ACCEPT"
)
for r in "${RAW_RULES[@]}"; do
  while iptables -t raw -D PREROUTING $r 2>/dev/null; do :; done
done
for ((i=${#RAW_RULES[@]}-1; i>=0; i--)); do
  iptables -t raw -I PREROUTING 1 ${RAW_RULES[$i]}
done

# --- 3. Protect the firewall itself from the internet segment ---
while iptables -D INPUT -s $INET -j DROP 2>/dev/null; do :; done
iptables -I INPUT 1 -s $INET -j DROP

echo "QuantumSOC firewall policy applied:"
iptables -L DOCKER-USER -n --line-numbers

# --- 4. No NAT between our own segments: keep real source IPs visible to the sensor ---
while iptables -t nat -D POSTROUTING -s 10.10.0.0/16 -d 10.10.0.0/16 -j RETURN 2>/dev/null; do :; done
iptables -t nat -I POSTROUTING 1 -s 10.10.0.0/16 -d 10.10.0.0/16 -j RETURN
echo "Inter-segment NAT exemption applied."
