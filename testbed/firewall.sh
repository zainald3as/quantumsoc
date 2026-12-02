#!/usr/bin/env bash
# =====================================================================
# QuantumSOC edge firewall policy (v2: + external host-only network for Kali)
# Run after the containers are started:  sudo bash /vagrant/testbed/firewall.sh
# =====================================================================
INET=10.10.1.0/24        # internet segment (scripted attacker)
INTERNAL=10.10.3.0/24    # internal segment (clients)
DMZ_HOST=10.10.2.10      # testbed TLS servers
PORTS=2222:2223,4433:4440          # public TLS services
UPORTS=4439:4440                   # public QUIC / HTTP/3 services (UDP)
EXT_IF=enp0s8            # host-only network card (laptop + Kali)
EXT_IP=192.168.56.10     # the VM's public address on that network
EXTNET=192.168.56.0/24   # host-only network
ADMIN=192.168.56.1       # Zain's laptop (SOC analyst browser -> Splunk)

# --- 1. Filter policy (DOCKER-USER) ---
iptables -F DOCKER-USER
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A DOCKER-USER -s $INET     -d $DMZ_HOST -p tcp -m multiport --dports $PORTS -m conntrack --ctstate NEW -j ACCEPT
iptables -A DOCKER-USER -s $INTERNAL -d $DMZ_HOST -p tcp -m multiport --dports $PORTS -m conntrack --ctstate NEW -j ACCEPT
iptables -A DOCKER-USER -s $EXTNET   -d $DMZ_HOST -p tcp -m multiport --dports $PORTS -m conntrack --ctstate NEW -j ACCEPT
iptables -A DOCKER-USER -s $INET     -d $DMZ_HOST -p udp -m multiport --dports $UPORTS -m conntrack --ctstate NEW -j ACCEPT
iptables -A DOCKER-USER -s $INTERNAL -d $DMZ_HOST -p udp -m multiport --dports $UPORTS -m conntrack --ctstate NEW -j ACCEPT
iptables -A DOCKER-USER -s $EXTNET   -d $DMZ_HOST -p udp -m multiport --dports $UPORTS -m conntrack --ctstate NEW -j ACCEPT
iptables -A DOCKER-USER -s $ADMIN -j RETURN
iptables -A DOCKER-USER -s $INET -j DROP
iptables -A DOCKER-USER -s $EXTNET -j DROP
iptables -A DOCKER-USER -j RETURN

# --- 2. Exceptions to Docker's direct-access protection (raw table) ---
RAW_RULES=(
  "-s $INET     -d $DMZ_HOST -p tcp -m multiport --dports $PORTS -j ACCEPT"
  "-s $DMZ_HOST -d $INET     -p tcp -m multiport --sports $PORTS -j ACCEPT"
  "-s $INTERNAL -d $DMZ_HOST -p tcp -m multiport --dports $PORTS -j ACCEPT"
  "-s $DMZ_HOST -d $INTERNAL -p tcp -m multiport --sports $PORTS -j ACCEPT"
  "-s $INET     -d $DMZ_HOST -p udp -m multiport --dports $UPORTS -j ACCEPT"
  "-s $DMZ_HOST -d $INET     -p udp -m multiport --sports $UPORTS -j ACCEPT"
  "-s $INTERNAL -d $DMZ_HOST -p udp -m multiport --dports $UPORTS -j ACCEPT"
  "-s $DMZ_HOST -d $INTERNAL -p udp -m multiport --sports $UPORTS -j ACCEPT"
)
for r in "${RAW_RULES[@]}"; do
  while iptables -t raw -D PREROUTING $r 2>/dev/null; do :; done
done
for ((i=${#RAW_RULES[@]}-1; i>=0; i--)); do
  iptables -t raw -I PREROUTING 1 ${RAW_RULES[$i]}
done

# --- 3. Protect the firewall itself ---
while iptables -D INPUT -s $INET -j DROP 2>/dev/null; do :; done
while iptables -D INPUT -s $EXTNET -j DROP 2>/dev/null; do :; done
while iptables -D INPUT -s $ADMIN -j ACCEPT 2>/dev/null; do :; done
iptables -I INPUT 1 -s $INET -j DROP
iptables -I INPUT 1 -s $EXTNET -j DROP
iptables -I INPUT 1 -s $ADMIN -j ACCEPT

# --- 4. No NAT between our own segments: keep real source IPs ---
while iptables -t nat -D POSTROUTING -s 10.10.0.0/16 -d 10.10.0.0/16 -j RETURN 2>/dev/null; do :; done
iptables -t nat -I POSTROUTING 1 -s 10.10.0.0/16 -d 10.10.0.0/16 -j RETURN

# --- 5. Port forwarding: VM public address -> DMZ testbed (keeps the source IP) ---
DNAT_RULE="-i $EXT_IF -d $EXT_IP -p tcp -m multiport --dports $PORTS -j DNAT --to-destination $DMZ_HOST"
while iptables -t nat -D PREROUTING $DNAT_RULE 2>/dev/null; do :; done
iptables -t nat -I PREROUTING 1 $DNAT_RULE
UDNAT_RULE="-i $EXT_IF -d $EXT_IP -p udp -m multiport --dports $UPORTS -j DNAT --to-destination $DMZ_HOST"
while iptables -t nat -D PREROUTING $UDNAT_RULE 2>/dev/null; do :; done
iptables -t nat -I PREROUTING 1 $UDNAT_RULE

echo "QuantumSOC firewall policy v2 (+QUIC) applied:"
iptables -L DOCKER-USER -n --line-numbers
