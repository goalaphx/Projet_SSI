#!/bin/bash
# 1. Zero Trust Firewall
iptables -F
iptables -t nat -F
iptables -P FORWARD DROP
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
# DMZ Access
iptables -A FORWARD -i r1-eth0 -o r1-eth1 -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -i r1-eth0 -o r1-eth1 -p tcp --dport 80 -j ACCEPT
# VPN Access
iptables -A FORWARD -p udp --dport 1194 -j ACCEPT
iptables -t nat -A PREROUTING -i r1-eth0 -p udp --dport 1194 -j DNAT --to-destination 10.0.3.2:1194
iptables -t nat -A POSTROUTING -o r1-eth3 -j MASQUERADE
# SSH Access (VPN -> LAN)
iptables -I FORWARD 1 -i r1-eth3 -o r1-eth2 -p tcp --dport 22 -j ACCEPT

# 2. Start Snort
mkdir -p /var/log/snort
snort -A console -q -c /etc/snort/snort.conf -i r1-eth0 &
