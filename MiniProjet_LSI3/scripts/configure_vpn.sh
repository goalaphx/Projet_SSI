#!/bin/bash
# Enable Forwarding and NAT
sysctl -w net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -j MASQUERADE

# Generate Key if missing
if [ ! -f /tmp/static.key ]; then
    openvpn --genkey secret /tmp/static.key
fi

# Start Server
openvpn --dev tun --ifconfig 10.8.0.1 10.8.0.2 --secret /tmp/static.key --cipher AES-256-CBC &
