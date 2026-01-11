#!/usr/bin/python3
import os
import time
import subprocess
from mininet.net import Mininet
from mininet.node import Controller, OVSKernelSwitch
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info

# --- PART 1: AUTO-INSTALL DEPENDENCIES ---
def install_tools():
    info('*** Checking and Installing Dependencies...\n')
    packages = ["mininet", "openvswitch-switch", "snort", "openvpn", 
                "openssl", "iptables", "iptables-persistent", "apache2", 
                "curl", "nmap", "ssh", "openssh-server", "zip"]
    subprocess.run(["apt", "update"], stdout=subprocess.DEVNULL)
    subprocess.run(["apt", "install", "-y"] + packages, stdout=subprocess.DEVNULL)
    
    # Fix Controller Link
    if not os.path.exists("/usr/bin/controller"):
        subprocess.run(["ln", "-s", "/usr/bin/ovs-testcontroller", "/usr/bin/controller"])

# --- PART 2: CREATE HELPER FILES ---
def create_files():
    info('*** Creating Configuration Files & Scripts...\n')
    
    # 1. HA Agent Script
    with open("ha_agent.py", "w") as f:
        f.write("""import sys, time, socket, os, subprocess
VIRTUAL_IP = "10.0.1.100"
PEER_IP = "10.0.1.{}"
MY_ID = sys.argv[1]
PORT = 5005
def set_virtual_ip(action):
    intf = "h_web" + MY_ID + "-eth0:0"
    cmd = f"ifconfig {intf} {VIRTUAL_IP} netmask 255.255.255.0 up" if action == "add" else f"ifconfig {intf} down"
    os.system(cmd)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(2.0)
if MY_ID == '1':
    set_virtual_ip("add")
    target = (PEER_IP.format(3), PORT)
    while True:
        try:
            sock.sendto(b'alive', target)
            time.sleep(1)
        except: break
elif MY_ID == '2':
    sock.bind(('0.0.0.0', PORT))
    while True:
        try:
            sock.recvfrom(1024)
        except socket.timeout:
            set_virtual_ip("add")
            while True: time.sleep(1)
""")

    # 2. Secure Web Server Script
    with open("secure_server.py", "w") as f:
        f.write("""import http.server, ssl
server_address = ('0.0.0.0', 443)
httpd = http.server.HTTPServer(server_address, http.server.SimpleHTTPRequestHandler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certfile="server.pem", keyfile="server.pem")
httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
""")

    # 3. Snort Configs
    os.makedirs("/etc/snort/rules", exist_ok=True)
    os.makedirs("/var/log/snort", exist_ok=True)
    with open("/etc/snort/rules/local.rules", "w") as f:
        f.write('alert icmp any any -> any any (msg:"SCAN DETECTED"; sid:1000001;)\n')
        f.write('alert tcp any any -> any 22 (msg:"SSH ATTACK"; sid:1000002;)\n')
    
    with open("/etc/snort/snort.conf", "w") as f:
        f.write('var RULE_PATH /etc/snort/rules\n')
        f.write('config logdir: /var/log/snort\n')
        f.write('config daq: pcap\n')
        f.write('include $RULE_PATH/local.rules\n')

# --- PART 3: TOPOLOGY DEFINITION ---
def start_network():
    install_tools()
    create_files()

    net = Mininet(controller=Controller, link=TCLink, switch=OVSKernelSwitch)
    info('*** Adding Controller\n')
    c0 = net.addController('c0')

    info('*** Adding Hosts & Switches\n')
    r1 = net.addHost('r1', ip='192.168.100.1/24')
    h_ext = net.addHost('h_ext', ip='192.168.100.2/24', defaultRoute='via 192.168.100.1')
    h_web1 = net.addHost('h_web1', ip='10.0.1.2/24', defaultRoute='via 10.0.1.1')
    h_web2 = net.addHost('h_web2', ip='10.0.1.3/24', defaultRoute='via 10.0.1.1')
    h_int = net.addHost('h_int', ip='10.0.2.2/24', defaultRoute='via 10.0.2.1')
    h_vpn = net.addHost('h_vpn', ip='10.0.3.2/24', defaultRoute='via 10.0.3.1')
    h_admin = net.addHost('h_admin', ip='10.0.3.3/24', defaultRoute='via 10.0.3.1')

    s_wan = net.addSwitch('s1'); s_dmz = net.addSwitch('s2')
    s_lan = net.addSwitch('s3'); s_mgt = net.addSwitch('s4')

    info('*** Creating Links\n')
    net.addLink(r1, s_wan, intfName1='r1-eth0')
    net.addLink(r1, s_dmz, intfName1='r1-eth1')
    net.addLink(r1, s_lan, intfName1='r1-eth2')
    net.addLink(r1, s_mgt, intfName1='r1-eth3')
    net.addLink(h_ext, s_wan)
    net.addLink(h_web1, s_dmz); net.addLink(h_web2, s_dmz)
    net.addLink(h_int, s_lan)
    net.addLink(h_vpn, s_mgt); net.addLink(h_admin, s_mgt)

    info('*** Starting Network\n')
    net.build()
    c0.start()
    for sw in [s_wan, s_dmz, s_lan, s_mgt]: sw.start([c0])

    # --- PART 4: AUTOMATED CONFIGURATION ---
    info('*** Configuring Router Interfaces & Firewall...\n')
    r1.cmd("ifconfig r1-eth0 192.168.100.1/24 up")
    r1.cmd("ifconfig r1-eth1 10.0.1.1/24 up")
    r1.cmd("ifconfig r1-eth2 10.0.2.1/24 up")
    r1.cmd("ifconfig r1-eth3 10.0.3.1/24 up")
    r1.cmd("sysctl -w net.ipv4.ip_forward=1")
    
    # Apply Firewall Rules
    r1.cmd("iptables -F; iptables -t nat -F")
    r1.cmd("iptables -P FORWARD DROP")
    r1.cmd("iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT")
    r1.cmd("iptables -A FORWARD -i r1-eth0 -o r1-eth1 -p tcp --dport 443 -j ACCEPT") # HTTPS
    r1.cmd("iptables -A FORWARD -i r1-eth0 -o r1-eth1 -p tcp --dport 80 -j ACCEPT")  # HTTP
    r1.cmd("iptables -A FORWARD -p udp --dport 1194 -j ACCEPT") # VPN
    r1.cmd("iptables -t nat -A PREROUTING -i r1-eth0 -p udp --dport 1194 -j DNAT --to-destination 10.0.3.2:1194")
    r1.cmd("iptables -t nat -A POSTROUTING -o r1-eth3 -j MASQUERADE")
    r1.cmd("iptables -I FORWARD 1 -i r1-eth3 -o r1-eth2 -p tcp --dport 22 -j ACCEPT") # SSH
    
    # Start Snort
    info('*** Starting Snort IDS...\n')
    r1.cmd("snort -A console -q -c /etc/snort/snort.conf -i r1-eth0 &")

    info('*** Configuring Servers...\n')
    # Web Servers (Certificates & HA)
    h_web1.cmd("openssl req -new -x509 -keyout server.pem -out server.pem -days 365 -nodes -subj '/CN=10.0.1.100'")
    h_web1.cmd("python3 secure_server.py &")
    h_web1.cmd("python3 ha_agent.py 1 &")
    h_web2.cmd("python3 ha_agent.py 2 &")

    # VPN Server
    h_vpn.cmd("sysctl -w net.ipv4.ip_forward=1")
    h_vpn.cmd("iptables -t nat -A POSTROUTING -j MASQUERADE")
    h_vpn.cmd("openvpn --genkey secret /tmp/static.key")
    h_vpn.cmd("openvpn --dev tun --ifconfig 10.8.0.1 10.8.0.2 --secret /tmp/static.key --cipher AES-256-CBC &")

    # Internal Server (SSH)
    h_int.cmd("adduser --disabled-password --gecos '' admin")
    h_int.cmd("echo 'admin:toor' | chpasswd")
    h_int.cmd("service ssh start")

    info('*** Connecting External Client to VPN...\n')
    # We copy the key manually because filesystems are separate in Mininet concepts but shared here
    h_ext.cmd("openvpn --remote 192.168.100.1 --dev tun --ifconfig 10.8.0.2 10.8.0.1 --secret /tmp/static.key --cipher AES-256-CBC &")
    time.sleep(5) # Wait for handshake
    h_ext.cmd("ip route add 10.0.0.0/8 via 10.8.0.1")

    info('\n*** SETUP COMPLETE! ***\n')
    info('Everything is running. You can verify immediately:\n')
    info('1. SSH (Admin): h_ext ssh admin@10.0.2.2 (Pass: toor)\n')
    info('2. HTTPS (DMZ): h_ext curl -k https://10.0.1.100\n')
    info('3. Failover: Kill python process on h_web1 to see h_web2 take over.\n')
    
    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    start_network()
