#!/usr/bin/python3
import os
import time
import subprocess
import signal
from mininet.net import Mininet
from mininet.node import Controller, OVSKernelSwitch, Host
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info

# Path for temporary configuration files
CONF_DIR = "/tmp/mininet_sec_project"

# --- PART 1: CLEANUP & PREP ---
def cleanup():
    """Clean up previous Mininet runs and temporary files."""
    info('*** [CLEANUP] Removing previous sessions...\n')
    os.system("pkill -9 -f secure_server.py")
    os.system("pkill -9 -f ha_agent.py")
    os.system("killall -9 openvpn snort sshd 2>/dev/null")
    os.system("mn -c > /dev/null 2>&1")
    os.system(f"rm -rf {CONF_DIR}")

def create_auxiliary_files():
    """Generates Python scripts, Configs, and Keys required by the nodes."""
    if not os.path.exists(CONF_DIR):
        os.makedirs(CONF_DIR)

    # 1. SSH Keys & Config
    info('*** [SETUP] Generating SSH Keys & Configs...\n')
    # Admin Key (Client)
    if not os.path.exists(f"{CONF_DIR}/admin_key"):
        subprocess.run(f'ssh-keygen -t rsa -b 2048 -f {CONF_DIR}/admin_key -N "" -q', shell=True)
        # CRITICAL: Set permissions for client key
        os.system(f"chmod 600 {CONF_DIR}/admin_key")

    # Host Key (Server)
    if not os.path.exists(f"{CONF_DIR}/host_rsa_key"):
        subprocess.run(f'ssh-keygen -t rsa -b 2048 -f {CONF_DIR}/host_rsa_key -N "" -q', shell=True)

    # Prepare Authorized Keys File (Where the server will look)
    os.system(f"cat {CONF_DIR}/admin_key.pub > {CONF_DIR}/authorized_keys")
    os.system(f"chmod 600 {CONF_DIR}/authorized_keys")

    # SSHD Config
    with open(f"{CONF_DIR}/sshd_config", "w") as f:
        f.write(f"""
Port 22
HostKey {CONF_DIR}/host_rsa_key
AuthorizedKeysFile {CONF_DIR}/authorized_keys
PasswordAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
PermitRootLogin yes
StrictModes no
PidFile {CONF_DIR}/sshd.pid
""")

    # 2. High Availability Agent
    info('*** [SETUP] Creating HA Agent Script...\n')
    with open(f"{CONF_DIR}/ha_agent.py", "w") as f:
        f.write("""
import sys, time, socket, os, subprocess

VIRTUAL_IP = "10.0.1.100/24"
PEER_IP = "10.0.1.{}"
MY_ID = sys.argv[1]
PORT = 5005

def has_vip():
    try:
        output = subprocess.check_output("ip addr show dev h_web{}-eth0".format(MY_ID), shell=True).decode()
        return "10.0.1.100" in output
    except:
        return False

def set_vip(action):
    intf = "h_web{}-eth0".format(MY_ID)
    if action == "add" and not has_vip():
        os.system(f"ip addr add {VIRTUAL_IP} dev {intf}")
        # Send Gratuitous ARP to update Router Cache immediately
        os.system(f"ping -c 1 -I {intf} 10.0.1.1 > /dev/null 2>&1") 
    elif action == "del" and has_vip():
        os.system(f"ip addr del {VIRTUAL_IP} dev {intf}")

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(2.0)

if MY_ID == '1':
    set_vip("add")
    target = (PEER_IP.format(3), PORT)
    while True:
        try: sock.sendto(b'alive', target); time.sleep(1)
        except: pass
elif MY_ID == '2':
    sock.bind(('0.0.0.0', PORT))
    while True:
        try: data, addr = sock.recvfrom(1024)
        except socket.timeout: set_vip("add")
""")

    # 3. Secure Web Server
    info('*** [SETUP] Creating HTTPS Server Script...\n')
    with open(f"{CONF_DIR}/secure_server.py", "w") as f:
        f.write(f"""
import http.server, ssl, threading, os

# Generate Cert
if not os.path.exists("{CONF_DIR}/server.pem"):
    os.system("openssl req -new -x509 -keyout {CONF_DIR}/server.pem -out {CONF_DIR}/server.pem -days 365 -nodes -subj '/CN=10.0.1.100' 2>/dev/null")

def run_https():
    server_address = ('0.0.0.0', 443)
    httpd = http.server.HTTPServer(server_address, http.server.SimpleHTTPRequestHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile="{CONF_DIR}/server.pem", keyfile="{CONF_DIR}/server.pem")
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()

def run_http_redirect():
    class RedirectHandler(http.server.SimpleHTTPRequestHandler):
        def do_GET(self):
            self.send_response(301)
            self.send_header('Location', 'https://10.0.1.100' + self.path)
            self.end_headers()
    http.server.HTTPServer(('0.0.0.0', 80), RedirectHandler).serve_forever()

threading.Thread(target=run_http_redirect, daemon=True).start()
run_https()
""")

    # 4. Snort Rules
    info('*** [SETUP] Creating Snort Rules...\n')
    if not os.path.exists("/etc/snort/rules"):
        os.makedirs("/etc/snort/rules", exist_ok=True)
    
    with open(f"{CONF_DIR}/local.rules", "w") as f:
        f.write('alert icmp any any -> any any (msg:"[IDS] ICMP Scan Detected"; sid:1000001; rev:1;)\n')
        f.write('alert tcp any any -> any 22 (msg:"[IDS] SSH Connection Attempt"; sid:1000002; rev:1;)\n')
        f.write('alert tcp any any -> any 80 (msg:"[IDS] HTTP Traffic Detected"; sid:1000003; rev:1;)\n')

    with open(f"{CONF_DIR}/snort.conf", "w") as f:
        f.write(f"""
var RULE_PATH {CONF_DIR}
config logdir: /var/log/snort
config daq: pcap
include $RULE_PATH/local.rules
""")

# --- PART 2: TOPOLOGY & NETWORK ---
def start_network():
    cleanup()
    create_auxiliary_files()

    net = Mininet(controller=Controller, link=TCLink, switch=OVSKernelSwitch)
    c0 = net.addController('c0')

    info('*** [TOPO] Creating Zones: WAN, DMZ, LAN, MGT\n')
    # Router/Firewall
    r1 = net.addHost('r1', ip='192.168.100.1/24')
    
    # Hosts
    h_ext  = net.addHost('h_ext', ip='192.168.100.2/24', defaultRoute='via 192.168.100.1') # WAN Zone
    h_web1 = net.addHost('h_web1', ip='10.0.1.2/24', defaultRoute='via 10.0.1.1')         # DMZ Zone
    h_web2 = net.addHost('h_web2', ip='10.0.1.3/24', defaultRoute='via 10.0.1.1')         # DMZ Zone
    h_int  = net.addHost('h_int', ip='10.0.2.2/24', defaultRoute='via 10.0.2.1')          # LAN Zone (Sensitive)
    h_vpn  = net.addHost('h_vpn', ip='10.0.3.2/24', defaultRoute='via 10.0.3.1')          # MGT Zone (VPN)

    # Switches
    s_wan = net.addSwitch('s1')
    s_dmz = net.addSwitch('s2')
    s_lan = net.addSwitch('s3')
    s_mgt = net.addSwitch('s4')

    # Links
    net.addLink(r1, s_wan, intfName1='r1-eth0')
    net.addLink(r1, s_dmz, intfName1='r1-eth1')
    net.addLink(r1, s_lan, intfName1='r1-eth2')
    net.addLink(r1, s_mgt, intfName1='r1-eth3')

    net.addLink(h_ext, s_wan)
    net.addLink(h_web1, s_dmz); net.addLink(h_web2, s_dmz)
    net.addLink(h_int, s_lan)
    net.addLink(h_vpn, s_mgt)

    info('*** [START] Building Network...\n')
    net.build()
    c0.start()
    for sw in [s_wan, s_dmz, s_lan, s_mgt]: sw.start([c0])

    # --- PART 3: CONFIGURATION ---
    info('*** [CONFIG] Configuring Router Interfaces...\n')
    r1.cmd("ifconfig r1-eth0 192.168.100.1/24 up")
    r1.cmd("ifconfig r1-eth1 10.0.1.1/24 up")
    r1.cmd("ifconfig r1-eth2 10.0.2.1/24 up")
    r1.cmd("ifconfig r1-eth3 10.0.3.1/24 up")
    r1.cmd("sysctl -w net.ipv4.ip_forward=1")

    # FIX: Add Static Route to reach VPN Clients (10.8.0.0/24) via VPN Server (10.0.3.2)
    # This allows R1 to send packets back to the VPN tunnel.
    r1.cmd("ip route add 10.8.0.0/24 via 10.0.3.2")

    info('*** [FIREWALL] Applying Zero Trust Policies...\n')
    # Default Drop
    r1.cmd("iptables -F; iptables -t nat -F")
    r1.cmd("iptables -P FORWARD DROP")
    
    # Allow Established
    r1.cmd("iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT")
    
    # WAN -> DMZ (Web Only)
    r1.cmd("iptables -A FORWARD -i r1-eth0 -o r1-eth1 -p tcp --dport 80 -j ACCEPT")
    r1.cmd("iptables -A FORWARD -i r1-eth0 -o r1-eth1 -p tcp --dport 443 -j ACCEPT")
    
    # WAN -> VPN (Tunnel Only)
    r1.cmd("iptables -A FORWARD -i r1-eth0 -o r1-eth3 -p udp --dport 1194 -j ACCEPT")
    
    # VPN (Tunnel IP) -> LAN (Admin Access)
    # Allows authenticated VPN clients (10.8.0.x) to reach Admin LAN (10.0.2.x)
    r1.cmd("iptables -A FORWARD -s 10.8.0.0/24 -d 10.0.2.0/24 -j ACCEPT")

    # Logging
    r1.cmd('iptables -A FORWARD -m limit --limit 5/min -j LOG --log-prefix "FW-DROP: "')

    # NAT (Masquerade) for WAN access (So internal hosts can reply to Internet)
    r1.cmd("iptables -t nat -A POSTROUTING -o r1-eth0 -j MASQUERADE")
    # Port Forwarding for VPN (Ext -> VPN Host)
    r1.cmd("iptables -t nat -A PREROUTING -i r1-eth0 -p udp --dport 1194 -j DNAT --to-destination 10.0.3.2:1194")

    # --- SERVICES ---
    
    # 1. Snort IDS
    info('*** [SERVICE] Starting Snort IDS... ')
    r1.cmd(f"snort -D -c {CONF_DIR}/snort.conf -i r1-eth0 -l /var/log/snort")
    info('[OK]\n')

    # 2. Web & HA
    info('*** [SERVICE] Starting Web Cluster... ')
    h_web1.cmd(f"cp {CONF_DIR}/*.py ."); h_web2.cmd(f"cp {CONF_DIR}/*.py .")
    h_web1.cmd("python3 secure_server.py > /dev/null 2>&1 &")
    h_web2.cmd("python3 secure_server.py > /dev/null 2>&1 &")
    h_web1.cmd("python3 ha_agent.py 1 > /dev/null 2>&1 &")
    h_web2.cmd("python3 ha_agent.py 2 > /dev/null 2>&1 &")
    info('[OK] (Active/Passive Mode)\n')

    # 3. OpenVPN
    info('*** [SERVICE] Starting OpenVPN Server... ')
    h_vpn.cmd(f"openvpn --genkey secret {CONF_DIR}/static.key")
    h_vpn.cmd("sysctl -w net.ipv4.ip_forward=1")
    h_vpn.cmd(f"openvpn --dev tun --ifconfig 10.8.0.1 10.8.0.2 --secret {CONF_DIR}/static.key --cipher AES-256-CBC --daemon")
    
    info('[OK]\n')

    # 4. SSH Hardening
    info('*** [SERVICE] Configuring SSH (Keys Only)... ')
    # Start SSHD pointing to the config we created in create_auxiliary_files
    # The config points to CONF_DIR/authorized_keys, so we don't need to copy keys to /root/.ssh
    h_int.cmd(f"/usr/sbin/sshd -f {CONF_DIR}/sshd_config")
    info('[OK]\n')

    # --- CLIENT CONNECT ---
    info('*** [CLIENT] Connecting External Client to VPN... ')
    h_ext.cmd(f"openvpn --remote 192.168.100.1 --dev tun --ifconfig 10.8.0.2 10.8.0.1 --secret {CONF_DIR}/static.key --cipher AES-256-CBC --daemon")
    time.sleep(6) # Increase wait time for VPN stability
    h_ext.cmd("ip route add 10.0.2.0/24 via 10.8.0.1")
    info('[OK]\n')

    # --- VERIFICATION FUNCTION ---
    def run_checks():
        print("\n" + "="*50)
        print(" AUTOMATED SYSTEM VERIFICATION")
        print("="*50)
        
        # Check 1: HTTPS Access
        res = h_ext.cmd("curl -k -s -o /dev/null -w '%{http_code}' https://10.0.1.100")
        print(f"[1] HTTPS Access (VIP): \t{'[PASS]' if '200' in res else '[FAIL]'} (Code: {res.strip()})")

        # Check 2: HTTP Redirection
        res = h_ext.cmd("curl -k -s -o /dev/null -w '%{http_code}' http://10.0.1.100")
        print(f"[2] HTTP Redirection: \t\t{'[PASS]' if '301' in res else '[FAIL]'} (Code: {res.strip()})")

        # Check 3: SSH Access (With Key)
        # Capture stderr to debug
        res = h_ext.cmd(f"ssh -i {CONF_DIR}/admin_key -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o ConnectTimeout=5 root@10.0.2.2 'echo SUCCESS' 2>&1")
        if 'SUCCESS' in res:
            print(f"[3] SSH Access (Key): \t\t[PASS]")
        else:
            print(f"[3] SSH Access (Key): \t\t[FAIL] Error: {res.strip()}")

        # Check 4: SSH Block (No Key)
        res = h_ext.cmd(f"ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o PasswordAuthentication=yes -o ConnectTimeout=5 root@10.0.2.2 'echo FAIL' 2>&1")
        print(f"[4] SSH Block (No Key): \t{'[PASS]' if 'Permission denied' in res else '[FAIL]'}")

        # Check 5: Firewall Isolation (Req T1.3)
        h_ext.cmd("ip route del 10.0.2.0/24") # Remove VPN route
        res = h_ext.cmd("ping -c 1 -W 1 10.0.2.2")
        print(f"[5] Firewall Isolation: \t{'[PASS]' if '100% packet loss' in res else '[FAIL]'}")
        h_ext.cmd("ip route add 10.0.2.0/24 via 10.8.0.1")

        print("\n*** VERIFICATION COMPLETE ***\n")

    run_checks()
    CLI(net)
    net.stop()
    cleanup()

if __name__ == '__main__':
    setLogLevel('info')
    if os.geteuid() != 0:
        print("Run as ROOT")
        exit(1)
    start_network()
