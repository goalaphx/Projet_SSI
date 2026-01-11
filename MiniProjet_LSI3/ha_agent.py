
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
