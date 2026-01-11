import sys, time, socket, os

# Configuration
VIRTUAL_IP = "10.0.1.100"
PEER_IP = "10.0.1.{}"
MY_ID = sys.argv[1] # '1' or '2'
PORT = 5005

def set_virtual_ip(action):
    intf = "h_web" + MY_ID + "-eth0:0"
    if action == "add":
        print(f"*** TAKING OVER VIRTUAL IP {VIRTUAL_IP} ***")
        os.system(f"ifconfig {intf} {VIRTUAL_IP} netmask 255.255.255.0 up")
    else:
        os.system(f"ifconfig {intf} down")

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(2.0)

if MY_ID == '1':
    # MASTER
    print("I am MASTER. Holding Virtual IP.")
    set_virtual_ip("add")
    target = (PEER_IP.format(3), PORT)
    while True:
        try:
            sock.sendto(b'alive', target)
            print("Sent Heartbeat...")
            time.sleep(1)
        except: break

elif MY_ID == '2':
    # SLAVE
    print("I am SLAVE. Monitoring Master...")
    sock.bind(('0.0.0.0', PORT))
    while True:
        try:
            data, addr = sock.recvfrom(1024)
            print("Received Heartbeat")
        except socket.timeout:
            print("!!! MASTER DOWN. TAKING OVER !!!")
            set_virtual_ip("add")
            while True: time.sleep(1)
