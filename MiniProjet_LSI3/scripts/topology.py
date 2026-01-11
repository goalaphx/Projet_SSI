#!/usr/bin/python3

from mininet.net import Mininet
from mininet.node import Controller, OVSKernelSwitch, Host
from mininet.cli import CLI
from mininet.log import setLogLevel, info
from mininet.link import TCLink

def secure_infrastructure():
    # Initialize Network
    net = Mininet(controller=Controller, link=TCLink, switch=OVSKernelSwitch)

    info( '*** Adding Controller\n' )
    c0 = net.addController('c0')

    # --- 1. Create the ZONES (Switches) ---
    info( '*** Adding Zone Switches\n' )
    s_wan = net.addSwitch('s1')  # WAN Zone (Internet)
    s_dmz = net.addSwitch('s2')  # DMZ (Public Servers)
    s_lan = net.addSwitch('s3')  # LAN (Private Data)
    s_mgt = net.addSwitch('s4')  # Management/VPN Zone

    # --- 2. Create the ROUTER (Central Firewall) ---
    # This host acts as the central firewall enforcing Zero Trust
    info( '*** Adding Central Firewall/Router\n' )
    r1 = net.addHost('r1', ip='192.168.100.1/24')

    # --- 3. Create the HOSTS ---
    info( '*** Adding Hosts\n' )
    
    # WAN Zone: The "Attacker" or External User
    h_ext = net.addHost('h_ext', ip='192.168.100.2/24', defaultRoute='via 192.168.100.1')

    # DMZ Zone: Web Servers (Cluster for High Availability)
    h_web1 = net.addHost('h_web1', ip='10.0.1.2/24', defaultRoute='via 10.0.1.1')
    h_web2 = net.addHost('h_web2', ip='10.0.1.3/24', defaultRoute='via 10.0.1.1')

    # LAN Zone: Sensitive Internal Server
    h_int = net.addHost('h_int', ip='10.0.2.2/24', defaultRoute='via 10.0.2.1')
    
    # Admin/VPN Zone: VPN Server and Admin Console
    h_vpn = net.addHost('h_vpn', ip='10.0.3.2/24', defaultRoute='via 10.0.3.1')
    h_admin = net.addHost('h_admin', ip='10.0.3.3/24', defaultRoute='via 10.0.3.1')

    # --- 4. Wiring the Connections ---
    info( '*** Creating Links\n' )

    # Router connections (Defining the Gateways)
    net.addLink(r1, s_wan, intfName1='r1-eth0') # WAN Interface
    net.addLink(r1, s_dmz, intfName1='r1-eth1') # DMZ Interface
    net.addLink(r1, s_lan, intfName1='r1-eth2') # LAN Interface
    net.addLink(r1, s_mgt, intfName1='r1-eth3') # Admin Interface

    # Host connections
    net.addLink(h_ext, s_wan)
    net.addLink(h_web1, s_dmz)
    net.addLink(h_web2, s_dmz)
    net.addLink(h_int, s_lan)
    net.addLink(h_vpn, s_mgt)
    net.addLink(h_admin, s_mgt)

    # --- 5. Start the Network ---
    info( '*** Starting network\n' )
    net.build()
    c0.start()
    s_wan.start([c0])
    s_dmz.start([c0])
    s_lan.start([c0])
    s_mgt.start([c0])

    # --- 6. Configure IP Addresses on Router Interfaces ---
    info( '*** Configuring Router Interfaces\n' )
    r1.cmd("ifconfig r1-eth0 192.168.100.1 netmask 255.255.255.0 up")
    r1.cmd("ifconfig r1-eth1 10.0.1.1 netmask 255.255.255.0 up")
    r1.cmd("ifconfig r1-eth2 10.0.2.1 netmask 255.255.255.0 up")
    r1.cmd("ifconfig r1-eth3 10.0.3.1 netmask 255.255.255.0 up")
    
    # Enable IP Forwarding (Makes r1 a Router)
    r1.cmd("sysctl -w net.ipv4.ip_forward=1")

    info( '*** Running CLI\n' )
    CLI(net)

    info( '*** Stopping network\n' )
    net.stop()

if __name__ == '__main__':
    setLogLevel( 'info' )
    secure_infrastructure()
