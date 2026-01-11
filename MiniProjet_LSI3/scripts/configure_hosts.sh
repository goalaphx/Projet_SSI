#!/bin/bash
# This script should be run on specific hosts manually or via xterm

# For h_int (Run inside h_int)
setup_admin() {
    adduser --disabled-password --gecos "" admin
    echo 'admin:toor' | chpasswd
    service ssh start
}

# For h_ext (Run inside h_ext after VPN connects)
setup_routes() {
    ip route add 10.0.0.0/8 via 10.8.0.1
}
