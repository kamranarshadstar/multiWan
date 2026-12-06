#!/bin/sh
# Install MultiWAN into /opt/multiwan and enable the systemd service.
# Usage: sudo ./install.sh [--no-start]
set -eu

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { echo "python3 >= 3.8 required" >&2; exit 1; }

SRC=$(cd "$(dirname "$0")" && pwd)
install -d -m 0755 /opt/multiwan /etc/multiwan /var/lib/multiwan
rm -rf /opt/multiwan/multiwan
cp -r "$SRC/multiwan" /opt/multiwan/
cp "$SRC/README.md" "$SRC/ROUTER_HANDOFF.md" /opt/multiwan/
chmod 0755 /opt/multiwan/multiwan/dhcp_hook.sh
if [ ! -f /etc/multiwan/multiwan.json ]; then
    install -m 0644 "$SRC/config/multiwan.json" /etc/multiwan/multiwan.json
    echo "Installed config /etc/multiwan/multiwan.json (the LAN Ethernet port is detected automatically)"
elif grep -q '"lan_iface": *"eth0"' /etc/multiwan/multiwan.json && [ ! -e /sys/class/net/eth0 ]; then
    sed -i 's/"lan_iface": *"eth0"/"lan_iface": "auto"/' /etc/multiwan/multiwan.json
    echo "No eth0 on this machine: switched lan_iface to auto-detection"
fi

if command -v systemctl >/dev/null; then
    install -m 0644 "$SRC/systemd/multiwan.service" /etc/systemd/system/multiwan.service
    systemctl daemon-reload
    systemctl enable multiwan.service
    if [ "${1:-}" != "--no-start" ]; then
        systemctl restart multiwan.service
        echo "multiwan started. Web UI: http://10.50.0.1:8080/ (from a computer on the Ethernet port)"
        echo "Detected LAN port: journalctl -u multiwan | grep 'auto-detected LAN'"
    fi
else
    echo "No systemd: start with  PYTHONPATH=/opt/multiwan python3 -m multiwan.daemon"
fi
