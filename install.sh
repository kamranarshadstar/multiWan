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
    echo "Installed default config /etc/multiwan/multiwan.json (edit lan_iface / lan_cidr if needed)"
fi

if command -v systemctl >/dev/null; then
    install -m 0644 "$SRC/systemd/multiwan.service" /etc/systemd/system/multiwan.service
    systemctl daemon-reload
    systemctl enable multiwan.service
    if [ "${1:-}" != "--no-start" ]; then
        systemctl restart multiwan.service
        echo "multiwan started. Web UI: http://<lan ip>:8080/ (Ethernet LAN only)"
    fi
else
    echo "No systemd: start with  PYTHONPATH=/opt/multiwan python3 -m multiwan.daemon"
fi
