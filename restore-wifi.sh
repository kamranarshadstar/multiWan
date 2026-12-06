#!/bin/sh
# Stop MultiWAN and give Wi-Fi and Ethernet back to NetworkManager (normal laptop use).
# Re-enable the router later with:  sudo ./install.sh
[ "$(id -u)" -eq 0 ] || { echo "Please run with sudo:  sudo ./restore-wifi.sh" >&2; exit 1; }
systemctl disable --now multiwan 2>/dev/null
rm -f /etc/NetworkManager/conf.d/99-multiwan.conf
for d in $(ls /sys/class/net | grep -E '^(wl|en|eth)'); do
    nmcli device set "$d" managed yes 2>/dev/null
done
systemctl restart NetworkManager
echo "Waiting for the normal Wi-Fi connection..."
i=0
while [ $i -lt 30 ]; do
    if nmcli -t -f STATE general 2>/dev/null | grep -q '^connected'; then
        echo "Connected. MultiWAN is stopped; run 'sudo ./install.sh' to turn the router back on."
        exit 0
    fi
    sleep 1; i=$((i + 1))
done
echo "Not connected yet: pick your Wi-Fi from the network menu."
