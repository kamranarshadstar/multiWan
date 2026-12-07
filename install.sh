#!/bin/sh
# Install MultiWAN and start it. Everything is automatic:
#   cd multiWan && sudo ./install.sh
#
# Options:
#   --no-start     install and enable, but do not start now
#   --keep-sleep   do not change lid-close / suspend behaviour on laptops
set -eu

NO_START=0
KEEP_SLEEP=0
for arg in "$@"; do
    case "$arg" in
        --no-start) NO_START=1 ;;
        --keep-sleep) KEEP_SLEEP=1 ;;
        *) echo "unknown option: $arg" >&2; exit 1 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "Please run with sudo:  sudo ./install.sh" >&2; exit 1; }
SRC=$(cd "$(dirname "$0")" && pwd)
say() { printf '\n==> %s\n' "$*"; }

# ---------------------------------------------------------------- packages
# Installed now, while this machine still has internet through its normal connection.
say "Installing required packages"
HAVE_ALL=1
for c in python3 ip nft conntrack iw wpa_supplicant; do command -v "$c" >/dev/null || HAVE_ALL=0; done
if [ "${MULTIWAN_AUTO_UPDATE:-0}" = 1 ] && [ "$HAVE_ALL" -eq 1 ]; then
    echo "  automatic update: required packages already present"
elif command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -y -q --no-install-recommends python3 iproute2 nftables conntrack iw \
        dnsmasq-base wpasupplicant udhcpc
elif command -v dnf >/dev/null; then
    dnf install -y python3 iproute nftables conntrack-tools iw dnsmasq wpa_supplicant dhcpcd
elif command -v yum >/dev/null; then
    yum install -y python3 iproute nftables conntrack-tools iw dnsmasq wpa_supplicant dhclient
elif command -v pacman >/dev/null; then
    pacman -Sy --noconfirm --needed python iproute2 nftables conntrack-tools iw dnsmasq wpa_supplicant dhcpcd
elif command -v zypper >/dev/null; then
    zypper --non-interactive install python3 iproute2 nftables conntrack-tools iw dnsmasq wpa_supplicant dhcpcd
elif command -v apk >/dev/null; then
    apk add python3 iproute2 nftables conntrack-tools iw dnsmasq wpa_supplicant busybox
else
    echo "No supported package manager found; the daemon will report missing packages in the Web UI." >&2
fi
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { echo "python3 >= 3.8 required" >&2; exit 1; }

# ---------------------------------------------------------------- files
say "Installing MultiWAN to /opt/multiwan"
install -d -m 0755 /opt/multiwan /etc/multiwan /var/lib/multiwan
rm -rf /opt/multiwan/multiwan
cp -r "$SRC/multiwan" /opt/multiwan/
cp "$SRC/README.md" "$SRC/ROUTER_HANDOFF.md" /opt/multiwan/
chmod 0755 /opt/multiwan/multiwan/dhcp_hook.sh
# Record exactly which build was installed (shown in the Web UI header).
g() { git -c 'safe.directory=*' -C "$SRC" "$@"; }
COMMIT=$(g rev-parse --short HEAD 2>/dev/null || true)
BRANCH=$(g rev-parse --abbrev-ref HEAD 2>/dev/null || true)
CDATE=$(g log -1 --format=%cI 2>/dev/null || true)
# where updates come from: an anonymous https URL (any credentials in the remote are dropped)
REPO=$(PYTHONPATH=/opt/multiwan python3 -c 'import sys; from multiwan.updater import public_https_url as u; print(u(sys.argv[1]))' "$(g remote get-url origin 2>/dev/null || true)" 2>/dev/null || true)
DIRTY=false
[ -n "$COMMIT" ] && [ -n "$(g status --porcelain --untracked-files=no 2>/dev/null)" ] && DIRTY=true
printf '{"commit": "%s", "branch": "%s", "dirty": %s, "commit_date": "%s", "installed_at": "%s", "repo": "%s"}\n' \
    "$COMMIT" "$BRANCH" "$DIRTY" "$CDATE" "$(date -Iseconds)" "$REPO" > /opt/multiwan/multiwan/BUILD.json
VERSION=$(PYTHONPATH=/opt/multiwan python3 -c 'from multiwan.version import build_info, version_string; print(version_string(build_info()))')
say "Version $VERSION"
if [ ! -f /etc/multiwan/multiwan.json ]; then
    install -m 0644 "$SRC/config/multiwan.json" /etc/multiwan/multiwan.json
else
    # Older configs: switch to automatic port/address detection.
    if grep -q '"lan_iface": *"eth0"' /etc/multiwan/multiwan.json && [ ! -e /sys/class/net/eth0 ]; then
        sed -i 's/"lan_iface": *"eth0"/"lan_iface": "auto"/' /etc/multiwan/multiwan.json
    fi
    sed -i 's#"lan_cidr": *"10\.50\.0\.1/24"#"lan_cidr": "auto"#' /etc/multiwan/multiwan.json
fi

# ---------------------------------------------------------------- laptops: never sleep
if [ "$KEEP_SLEEP" -eq 0 ] && { ls /proc/acpi/button/lid/* >/dev/null 2>&1 || ls -d /sys/class/power_supply/BAT* >/dev/null 2>&1; }; then
    say "Laptop detected: keep running with the lid closed and never suspend"
    install -d -m 0755 /etc/systemd/logind.conf.d
    cat > /etc/systemd/logind.conf.d/50-multiwan.conf <<'EOF'
# Managed by multiwan: this machine is a router and must keep running.
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
HandleSuspendKey=ignore
HandleHibernateKey=ignore
IdleAction=ignore
EOF
    systemctl kill -s HUP systemd-logind 2>/dev/null || true   # reload without ending sessions
    systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target >/dev/null 2>&1 || true
    echo "  (undo: rm /etc/systemd/logind.conf.d/50-multiwan.conf; systemctl unmask sleep.target suspend.target hibernate.target hybrid-sleep.target)"
fi

# ---------------------------------------------------------------- service
if ! command -v systemctl >/dev/null; then
    echo "No systemd found. Start manually:  PYTHONPATH=/opt/multiwan python3 -m multiwan.daemon"
    exit 0
fi
# ---------------------------------------------------------------- Wi-Fi credentials
# Copy the Wi-Fi this machine is connected to right now into the router, so its adapters
# connect immediately and internet is not lost when MultiWAN takes over the Wi-Fi.
if command -v nmcli >/dev/null; then
    UUID=$(nmcli -t -f UUID,TYPE connection show --active 2>/dev/null | awk -F: '$2=="802-11-wireless"{print $1; exit}')
    if [ -n "$UUID" ]; then
        SSID=$(nmcli -s -g 802-11-wireless.ssid connection show "$UUID" 2>/dev/null)
        KEYMGMT=$(nmcli -s -g 802-11-wireless-security.key-mgmt connection show "$UUID" 2>/dev/null)
        PSK=$(nmcli -s -g 802-11-wireless-security.psk connection show "$UUID" 2>/dev/null)
        FREQ=$(nmcli -t -f ACTIVE,FREQ device wifi 2>/dev/null | awk -F: '$1=="yes"{print $2+0; exit}')
        case "$KEYMGMT" in ""|none|wpa-psk|sae) ok=1 ;; *) ok=0 ;; esac
        if [ -n "$SSID" ] && [ "$ok" -eq 1 ]; then
            BAND=any; [ "${FREQ:-0}" -ge 5000 ] && BAND=5ghz
            PYTHONPATH=/opt/multiwan python3 - "$SSID" "$PSK" "$BAND" <<'PY' || echo "  Could not copy the current Wi-Fi settings; enter them in the Web UI."
import sys
from multiwan.db import Database
ssid, psk, band = sys.argv[1:4]
db = Database("/var/lib/multiwan/multiwan.db")
db.init_schema()
if not db.get_wifi_config().get("ssid"):
    db.set_wifi_config(ssid, psk, band, 86400, 900)
    db.log("info", "install", f"using the current Wi-Fi '{ssid}' ({band}) for the router adapters")
    print(f"  Router will join your current Wi-Fi '{ssid}' ({band}); change it any time in the Web UI.")
PY
        elif [ -n "$SSID" ]; then
            echo "  Current Wi-Fi '$SSID' uses $KEYMGMT; enter Wi-Fi settings in the Web UI after install."
        fi
    fi
fi

say "Enabling the multiwan service (starts on every boot)"
install -m 0644 "$SRC/systemd/multiwan.service" /etc/systemd/system/multiwan.service
install -m 0644 "$SRC/systemd/multiwan-update.service" /etc/systemd/system/multiwan-update.service
install -m 0644 "$SRC/systemd/multiwan-update.timer" /etc/systemd/system/multiwan-update.timer
systemctl daemon-reload
systemctl enable multiwan.service >/dev/null
systemctl enable --now multiwan-update.timer >/dev/null 2>&1 || true
echo "  Automatic updates from ${REPO:-GitHub}: checked hourly, installed 03:00-05:00 (change in Settings)"
[ "$NO_START" -eq 1 ] && { echo "Installed. Start with: systemctl start multiwan"; exit 0; }

systemctl restart multiwan.service
say "Starting (detecting the Ethernet port and LAN address)"
i=0
while [ $i -lt 60 ]; do
    if [ -s /var/lib/multiwan/lan_cidr ] && [ -s /var/lib/multiwan/lan_iface ]; then break; fi
    if ! systemctl is-active --quiet multiwan.service; then break; fi
    sleep 1; i=$((i + 1))
done
if [ -s /var/lib/multiwan/lan_cidr ]; then
    IP=$(cut -d/ -f1 /var/lib/multiwan/lan_cidr)
    PORT=$(python3 -c 'import json;print(json.load(open("/etc/multiwan/multiwan.json")).get("ui_port", 8080))' 2>/dev/null || echo 8080)
    echo
    echo "  MultiWAN is running."
    echo "  Ethernet LAN port : $(cat /var/lib/multiwan/lan_iface)"
    echo "  Web UI            : http://$IP:$PORT/   (from a device plugged into that port)"
    echo "  Logs              : journalctl -u multiwan -f"
    # The restart briefly drops the Wi-Fi uplinks (new random MACs, new leases): wait for the
    # internet so a command chained after this one (e.g. git push) does not fail.
    printf '  Internet          : '
    i=0
    while [ $i -lt 90 ]; do
        if getent hosts github.com >/dev/null 2>&1; then echo "back (after ${i}s)"; break; fi
        sleep 1; i=$((i + 1))
    done
    if [ $i -ge 90 ]; then echo "not back after 90s; check the Web UI"; fi
else
    echo "MultiWAN started but has not found a wired Ethernet port yet."
    echo "Plug in an Ethernet cable/adapter; it is picked up automatically. Logs: journalctl -u multiwan -f"
fi
exit 0
