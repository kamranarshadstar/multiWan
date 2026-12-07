#!/bin/sh
# Install MultiWAN and start it. Everything is automatic:
#   cd multiWan && sudo ./install.sh
#
# Options:
#   --no-start     install and enable, but do not start now
#   --keep-sleep   do not change lid-close / suspend behaviour on laptops
#   --no-ssh       do not install / switch on the SSH server
set -eu

NO_START=0
KEEP_SLEEP=0
SETUP_ARGS=""
for arg in "$@"; do
    case "$arg" in
        --no-start) NO_START=1 ;;
        --keep-sleep) KEEP_SLEEP=1 ;;
        --no-ssh) SETUP_ARGS="$SETUP_ARGS --no-ssh" ;;
        *) echo "unknown option: $arg" >&2; exit 1 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "Please run with sudo:  sudo ./install.sh" >&2; exit 1; }
SRC=$(cd "$(dirname "$0")" && pwd)
say() { printf '\n==> %s\n' "$*"; }

# ---------------------------------------------------------------- python3
# Everything else is checked and installed by multiwan.setup_system (below), which needs
# python3 first. Installed now, while this machine still has internet through its normal
# connection.
if ! command -v python3 >/dev/null || ! python3 -c 'import sqlite3' 2>/dev/null; then
    say "Installing python3"
    if command -v apt-get >/dev/null; then
        export DEBIAN_FRONTEND=noninteractive
        # Debian installed from a disc/USB stick only lists the "cdrom": use the network mirror.
        if grep -qE '^[[:space:]]*deb[[:space:]]+(\[[^]]*\][[:space:]]+)?cdrom:' /etc/apt/sources.list 2>/dev/null; then
            [ -e /etc/apt/sources.list.multiwan-bak ] || cp /etc/apt/sources.list /etc/apt/sources.list.multiwan-bak
            sed -i -E 's/^([[:space:]]*deb[[:space:]]+(\[[^]]*\][[:space:]]+)?cdrom:.*)$/# \1  # disabled by multiwan/' /etc/apt/sources.list
            CODE=$(. /etc/os-release; echo "${VERSION_CODENAME:-}")
            if ! grep -qsE '^[[:space:]]*(deb[[:space:]]|Types:)' /etc/apt/sources.list /etc/apt/sources.list.d/* && [ -n "$CODE" ]; then
                printf '%s\n' "# Added by multiwan" \
                    "deb http://deb.debian.org/debian $CODE main non-free-firmware" \
                    "deb http://deb.debian.org/debian $CODE-updates main non-free-firmware" \
                    "deb http://security.debian.org/debian-security $CODE-security main non-free-firmware" >> /etc/apt/sources.list
            fi
        fi
        apt-get -o DPkg::Lock::Timeout=600 update -q || true
        apt-get -o DPkg::Lock::Timeout=600 install -y -q --no-install-recommends python3
    elif command -v dnf >/dev/null; then dnf install -y python3
    elif command -v yum >/dev/null; then yum install -y python3
    elif command -v pacman >/dev/null; then pacman -Syu --noconfirm --needed python
    elif command -v zypper >/dev/null; then zypper --non-interactive install python3
    elif command -v apk >/dev/null; then apk add python3
    fi
fi
command -v python3 >/dev/null || { echo "python3 is required and could not be installed (is this machine online?)" >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { echo "python3 >= 3.8 required" >&2; exit 1; }
python3 -c 'import sqlite3' 2>/dev/null || { echo "python3 has no sqlite3 module; install your distribution's python3 sqlite package" >&2; exit 1; }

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

# ---------------------------------------------------------------- prerequisites
# Packages, Wi-Fi firmware, conflicting services (stopped, masked, uninstalled), blocked
# radios, kernel features and the current Wi-Fi credentials. See multiwan/setup_system.py.
say "Preparing this machine"
if ! PYTHONPATH=/opt/multiwan python3 -m multiwan.setup_system $SETUP_ARGS; then
    echo
    echo "Something MultiWAN can't run without is still missing (see FAIL above)." >&2
    echo "Fix it (usually: connect this machine to the internet) and run  sudo ./install.sh  again." >&2
    exit 1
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
if ! command -v systemctl >/dev/null || [ ! -d /run/systemd/system ]; then
    echo "systemd is not running here. Start manually:  PYTHONPATH=/opt/multiwan python3 -m multiwan.daemon"
    exit 0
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
    if command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ]; then
        echo "  SSH               : ssh ${SUDO_USER:-root}@$IP   (from the LAN only)"
    fi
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
