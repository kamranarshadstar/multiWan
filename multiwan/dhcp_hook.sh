#!/bin/sh
# MultiWAN DHCP hook for udhcpc (-s), dhclient (-sf) and dhcpcd (-c).
# Configures ONLY the interface address. It never installs a default route or
# touches resolv.conf: the daemon reads the lease file and programs per-WAN
# routing tables, ip rules and nftables itself.
#
# Lease file: $MULTIWAN_RUN_DIR/lease-<iface>.env (KEY=VALUE lines)

RUN_DIR="${MULTIWAN_RUN_DIR:-/run/multiwan}"
PATH="${MULTIWAN_HOOK_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}"

if [ -n "$1" ] && [ -z "$reason" ]; then
    # udhcpc: $1 = deconfig|bound|renew|leasefail|nak ; env: interface ip subnet mask router dns
    event="$1"
    iface="$interface"
    addr="$ip"
    if [ -n "$mask" ]; then prefix="$mask"; else prefix="$subnet"; fi
    gw="${router%% *}"
    dnslist="$dns"
    case "$event" in
        bound|renew) event=up ;;
        deconfig|leasefail|nak) event=down ;;
        *) exit 0 ;;
    esac
else
    # dhclient / dhcpcd: $reason ; env: interface new_ip_address new_subnet_mask|new_subnet_cidr new_routers
    iface="$interface"
    addr="$new_ip_address"
    if [ -n "$new_subnet_cidr" ]; then prefix="$new_subnet_cidr"; else prefix="$new_subnet_mask"; fi
    gw="${new_routers%% *}"
    dnslist="$new_domain_name_servers"
    case "$reason" in
        BOUND|RENEW|REBIND|REBOOT) event=up ;;
        EXPIRE|FAIL|RELEASE|STOP|NAK|NOCARRIER|DEPARTED|STOPPED|TIMEOUT) event=down ;;
        PREINIT|CARRIER|IPV4LL|INFORM|TEST) exit 0 ;;
        *) exit 0 ;;
    esac
fi

case "$iface" in
    ''|*/*|*' '*) exit 1 ;;
esac

mkdir -p "$RUN_DIR"
lease="$RUN_DIR/lease-$iface.env"

if [ "$event" = up ] && [ -n "$addr" ]; then
    old_ip=""
    [ -f "$lease" ] && old_ip=$(sed -n 's/^ip=//p' "$lease")
    if [ -n "$old_ip" ] && [ "$old_ip" != "$addr" ]; then
        ip -4 addr flush dev "$iface" scope global
    fi
    ip -4 addr replace "$addr/$prefix" brd + dev "$iface" || exit 1
    plen=$(ip -4 -o addr show dev "$iface" | sed -n "s#.* inet $addr/\([0-9]*\) .*#\1#p" | head -n1)
    tmp="$lease.tmp.$$"
    {
        echo "ip=$addr"
        echo "prefix=$plen"
        echo "gateway=$gw"
        echo "dns=$dnslist"
        echo "ts=$(date +%s)"
    } > "$tmp" && mv -f "$tmp" "$lease"
else
    ip -4 addr flush dev "$iface" scope global 2>/dev/null
    rm -f "$lease"
fi
exit 0
