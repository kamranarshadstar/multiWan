"""Policy routing + nftables engine.

* Per-adapter routing table ``100 * slot`` with a link route and a default route.
* ``ip rule``: main-without-default first, then fwmark -> table, then source IP -> table.
* nftables table ``ip multiwan``:
    - ``mark``  : per-connection round robin. Only ``ct state new`` picks a WAN
                  (``numgen inc mod N``) and stores it in ``ct mark``; every later
                  packet of the flow copies ``ct mark`` to ``meta mark``.
    - ``nat``   : one masquerade rule per WAN interface.
    - ``priv_*``: on wlan* drop broadcast/multicast and everything except
                  tcp/udp/essential ICMP (PMTUD, errors, health pings).
    - ``input``/``forward``: no management or unsolicited traffic from WAN.

The whole table is replaced in a single ``nft -f`` transaction (atomic).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional

from .config import valid_iface
from .util import Runner

TABLE = "multiwan"
RULE_PRIO_SUPPRESS = 900
RULE_PRIO_MARK_BASE = 1000
RULE_PRIO_SRC_BASE = 2000
MAIN_METRIC_BASE = 100


def slot_mark(slot: int) -> int:
    return 100 * slot


def slot_table(slot: int) -> int:
    return 100 * slot


@dataclass
class WanSpec:
    iface: str
    slot: int
    ip: str = ""
    prefix: int = 0
    gateway: str = ""
    balanced: bool = False  # receives new connections
    weight: int = 1  # share of each round of new connections (weighted round-robin)
    kill_sec: int = 0  # >0: this WAN's existing connections are being reset ("kill connections")

    @property
    def mark(self) -> int:
        return slot_mark(self.slot)

    @property
    def table(self) -> int:
        return slot_table(self.slot)

    @property
    def network(self) -> Optional[ipaddress.IPv4Network]:
        if not self.ip or not self.prefix:
            return None
        return ipaddress.ip_interface(f"{self.ip}/{self.prefix}").network

    @property
    def broadcast(self) -> Optional[str]:
        net = self.network
        if net is None or net.prefixlen >= 31:
            return None
        return str(net.broadcast_address)

    def has_lease(self) -> bool:
        return bool(self.ip and self.prefix and self.gateway)


def _q(iface: str) -> str:
    if not valid_iface(iface):
        raise ValueError(f"invalid interface name {iface!r}")
    return f'"{iface}"'


PRIVATE_RANGES = "10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16"


def blocked_for_lan(ip: str, lan_cidr: str) -> bool:
    """True if LAN devices cannot reach ``ip``: it is in PRIVATE_RANGES (dropped when
    forwarded to a WAN) and not on the LAN itself."""
    addr = ipaddress.IPv4Address(ip)
    if lan_cidr and lan_cidr != "auto" and addr in ipaddress.ip_interface(lan_cidr).network:
        return False
    return any(addr in ipaddress.ip_network(n.strip()) for n in PRIVATE_RANGES.split(","))


def build_ruleset(lan_iface: str, lan_cidr: str, wans: Iterable[WanSpec]) -> str:
    """Return a complete, atomic nft script for the multiwan table."""
    wans = sorted(wans, key=lambda w: w.slot)
    lan_net = str(ipaddress.ip_interface(lan_cidr).network)
    lan = _q(lan_iface)
    balanced = [w for w in wans if w.balanced and w.has_lease()]
    wan_names = ", ".join(_q(w.iface) for w in wans)
    elements = f" elements = {{ {wan_names} }}" if wans else ""

    L: List[str] = []
    a = L.append
    a(f"table ip {TABLE}")
    a(f"delete table ip {TABLE}")
    a(f"table ip {TABLE} {{")
    a(f"  set wan_ifs {{ type ifname;{elements} }}")
    killed = ", ".join(f"{w.mark} timeout {int(w.kill_sec)}s" for w in wans if w.kill_sec > 0)
    a(f"  set killed_marks {{ type mark; flags timeout;{f' elements = {{ {killed} }}' if killed else ''} }}")
    a("")
    # ---- per-connection load balancing --------------------------------
    a("  chain mark_pre {")
    a("    type filter hook prerouting priority mangle; policy accept;")
    a(f"    iifname != {lan} return")
    a("    fib daddr type { local, broadcast, multicast } return")
    a(f"    ip daddr {lan_net} return")
    if balanced:
        # weighted round-robin: each WAN owns a run of `weight` consecutive numbers
        parts, start = [], 0
        for w in balanced:
            k = max(1, int(w.weight))
            parts.append(f"{start} : {w.mark}" if k == 1 else f"{start}-{start + k - 1} : {w.mark}")
            start += k
        a(f"    ct state new ct mark 0 ct mark set numgen inc mod {start} map {{ {', '.join(parts)} }}")
    a("    ct mark != 0 meta mark set ct mark")
    a("  }")
    a("")
    # ---- NAT ------------------------------------------------------------
    a("  chain nat_post {")
    a("    type nat hook postrouting priority srcnat; policy accept;")
    for w in wans:
        # Linux ephemeral range + random: client OS port choices are not visible upstream
        a(f"    oifname {_q(w.iface)} meta l4proto {{ tcp, udp }} masquerade to :32768-60999 random")
        a(f"    oifname {_q(w.iface)} masquerade")
    a("  }")
    a("")
    # ---- privacy filter: inbound on wlan* -------------------------------
    a("  chain priv_in {")
    a("    type filter hook prerouting priority raw; policy accept;")
    a("    iifname != @wan_ifs return")
    a("    udp sport 67 udp dport 68 accept")
    a("    meta pkttype { broadcast, multicast } drop")
    a("    ip daddr { 224.0.0.0/4, 255.255.255.255 } drop")
    for w in wans:
        if w.broadcast:
            a(f"    iifname {_q(w.iface)} ip daddr {w.broadcast} drop")
    a("    meta l4proto { tcp, udp } accept")
    a("    icmp type { echo-reply, destination-unreachable, time-exceeded, parameter-problem } accept")
    a("    drop")
    a("  }")
    a("")
    # ---- privacy filter: outbound on wlan* ------------------------------
    a("  chain priv_out {")
    a("    type filter hook postrouting priority 300; policy accept;")
    a("    oifname != @wan_ifs return")
    a("    udp sport 68 udp dport 67 accept")
    a("    meta pkttype { broadcast, multicast } drop")
    a("    ip daddr { 224.0.0.0/4, 255.255.255.255 } drop")
    for w in wans:
        if w.broadcast:
            a(f"    oifname {_q(w.iface)} ip daddr {w.broadcast} drop")
    a("    meta l4proto { tcp, udp } accept")
    a("    icmp type { echo-request, time-exceeded, parameter-problem } accept")
    a("    icmp type destination-unreachable icmp code frag-needed accept")
    a("    drop")
    a("  }")
    a("")
    # ---- forwarded packets leave with a host's TTL (64), not 63 --------
    a("  chain ttl_out {")
    a("    type filter hook postrouting priority mangle; policy accept;")
    a("    oifname @wan_ifs ip ttl set 64")
    a("  }")
    a("")
    # ---- firewall -------------------------------------------------------
    a("  chain input {")
    a("    type filter hook input priority filter; policy accept;")
    a("    iifname != @wan_ifs return")
    a("    ct state established,related accept")
    a("    udp sport 67 udp dport 68 accept")
    a("    drop")
    a("  }")
    a("")
    a("  chain forward {")
    a("    type filter hook forward priority filter; policy drop;")
    a("    oifname @wan_ifs tcp flags syn tcp option maxseg size set rt mtu")
    # "kill connections": answer every packet of that WAN's existing flows with a reset, so
    # both the LAN device and the server drop them at once (instead of hanging until timeout)
    a("    meta l4proto tcp ct mark @killed_marks reject with tcp reset")
    a("    ct mark @killed_marks reject")
    a("    ct state established,related accept")
    a("    ct state invalid drop")
    # LAN devices must not reach the Wi-Fi networks' own hosts or other private ranges
    a(f"    iifname {lan} oifname @wan_ifs ip daddr {{ {PRIVATE_RANGES} }} drop")
    a(f"    iifname {lan} oifname @wan_ifs accept")
    a("  }")
    a("}")
    return "\n".join(L) + "\n"


def build_route_batch(w: WanSpec) -> str:
    """ip -batch script installing table + rules for one WAN (flush, then add)."""
    net = w.network
    assert net is not None and w.gateway
    lines = [
        f"route flush table {w.table}",
        f"route add {net} dev {w.iface} src {w.ip} scope link table {w.table}",
        f"route add default via {w.gateway} dev {w.iface} src {w.ip} table {w.table}",
        f"rule del priority {RULE_PRIO_MARK_BASE + w.slot}",
        f"rule del priority {RULE_PRIO_SRC_BASE + w.slot}",
        f"rule add priority {RULE_PRIO_MARK_BASE + w.slot} fwmark {w.mark} lookup {w.table}",
        f"rule add priority {RULE_PRIO_SRC_BASE + w.slot} from {w.ip} lookup {w.table}",
    ]
    return "\n".join(lines) + "\n"


def build_route_teardown_batch(iface: str, slot: int) -> str:
    return "\n".join([
        f"route flush table {slot_table(slot)}",
        f"rule del priority {RULE_PRIO_MARK_BASE + slot}",
        f"rule del priority {RULE_PRIO_SRC_BASE + slot}",
        f"route del default dev {iface} metric {MAIN_METRIC_BASE + slot}",
    ]) + "\n"


_CT_COUNT_RE = re.compile(r"(\d+) flow entr")


class NetEngine:
    def __init__(self, runner: Runner, lan_iface: str, lan_cidr: str, log):
        self.r = runner
        self.lan_iface = lan_iface
        self.lan_cidr = lan_cidr
        self.log = log
        self.last_ruleset = ""

    # -- base -------------------------------------------------------------
    def ensure_base_rules(self) -> bool:
        batch = (
            f"rule del priority {RULE_PRIO_SUPPRESS}\n"
            f"rule add priority {RULE_PRIO_SUPPRESS} lookup main suppress_prefixlength 0\n"
        )
        res = self.r.run(["ip", "-4", "-force", "-batch", "-"], input=batch)
        if not res.ok and "No such file" not in res.err:
            self.log.warning(f"base ip rule setup reported: {res.err.strip()}")
        return self.has_suppress_rule()

    def has_suppress_rule(self) -> bool:
        if self.r.dry_run:
            return True
        res = self.r.run(["ip", "-4", "rule", "show"])
        return res.ok and "suppress_prefixlength 0" in res.out

    # -- nftables ---------------------------------------------------------
    def apply_ruleset(self, wans: Iterable[WanSpec], force: bool = False) -> bool:
        script = build_ruleset(self.lan_iface, self.lan_cidr, wans)
        if script == self.last_ruleset and not force:
            return True
        res = self.r.run(["nft", "-f", "-"], input=script)
        if not res.ok:
            self.log.error(f"nft apply failed: {res.err.strip()[:500]}")
            return False
        self.last_ruleset = script
        bal = [w for w in wans if w.balanced and w.has_lease()]
        total = sum(max(1, w.weight) for w in bal)
        names = ", ".join(f"{w.iface} {max(1, w.weight)}/{total}" for w in bal) or "none"
        self.log.info(f"nftables ruleset applied; new connections per round: {names}")
        return True

    def table_loaded(self) -> bool:
        if self.r.dry_run:
            return True
        return self.r.run(["nft", "list", "table", "ip", TABLE]).ok

    def remove_ruleset(self) -> None:
        self.r.run(["nft", "delete", "table", "ip", TABLE])
        self.last_ruleset = ""

    # -- routes -----------------------------------------------------------
    def sync_wan_routes(self, w: WanSpec, main_default: bool = True) -> bool:
        res = self.r.run(["ip", "-4", "-force", "-batch", "-"], input=build_route_batch(w))
        ok = True
        if not self.r.dry_run:
            check = self.r.run(["ip", "-4", "route", "show", "table", str(w.table)])
            ok = check.ok and "default" in check.out
        if not ok:
            self.log.error(f"{w.iface}: route sync failed: {res.err.strip()[:300]}")
            return False
        if main_default:
            self.r.run([
                "ip", "-4", "route", "replace", "default", "via", w.gateway, "dev", w.iface,
                "metric", str(MAIN_METRIC_BASE + w.slot),
            ])
        return True

    def remove_main_default(self, iface: str, slot: int) -> None:
        self.r.run(["ip", "-4", "route", "del", "default", "dev", iface,
                    "metric", str(MAIN_METRIC_BASE + slot)])

    def teardown_wan_routes(self, iface: str, slot: int) -> None:
        self.r.run(["ip", "-4", "-force", "-batch", "-"], input=build_route_teardown_batch(iface, slot))

    def teardown_all(self, slots: Iterable[tuple]) -> None:
        self.remove_ruleset()
        for iface, slot in slots:
            self.teardown_wan_routes(iface, slot)
        self.r.run(["ip", "-4", "rule", "del", "priority", str(RULE_PRIO_SUPPRESS)])

    def route_ok(self, w: WanSpec) -> bool:
        if self.r.dry_run:
            return True
        t = self.r.run(["ip", "-4", "route", "show", "table", str(w.table)])
        rules = self.r.run(["ip", "-4", "rule", "show"])
        return (
            t.ok and f"default via {w.gateway}" in t.out
            and rules.ok and f"lookup {w.table}" in rules.out
        )

    # -- conntrack --------------------------------------------------------
    def conn_count(self, mark: int) -> int:
        if self.r.dry_run:
            return 0
        res = self.r.run(["conntrack", "-L", "-m", str(mark)], timeout=10)
        m = _CT_COUNT_RE.search(res.err)
        if m:
            return int(m.group(1))
        return sum(1 for line in res.out.splitlines() if line.strip())

    def flush_conns(self, mark: int) -> None:
        self.r.run(["conntrack", "-D", "-m", str(mark)], timeout=10)
