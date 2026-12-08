"""Test doubles for hardware-facing components."""

from __future__ import annotations

from typing import Dict, List, Optional

from multiwan.wifi_manager import Lease, random_mac


class NullLog:
    def __init__(self):
        self.lines: List[tuple] = []

    def _add(self, lvl, msg):
        self.lines.append((lvl, msg))

    def debug(self, m): self._add("debug", m)
    def info(self, m): self._add("info", m)
    def warning(self, m): self._add("warning", m)
    def error(self, m): self._add("error", m)


class Clock:
    def __init__(self, t: float = 1_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


class FakeWifi:
    """Simulates radios: association completes after `assoc_ticks` polls, DHCP after `dhcp_ticks`."""

    def __init__(self, ifaces: List[str], assoc_ticks: int = 1, dhcp_ticks: int = 1):
        self.ifaces = list(ifaces)
        self.assoc_ticks = assoc_ticks
        self.dhcp_ticks = dhcp_ticks
        self.macs: Dict[str, str] = {i: f"00:11:22:33:44:{n:02x}" for n, i in enumerate(ifaces)}
        self.sup: Dict[str, int] = {}
        self.dhcp: Dict[str, int] = {}
        self.leases: Dict[str, Lease] = {}
        self.never_associate: set = set()
        self.reject_mac: set = set()
        self.calls: List[tuple] = []
        self.conf: Dict[str, tuple] = {}
        self.down: set = set()

    def discover(self): return list(self.ifaces)
    def driver(self, i): return "rtl88xxau" if i.endswith("1") else "mt7921u"
    def phy(self, i): return "phy" + i[-1]
    def mac(self, i): return self.macs[i]
    def stats(self, i): return {"rx_bytes": 10, "tx_bytes": 20}
    def link_info(self, i):
        return {"connected": i in self.sup, "freq_mhz": 5180, "channel": 36, "signal_dbm": -55}
    def release_from_other_managers(self, i): pass
    def link_down(self, i): self.down.add(i); self.calls.append(("down", i)); return True
    def link_up(self, i): self.down.discard(i); self.calls.append(("up", i)); return True

    def set_mac(self, i, mac):
        self.calls.append(("set_mac", i, mac))
        if i in self.reject_mac:
            return False
        assert i in self.down, "MAC must be changed while link is down"
        self.macs[i] = mac
        return True

    def mac_applied(self, i, mac): return self.macs[i] == mac

    def start_supplicant(self, i, ssid, psk, band):
        self.calls.append(("wpa", i, ssid))
        self.conf[i] = (ssid, psk, band)
        self.sup[i] = 0
        return True

    def wpa_state(self, i):
        if i not in self.sup or i in self.never_associate:
            return "SCANNING" if i in self.sup else "NOT_RUNNING"
        self.sup[i] += 1
        return "COMPLETED" if self.sup[i] >= self.assoc_ticks else "ASSOCIATING"

    def start_dhcp(self, i):
        self.dhcp[i] = 0
        return True

    def stop_dhcp(self, i):
        self.dhcp.pop(i, None)
        self.leases.pop(i, None)

    def read_lease(self, i):
        if i not in self.dhcp:
            return None
        if i not in self.leases:
            self.dhcp[i] += 1
            if self.dhcp[i] < self.dhcp_ticks:
                return None
            n = int(i[-1])
            self.leases[i] = Lease(f"192.168.1.{20 + n}", 24, "192.168.1.1", ["192.168.1.1"], 0)
        return self.leases[i]

    def iface_has_ip(self, i, ip): return True
    def dhcp_client(self): return "udhcpc"
    def stop_supplicant(self, i): self.sup.pop(i, None)

    def teardown(self, i):
        self.stop_dhcp(i)
        self.stop_supplicant(i)


class FakeNet:
    def __init__(self):
        self.rulesets: List[list] = []
        self.routes: Dict[int, object] = {}
        self.conns: Dict[int, int] = {}
        self.flushed: List[int] = []

    def apply_ruleset(self, wans, force=False):
        wans = list(wans)
        self.last_specs = wans
        snap = sorted((w.iface, w.balanced) for w in wans)
        if not self.rulesets or self.rulesets[-1] != snap:
            self.rulesets.append(snap)
        return True

    def balanced(self):
        return [i for i, b in (self.rulesets[-1] if self.rulesets else []) if b]

    def sync_wan_routes(self, w, main_default=True):
        self.routes[w.table] = (w.iface, w.ip, w.gateway)
        return True

    def remove_main_default(self, iface, slot): pass
    def teardown_wan_routes(self, iface, slot): self.routes.pop(100 * slot, None)
    def conn_count(self, mark): return self.conns.get(mark, 0)
    def flush_conns(self, mark): self.flushed.append(mark); self.conns[mark] = 0
    def table_loaded(self): return True
    def has_suppress_rule(self): return True
    def ensure_base_rules(self): return True
    def route_ok(self, w): return True
    def teardown_all(self, slots): pass


class FakeLan:
    def __init__(self):
        self.dns: List[str] = []

    def set_upstream_dns(self, dns): self.dns = list(dns)
    def ensure_dnsmasq(self): return True
    problem = ""

    def running(self): return True
    def healthy(self): return True
    def apply_dhcp_settings(self, d): self.dhcp = d
    def dhcp_status(self): return {"mode": "multiwan", "effective": {}, "lease_file": ""}
    def status(self): return "running (DHCP + DNS)"
    def has_ip(self): return True
    def lease_count(self): return 0
    def stop(self): pass
    def set_query_log(self, on): self.query_log = on


class FakeRunner:
    dry_run = False

    def __init__(self, which: Optional[set] = None):
        self._which = which or set()
        self.history = []

    def which(self, name):
        return f"/usr/bin/{name}" if name in self._which else None

    def run(self, args, input=None, timeout=30):
        from multiwan.util import CmdResult
        self.history.append(list(args))
        return CmdResult(0, "", "")


__all__ = ["NullLog", "Clock", "FakeWifi", "FakeNet", "FakeLan", "FakeRunner", "random_mac"]
