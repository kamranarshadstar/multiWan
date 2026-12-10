"""Adapter states, timings, the per-adapter record and the WAN health probe."""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .conntrace import DEFAULT_SETTINGS as TRACE_DEFAULTS
from .db import Database
from .net_engine import WanSpec, slot_mark, slot_table
from .wifi_manager import Lease


NEW, IDLE, ASSOCIATING, DHCP, HEALTHCHECK = "new", "idle", "associating", "dhcp", "healthcheck"
ACTIVE, DEGRADED, DRAINING, ROTATING, ERROR = "active", "degraded", "draining", "rotating", "error"
REMOVED = "removed"
DISABLED = "disabled"  # turned off from the Web UI: link down, nothing running on it

LAN_CHECK_SEC = 5
LAN_SWITCH_AFTER_SEC = 15
EXIT_RESTART = 3  # systemd (Restart=on-failure) restarts us to re-detect the LAN port
LINK_CHECK_SEC = 5
ASSOC_GRACE_SEC = 20
METRICS_SEC = 5
BUILD_CHECK_SEC = 60
WEB_PROBE_SEC = 30  # how often the daemon checks that the Web UI actually answers
WEB_PROBE_FAILS = 3  # failed checks in a row before a running-but-broken Web UI is restarted
FIREWALL_RECHECK_EVERY = 5  # build-check rounds between Web UI firewall re-checks
HEALTHCHECK_WINDOW_SEC = 30
HEALTHCHECK_RETRY_SEC = 3
DEGRADED_GIVEUP_SEC = 300


@dataclass
class Adapter:
    iface: str
    slot: int
    driver: str = "unknown"
    phy: str = ""
    perm_mac: str = ""
    mac: str = ""
    state: str = NEW
    deadline: float = 0.0
    retry_at: float = 0.0
    rotating: bool = False
    rotate_requested: bool = False
    mac_randomized: bool = False
    lease: Optional[Lease] = None
    last_rot_at: Optional[float] = None
    next_rot_at: Optional[float] = None
    error_count: int = 0
    last_error: str = ""
    health_fails: int = 0
    next_health: float = 0.0
    next_link_check: float = 0.0
    degraded_since: float = 0.0
    unassoc_since: float = 0.0
    link: Dict[str, object] = field(default_factory=dict)
    rx_bytes: int = 0
    tx_bytes: int = 0
    active_conns: int = 0
    weight: int = 1
    balance_on: bool = True  # receives new connections (Load balancing tab: enabled)
    kill_until: float = 0.0
    kill_left: int = 0

    @property
    def mark(self) -> int:
        return slot_mark(self.slot)

    @property
    def table(self) -> int:
        return slot_table(self.slot)

    def spec(self) -> WanSpec:
        l = self.lease
        return WanSpec(self.iface, self.slot, l.ip if l else "", l.prefix if l else 0,
                       l.gateway if l else "",
                       balanced=self.state == ACTIVE and self.balance_on and not self.kill_left,
                       weight=self.weight, kill_sec=self.kill_left)


def tcp_health_check(source_ip: str, targets: List[str], timeout: float = 3.0) -> bool:
    """Healthy if any target accepts a TCP connection sourced from this WAN's IP.

    Binding the source IP makes the kernel use the ``from <ip> lookup <table>`` rule,
    so the probe leaves through that specific adapter.
    """
    for t in targets:
        host, _, port = t.rpartition(":")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.bind((source_ip, 0))
                s.connect((host, int(port)))
                return True
        except (OSError, ValueError):
            continue
    return False


def trace_settings(db: Database) -> Dict:
    return {**TRACE_DEFAULTS, **(db.get_state("conntrace_settings", {}) or {})}


def guard_settings(db: Database) -> Dict:
    return {"enabled": True, "remove_packages": True, "boss": True, **(db.get_state("guard_settings", {}) or {})}
