"""MultiWAN control daemon.

A single lock-guarded loop drives one small state machine per Wi-Fi adapter. Each
step only polls state with a deadline (association, DHCP, drain, health) -- no fixed
sleeps -- so mixed-vendor adapters with slow drivers never stall the others.

Adapter lifecycle::

    new -> associating -> dhcp -> healthcheck -> active <-> degraded
                ^                                  |
                |        (daily, one at a time)    v
             rotating <------------------------ draining
    any failure -> error (exponential backoff) -> new
"""

from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .conntrace import DEFAULT_SETTINGS as TRACE_DEFAULTS, ConnTracer, TraceStore, trace_db_path
from .enrich import Enricher
from .guard import Guard
from .bootstrap import (Bootstrap, allow_wan_forward, open_lan_tcp_port, persist_firewalld_zone,
                        persist_networkd_unmanaged, persist_nm_unmanaged, release_ifupdown)
from .config import Config, load_config
from .balancer import (KILL_SEC, MIN_REWEIGHT_SEC, TrafficMeter, capacity_mbps, quantize,
                       significant_change, spare_mbps)
from .balancer import default_settings as balance_defaults
from .balancer import validate_settings as validate_balance
from .updater import NOW_FLAG as UPDATE_NOW_FLAG
from .version import build_info, version_string
from .diagnostics import adapter_diagnostics, summarize, system_diagnostics
from .db import Database, DbLogger
from .lan_manager import (LanManager, choose_lan_cidr, detect_lan_iface, ethernet_candidates,
                          remember_lan_cidr, remember_lan_iface)
from .net_engine import NetEngine, WanSpec, slot_mark, slot_table
from .util import Runner, read_file
from .wifi_manager import Lease, WifiManager, random_mac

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


class Router:
    def __init__(self, cfg: Config, db: Database, runner: Runner, wifi: WifiManager,
                 net: NetEngine, lan: LanManager, log,
                 clock: Callable[[], float] = time.time,
                 health: Optional[Callable[[Adapter], bool]] = None):
        self.cfg = cfg
        self.db = db
        self.r = runner
        self.wifi = wifi
        self.net = net
        self.lan = lan
        self.log = log
        self.clock = clock
        self.health = health or self._default_health
        self.lock = threading.RLock()  # the single router state lock
        self.adapters: Dict[str, Adapter] = {}
        self.wifi_cfg: Dict = {}
        self.last_rotation_end = 0.0
        self.next_metrics = 0.0
        self.next_build_check = 0.0
        self._persisted: Dict[str, tuple] = {}
        self.web_proc: Optional[subprocess.Popen] = None
        self.web_restart_at = 0.0
        self.web_probe: Callable[[], tuple] = self._probe_web_ui
        self.web_probe_at = 0.0
        self.web_probe_fails = 0
        self.lan_auto = False
        self.lan_missing_since: Optional[float] = None
        self.next_lan_check = 0.0
        self.restart_requested = False
        self.nm_persist: Optional[Callable[[List[str]], object]] = None
        self._nm_names: set = set()
        self._host_dns: Dict[str, tuple] = {}
        self.guard = None  # multiwan.guard.Guard, set by main()
        self.tracer: Optional[ConnTracer] = None  # connection log recorder, set by main()
        self._guard_snap = ""
        self._boss_retry = 0.0
        self.bootstrap: Optional[Bootstrap] = None
        self.open_ui_port: Optional[Callable[[], object]] = None
        self._diag_thread: Optional[threading.Thread] = None
        self._build_rounds = 0
        self.repairs = 0
        self.allow_forward: Optional[Callable[[str], object]] = None
        self._forward_ok: set = set()
        self.meter = TrafficMeter()
        self._reweighed_at = 0.0
        self._balance_mode = ""
        self._dhcp_updated: Optional[float] = None
        self._dhcp_state = ""

    # ------------------------------------------------------------------ utils
    def _default_health(self, a: Adapter) -> bool:
        if self.r.dry_run:
            return True
        return bool(a.lease) and tcp_health_check(a.lease.ip, self.cfg.health_targets)

    def _set_state(self, a: Adapter, state: str, deadline: float = 0.0) -> None:
        if a.state != state:
            self.log.debug(f"{a.iface}: {a.state} -> {state}")
        a.state = state
        a.deadline = deadline

    def _fail(self, a: Adapter, msg: str, now: float) -> None:
        a.error_count += 1
        a.last_error = msg
        backoff = min(300, 5 * 2 ** min(a.error_count - 1, 6))
        a.retry_at = now + backoff
        self.log.error(f"{a.iface}: {msg} (retry in {backoff}s)")
        if a.rotating:
            self._end_rotation(a, now, success=False)
        self._detach(a)
        self._set_state(a, ERROR)

    def _detach(self, a: Adapter) -> None:
        """Take an adapter fully off the data path (routes, rules, DHCP, supplicant)."""
        self.net.remove_main_default(a.iface, a.slot)
        self.net.teardown_wan_routes(a.iface, a.slot)
        self.wifi.teardown(a.iface)
        a.lease = None

    # ------------------------------------------------------- turn off / on
    def _off_keys(self) -> set:
        return set(self.db.get_state("adapters_off", []) or [])

    def is_turned_off(self, a: Adapter) -> bool:
        keys = self._off_keys()
        return bool(a.perm_mac and a.perm_mac in keys) or a.iface in keys

    def turn_off(self, a: Adapter, now: float) -> str:
        """Take an adapter out of use until it is turned on again, across restarts and
        replugs (remembered by its hardware MAC, so a renamed interface stays off)."""
        if a.state == DISABLED:
            return f"{a.iface} is already off"
        if a.rotating:
            self._end_rotation(a, now, success=False)
        conns = a.active_conns
        self._detach(a)
        self.net.flush_conns(a.mark)
        self.wifi.link_down(a.iface)
        a.rotate_requested = False
        a.active_conns = 0
        self._set_state(a, DISABLED)
        self.db.set_state("adapters_off", sorted(self._off_keys() | {a.perm_mac or a.iface}))
        self.log.warning(f"{a.iface}: turned off from the Web UI ({conns} connections ended)")
        return f"{a.iface} is off" + (f"; its {conns} connections were ended" if conns else "")

    def turn_on(self, a: Adapter) -> str:
        self.db.set_state("adapters_off", sorted(self._off_keys() - {a.perm_mac, a.iface}))
        if a.state != DISABLED:
            return f"{a.iface} is already on"
        a.error_count = 0
        a.last_error = ""
        a.mac_randomized = False  # comes back with a fresh random MAC
        self._set_state(a, NEW)
        self.log.info(f"{a.iface}: turned on from the Web UI; connecting")
        return f"{a.iface} is on and connecting"

    def _interval(self) -> int:
        return int(self.wifi_cfg.get("rotation_interval_sec") or 0)

    def _stagger(self) -> int:
        return int(self.wifi_cfg.get("stagger_sec") or 0)

    # ----------------------------------------------------------------- config
    def load_wifi_config(self) -> None:
        new = self.db.get_wifi_config()
        old = self.wifi_cfg
        self.wifi_cfg = new
        if not old or old.get("updated_at") == new.get("updated_at"):
            return
        creds_changed = any(old.get(k) != new.get(k) for k in ("ssid", "psk", "band"))
        if creds_changed:
            self.log.info(f"Wi-Fi settings changed (SSID '{new.get('ssid')}', band {new.get('band')}); "
                          "pushing to all adapters")
            for a in self.adapters.values():
                if a.state == DISABLED:
                    continue  # stays off; picks up the new settings when turned on
                if a.rotating:
                    self._end_rotation(a, self.clock(), success=False)
                if a.state != IDLE:
                    self._detach(a)
                a.error_count = 0
                self._set_state(a, NEW)
        if old.get("rotation_interval_sec") != new.get("rotation_interval_sec") or \
                old.get("stagger_sec") != new.get("stagger_sec"):
            now = self.clock()
            for a in self.adapters.values():
                if a.next_rot_at is not None:
                    a.next_rot_at = self._initial_next_rot(a, now)
            self.log.info(f"rotation interval {self._interval()}s, stagger {self._stagger()}s")

    def _initial_next_rot(self, a: Adapter, now: float) -> Optional[float]:
        interval = self._interval()
        if interval <= 0:
            return None
        base = a.last_rot_at if a.last_rot_at else now
        return base + interval + (a.slot - 1) * self._stagger()

    # ---------------------------------------------------------------- hotplug
    def hotplug(self) -> None:
        now = self.clock()
        present = self.wifi.discover()
        for iface in present:
            if iface in self.adapters:
                continue
            used = {a.slot for a in self.adapters.values()}
            free = [s for s in range(1, self.cfg.max_wans + 1) if s not in used]
            if not free:
                self.log.warning(f"{iface}: ignoring, max_wans={self.cfg.max_wans} reached")
                continue
            a = Adapter(iface=iface, slot=free[0], driver=self.wifi.driver(iface),
                        phy=self.wifi.phy(iface), perm_mac=self.wifi.mac(iface))
            a.mac = a.perm_mac
            self.adapters[iface] = a
            if self.is_turned_off(a):
                self.wifi.link_down(iface)
                self._set_state(a, DISABLED)
                self.log.info(f"{iface}: stays off (turned off in the Web UI)")
            self.log.info(f"adapter added: {iface} (driver {a.driver}, {a.phy or 'phy?'}, "
                          f"slot {a.slot}, table/mark {a.table})")
        for iface in [i for i in self.adapters if i not in present]:
            a = self.adapters.pop(iface)
            if a.rotating:
                self._end_rotation(a, now, success=False)
            self._detach(a)
            self.net.flush_conns(a.mark)
            self.db.upsert_adapter(iface, state=REMOVED, present=0, active_conns=0,
                                   last_error="unplugged")
            self._persisted.pop(iface, None)
            self.log.warning(f"adapter removed: {iface} (slot {a.slot} freed)")

    # --------------------------------------------------------------- rotation
    def schedule_rotation(self, now: float) -> None:
        for iface in self.db.take_rotation_requests():
            if iface in self.adapters:
                self.adapters[iface].rotate_requested = True
                self.log.info(f"{iface}: manual MAC rotation requested")
        if any(a.rotating for a in self.adapters.values()):
            return  # strictly one adapter offline for rotation at a time
        manual = [a for a in self.adapters.values() if a.rotate_requested and a.state in (ACTIVE, DEGRADED)]
        due: List[Adapter] = []
        if self._interval() > 0 and now - self.last_rotation_end >= self._stagger():
            due = [a for a in self.adapters.values()
                   if a.state in (ACTIVE, DEGRADED) and a.next_rot_at is not None and a.next_rot_at <= now]
        candidates = manual or sorted(due, key=lambda a: a.next_rot_at)
        if not candidates:
            return
        a = candidates[0]
        others_active = [o for o in self.adapters.values() if o is not a and o.state == ACTIVE]
        if len(self.adapters) > 1 and not others_active and not a.rotate_requested:
            return  # keep the router online: wait until another WAN is active
        a.rotate_requested = False
        a.rotating = True
        self._set_state(a, DRAINING, now + self.cfg.drain_timeout_sec)
        self.net.remove_main_default(a.iface, a.slot)
        self.log.info(f"{a.iface}: MAC rotation started -- draining (no new connections, "
                      f"up to {self.cfg.drain_timeout_sec}s)")

    def _end_rotation(self, a: Adapter, now: float, success: bool) -> None:
        a.rotating = False
        self.last_rotation_end = now
        if a.mac != a.perm_mac or success:
            a.last_rot_at = now
        interval = self._interval()
        a.next_rot_at = now + interval if interval > 0 else None
        if success:
            self.log.info(f"{a.iface}: MAC rotation complete, new MAC {a.mac}, IP {a.lease.ip if a.lease else '?'}")

    # ------------------------------------------------------------ state steps
    def step(self, a: Adapter, now: float) -> None:
        handler = {
            NEW: self._step_new, IDLE: self._step_idle, ASSOCIATING: self._step_associating,
            DHCP: self._step_dhcp, HEALTHCHECK: self._step_healthcheck, ACTIVE: self._step_active,
            DEGRADED: self._step_active, DRAINING: self._step_draining,
            ROTATING: self._step_rotating, ERROR: self._step_error,
        }.get(a.state)
        if handler:
            try:
                handler(a, now)
            except Exception as exc:  # one broken adapter must never stop the router
                self._fail(a, f"unexpected error in state {a.state}: {exc!r}", now)

    def _start_association(self, a: Adapter, now: float) -> None:
        if not self.wifi.link_up(a.iface):
            return self._fail(a, "link up failed", now)
        cfg = self.wifi_cfg
        if not self.wifi.start_supplicant(a.iface, cfg["ssid"], cfg.get("psk", ""), cfg.get("band", "5ghz")):
            return self._fail(a, "wpa_supplicant start failed", now)
        timeout = self.cfg.assoc_timeout(a.driver)
        self._set_state(a, ASSOCIATING, now + timeout)

    def _apply_new_mac(self, a: Adapter, now: float) -> bool:
        """Link down -> set random local unicast MAC -> verify. Returns False if the driver refused.

        A refusal is logged and recorded but never leaves the adapter offline: it
        reconnects with its current MAC (some vendor drivers cannot change MAC).
        """
        mac = random_mac()
        self.wifi.link_down(a.iface)
        a.mac_randomized = True
        if not self.wifi.set_mac(a.iface, mac) or not self.wifi.mac_applied(a.iface, mac):
            a.error_count += 1
            a.last_error = f"driver {a.driver} rejected MAC change; keeping {self.wifi.mac(a.iface)}"
            self.log.error(f"{a.iface}: {a.last_error}")
            return False
        a.mac = mac
        return True

    def _step_new(self, a: Adapter, now: float) -> None:
        self.wifi.release_from_other_managers(a.iface)
        if not self.wifi_cfg.get("ssid"):
            self._set_state(a, IDLE)
            return
        if self.cfg.randomize_mac_on_start and not a.mac_randomized:
            if self._apply_new_mac(a, now):
                self.log.info(f"{a.iface}: randomized MAC {a.mac} before first association")
        self._start_association(a, now)

    def _step_idle(self, a: Adapter, now: float) -> None:
        if self.wifi_cfg.get("ssid"):
            self._set_state(a, NEW)

    def _step_associating(self, a: Adapter, now: float) -> None:
        st = self.wifi.wpa_state(a.iface)
        if st == "COMPLETED":
            if not self.wifi.start_dhcp(a.iface):
                return self._fail(a, "DHCP client start failed", now)
            self._set_state(a, DHCP, now + self.cfg.dhcp_timeout_sec)
        elif now >= a.deadline:
            self._fail(a, f"association timeout ({self.cfg.assoc_timeout(a.driver)}s, driver {a.driver}, "
                          f"wpa_state={st})", now)

    def _step_dhcp(self, a: Adapter, now: float) -> None:
        lease = self.wifi.read_lease(a.iface)
        if lease and self.wifi.iface_has_ip(a.iface, lease.ip):
            wan_net = ipaddress.ip_interface(f"{lease.ip}/{lease.prefix}").network
            if wan_net.overlaps(self.cfg.lan_network):
                self.db.set_build_check("lan_wan_overlap", "fail",
                                        f"upstream Wi-Fi network {wan_net} overlaps the LAN {self.cfg.lan_network}; "
                                        "set a different lan_cidr in /etc/multiwan/multiwan.json and "
                                        "delete /var/lib/multiwan/lan_cidr")
                return self._fail(a, f"upstream network {wan_net} overlaps LAN {self.cfg.lan_network}", now)
            a.lease = lease
            if not self.net.sync_wan_routes(a.spec(), main_default=False):
                return self._fail(a, "route/rule sync failed", now)
            a.health_fails = 0
            a.next_health = now
            self._set_state(a, HEALTHCHECK, now + HEALTHCHECK_WINDOW_SEC)
            self.log.info(f"{a.iface}: lease {lease.ip}/{lease.prefix} gw {lease.gateway}; table {a.table} synced")
        elif now >= a.deadline:
            self._fail(a, f"no DHCP lease within {self.cfg.dhcp_timeout_sec}s", now)

    def _step_healthcheck(self, a: Adapter, now: float) -> None:
        if now < a.next_health:
            return
        a.next_health = now + HEALTHCHECK_RETRY_SEC
        if self.health(a):
            self._activate(a, now)
        else:
            a.health_fails += 1
            if now >= a.deadline:
                self._fail(a, f"health check failed {a.health_fails}x", now)

    def _activate(self, a: Adapter, now: float) -> None:
        self.net.sync_wan_routes(a.spec(), main_default=True)
        a.health_fails = 0
        if not a.last_error.startswith("driver"):
            a.error_count = 0
            a.last_error = ""
        a.next_health = now + self.cfg.health_interval_sec
        a.next_link_check = now + LINK_CHECK_SEC
        self._set_state(a, ACTIVE)
        if a.rotating:
            self._end_rotation(a, now, success=True)
        elif a.next_rot_at is None:
            a.next_rot_at = self._initial_next_rot(a, now)
        self.log.info(f"{a.iface}: active (mark/table {a.mark}, IP {a.lease.ip})")

    def _step_active(self, a: Adapter, now: float) -> None:
        if now >= a.next_link_check:
            a.next_link_check = now + LINK_CHECK_SEC
            st = self.wifi.wpa_state(a.iface)
            if st == "COMPLETED":
                a.unassoc_since = 0.0
            elif not a.unassoc_since:
                a.unassoc_since = now  # rekey/roam passes through ASSOCIATED/4WAY_HANDSHAKE: wait
                self.log.debug(f"{a.iface}: wpa_state={st}, waiting {ASSOC_GRACE_SEC}s before reconnecting")
            if st != "COMPLETED" and now - a.unassoc_since < ASSOC_GRACE_SEC:
                st = "COMPLETED"
            if st != "COMPLETED":
                a.unassoc_since = 0.0
                self.log.warning(f"{a.iface}: lost association (wpa_state={st}); reconnecting")
                self.net.remove_main_default(a.iface, a.slot)
                self.net.teardown_wan_routes(a.iface, a.slot)
                self.wifi.stop_dhcp(a.iface)
                a.lease = None
                self._set_state(a, ASSOCIATING, now + self.cfg.assoc_timeout(a.driver))
                return
            lease = self.wifi.read_lease(a.iface)
            if lease is None:
                self.log.warning(f"{a.iface}: DHCP lease lost; waiting for renewal")
                self.net.remove_main_default(a.iface, a.slot)
                self.net.teardown_wan_routes(a.iface, a.slot)
                a.lease = None
                self._set_state(a, DHCP, now + self.cfg.dhcp_timeout_sec)
                return
            old = a.lease
            if old and (lease.ip, lease.prefix, lease.gateway) != (old.ip, old.prefix, old.gateway):
                self.log.warning(f"{a.iface}: lease changed {old.ip} -> {lease.ip} (gw {lease.gateway}); resyncing")
                a.lease = lease
                self.net.flush_conns(a.mark)
                if not self.net.sync_wan_routes(a.spec(), main_default=True):
                    return self._fail(a, "route/rule resync failed", now)
            else:
                a.lease = lease
        if now >= a.next_health:
            a.next_health = now + self.cfg.health_interval_sec
            if self.health(a):
                if a.state == DEGRADED:
                    self.log.info(f"{a.iface}: recovered, back in balancer")
                    self._set_state(a, ACTIVE)
                    self.net.sync_wan_routes(a.spec(), main_default=True)
                a.health_fails = 0
            else:
                a.health_fails += 1
                if a.state == ACTIVE and a.health_fails >= self.cfg.health_fail_threshold:
                    self.log.warning(f"{a.iface}: {a.health_fails} failed health checks; removed from balancer")
                    self.net.remove_main_default(a.iface, a.slot)
                    a.degraded_since = now
                    self._set_state(a, DEGRADED)
        if a.state == DEGRADED and now - a.degraded_since >= DEGRADED_GIVEUP_SEC:
            self._fail(a, f"unhealthy for {DEGRADED_GIVEUP_SEC}s", now)

    def _step_draining(self, a: Adapter, now: float) -> None:
        remaining = self.net.conn_count(a.mark)
        a.active_conns = remaining
        if remaining > 0 and now < a.deadline:
            return
        if remaining:
            self.log.info(f"{a.iface}: drain timeout, dropping {remaining} remaining connections")
        self.net.flush_conns(a.mark)
        self._detach(a)
        self._set_state(a, ROTATING)

    def _step_rotating(self, a: Adapter, now: float) -> None:
        old = a.mac
        if self._apply_new_mac(a, now):
            self.log.info(f"{a.iface}: MAC {old} -> {a.mac}; re-associating")
        self._start_association(a, now)

    def _step_error(self, a: Adapter, now: float) -> None:
        if now >= a.retry_at:
            self._detach(a)
            self._set_state(a, NEW)

    # ------------------------------------------------------- balancer & dns
    def sync_balancer(self) -> None:
        specs = [a.spec() for a in self.adapters.values()]
        self.net.apply_ruleset(specs)
        dns: List[str] = []
        for a in sorted(self.adapters.values(), key=lambda x: x.slot):
            if a.state == ACTIVE and a.lease:
                dns += [d for d in a.lease.dns if d not in dns]
        self.lan.set_upstream_dns(dns)
        self.sync_host_dns()

    def sync_host_dns(self) -> None:
        """Give the router machine itself working DNS through systemd-resolved: each active
        WAN link gets its lease's DNS servers (or fallback_dns) and the catch-all domain."""
        if self.r.dry_run or not self.r.which("resolvectl"):
            return
        want: Dict[str, tuple] = {}
        for a in self.adapters.values():
            if a.state == ACTIVE and a.lease:
                want[a.iface] = tuple(a.lease.dns or self.cfg.fallback_dns)
        for iface in [i for i in self._host_dns if i not in want]:
            if iface in self.adapters:
                self.r.run(["resolvectl", "revert", iface], timeout=5)
            del self._host_dns[iface]
        for iface, servers in want.items():
            if self._host_dns.get(iface) != servers:
                self.r.run(["resolvectl", "dns", iface, *servers], timeout=5)
                self.r.run(["resolvectl", "domain", iface, "~."], timeout=5)
                self._host_dns[iface] = servers

    # -------------------------------------------------------------- metrics
    def refresh_metrics(self, now: float) -> None:
        if now < self.next_metrics:
            return
        self.next_metrics = now + METRICS_SEC
        for a in self.adapters.values():
            a.link = self.wifi.link_info(a.iface)
            st = self.wifi.stats(a.iface)
            a.rx_bytes, a.tx_bytes = st.get("rx_bytes", 0), st.get("tx_bytes", 0)
            mac = self.wifi.mac(a.iface)
            if mac:
                a.mac = mac
            if a.state in (ACTIVE, DEGRADED, DRAINING):
                a.active_conns = self.net.conn_count(a.mark)
            else:
                a.active_conns = 0
        self.reweight(now)

    def reweight(self, now: float) -> None:
        """Re-split new connections by signal strength and spare speed (see balancer.py)."""
        bs = self.balance_settings()
        mode, use_load = bs["mode"], bs["use_load"]
        per = bs["adapters"]
        dirty = False
        for a in self.adapters.values():  # kill windows that have ended: drop what is left
            if a.kill_until and now >= a.kill_until:
                a.kill_until, a.kill_left = 0.0, 0
                self.net.flush_conns(a.mark)
                self.log.info(f"{a.iface}: connection kill finished; back in the balancer")
                dirty = True
        info: Dict[str, Dict[str, object]] = {}
        scores: Dict[str, float] = {}
        candidates: Dict[str, float] = {}
        for a in self.adapters.values():
            used = self.meter.update(a.iface, a.rx_bytes, a.tx_bytes, now)
            cap = capacity_mbps(a.link.get("signal_dbm"), a.link.get("link_mbps"), used)
            enabled = bool(per.get(a.iface, {}).get("enabled", True))
            manual = int(per.get(a.iface, {}).get("weight", 1))
            info[a.iface] = {"capacity_mbps": round(cap, 1), "used_mbps": round(used, 1),
                             "spare_mbps": round(spare_mbps(cap, used), 1), "enabled": enabled,
                             "manual_weight": manual, "active": a.state == ACTIVE,
                             "killing": max(0, round(a.kill_until - now)) if a.kill_until else 0,
                             "weight": 0, "share_pct": 0}
            if a.state != ACTIVE or a.kill_until:
                continue
            score = (1.0 if mode == "equal" else float(manual) if mode == "manual"
                     else spare_mbps(cap, used) if use_load else cap)
            candidates[a.iface] = score
            if enabled:
                scores[a.iface] = score
        if not scores and candidates:  # every working adapter is disabled: never cut the LAN off
            scores = candidates
        for gone in [i for i in self.meter.mbps if i not in self.adapters]:
            self.meter.forget(gone)
        new = quantize(scores)
        old = {i: a.weight for i, a in self.adapters.items() if a.state == ACTIVE and a.balance_on and not a.kill_left}
        immediate = set(new) != set(old) or (mode != "weighted" and new != old) or mode != self._balance_mode
        if dirty or (new and new != old and (immediate or (significant_change(old, new)
                                                           and now - self._reweighed_at >= MIN_REWEIGHT_SEC))):
            for a in self.adapters.values():
                a.balance_on = a.iface in new
                if a.iface in new:
                    a.weight = new[a.iface]
            self._reweighed_at = now
            self._balance_mode = mode
            self.net.apply_ruleset([a.spec() for a in self.adapters.values()])
        total = sum(new.values()) or 1
        for i, w in new.items():
            info[i]["weight"] = self.adapters[i].weight
            info[i]["share_pct"] = round(100 * self.adapters[i].weight / total)
        self.db.set_state("balance", {"mode": mode, "use_load": use_load, "slots": total,
                                      "adapters": info, "updated": now})

    def balance_settings(self) -> Dict[str, object]:
        raw = self.db.get_state("balance_settings", None)
        try:
            return validate_balance(raw or {}, self.cfg.weighted_balancing) if raw else \
                balance_defaults(self.cfg.weighted_balancing)
        except ValueError:
            return balance_defaults(self.cfg.weighted_balancing)

    def kill_connections(self, iface: str, now: float) -> str:
        a = self.adapters[iface]
        n = self.net.conn_count(a.mark)
        others = [b for b in self.adapters.values() if b is not a and b.state == ACTIVE and not b.kill_until]
        a.kill_until, a.kill_left = now + KILL_SEC, KILL_SEC
        self.net.apply_ruleset([b.spec() for b in self.adapters.values()], force=True)
        self.log.info(f"{iface}: killing {n} connection(s) (reset for {KILL_SEC}s, then removed)")
        note = "" if others else "; it is the only active adapter, so new connections wait a few seconds"
        return f"{iface}: resetting {n} connection(s); devices reconnect through the balancer{note}"

    def persist(self) -> None:
        for a in self.adapters.values():
            row = dict(
                driver=a.driver, phy=a.phy, perm_mac=a.perm_mac, mac=a.mac,
                ipv4=a.lease.ip if a.lease else "", gateway=a.lease.gateway if a.lease else "",
                dns=" ".join(a.lease.dns) if a.lease else "",
                freq_mhz=a.link.get("freq_mhz"), channel=a.link.get("channel"),
                signal_dbm=a.link.get("signal_dbm"), link_mbps=a.link.get("link_mbps"),
                state=("rotating:" + a.state) if a.rotating and a.state != ROTATING else a.state,
                slot=a.slot, mark=a.mark, route_table=a.table, active_conns=a.active_conns,
                rx_bytes=a.rx_bytes, tx_bytes=a.tx_bytes, last_rot_at=a.last_rot_at,
                next_rot_at=a.next_rot_at, error_count=a.error_count, last_error=a.last_error,
                present=1,
            )
            key = tuple(sorted(row.items()))
            if self._persisted.get(a.iface) != key:
                self.db.upsert_adapter(a.iface, **row)
                self._persisted[a.iface] = key

    # --------------------------------------------------------- build checks
    def build_checks(self, now: float, bootstrap: Optional[Bootstrap]) -> None:
        if now < self.next_build_check:
            return
        self.next_build_check = now + BUILD_CHECK_SEC
        db = self.db
        fixed = self.self_heal()
        db.set_build_check("self_repair", "warn" if fixed else "ok",
                           ("repaired just now: " + "; ".join(fixed)) if fixed else
                           f"no drift found; {self.repairs} repair(s) since start")
        jm = db.journal_mode()
        db.set_build_check("sqlite", "ok" if jm == "wal" else "fail", f"journal_mode={jm}, busy_timeout=5000")
        db.set_build_check("nftables", "ok" if self.net.table_loaded() else "fail",
                           f"table ip multiwan {'loaded' if self.net.table_loaded() else 'missing'}")
        db.set_build_check("ip_rules", "ok" if self.net.has_suppress_rule() else "fail",
                           "main table (suppress default) rule + per-WAN fwmark/source rules")
        active = [a for a in self.adapters.values() if a.state == ACTIVE]
        bad = [a.iface for a in active if not self.net.route_ok(a.spec())]
        db.set_build_check("routes", "fail" if bad else ("ok" if active else "warn"),
                           f"missing routes/rules for {bad}" if bad else
                           f"{len(active)} active WAN table(s)" if active else "no active WAN yet")
        healthy = self.lan.healthy() or self.r.dry_run
        db.set_build_check("dnsmasq", ("warn" if self.lan.problem else "ok") if healthy else "fail",
                           self.lan.status())
        db.set_build_check("lan_ip", "ok" if self.lan.has_ip() else "fail",
                           f"{self.cfg.lan_cidr} on {self.cfg.lan_iface}")
        web_ok = self.web_proc is not None and self.web_proc.poll() is None
        db.set_build_check("web_ui", "ok" if web_ok or self.r.dry_run else "fail",
                           f"http://{self.cfg.lan_ip}:{self.cfg.ui_port}/ (bound to {self.cfg.lan_iface} only)")
        client = self.wifi.dhcp_client()
        db.set_build_check("dhcp_client", "ok" if client else "fail", client or "none found")
        db.set_build_check("wifi_config", "ok" if self.wifi_cfg.get("ssid") else "warn",
                           f"SSID '{self.wifi_cfg.get('ssid')}'" if self.wifi_cfg.get("ssid")
                           else "no SSID configured -- set it in the Web UI")
        db.set_build_check("adapters", "ok" if active else "warn",
                           f"{len(active)}/{len(self.adapters)} Wi-Fi WAN adapters active")
        if bootstrap:
            bootstrap.check_sysctls()
        db.prune_logs()

    def ensure_forwarding(self, force: bool = False) -> None:
        """Open host firewalls (ufw, Docker) for LAN -> each WAN adapter, once per adapter."""
        if self.allow_forward is None:
            return
        for iface in self.adapters:
            if force or iface not in self._forward_ok:
                self.allow_forward(iface)
                self._forward_ok.add(iface)

    # ------------------------------------------------------------------ DHCP
    def sync_dhcp(self) -> None:
        """Push DHCP settings saved in the Web UI to dnsmasq; publish what serves DHCP."""
        d = self.db.get_dhcp_config()
        if d.get("updated_at") != self._dhcp_updated:
            first = self._dhcp_updated is None
            self._dhcp_updated = d.get("updated_at")
            self.lan.apply_dhcp_settings({k: v for k, v in d.items() if k != "updated_at"})
            if not first:
                self.log.info("LAN DHCP settings updated from the Web UI")
        st = json.dumps(self.lan.dhcp_status(), sort_keys=True)
        if st != self._dhcp_state:
            self._dhcp_state = st
            self.db.set_state("dhcp", json.loads(st))

    # -------------------------------------------------------------- actions
    def process_actions(self, now: float) -> None:
        """Run actions queued by the Web UI (diagnose, reconnect, rotate, reapply)."""
        busy = ("diagnose",) if self._diag_thread and self._diag_thread.is_alive() else ()
        for act in self.db.take_actions(exclude=busy):
            name, target = act["action"], act["target"]
            try:
                if name == "diagnose":
                    self._start_diagnostics(act["id"], target)
                    busy = ("diagnose",)
                    continue
                if name in ("update_check", "update_install"):
                    self.db.finish_action(act["id"], *self.start_update(name == "update_install"))
                    continue
                if name == "lan_takeover":
                    self.db.finish_action(act["id"], *self.take_over_lan())
                    continue
                if name == "lan_giveback":
                    restored = []
                    if self.guard is not None:
                        self.guard.suspend(180)  # don't fight the services we are bringing back
                        restored = self.guard.restore()
                    ok, msg = self.lan.give_back()
                    if guard_settings(self.db).get("boss"):
                        # Giving the LAN back means another router is wanted: boss mode would undo it.
                        self.db.set_state("guard_settings", {**guard_settings(self.db), "boss": False})
                        msg += " Boss mode is now off."
                    if restored:
                        msg = "; ".join(restored) + ". " + msg
                    self.publish_guard()
                    self.db.finish_action(act["id"], ok, msg)
                    continue
                if name == "reapply":
                    self.db.finish_action(act["id"], True, self.reapply_network("requested from the Web UI"))
                    continue
                a = self.adapters.get(target)
                if a is None:
                    self.db.finish_action(act["id"], False, f"adapter {target} is not present")
                elif name == "adapter_off":
                    self.db.finish_action(act["id"], True, self.turn_off(a, now))
                elif name == "adapter_on":
                    self.db.finish_action(act["id"], True, self.turn_on(a))
                elif a.state == DISABLED:
                    self.db.finish_action(act["id"], False, f"{a.iface} is turned off; turn it on first")
                elif name == "reconnect":
                    if a.rotating:
                        self._end_rotation(a, now, success=False)
                    self._detach(a)
                    a.mac_randomized = True  # keep the current MAC
                    a.error_count = 0
                    a.last_error = ""
                    self._set_state(a, NEW)
                    self.log.info(f"{a.iface}: reconnect requested from the Web UI")
                    self.db.finish_action(act["id"], True, f"{a.iface} is reconnecting")
                elif name == "kill":
                    if a.state not in (ACTIVE, DEGRADED, DRAINING):
                        self.db.finish_action(act["id"], False, f"{a.iface} has no connections ({a.state})")
                    else:
                        self.db.finish_action(act["id"], True, self.kill_connections(a.iface, now))
                elif name == "rotate":
                    a.rotate_requested = True
                    self.log.info(f"{a.iface}: manual MAC rotation requested")
                    self.db.finish_action(act["id"], True,
                                          f"{a.iface} will rotate its MAC as soon as no other adapter is rotating")
            except Exception as exc:
                self.db.finish_action(act["id"], False, f"error: {exc!r}")

    # ---------------------------------------------------------------- guard
    def run_guard(self) -> None:
        if self.guard is None:
            return
        gs = guard_settings(self.db)
        if (gs.get("enabled") and gs.get("boss") and self.lan.external and not self.lan.took_over()
                and not self.r.dry_run and time.monotonic() >= self._boss_retry):
            # Boss mode: another router is serving the LAN -> take it over, settings and all.
            self._boss_retry = time.monotonic() + 600
            ok, msg = self.take_over_lan()
            (self.log.warning if ok else self.log.error)(f"boss mode: LAN take-over: {msg}")
        guard_lan = bool(self.lan.took_over()) or not self.lan.external
        found = self.guard.check(guard_lan, self.cfg.lan_ip, self.cfg.ui_port, list(self.adapters),
                                 self.cfg.lan_iface)
        if any(c["kind"] == "port" and c["port"] == 53 for c in found):
            self.lan.retry_full_dns()
        self.publish_guard()

    def sync_tracer(self) -> None:
        """Tell the connection log which mark is which adapter; DNS answer logging for names."""
        st = trace_settings(self.db)
        self.lan.set_query_log(bool(self.tracer is not None and st["enabled"] and st["dns_names"]))
        if self.tracer is not None:
            self.tracer.marks = {a.mark: a.iface for a in self.adapters.values()}

    def publish_guard(self) -> None:
        if self.guard is None:
            return
        st = self.guard.state()
        snap = json.dumps({"settings": guard_settings(self.db), "masked": st["masked"],
                           "removed": st["removed"], "events": st["events"][-30:]}, sort_keys=True)
        if snap != self._guard_snap:
            self._guard_snap = snap
            self.db.set_state("guard", json.loads(snap))

    def take_over_lan(self) -> tuple:
        """Make MultiWAN's dnsmasq the LAN's DHCP + DNS server, importing the old server's
        address pool, lease time and fixed addresses so devices keep their addresses."""
        from .dhcp import validate_dhcp
        clean, note = None, ""
        if self.lan.external:
            imported = self.lan.imported_settings()
            for attempt in (imported, {k: v for k, v in imported.items() if k not in ("range_start", "range_end")}):
                try:
                    clean = validate_dhcp(attempt, self.cfg.lan_cidr)
                    break
                except ValueError as exc:
                    note = f" (its settings could not all be imported: {exc})"
        ok, msg = self.lan.take_over()
        if not ok:
            return False, msg
        if self.guard is not None and guard_settings(self.db).get("enabled", True):
            st = self.guard.state()
            for unit in self.lan.took_over().get("units", []):
                self.guard.neutralize_unit(st, unit, "taken over by MultiWAN")
            self.guard._save(st)
            removed = [p["name"] for p in st["removed"]]
            if removed:
                msg += f" Uninstalled: {', '.join(removed)}."
            self.publish_guard()
        if clean is not None:
            self.db.set_dhcp_config(clean)
            self._dhcp_updated = self.db.get_dhcp_config().get("updated_at")
            self.lan.apply_dhcp_settings(clean)
            msg += " Imported its address pool, lease time and fixed addresses" + note + "."
        return True, msg

    def start_update(self, install: bool) -> tuple:
        """Hand over to multiwan-update.service: a separate unit, so it survives this
        daemon being restarted by the install it performs."""
        if self.r.dry_run or not self.r.which("systemctl"):
            return False, "updates need systemd"
        if install:
            with open(UPDATE_NOW_FLAG, "w") as fh:
                fh.write(str(time.time()))
        res = self.r.run(["systemctl", "start", "--no-block", "multiwan-update.service"], timeout=15)
        if not res.ok:
            return False, f"could not start the updater: {(res.err or res.out).strip()[:200]}"
        self.log.info("update " + ("install" if install else "check") + " requested from the Web UI")
        return True, ("installing the update if one is available; the Wi-Fi uplinks restart for ~30 s"
                      if install else "checking GitHub for updates")

    def _start_diagnostics(self, action_id: int, target: str) -> None:
        snaps = []
        for a in sorted(self.adapters.values(), key=lambda x: x.slot):
            if target in ("", "all", a.iface):
                snaps.append((dict(iface=a.iface, state=a.state, ipv4=a.lease.ip if a.lease else "",
                                   gateway=a.lease.gateway if a.lease else "",
                                   dns=list(a.lease.dns) if a.lease else [], signal_dbm=a.link.get("signal_dbm"),
                                   freq_mhz=a.link.get("freq_mhz"), driver=a.driver), a.spec()))
        if target not in ("", "all") and not snaps:
            self.db.finish_action(action_id, False, f"adapter {target} is not present")
            return
        cfg = self.cfg

        def run() -> None:
            try:
                report: Dict[str, object] = {"started": time.time(), "adapters": []}
                if target in ("", "all"):
                    report["system"] = system_diagnostics(cfg.lan_iface, cfg.lan_ip, cfg.sysfs_net,
                                                          db_path=cfg.db_path)
                for info, spec in snaps:
                    steps = adapter_diagnostics(info, self.r, self.wifi.wpa_state,
                                                lambda spec=spec: self.net.route_ok(spec), cfg.health_targets,
                                                lan_iface=cfg.lan_iface)
                    report["adapters"].append({"iface": info["iface"], "status": summarize(steps), "steps": steps})
                parts = [s for a in report["adapters"] for s in a["steps"]] + list(report.get("system", []))
                report["status"] = summarize(parts)
                report["finished"] = time.time()
                self.db.finish_action(action_id, True, report)
                self.log.info(f"diagnostics for {target or 'all'}: {report['status']}")
            except Exception as exc:
                self.db.finish_action(action_id, False, f"diagnostics crashed: {exc!r}")

        self._diag_thread = threading.Thread(target=run, name="diagnostics", daemon=True)
        self._diag_thread.start()

    # ---------------------------------------------------------- self-repair
    def reapply_network(self, why: str) -> str:
        """Rebuild everything the router programs into the kernel."""
        done = []
        if self.bootstrap and not self.bootstrap.apply_sysctls():
            done.append("sysctls failed")
        self.net.ensure_base_rules()
        self.net.apply_ruleset([a.spec() for a in self.adapters.values()], force=True)
        for a in self.adapters.values():
            if a.state in (ACTIVE, DEGRADED) and a.lease:
                self.net.sync_wan_routes(a.spec(), main_default=a.state == ACTIVE)
        if not self.lan.has_ip():
            self.lan.configure_interface()
        if self.open_ui_port:
            self.open_ui_port()
        self.ensure_forwarding(force=True)
        self.log.info(f"network rules re-applied ({why})")
        return "sysctls, ip rules, nftables, per-WAN routes and LAN address re-applied" + \
            (f"; {', '.join(done)}" if done else "")

    def self_heal(self) -> List[str]:
        """Detect drift (rules flushed by another tool, sysctl reset, ...) and repair it."""
        if self.r.dry_run:
            return []
        fixed: List[str] = []
        if not self.net.table_loaded():
            self.net.apply_ruleset([a.spec() for a in self.adapters.values()], force=True)
            fixed.append("nftables table was missing")
        if not self.net.has_suppress_rule():
            self.net.ensure_base_rules()
            fixed.append("base ip rule was missing")
        for a in self.adapters.values():
            if a.state == ACTIVE and a.lease and not self.net.route_ok(a.spec()):
                self.net.sync_wan_routes(a.spec(), main_default=True)
                fixed.append(f"{a.iface} routes were missing")
        if self.bootstrap and read_file("/proc/sys/net/ipv4/ip_forward", "1") != "1":
            self.bootstrap.apply_sysctls()
            fixed.append("IPv4 forwarding was off")
        self._build_rounds += 1
        if self._build_rounds % FIREWALL_RECHECK_EVERY == 0:
            if self.open_ui_port:
                self.open_ui_port()
            self.ensure_forwarding(force=True)
        for f in fixed:
            self.log.warning(f"self-repair: {f}; fixed")
        self.repairs += len(fixed)
        return fixed

    # ------------------------------------------------------------- LAN port
    def check_lan(self, now: float) -> None:
        """Re-apply the LAN IP after a cable/USB-adapter replug; if an auto-detected port
        vanished and another Ethernet port exists, ask for a restart to switch to it."""
        if now < self.next_lan_check or self.r.dry_run:
            return
        self.next_lan_check = now + LAN_CHECK_SEC
        iface = self.cfg.lan_iface
        if not os.path.exists(os.path.join(self.cfg.sysfs_net, iface)):
            if self.lan_missing_since is None:
                self.lan_missing_since = now
                self.log.warning(f"LAN port {iface} disappeared")
            others = [c for c in ethernet_candidates(self.cfg.sysfs_net, self.cfg.exclude_ifaces) if c != iface]
            if self.lan_auto and others and now - self.lan_missing_since >= LAN_SWITCH_AFTER_SEC:
                self.log.warning(f"switching LAN to {others[0]}; restarting daemon")
                self.restart_requested = True
            return
        if self.lan_missing_since is not None:
            self.log.info(f"LAN port {iface} is back")
            self.lan_missing_since = None
        if not self.lan.has_ip():
            self.lan.configure_interface()

    def persist_nm(self) -> None:
        if self.nm_persist is None:
            return
        names = {self.cfg.lan_iface} | set(self.adapters)
        if not names <= self._nm_names:
            self._nm_names |= names
            self.nm_persist(sorted(self._nm_names))

    # ---------------------------------------------------------------- web ui
    def _probe_web_ui(self) -> tuple:
        """(ok, reason): does the Web UI answer a request that reads the database?"""
        import http.client
        c = http.client.HTTPConnection(self.cfg.lan_ip, self.cfg.ui_port, timeout=5)
        try:
            c.request("GET", "/api/status")
            resp = c.getresponse()
            resp.read()
            return resp.status == 200, f"HTTP {resp.status}"
        except (OSError, http.client.HTTPException) as exc:
            return False, str(exc) or type(exc).__name__
        finally:
            c.close()

    def check_web_ui(self, now: float) -> None:
        """Self-repair: a Web UI process can be alive yet unable to answer (e.g. out of file
        handles). Restart it after WEB_PROBE_FAILS failed checks in a row."""
        if now < self.web_probe_at:
            return
        self.web_probe_at = now + WEB_PROBE_SEC
        ok, why = self.web_probe()
        if ok:
            if self.web_probe_fails >= 2:
                self.log.info("web UI is answering again")
            self.web_probe_fails = 0
            return
        self.web_probe_fails += 1
        self.log.warning(f"web UI check failed ({self.web_probe_fails}/{WEB_PROBE_FAILS}): {why}")
        if self.web_probe_fails < WEB_PROBE_FAILS:
            return
        self.log.error(f"web UI is running but not answering ({why}); restarting it")
        self.web_probe_fails = 0
        proc = self.web_proc
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        self.web_restart_at = 0.0  # start the new one right away

    def supervise_web_ui(self, now: float) -> None:
        if self.r.dry_run:
            return
        if self.web_proc and self.web_proc.poll() is None:
            self.check_web_ui(now)
            if self.web_proc.poll() is None:
                return
        if now < self.web_restart_at or not self.lan.has_ip():
            return
        if self.web_proc is not None:
            self.log.error(f"web UI exited with code {self.web_proc.returncode}; restarting")
        self.web_restart_at = now + 5
        self.web_probe_at = now + WEB_PROBE_SEC  # give the new process time to start
        self.web_probe_fails = 0
        self.web_proc = subprocess.Popen(
            [sys.executable, "-m", "multiwan.web_ui", "--db", self.cfg.db_path,
             "--bind", self.cfg.lan_ip, "--port", str(self.cfg.ui_port), "--lan-iface", self.cfg.lan_iface],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        )

    # ------------------------------------------------------------------ loop
    def tick(self, bootstrap: Optional[Bootstrap] = None) -> None:
        with self.lock:
            now = self.clock()
            self.load_wifi_config()
            self.check_lan(now)
            self.hotplug()
            self.ensure_forwarding()
            self.persist_nm()
            self.process_actions(now)
            self.schedule_rotation(now)
            for a in list(self.adapters.values()):
                self.step(a, now)
            self.sync_balancer()
            self.refresh_metrics(now)
            self.persist()
            self.sync_dhcp()
            self.lan.ensure_dnsmasq()
            self.run_guard()
            self.sync_tracer()
            self.supervise_web_ui(now)
            self.build_checks(now, bootstrap)

    def shutdown(self, teardown: bool = True) -> None:
        if self.tracer is not None:
            self.tracer.stop()
            if self.tracer.enricher is not None:
                self.tracer.enricher.stop()
        with self.lock:
            if self.web_proc and self.web_proc.poll() is None:
                self.web_proc.terminate()
            self.lan.stop()
            if teardown:
                for a in self.adapters.values():
                    self.wifi.teardown(a.iface)
                self.net.teardown_all([(a.iface, a.slot) for a in self.adapters.values()])
            self.db.mark_all_adapters_absent()
            self.log.info("daemon stopped" + (" (network torn down)" if teardown else ""))


def _single_instance(run_dir: str):
    os.makedirs(run_dir, mode=0o755, exist_ok=True)
    fh = open(os.path.join(run_dir, "multiwan.lock"), "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another multiwan daemon is already running")
    fh.write(str(os.getpid()))
    fh.flush()
    return fh


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="MultiWAN router daemon")
    ap.add_argument("--config", default=None, help="path to multiwan.json")
    ap.add_argument("--dry-run", action="store_true", help="log commands instead of executing them")
    ap.add_argument("--no-teardown", action="store_true", help="leave network state in place on exit")
    ap.add_argument("--log-level", default="INFO")
    args = ap.parse_args(argv)
    logging.basicConfig(level=args.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    cfg = load_config(args.config)
    if args.dry_run:
        base = os.path.join(os.environ.get("TMPDIR", "/tmp"), "multiwan-dry")
        cfg.run_dir, cfg.state_dir = os.path.join(base, "run"), os.path.join(base, "state")
        cfg.db_path = os.path.join(cfg.state_dir, "multiwan.db")
    elif os.geteuid() != 0:
        print("multiwan daemon must run as root (or use --dry-run)", file=sys.stderr)
        return 1

    _lock_handle = _single_instance(cfg.run_dir)  # held open for the process lifetime
    os.makedirs(cfg.state_dir, exist_ok=True)
    db = Database(cfg.db_path)
    db.init_schema()
    db.mark_all_adapters_absent()
    db.reset_running_actions()
    log = DbLogger(db, "daemon")
    runner = Runner(dry_run=args.dry_run)
    log.info(f"multiwan {version_string(build_info())} daemon starting{' (dry-run)' if args.dry_run else ''}")

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    boot = Bootstrap(db, runner, DbLogger(db, "bootstrap"), auto_install=cfg.auto_install)
    boot.run()

    lan_auto = cfg.lan_iface == "auto"
    lan_iface = resolve_lan_iface(cfg, runner, db, log, stop)
    if lan_iface is None:
        return 0  # stopped while waiting for an Ethernet port
    cfg.lan_iface = lan_iface
    if cfg.lan_cidr == "auto":
        cfg.lan_cidr, source = choose_lan_cidr(cfg, runner, log)
        remember_lan_cidr(cfg, cfg.lan_cidr)
    else:
        source = "from config"
    log.info(f"LAN {cfg.lan_iface} address {cfg.lan_cidr} ({source}); "
             f"Web UI http://{cfg.lan_ip}:{cfg.ui_port}/")
    db.set_build_check("lan_address", "ok", f"{cfg.lan_cidr} on {cfg.lan_iface} ({source})")
    zone = persist_firewalld_zone(cfg.lan_iface, runner, DbLogger(db, "bootstrap"))
    if zone:
        db.set_build_check("firewalld_zone", "ok", f"{cfg.lan_iface} in zone '{zone}' (permanent)")
    def open_lan_ports() -> List[str]:
        """Web UI, and SSH when an SSH server is installed: reachable from the LAN port only
        (MultiWAN's own firewall already drops everything arriving from the Wi-Fi WANs)."""
        ports = [cfg.ui_port] + ([22] if runner.which("sshd") and cfg.ui_port != 22 else [])
        done: List[str] = []
        for port in ports:
            done = open_lan_tcp_port(cfg.lan_iface, cfg.lan_ip, port, runner, DbLogger(db, "bootstrap")) or done
        return done
    fw = open_lan_ports()
    if fw:
        db.set_build_check("web_ui_firewall", "ok", f"port {cfg.ui_port}/tcp{' and 22/tcp (SSH)' if runner.which('sshd') else ''} allowed from {cfg.lan_iface} ({', '.join(fw)})")

    lan = LanManager(cfg, runner, DbLogger(db, "lan"))
    lan.configure_interface()
    net = NetEngine(runner, cfg.lan_iface, cfg.lan_cidr, DbLogger(db, "net"))
    net.ensure_base_rules()
    net.apply_ruleset([], force=True)  # firewall + privacy filter before any WAN comes up
    wifi = WifiManager(cfg, runner, DbLogger(db, "wifi"))
    router = Router(cfg, db, runner, wifi, net, lan, log)
    router.lan_auto = lan_auto
    router.bootstrap = boot
    router.allow_forward = lambda wan: allow_wan_forward(cfg.lan_iface, wan, runner, DbLogger(db, "bootstrap"))
    router.open_ui_port = open_lan_ports
    def release_interfaces(names: List[str]) -> None:
        """NetworkManager, systemd-networkd and ifupdown must all leave these interfaces alone."""
        blog = DbLogger(db, "bootstrap")
        persist_nm_unmanaged(names, runner, blog)
        persist_networkd_unmanaged(names, runner, blog)
        if not runner.dry_run:
            release_ifupdown(names, blog)
    router.nm_persist = release_interfaces
    if not runner.dry_run and runner.which("conntrack"):
        enricher = Enricher(TraceStore(trace_db_path(cfg.db_path)), lambda: trace_settings(db),
                            DbLogger(db, "conntrace"))
        router.tracer = ConnTracer(
            TraceStore(trace_db_path(cfg.db_path)), lambda: trace_settings(db), cfg.lan_cidr, cfg.lan_ip,
            DbLogger(db, "conntrace"), lan_iface=cfg.lan_iface, dns_log_path=lan.err_path,
            leases_path=lambda: (db.get_state("dhcp", {}) or {}).get("lease_file") or lan.leases_path,
            enricher=enricher)
        enricher.start()
        router.tracer.start()
    router.guard = Guard(runner, DbLogger(db, "guard"), os.path.join(cfg.state_dir, "guard.json"),
                         lambda: guard_settings(db))

    while not stop.is_set() and not router.restart_requested:
        started = time.monotonic()
        try:
            router.tick(boot)
        except Exception as exc:
            log.error(f"main loop error: {exc!r}")
        stop.wait(max(0.05, cfg.tick_sec - (time.monotonic() - started)))
    router.shutdown(teardown=not args.no_teardown)
    _lock_handle.close()
    return EXIT_RESTART if router.restart_requested else 0


def trace_settings(db: Database) -> Dict:
    return {**TRACE_DEFAULTS, **(db.get_state("conntrace_settings", {}) or {})}


def guard_settings(db: Database) -> Dict:
    return {"enabled": True, "remove_packages": True, "boss": True, **(db.get_state("guard_settings", {}) or {})}


def resolve_lan_iface(cfg: Config, runner: Runner, db: Database, log, stop: threading.Event) -> Optional[str]:
    """Return the LAN Ethernet port, waiting (without giving up) until one exists.

    ``lan_iface: "auto"`` detects it; an explicit name is waited for (e.g. a USB adapter
    that appears late at boot). The choice is remembered so reboots keep the same port.
    """
    auto = cfg.lan_iface == "auto"
    warned = False
    while not stop.is_set():
        if auto:
            name = detect_lan_iface(cfg, runner, log)
        else:
            name = cfg.lan_iface if (runner.dry_run or os.path.exists(
                os.path.join(cfg.sysfs_net, cfg.lan_iface))) else None
        if name:
            remember_lan_iface(cfg, name)
            db.set_build_check("lan_iface", "ok", f"{name} ({'auto-detected' if auto else 'from config'})")
            return name
        msg = ("no wired Ethernet port found -- plug in an Ethernet port/USB-Ethernet adapter"
               if auto else f"configured LAN port {cfg.lan_iface} not found")
        db.set_build_check("lan_iface", "fail", msg + "; waiting")
        if not warned:
            log.error(msg + "; waiting for it to appear")
            warned = True
        stop.wait(5)
    return None


if __name__ == "__main__":
    sys.exit(main())
