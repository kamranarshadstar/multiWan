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
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from typing import Callable, Dict, List, Optional

from .conntrace import ConnTracer, TraceStore, trace_db_path
from .enrich import Enricher
from .guard import Guard
from .bootstrap import (Bootstrap, allow_wan_forward, open_lan_tcp_port, persist_firewalld_zone,
                        persist_networkd_unmanaged, persist_nm_unmanaged, release_ifupdown)
from .config import Config, load_config
from .balancer import TrafficMeter
from .version import build_info, version_string
from .db import Database, DbLogger
from .lan_manager import LanManager, choose_lan_cidr, detect_lan_iface, remember_lan_cidr, remember_lan_iface
from .net_engine import NetEngine
from .util import Runner
from .wifi_manager import WifiManager

from .router_actions import ActionsMixin
from .router_adapter import (NEW, IDLE, ASSOCIATING, DHCP, HEALTHCHECK, ACTIVE, DEGRADED, DRAINING, ROTATING, ERROR, REMOVED, DISABLED, LAN_CHECK_SEC, LAN_SWITCH_AFTER_SEC, EXIT_RESTART, LINK_CHECK_SEC, ASSOC_GRACE_SEC, METRICS_SEC, BUILD_CHECK_SEC, WEB_PROBE_SEC, WEB_PROBE_FAILS, FIREWALL_RECHECK_EVERY, HEALTHCHECK_WINDOW_SEC, HEALTHCHECK_RETRY_SEC, DEGRADED_GIVEUP_SEC, Adapter, tcp_health_check, trace_settings, guard_settings)
from .router_lifecycle import LifecycleMixin
from .router_supervision import SupervisionMixin
from .router_traffic import TrafficMixin

# Callers (tests, tools) import these from multiwan.daemon, as before the split.
__all__ = ["Router", "main", "NEW", "IDLE", "ASSOCIATING", "DHCP", "HEALTHCHECK", "ACTIVE", "DEGRADED", "DRAINING", "ROTATING", "ERROR", "REMOVED", "DISABLED", "LAN_CHECK_SEC", "LAN_SWITCH_AFTER_SEC", "EXIT_RESTART", "LINK_CHECK_SEC", "ASSOC_GRACE_SEC", "METRICS_SEC", "BUILD_CHECK_SEC", "WEB_PROBE_SEC", "WEB_PROBE_FAILS", "FIREWALL_RECHECK_EVERY", "HEALTHCHECK_WINDOW_SEC", "HEALTHCHECK_RETRY_SEC", "DEGRADED_GIVEUP_SEC", "Adapter", "tcp_health_check", "trace_settings", "guard_settings"]


class Router(LifecycleMixin, TrafficMixin, ActionsMixin, SupervisionMixin):
    """The router: one state machine per Wi-Fi adapter plus everything around it.

    The methods live in topic modules (router_lifecycle, router_traffic, router_actions,
    router_supervision); this class holds the shared state and the main tick."""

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
