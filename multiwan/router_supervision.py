"""Keeping the router healthy: persistence, build checks, forwarding, DHCP state, guard,
connection log, self-healing, LAN port and Web UI supervision."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from typing import List, Optional

from .bootstrap import Bootstrap
from .lan_manager import ethernet_candidates
from .util import read_file

from .router_adapter import (ACTIVE, ROTATING, LAN_CHECK_SEC, LAN_SWITCH_AFTER_SEC, BUILD_CHECK_SEC,
                             WEB_PROBE_SEC, WEB_PROBE_FAILS, FIREWALL_RECHECK_EVERY, guard_settings,
                             trace_settings)


class SupervisionMixin:
    """Part of :class:`multiwan.daemon.Router` (mixin; shares its state)."""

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
