"""Actions queued from the Web UI: diagnostics, reconnect, rotate, LAN take-over, updates."""

from __future__ import annotations

import threading
import time
from typing import Dict

from .updater import FORCE_WORD as UPDATE_FORCE_WORD, NOW_FLAG as UPDATE_NOW_FLAG
from .diagnostics import adapter_diagnostics, summarize, system_diagnostics

from .router_adapter import NEW, ACTIVE, DEGRADED, DRAINING, DISABLED, guard_settings


class ActionsMixin:
    """Part of :class:`multiwan.daemon.Router` (mixin; shares its state)."""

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
                if name in ("update_check", "update_install", "update_force"):
                    self.db.finish_action(act["id"], *self.start_update(name != "update_check",
                                                                        force=name == "update_force"))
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

    def start_update(self, install: bool, force: bool = False) -> tuple:
        """Hand over to multiwan-update.service: a separate unit, so it survives this
        daemon being restarted by the install it performs."""
        if self.r.dry_run or not self.r.which("systemctl"):
            return False, "updates need systemd"
        if install:
            with open(UPDATE_NOW_FLAG, "w") as fh:
                fh.write(UPDATE_FORCE_WORD if force else str(time.time()))
        res = self.r.run(["systemctl", "start", "--no-block", "multiwan-update.service"], timeout=15)
        if not res.ok:
            return False, f"could not start the updater: {(res.err or res.out).strip()[:200]}"
        self.log.info("update " + ("install without the test check" if force else "install" if install else "check")
                      + " requested from the Web UI")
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
