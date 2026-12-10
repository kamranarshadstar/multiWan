"""Per-adapter state machine: hotplug, association, DHCP, health, rotation, on/off."""

from __future__ import annotations

import ipaddress
from typing import List, Optional

from .wifi_manager import random_mac

from .router_adapter import NEW, IDLE, ASSOCIATING, DHCP, HEALTHCHECK, ACTIVE, DEGRADED, DRAINING, ROTATING, ERROR, REMOVED, DISABLED, LINK_CHECK_SEC, ASSOC_GRACE_SEC, HEALTHCHECK_WINDOW_SEC, HEALTHCHECK_RETRY_SEC, DEGRADED_GIVEUP_SEC, Adapter


class LifecycleMixin:
    """Part of :class:`multiwan.daemon.Router` (mixin; shares its state)."""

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
