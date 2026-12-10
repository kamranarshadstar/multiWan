"""Load balancing: balancer sync, host DNS, traffic metrics, reweighting, killing connections."""

from __future__ import annotations

from typing import Dict, List

from .balancer import KILL_SEC, MIN_REWEIGHT_SEC, capacity_mbps, quantize, significant_change, spare_mbps
from .balancer import default_settings as balance_defaults
from .balancer import validate_settings as validate_balance

from .router_adapter import ACTIVE, DEGRADED, DRAINING, METRICS_SEC


class TrafficMixin:
    """Part of :class:`multiwan.daemon.Router` (mixin; shares its state)."""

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
