"""Weighted round-robin: how many of every SLOTS new connections each WAN adapter gets.

Each active adapter gets a share of new connections proportional to its estimated
*spare* capacity:

    capacity = what the Wi-Fi link can realistically carry, from signal strength and the
               negotiated link rate (Wi-Fi delivers roughly half its PHY rate as throughput)
    spare    = capacity - current traffic (smoothed), never below 15 % of capacity

The link rate is only trusted while the adapter is busy: an idle Wi-Fi card drops to a
low rate (6 Mbit/s, sometimes 1) that says nothing about what it could do. Signal
strength is always meaningful, so it is the baseline estimate.

Weights change slowly: traffic is smoothed (EWMA), and the ruleset is only rebuilt when
an adapter's slot count moves by at least ``HYSTERESIS`` (or adapters come and go), at
most once every ``MIN_REWEIGHT_SEC``. Existing connections never move: their conntrack
mark already pins them to an adapter; only new connections follow the new weights.
"""

from __future__ import annotations

import re
from typing import Dict, Optional

SLOTS = 12  # new connections are dealt out in rounds of 12
HYSTERESIS = 2
MIN_REWEIGHT_SEC = 20.0
EWMA_ALPHA = 0.3
PHY_EFFICIENCY = 0.5
MIN_SPARE_FRACTION = 0.15
BUSY_MBPS = 2.0  # above this the reported link rate reflects real conditions

# (signal dBm, realistic throughput Mbit/s) -- a rough, conservative curve
_SIGNAL_CURVE = [(-50, 150.0), (-55, 120.0), (-60, 90.0), (-65, 60.0), (-70, 35.0),
                 (-75, 18.0), (-80, 8.0), (-85, 3.0), (-90, 1.0)]


def signal_mbps(dbm: Optional[float]) -> Optional[float]:
    if dbm is None:
        return None
    if dbm >= _SIGNAL_CURVE[0][0]:
        return _SIGNAL_CURVE[0][1]
    for (d1, m1), (d2, m2) in zip(_SIGNAL_CURVE, _SIGNAL_CURVE[1:]):
        if d2 <= dbm <= d1:
            return m2 + (m1 - m2) * (dbm - d2) / (d1 - d2)
    return _SIGNAL_CURVE[-1][1]


def capacity_mbps(signal_dbm: Optional[float], link_mbps: Optional[float], used_mbps: float) -> float:
    sig = signal_mbps(signal_dbm)
    link = link_mbps * PHY_EFFICIENCY if link_mbps else None
    if sig is None and link is None:
        return 20.0  # nothing known: a neutral guess
    if sig is None:
        return link  # type: ignore[return-value]
    if link is None or used_mbps < BUSY_MBPS:
        return sig
    return (sig + link) / 2  # busy: the real link rate is meaningful, blend it in


def spare_mbps(capacity: float, used_mbps: float) -> float:
    return max(capacity * MIN_SPARE_FRACTION, capacity - used_mbps)


def quantize(scores: Dict[str, float], slots: int = SLOTS) -> Dict[str, int]:
    """Largest-remainder split of ``slots`` in proportion to ``scores``; everyone gets >= 1."""
    if not scores:
        return {}
    names = sorted(scores)
    if len(names) >= slots:
        return {n: 1 for n in names}
    total = sum(max(scores[n], 0.0) for n in names) or float(len(names))
    free = slots - len(names)  # one slot each is guaranteed
    raw = {n: free * (max(scores[n], 0.0) if total else 1.0) / total for n in names}
    out = {n: 1 + int(raw[n]) for n in names}
    left = slots - sum(out.values())
    for n in sorted(names, key=lambda n: (raw[n] - int(raw[n]), scores[n]), reverse=True)[:left]:
        out[n] += 1
    return out


def significant_change(old: Dict[str, int], new: Dict[str, int]) -> bool:
    if set(old) != set(new):
        return True
    return any(abs(old[n] - new[n]) >= HYSTERESIS for n in new)


class TrafficMeter:
    """Smoothed throughput (Mbit/s, rx+tx) per interface from cumulative byte counters."""

    def __init__(self) -> None:
        self._last: Dict[str, tuple] = {}
        self.mbps: Dict[str, float] = {}

    def update(self, iface: str, rx: int, tx: int, now: float) -> float:
        prev = self._last.get(iface)
        self._last[iface] = (rx, tx, now)
        if prev is None or now <= prev[2]:
            return self.mbps.get(iface, 0.0)
        drx, dtx = rx - prev[0], tx - prev[1]
        if drx < 0 or dtx < 0:  # counters reset (interface re-created)
            return self.mbps.get(iface, 0.0)
        inst = (drx + dtx) * 8 / 1e6 / (now - prev[2])
        old = self.mbps.get(iface)
        self.mbps[iface] = inst if old is None else old + EWMA_ALPHA * (inst - old)
        return self.mbps[iface]

    def forget(self, iface: str) -> None:
        self._last.pop(iface, None)
        self.mbps.pop(iface, None)


# ------------------------------------------------------------------ user settings
MODES = ("weighted", "equal", "manual")
KILL_SEC = 8  # how long killed connections are answered with resets before conntrack cleanup
MAX_MANUAL_WEIGHT = 10


def default_settings(weighted: bool = True) -> Dict[str, object]:
    return {"mode": "weighted" if weighted else "equal", "use_load": True, "adapters": {}}


def validate_settings(data: Dict[str, object], weighted_default: bool = True) -> Dict[str, object]:
    """Web UI input -> clean settings. Raises ValueError with a readable message."""
    if not isinstance(data, dict):
        raise ValueError("settings must be an object")
    out = default_settings(weighted_default)
    mode = data.get("mode", out["mode"])
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    out["mode"] = mode
    use_load = data.get("use_load", True)
    if not isinstance(use_load, bool):
        raise ValueError("use_load must be true or false")
    out["use_load"] = use_load
    ads = data.get("adapters", {}) or {}
    if not isinstance(ads, dict):
        raise ValueError("adapters must be an object")
    clean: Dict[str, Dict[str, object]] = {}
    for iface, v in ads.items():
        if not isinstance(iface, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", iface) or not isinstance(v, dict):
            raise ValueError(f"invalid adapter entry {iface!r}")
        enabled = v.get("enabled", True)
        weight = v.get("weight", 1)
        if not isinstance(enabled, bool):
            raise ValueError(f"{iface}: enabled must be true or false")
        if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= MAX_MANUAL_WEIGHT:
            raise ValueError(f"{iface}: weight must be a whole number 1-{MAX_MANUAL_WEIGHT}")
        clean[iface] = {"enabled": enabled, "weight": weight}
    out["adapters"] = clean
    return out
