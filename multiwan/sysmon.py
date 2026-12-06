"""Router machine health: CPU, memory, temperature, disk, load, uptime, battery.

Everything comes from /proc and /sys (no extra packages). CPU usage needs two samples,
so ``SystemSampler`` remembers the previous /proc/stat reading between calls.
"""

from __future__ import annotations

import glob
import os
import threading
import time
from typing import Dict, List, Optional, Tuple

from .util import read_file


def _cpu_times(proc: str) -> Optional[Tuple[int, int]]:
    """(busy, total) jiffies from the aggregate 'cpu' line of /proc/stat."""
    line = read_file(os.path.join(proc, "stat"), "").split("\n", 1)[0]
    parts = line.split()
    if not parts or parts[0] != "cpu":
        return None
    vals = [int(v) for v in parts[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)  # idle + iowait
    total = sum(vals[:8])  # guest time is already counted in user/nice
    return total - idle, total


def memory(proc: str = "/proc") -> Dict[str, int]:
    info: Dict[str, int] = {}
    for line in read_file(os.path.join(proc, "meminfo"), "").splitlines():
        k, _, v = line.partition(":")
        if v.strip():
            info[k] = int(v.split()[0]) * 1024
    total, avail = info.get("MemTotal", 0), info.get("MemAvailable", info.get("MemFree", 0))
    return {"total": total, "used": max(0, total - avail), "available": avail,
            "swap_total": info.get("SwapTotal", 0),
            "swap_used": max(0, info.get("SwapTotal", 0) - info.get("SwapFree", 0))}


CPU_SENSORS = ("coretemp", "k10temp", "zenpower", "cpu_thermal", "soc_thermal", "x86_pkg_temp")


def cpu_temperature(temps: List[Dict[str, object]]) -> Optional[float]:
    """The headline temperature: the hottest *CPU* sensor. Board/ACPI zones are ignored
    when a CPU sensor exists, because some (e.g. acpitz on HP laptops) report fixed or
    meaningless values."""
    cpu = [t for t in temps if str(t.get("label", "")).split(" ")[0] in CPU_SENSORS]
    pick = cpu or temps
    return float(pick[0]["c"]) if pick else None  # type: ignore[arg-type]


def temperatures(sys_root: str = "/sys") -> List[Dict[str, object]]:
    """CPU/board temperatures in degrees C, hottest first."""
    out: List[Dict[str, object]] = []
    for hw in glob.glob(os.path.join(sys_root, "class/hwmon/hwmon*")):
        name = read_file(os.path.join(hw, "name"), "?")
        for f in glob.glob(os.path.join(hw, "temp*_input")):
            raw = read_file(f, "")
            if raw.lstrip("-").isdigit():
                label = read_file(f.replace("_input", "_label"), "") or name
                c = int(raw) / 1000
                if -20 < c < 150:
                    out.append({"label": label if label == name else f"{name} {label}", "c": round(c, 1)})
    if not out:
        for tz in glob.glob(os.path.join(sys_root, "class/thermal/thermal_zone*")):
            raw = read_file(os.path.join(tz, "temp"), "")
            if raw.lstrip("-").isdigit() and -20 < int(raw) / 1000 < 150:
                out.append({"label": read_file(os.path.join(tz, "type"), "zone"), "c": round(int(raw) / 1000, 1)})
    return sorted(out, key=lambda t: -float(t["c"]))  # type: ignore[arg-type]


def power(sys_root: str = "/sys") -> Dict[str, object]:
    """Battery level and whether mains power is connected (laptops); {} on desktops."""
    res: Dict[str, object] = {}
    for ps in sorted(glob.glob(os.path.join(sys_root, "class/power_supply/*"))):
        kind = read_file(os.path.join(ps, "type"), "")
        if kind == "Mains":
            res["ac_online"] = read_file(os.path.join(ps, "online"), "0") == "1"
        elif kind == "Battery" and "battery_pct" not in res:
            cap = read_file(os.path.join(ps, "capacity"), "")
            if cap.isdigit():
                res["battery_pct"] = int(cap)
                res["battery_status"] = read_file(os.path.join(ps, "status"), "")
    return res


def disk(path: str) -> Dict[str, int]:
    try:
        st = os.statvfs(path)
    except OSError:
        return {}
    total = st.f_blocks * st.f_frsize
    free = st.f_bavail * st.f_frsize
    return {"total": total, "free": free, "used": total - st.f_bfree * st.f_frsize}


class SystemSampler:
    def __init__(self, proc: str = "/proc", sys_root: str = "/sys", disk_path: str = "/") -> None:
        self.proc, self.sys_root, self.disk_path = proc, sys_root, disk_path
        self._prev: Optional[Tuple[int, int]] = None
        self._lock = threading.Lock()
        self._cpu_pct: Optional[float] = None

    def cpu_percent(self) -> Optional[float]:
        cur = _cpu_times(self.proc)
        with self._lock:
            if cur and self._prev and cur[1] > self._prev[1]:
                self._cpu_pct = round(100 * (cur[0] - self._prev[0]) / (cur[1] - self._prev[1]), 1)
            if cur:
                self._prev = cur
            return self._cpu_pct

    def sample(self) -> Dict[str, object]:
        load = read_file(os.path.join(self.proc, "loadavg"), "").split()
        up = read_file(os.path.join(self.proc, "uptime"), "").split()
        temps = temperatures(self.sys_root)
        return {
            "t": time.time(),
            "cpu_pct": self.cpu_percent(),
            "cpus": os.cpu_count() or 1,
            "load": [float(x) for x in load[:3]] if len(load) >= 3 else [],
            "mem": memory(self.proc),
            "temp_c": cpu_temperature(temps),
            "temps": temps[:6],
            "disk": disk(self.disk_path),
            "uptime_sec": int(float(up[0])) if up else None,
            "power": power(self.sys_root),
        }


def health_warnings(s: Dict[str, object]) -> List[str]:
    """Human-readable problems worth flagging on the dashboard."""
    warn: List[str] = []
    mem = s.get("mem") or {}
    if isinstance(mem, dict) and mem.get("total") and mem["used"] / mem["total"] > 0.9:
        warn.append("memory over 90% used")
    t = s.get("temp_c")
    if isinstance(t, (int, float)) and t >= 85:
        warn.append(f"running hot ({t:.0f} °C)")
    d = s.get("disk") or {}
    if isinstance(d, dict) and d.get("total") and d["free"] < 200e6:
        warn.append("disk almost full")
    p = s.get("power") or {}
    if isinstance(p, dict) and p.get("ac_online") is False:
        warn.append(f"on battery ({p.get('battery_pct', '?')}%): mains power is disconnected")
    return warn
