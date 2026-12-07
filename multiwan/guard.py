"""Conflict guard: keeps other programs from fighting MultiWAN for its ports and interfaces.

Every ``CHECK_SEC`` it looks for:

* programs serving DHCP (udp 67), DNS (udp/tcp 53) or the Web UI port on the LAN address
  or a wildcard address -- only while MultiWAN owns the LAN services (it never touches an
  existing LAN router the user chose to keep);
* Wi-Fi / DHCP clients (wpa_supplicant, dhclient, dhcpcd, udhcpc) running on one of
  MultiWAN's Wi-Fi WAN adapters, and whole-system Wi-Fi managers (iwd, connman).

For each conflict it stops the program, then stops, disables and masks its systemd unit
(so nothing can start it again), then uninstalls its package -- but only packages on
REMOVABLE, only if a dry run shows nothing else would be removed with it, and never
anything on PROTECTED. Every action is recorded so ``restore()`` can undo it.
"""

from __future__ import annotations

import json
import os
import re
import signal
import time
from typing import Callable, Dict, List, Optional

from .util import Runner, read_file, write_file

CHECK_SEC = 20

# Packages that only provide a competing service and are safe to remove.
# "dnsmasq" is removable on Debian/Ubuntu only: there the binary MultiWAN needs is in dnsmasq-base.
REMOVABLE = {
    "unbound", "bind9", "bind", "named", "pdns-recursor", "isc-dhcp-server", "dhcp-server",
    "kea", "kea-dhcp4-server", "udhcpd", "iwd", "connman", "dnsmasq",
}
# Never removed or masked, whatever happens.
PROTECTED_PKGS = {
    "dnsmasq-base", "wpasupplicant", "wpa_supplicant", "network-manager", "networkmanager",
    "NetworkManager", "systemd", "systemd-resolved", "udev", "dbus", "openssh-server", "openssh",
    "iproute2", "iproute", "nftables", "conntrack", "conntrack-tools", "iw", "udhcpc", "busybox",
    "isc-dhcp-client", "dhclient", "dhcpcd", "dhcpcd5", "python3", "python", "sudo", "coreutils",
}
PROTECTED_UNIT_RE = re.compile(
    r"^(multiwan.*|NetworkManager.*|systemd-.*|dbus.*|ssh.*|sshd.*|wpa_supplicant\.service|"
    r"user@.*|getty@.*|polkit.*|udisks2.*|ModemManager.*|init\.scope)$")
PROTECTED_PROCS = {"systemd", "systemd-resolve", "systemd-network", "NetworkManager", "sshd",
                   "dbus-daemon", "dbus-broker", "init", "python3", "python"}
WIFI_CLIENTS = ("wpa_supplicant", "dhclient", "dhcpcd", "udhcpc")
WIFI_MANAGERS = {"iwd": "iwd.service", "connmand": "connman.service"}
OURS = "/run/multiwan"


def _proc_name(pid: int) -> str:
    return read_file(f"/proc/{pid}/comm")


def _cmdline(pid: int) -> List[str]:
    raw = read_file(f"/proc/{pid}/cmdline")
    return [a for a in raw.split("\x00") if a]


def unit_of(pid: int) -> str:
    """systemd unit (service or scope) a process runs in; '' if unknown."""
    unit = ""
    for cg in read_file(f"/proc/{pid}/cgroup").splitlines():
        last = cg.rsplit("/", 1)[-1]
        if last.endswith((".service", ".scope")):
            unit = last
    return unit


_SS_USER_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


class Guard:
    def __init__(self, runner: Runner, log, state_path: str, settings: Callable[[], Dict],
                 proc_root: str = "/proc", pkg_manager: Optional[str] = None):
        self.r = runner
        self.log = log
        self.state_path = state_path
        self.settings = settings  # -> {"enabled": bool, "remove_packages": bool}
        self.proc_root = proc_root
        self.pm = pkg_manager if pkg_manager is not None else self._detect_pm()
        self.next_check = 0.0
        self.suspended_until = 0.0
        self.last_seen: Dict[str, float] = {}
        self.nm_backend_iwd = "wifi.backend=iwd" in "".join(
            read_file(os.path.join("/etc/NetworkManager/conf.d", f))
            for f in (os.listdir("/etc/NetworkManager/conf.d") if os.path.isdir("/etc/NetworkManager/conf.d") else []))

    # ------------------------------------------------------------- state
    def _detect_pm(self) -> str:
        for pm in ("apt-get", "pacman", "dnf", "zypper", "apk"):
            if self.r.which(pm):
                return {"apt-get": "apt"}.get(pm, pm)
        return ""

    def state(self) -> Dict:
        try:
            st = json.loads(read_file(self.state_path) or "{}")
        except ValueError:
            st = {}
        st.setdefault("masked", [])
        st.setdefault("removed", [])
        st.setdefault("events", [])
        return st

    def _save(self, st: Dict) -> None:
        st["events"] = st["events"][-100:]
        write_file(self.state_path, json.dumps(st, indent=1) + "\n", mode=0o600)

    def _event(self, st: Dict, what: str, ok: bool = True) -> None:
        st["events"].append({"at": time.time(), "ok": ok, "what": what})
        (self.log.warning if ok else self.log.error)(f"guard: {what}")

    def suspend(self, seconds: float) -> None:
        self.suspended_until = time.monotonic() + seconds

    # --------------------------------------------------------- detection
    def port_conflicts(self, ports: List[tuple], lan_ip: str) -> List[Dict]:
        """[(port, udp)] -> processes bound to lan_ip or a wildcard on them that are not ours."""
        out = []
        for port, udp in ports:
            res = self.r.run(["ss", "-H", "-lnp" + ("u" if udp else "t"), f"sport = :{port}"], timeout=5)
            for line in res.out.splitlines():
                toks = line.split()
                local = toks[3] if len(toks) > 3 else ""
                host = local.rsplit(":", 1)[0].split("%")[0].strip("[]")
                if host not in ("0.0.0.0", "*", "", "::", lan_ip):
                    continue
                for name, pid in _SS_USER_RE.findall(line):
                    out.append({"kind": "port", "port": port, "proto": "udp" if udp else "tcp",
                                "name": name, "pid": int(pid), "where": local})
        return out

    def wifi_conflicts(self, ifaces: List[str]) -> List[Dict]:
        out = []
        if not ifaces:
            return out
        try:
            pids = [int(p) for p in os.listdir(self.proc_root) if p.isdigit()]
        except OSError:
            return out
        for pid in pids:
            name = _proc_name(pid)
            args = _cmdline(pid)
            if not args or any(OURS in a for a in args):
                continue
            if name in WIFI_MANAGERS and not (name == "iwd" and self.nm_backend_iwd):
                out.append({"kind": "wifi-manager", "name": name, "pid": pid, "where": "all Wi-Fi devices"})
                continue
            if name not in WIFI_CLIENTS:
                continue
            hit = [i for i in ifaces if i in args or f"-i{i}" in args
                   or any(a.startswith("-i") and a[2:] == i for a in args)]
            if hit:
                out.append({"kind": "wifi-client", "name": name, "pid": pid, "where": hit[0]})
        return out

    # ----------------------------------------------------------- actions
    def package_of(self, path: str) -> str:
        if not path:
            return ""
        if self.pm == "apt":
            res = self.r.run(["dpkg", "-S", path], timeout=10)
            line = res.out.splitlines()[0] if res.ok and res.out else ""
            return line.split(":", 1)[0].strip() if ":" in line and not line.startswith("diversion") else ""
        if self.pm in ("dnf", "zypper"):
            res = self.r.run(["rpm", "-qf", "--qf", "%{NAME}\n", path], timeout=10)
            return res.out.strip() if res.ok else ""
        if self.pm == "pacman":
            res = self.r.run(["pacman", "-Qqo", path], timeout=10)
            return res.out.strip() if res.ok else ""
        return ""

    def _unit_file(self, unit: str) -> str:
        res = self.r.run(["systemctl", "show", "-P", "FragmentPath", unit], timeout=10)
        return res.out.strip() if res.ok else ""

    def removal_set(self, pkg: str) -> Optional[List[str]]:
        """Packages a removal of ``pkg`` would take away (dry run); None if it can't be checked."""
        if self.pm == "apt":
            res = self.r.run(["apt-get", "-s", "remove", pkg], timeout=60)
            if not res.ok:
                return None
            return sorted({ln.split()[1] for ln in res.out.splitlines() if ln.startswith("Remv ")})
        if self.pm == "pacman":
            res = self.r.run(["pacman", "-Rp", "--print-format", "%n", pkg], timeout=60)
            return sorted(set(res.out.split())) if res.ok else None
        return None

    def remove_package(self, st: Dict, pkg: str) -> None:
        if pkg in PROTECTED_PKGS or pkg not in REMOVABLE or (pkg == "dnsmasq" and self.pm != "apt"):
            return
        if any(p["name"] == pkg for p in st["removed"]):
            return
        would = self.removal_set(pkg)
        if would is None:
            self._event(st, f"kept package {pkg}: removal can't be checked safely with {self.pm or 'this system'}", False)
            return
        if would != [pkg]:
            self._event(st, f"kept package {pkg}: removing it would also remove {', '.join(p for p in would if p != pkg)}", False)
            return
        cmd = (["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "remove", "-y", pkg] if self.pm == "apt"
               else ["pacman", "-R", "--noconfirm", pkg])
        res = self.r.run(cmd, timeout=600)
        if res.ok:
            st["removed"].append({"name": pkg, "pm": self.pm, "at": time.time()})
            self._event(st, f"uninstalled package {pkg} (its config files are kept)")
        else:
            self._event(st, f"could not uninstall {pkg}: {(res.err or res.out).strip()[-200:]}", False)

    def neutralize_unit(self, st: Dict, unit: str, reason: str) -> bool:
        """Stop, disable and mask a service so nothing can start it again; then remove its package."""
        if not unit or PROTECTED_UNIT_RE.match(unit) or not unit.endswith(".service"):
            return False
        pkg = self.package_of(self._unit_file(unit))
        self.r.run(["systemctl", "stop", unit], timeout=60)
        self.r.run(["systemctl", "disable", unit], timeout=60)
        res = self.r.run(["systemctl", "mask", unit], timeout=30)
        if unit not in st["masked"]:
            st["masked"].append(unit)
            self._event(st, f"stopped, disabled and masked {unit} ({reason})", res.ok)
        if pkg and self.settings().get("remove_packages", True):
            self.remove_package(st, pkg)
        return True

    def neutralize(self, st: Dict, c: Dict) -> None:
        pid, name = c["pid"], c["name"]
        unit = unit_of(pid)
        if name in PROTECTED_PROCS or pid <= 1 or (unit and PROTECTED_UNIT_RE.match(unit)):
            key = f"protected:{name}:{c.get('where')}"
            if time.monotonic() - self.last_seen.get(key, -1e9) > 3600:
                self.last_seen[key] = time.monotonic()
                self._event(st, f"{name} (pid {pid}{', ' + unit if unit else ''}) uses {c.get('where')} but is part "
                                "of a protected system service; not touched", False)
            return
        reason = (f"it used {c['proto']} port {c['port']} on {c['where']}" if c["kind"] == "port"
                  else f"it was managing {c['where']}")
        exe = ""
        try:
            exe = os.path.realpath(f"/proc/{pid}/exe")
        except OSError:
            pass
        if not self.neutralize_unit(st, unit, reason):
            try:
                os.kill(pid, signal.SIGTERM)
                self._event(st, f"stopped {name} (pid {pid}{', ' + unit if unit else ''}) because {reason}")
            except OSError:
                return
            if c["kind"] == "wifi-manager" and WIFI_MANAGERS.get(name):
                self.neutralize_unit(st, WIFI_MANAGERS[name], reason)
            elif exe and self.settings().get("remove_packages", True):
                pkg = self.package_of(exe)
                if pkg:
                    self.remove_package(st, pkg)

    # -------------------------------------------------------------- loop
    def check(self, guard_lan: bool, lan_ip: str, ui_port: int, wifi_ifaces: List[str]) -> List[Dict]:
        """Run one scan if due. ``guard_lan``: MultiWAN owns LAN DHCP/DNS right now."""
        now = time.monotonic()
        cfg = self.settings()
        if self.r.dry_run or not cfg.get("enabled", True) or now < self.next_check or now < self.suspended_until:
            return []
        self.next_check = now + CHECK_SEC
        conflicts = self.wifi_conflicts(wifi_ifaces)
        ports = [(ui_port, False)]
        if guard_lan:
            ports += [(67, True), (53, True), (53, False)]
        conflicts += [c for c in self.port_conflicts(ports, lan_ip)
                      if not any(OURS in a or "multiwan" in a for a in _cmdline(c["pid"]))]
        if not conflicts:
            return []
        st = self.state()
        seen = set()
        for c in conflicts:
            if c["pid"] in seen:
                continue
            seen.add(c["pid"])
            self.neutralize(st, c)
        self._save(st)
        return conflicts

    def restore(self) -> List[str]:
        """Undo everything: reinstall removed packages, then unmask units."""
        st = self.state()
        done = []
        for p in list(st["removed"]):
            cmd = (["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", p["name"]]
                   if p.get("pm") == "apt" else ["pacman", "-S", "--noconfirm", p["name"]])
            res = self.r.run(cmd, timeout=900)
            if res.ok:
                st["removed"].remove(p)
                done.append(f"reinstalled {p['name']}")
            else:
                done.append(f"could not reinstall {p['name']}")
        for u in list(st["masked"]):
            self.r.run(["systemctl", "unmask", u], timeout=30)
            st["masked"].remove(u)
            done.append(f"unmasked {u}")
        if done:
            self._event(st, "restored: " + ", ".join(done))
            self._save(st)
        return done
