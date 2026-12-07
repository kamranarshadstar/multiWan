"""Conflict guard: keeps other programs from fighting MultiWAN for its ports and interfaces.

Every ``CHECK_SEC`` it looks for:

* programs serving DHCP (udp 67), DNS (udp/tcp 53) or the Web UI port on the LAN address
  or a wildcard address -- only while MultiWAN owns the LAN services (it never touches an
  existing LAN router the user chose to keep);
* Wi-Fi / DHCP clients (wpa_supplicant, dhclient, dhcpcd, udhcpc) running on one of
  MultiWAN's Wi-Fi WAN adapters, and whole-system Wi-Fi managers (iwd, connman).

**Boss mode** (on by default): MultiWAN is the boss of the network. Only its own children
-- processes inside the ``multiwan*.service`` cgroups -- may serve the LAN or drive its
interfaces. In this mode the guard also:

* treats the LAN DHCP/DNS ports as MultiWAN's even when another LAN router is installed
  (the daemon takes the LAN over automatically);
* stops anything else listening on the LAN address itself, on any port;
* stops DHCP clients on the LAN port;
* tells NetworkManager to let go of any MultiWAN interface it has picked up again.

Membership is decided by cgroup, not by command line, so a stray program can't pass itself
off as MultiWAN. Core system services (systemd, NetworkManager, SSH, D-Bus...) are never
stopped, whatever they bind to.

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


def _ppid(pid: int) -> int:
    stat = read_file(f"/proc/{pid}/stat")
    try:
        return int(stat.rsplit(")", 1)[1].split()[1])
    except (IndexError, ValueError):
        return 0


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
                 proc_root: str = "/proc", pkg_manager: Optional[str] = None,
                 my_unit: Optional[str] = None):
        self.r = runner
        self.log = log
        self.state_path = state_path
        self.settings = settings  # -> {"enabled": bool, "remove_packages": bool}
        self.proc_root = proc_root
        self.pm = pkg_manager if pkg_manager is not None else self._detect_pm()
        self.my_pid = os.getpid()
        self.my_unit = unit_of(self.my_pid) if my_unit is None else my_unit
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

    # --------------------------------------------------------- ownership
    @property
    def strict(self) -> bool:
        """Running under systemd: MultiWAN's children are exactly its cgroups' processes."""
        return self.my_unit.startswith("multiwan")

    def is_ours(self, pid: int, args: Optional[List[str]] = None) -> bool:
        if self.strict:
            return unit_of(pid).startswith("multiwan")
        # Started by hand (development): our descendants, or a helper using our run directory.
        p = pid
        for _ in range(64):
            if p == self.my_pid:
                return True
            p = _ppid(p)
            if p <= 1:
                break
        args = _cmdline(pid) if args is None else args
        return any(OURS in a or "multiwan" in a for a in args)

    # --------------------------------------------------------- detection
    def _listen(self, udp: bool, filt: Optional[str] = None):
        """(host, port, name, pid, local) for listening sockets."""
        cmd = ["ss", "-H", "-lnp" + ("u" if udp else "t")] + ([filt] if filt else [])
        for line in self.r.run(cmd, timeout=5).out.splitlines():
            toks = line.split()
            local = toks[3] if len(toks) > 3 else ""
            host, _, port = local.rpartition(":")
            host = host.split("%")[0].strip("[]")
            for name, pid in _SS_USER_RE.findall(line):
                yield host, int(port) if port.isdigit() else 0, name, int(pid), local

    def port_conflicts(self, ports: List[tuple], lan_ip: str) -> List[Dict]:
        """[(port, udp)] -> processes bound to lan_ip or a wildcard on them that are not ours."""
        out = []
        for port, udp in ports:
            for host, _p, name, pid, local in self._listen(udp, f"sport = :{port}"):
                if host in ("0.0.0.0", "*", "", "::", lan_ip):
                    out.append({"kind": "port", "port": port, "proto": "udp" if udp else "tcp",
                                "name": name, "pid": pid, "where": local})
        return out

    def lan_ip_conflicts(self, lan_ip: str) -> List[Dict]:
        """Boss mode: anything listening on the LAN address itself, whatever the port."""
        out = []
        for udp in (True, False):
            for host, port, name, pid, local in self._listen(udp):
                if host == lan_ip:
                    out.append({"kind": "port", "port": port, "proto": "udp" if udp else "tcp",
                                "name": name, "pid": pid, "where": local})
        return out

    def nm_conflicts(self, ifaces: List[str]) -> List[str]:
        """MultiWAN interfaces NetworkManager is managing again."""
        if not ifaces or not self.r.which("nmcli"):
            return []
        res = self.r.run(["nmcli", "-t", "-f", "DEVICE,STATE", "device", "status"], timeout=10)
        out = []
        for line in res.out.splitlines() if res.ok else []:
            dev, _, state = line.partition(":")
            if dev in ifaces and state and not state.startswith("unmanaged"):
                out.append(dev)
        return out

    def wifi_conflicts(self, ifaces: List[str], dhcp_only: Optional[List[str]] = None) -> List[Dict]:
        """Wi-Fi managers, and Wi-Fi/DHCP clients on ``ifaces`` (DHCP clients only on ``dhcp_only``)."""
        out = []
        dhcp_only = [i for i in (dhcp_only or []) if i]
        if not ifaces and not dhcp_only:
            return out
        try:
            pids = [int(p) for p in os.listdir(self.proc_root) if p.isdigit()]
        except OSError:
            return out
        for pid in pids:
            name = _proc_name(pid)
            args = _cmdline(pid)
            if not args or not (name in WIFI_MANAGERS or name in WIFI_CLIENTS) or self.is_ours(pid, args):
                continue
            if name in WIFI_MANAGERS and not (name == "iwd" and self.nm_backend_iwd):
                out.append({"kind": "wifi-manager", "name": name, "pid": pid, "where": "all Wi-Fi devices"})
                continue
            watch = ifaces + (dhcp_only if name != "wpa_supplicant" else [])
            hit = [i for i in watch if i in args or f"-i{i}" in args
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
    def check(self, guard_lan: bool, lan_ip: str, ui_port: int, wifi_ifaces: List[str],
              lan_iface: str = "") -> List[Dict]:
        """Run one scan if due. ``guard_lan``: MultiWAN owns LAN DHCP/DNS right now
        (always true in boss mode)."""
        now = time.monotonic()
        cfg = self.settings()
        if self.r.dry_run or not cfg.get("enabled", True) or now < self.next_check or now < self.suspended_until:
            return []
        self.next_check = now + CHECK_SEC
        boss = cfg.get("boss", True)
        conflicts = self.wifi_conflicts(wifi_ifaces, [lan_iface] if boss else [])
        ports = [(ui_port, False)]
        if guard_lan or boss:
            ports += [(67, True), (53, True), (53, False)]
        conflicts += [c for c in self.port_conflicts(ports, lan_ip) if not self.is_ours(c["pid"])]
        if boss:
            conflicts += [c for c in self.lan_ip_conflicts(lan_ip) if not self.is_ours(c["pid"])]
        nm = self.nm_conflicts(wifi_ifaces + ([lan_iface] if lan_iface else [])) if boss else []
        if not conflicts and not nm:
            return []
        st = self.state()
        for dev in nm:
            res = self.r.run(["nmcli", "device", "set", dev, "managed", "no"], timeout=10)
            self._event(st, f"NetworkManager had picked up {dev} again; told it to leave {dev} to MultiWAN", res.ok)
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
