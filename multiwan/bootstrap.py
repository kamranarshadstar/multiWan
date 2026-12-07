"""OS / package-manager detection, dependency install, sysctls and build-health checks.

Missing or failed packages are recorded in SQLite (build_checks + logs) so the Web UI
can show them.
"""

from __future__ import annotations

import os
import platform
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .db import Database
from .util import Runner, read_file, write_file

SYSCTLS: List[Tuple[str, str]] = [
    ("net.ipv4.ip_forward", "1"),
    ("net.ipv6.conf.all.disable_ipv6", "1"),
    ("net.ipv6.conf.default.disable_ipv6", "1"),
    ("net.ipv4.conf.all.arp_ignore", "1"),
    ("net.ipv4.conf.all.arp_announce", "2"),
    ("net.ipv4.conf.all.rp_filter", "2"),
    ("net.ipv4.conf.default.arp_ignore", "1"),
    ("net.ipv4.conf.default.arp_announce", "2"),
    ("net.ipv4.conf.default.rp_filter", "2"),
]
SYSCTL_FILE = "/etc/sysctl.d/99-multiwan.conf"


@dataclass
class Requirement:
    key: str
    binaries: Tuple[str, ...]  # any of these satisfies the requirement
    packages: Dict[str, str]  # package manager -> package name
    critical: bool = True


REQUIREMENTS: List[Requirement] = [
    Requirement("iproute2", ("ip",), {"apt": "iproute2", "dnf": "iproute", "yum": "iproute",
                                      "pacman": "iproute2", "zypper": "iproute2", "apk": "iproute2"}),
    Requirement("nftables", ("nft",), {"apt": "nftables", "dnf": "nftables", "yum": "nftables",
                                       "pacman": "nftables", "zypper": "nftables", "apk": "nftables"}),
    Requirement("conntrack", ("conntrack",), {"apt": "conntrack", "dnf": "conntrack-tools",
                                              "yum": "conntrack-tools", "pacman": "conntrack-tools",
                                              "zypper": "conntrack-tools", "apk": "conntrack-tools"}),
    Requirement("iw", ("iw",), {"apt": "iw", "dnf": "iw", "yum": "iw", "pacman": "iw",
                                "zypper": "iw", "apk": "iw"}),
    Requirement("dnsmasq", ("dnsmasq",), {"apt": "dnsmasq-base", "dnf": "dnsmasq", "yum": "dnsmasq",
                                          "pacman": "dnsmasq", "zypper": "dnsmasq", "apk": "dnsmasq"}),
    Requirement("wpa_supplicant", ("wpa_supplicant", "wpa_cli"),
                {"apt": "wpasupplicant", "dnf": "wpa_supplicant", "yum": "wpa_supplicant",
                 "pacman": "wpa_supplicant", "zypper": "wpa_supplicant", "apk": "wpa_supplicant"}),
    Requirement("dhcp_client", ("udhcpc", "dhclient", "dhcpcd", "busybox"),
                {"apt": "udhcpc", "dnf": "dhcpcd", "yum": "dhclient", "pacman": "dhcpcd",
                 "zypper": "dhcpcd", "apk": "busybox"}),
]

PKG_MANAGERS = [
    ("apt", "apt-get", ["apt-get", "install", "-y", "--no-install-recommends"], ["apt-get", "update"]),
    ("dnf", "dnf", ["dnf", "install", "-y"], None),
    ("yum", "yum", ["yum", "install", "-y"], None),
    ("pacman", "pacman", ["pacman", "-S", "--noconfirm", "--needed"], ["pacman", "-Sy"]),
    ("zypper", "zypper", ["zypper", "--non-interactive", "install"], None),
    ("apk", "apk", ["apk", "add"], ["apk", "update"]),
]


def detect_os(os_release: str = "/etc/os-release") -> Dict[str, str]:
    info = {"id": "unknown", "name": platform.system(), "version": "", "kernel": platform.release()}
    for line in read_file(os_release).splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip().strip('"')
        if k == "ID":
            info["id"] = v
        elif k == "PRETTY_NAME":
            info["name"] = v
        elif k == "VERSION_ID":
            info["version"] = v
        elif k == "ID_LIKE":
            info["id_like"] = v
        elif k == "VERSION_CODENAME":
            info["codename"] = v
    return info


def detect_pkg_manager(runner: Runner) -> Optional[str]:
    for name, binary, _, _ in PKG_MANAGERS:
        if runner.which(binary):
            return name
    return None


def requirement_present(runner: Runner, req: Requirement) -> Optional[str]:
    for b in req.binaries:
        p = runner.which(b)
        if p:
            return p
    return None


class Bootstrap:
    def __init__(self, db: Database, runner: Runner, log, auto_install: bool = True,
                 proc_sys: str = "/proc/sys", sysctl_file: str = SYSCTL_FILE):
        self.db = db
        self.r = runner
        self.log = log
        self.auto_install = auto_install
        self.proc_sys = proc_sys
        self.sysctl_file = sysctl_file

    # -- packages -----------------------------------------------------------
    def ensure_packages(self) -> Dict[str, bool]:
        osinfo = detect_os()
        self.db.set_build_check("os", "info",
                                f"{osinfo['name']} (id={osinfo['id']}, kernel {osinfo['kernel']})")
        pm = detect_pkg_manager(self.r)
        self.db.set_build_check("pkg_manager", "ok" if pm else "warn", pm or "no supported package manager found")
        results: Dict[str, bool] = {}
        missing = [req for req in REQUIREMENTS if not requirement_present(self.r, req)]
        if missing and pm and self.auto_install and not self.r.dry_run:
            self._install(pm, missing)
        for req in REQUIREMENTS:
            path = requirement_present(self.r, req)
            results[req.key] = bool(path)
            if path:
                self.db.set_build_check(f"pkg:{req.key}", "ok", path)
            else:
                pkg = req.packages.get(pm or "", "?")
                detail = f"missing: install package '{pkg}' (provides {'/'.join(req.binaries)})"
                self.db.set_build_check(f"pkg:{req.key}", "fail" if req.critical else "warn", detail)
                self.log.error(f"missing dependency {req.key}: {detail}")
        return results

    def _install(self, pm: str, missing: List[Requirement]) -> None:
        entry = next(e for e in PKG_MANAGERS if e[0] == pm)
        _, _, install_cmd, update_cmd = entry
        pkgs = sorted({req.packages[pm] for req in missing if pm in req.packages})
        if not pkgs:
            return
        self.log.info(f"installing missing packages via {pm}: {' '.join(pkgs)}")
        if update_cmd:
            self.r.run(update_cmd, timeout=600)
        env_cmd = ["env", "DEBIAN_FRONTEND=noninteractive"] if pm == "apt" else []
        res = self.r.run(env_cmd + install_cmd + pkgs, timeout=1800)
        if not res.ok:
            # retry one by one so a single bad package name doesn't block the rest
            for p in pkgs:
                r1 = self.r.run(env_cmd + install_cmd + [p], timeout=900)
                if not r1.ok:
                    self.log.error(f"package install failed: {p}: {(r1.err or r1.out).strip()[-300:]}")

    # -- sysctls ------------------------------------------------------------
    def _sysctl_path(self, key: str) -> str:
        return os.path.join(self.proc_sys, *key.split("."))

    def apply_sysctls(self) -> bool:
        content = "# Managed by multiwan\n" + "".join(f"{k} = {v}\n" for k, v in SYSCTLS)
        ok = True
        if not self.r.dry_run:
            try:
                write_file(self.sysctl_file, content)
            except OSError as exc:
                self.log.warning(f"could not persist sysctls to {self.sysctl_file}: {exc}")
            for key, val in SYSCTLS:
                try:
                    with open(self._sysctl_path(key), "w") as fh:
                        fh.write(val)
                except OSError as exc:
                    if "ipv6" in key and not os.path.exists(self._sysctl_path(key)):
                        continue  # IPv6 not compiled in: already IPv4-only
                    ok = False
                    self.log.error(f"sysctl {key}={val} failed: {exc}")
        return ok

    def check_sysctls(self) -> bool:
        all_ok = True
        for key, want in SYSCTLS:
            path = self._sysctl_path(key)
            if "ipv6" in key and not os.path.exists(path):
                self.db.set_build_check(f"sysctl:{key}", "ok", "IPv6 not present in kernel")
                continue
            have = read_file(path, "?")
            good = have == want
            all_ok &= good
            self.db.set_build_check(f"sysctl:{key}", "ok" if good else "fail", f"have {have}, want {want}")
        return all_ok

    # -- competing managers -------------------------------------------------
    def check_conflicts(self) -> None:
        conflicts = []
        if self.r.which("systemctl"):
            nm_active = self.r.run(["systemctl", "is-active", "NetworkManager"], timeout=5).out.strip() == "active"
            # with NetworkManager, wpa_supplicant.service is only its D-Bus backend: not a competitor
            for unit in ("iwd", "connman") + (() if nm_active else ("wpa_supplicant",)):
                res = self.r.run(["systemctl", "is-active", unit], timeout=5)
                if res.out.strip() == "active":
                    conflicts.append(unit)
            nm = self.r.run(["systemctl", "is-active", "NetworkManager"], timeout=5).out.strip()
            if nm == "active":
                # Not a problem: it is told to leave MultiWAN's interfaces alone (99-multiwan.conf),
                # and the conflict guard takes them back if it grabs one again.
                self.db.set_build_check("conflict:NetworkManager", "ok",
                                        "running, and told to leave the LAN port and the Wi-Fi adapters to MultiWAN")
            else:
                self.db.set_build_check("conflict:NetworkManager", "ok", "not running")
        if conflicts:
            self.db.set_build_check("conflict:wifi_managers", "warn",
                                    f"active: {', '.join(conflicts)} -- they may fight over wlan*; "
                                    "disable them (systemctl disable --now <unit>)")
            self.log.warning(f"competing Wi-Fi managers active: {', '.join(conflicts)}")
        else:
            self.db.set_build_check("conflict:wifi_managers", "ok", "no competing Wi-Fi managers active")

    def stop_system_dnsmasq(self) -> None:
        """A distro dnsmasq service would bind port 53/67 on all interfaces; we run our own."""
        if not self.r.which("systemctl"):
            return
        if self.r.run(["systemctl", "is-active", "dnsmasq"], timeout=5).out.strip() == "active":
            self.log.warning("stopping system dnsmasq.service (multiwan runs its own eth0-scoped instance)")
            self.r.run(["systemctl", "disable", "--now", "dnsmasq"], timeout=30)

    def run(self) -> Dict[str, bool]:
        results = self.ensure_packages()
        self.apply_sysctls()
        self.check_sysctls()
        self.check_conflicts()
        self.stop_system_dnsmasq()
        return results


NM_CONF_DIR = "/etc/NetworkManager/conf.d"
NM_CONF_NAME = "99-multiwan.conf"


def build_nm_unmanaged(names: List[str]) -> str:
    devs = ";".join(f"interface-name:{n}" for n in sorted(set(names)))
    return ("# Managed by multiwan: NetworkManager must not touch the router's interfaces.\n"
            "# Delete this file (and run: nmcli general reload) to give them back to NetworkManager.\n"
            f"[keyfile]\nunmanaged-devices={devs}\n")


def persist_nm_unmanaged(names: List[str], runner: Runner, log, conf_dir: str = NM_CONF_DIR) -> bool:
    """Persistently mark the LAN port and Wi-Fi WAN adapters unmanaged in NetworkManager so it
    cannot grab them at boot before multiwan starts. Names only ever accumulate, so an unplugged
    adapter is still protected when it comes back. Returns True if the file changed."""
    if not os.path.isdir(os.path.dirname(conf_dir)) or runner.dry_run:
        return False  # NetworkManager not installed
    path = os.path.join(conf_dir, NM_CONF_NAME)
    existing: List[str] = []
    for line in read_file(path).splitlines():
        if line.startswith("unmanaged-devices="):
            existing = [x.split(":", 1)[1] for x in line.split("=", 1)[1].split(";") if ":" in x]
    wanted = sorted(set(existing) | set(names))
    content = build_nm_unmanaged(wanted)
    if read_file(path) == content.strip():
        return False
    try:
        write_file(path, content)
    except OSError as exc:
        log.warning(f"could not write {path}: {exc}")
        return False
    if runner.which("nmcli"):
        runner.run(["nmcli", "general", "reload", "conf"], timeout=10)
    log.info(f"NetworkManager will permanently ignore: {', '.join(wanted)}")
    return True


NETWORKD_DIR = "/etc/systemd/network"
NETWORKD_NAME = "00-multiwan-unmanaged.network"


def persist_networkd_unmanaged(names: List[str], runner: Runner, log, net_dir: str = NETWORKD_DIR) -> bool:
    """systemd-networkd (Ubuntu/netplan servers, Raspberry Pi OS...) must not run DHCP or
    wpa_supplicant on MultiWAN's interfaces. networkd uses the first matching .network file,
    so a 00- file wins over netplan's 10-netplan-*. Returns True if the file changed."""
    if runner.dry_run or not os.path.isdir(os.path.dirname(net_dir)):
        return False
    path = os.path.join(net_dir, NETWORKD_NAME)
    existing: List[str] = []
    for line in read_file(path).splitlines():
        if line.startswith("Name="):
            existing = line.split("=", 1)[1].split()
    wanted = sorted(set(existing) | set(names))
    content = ("# Managed by multiwan: systemd-networkd must not touch the router's interfaces.\n"
               "# Delete this file (and run: networkctl reload) to give them back.\n"
               f"[Match]\nName={' '.join(wanted)}\n\n[Link]\nUnmanaged=yes\n")
    if read_file(path) == content.strip():
        return False
    networkd_used = (runner.which("networkctl") and runner.which("systemctl") and
                     runner.run(["systemctl", "is-enabled", "systemd-networkd"], timeout=10).out.strip() == "enabled")
    if not networkd_used and not existing:
        return False
    try:
        write_file(path, content)
    except OSError as exc:
        log.warning(f"could not write {path}: {exc}")
        return False
    runner.run(["networkctl", "reload"], timeout=15)
    log.info(f"systemd-networkd will permanently ignore: {', '.join(wanted)}")
    return True


IFUPDOWN_FILE = "/etc/network/interfaces"
_STANZA_RE = re.compile(r"^(auto|allow-[\w-]+|iface|mapping|source|source-directory)\b")


def release_ifupdown(names: List[str], log, path: str = IFUPDOWN_FILE) -> List[str]:
    """Comment out /etc/network/interfaces stanzas for MultiWAN's interfaces so ifupdown
    stops starting DHCP / wpa_supplicant on them at boot. A backup is kept next to the file.
    Returns the interfaces released."""
    text = read_file(path)
    if not text:
        return []
    out, released, inside = [], set(), False
    for line in text.splitlines():
        m = _STANZA_RE.match(line.strip())
        if m:
            words = line.split()
            inside = False
            if words[0] == "iface" and len(words) > 1 and words[1] in names:
                inside = True
                released.add(words[1])
            elif words[0] == "auto" or words[0].startswith("allow-"):
                keep = [w for w in words[1:] if w not in names]
                if len(keep) != len(words) - 1:
                    released.update(w for w in words[1:] if w in names)
                    out.append(f"# {line}  # multiwan")
                    if keep:
                        out.append(" ".join([words[0]] + keep))
                    continue
        if inside:
            out.append(f"# {line}  # multiwan" if line.strip() else line)
        else:
            out.append(line)
    if not released:
        return []
    bak = path + ".multiwan-bak"
    if not os.path.exists(bak):
        write_file(bak, text + "\n")
    write_file(path, "\n".join(out) + "\n")
    log.info(f"ifupdown no longer configures {', '.join(sorted(released))} (backup: {bak})")
    return sorted(released)


def persist_firewalld_zone(iface: str, runner: Runner, log) -> str:
    """Keep the LAN port in its current firewalld zone across reboots.

    Some setups bind the zone through NetworkManager (connection.zone). Once the port is
    unmanaged, NetworkManager no longer applies it at boot and firewalld would fall back
    to the default zone, blocking LAN DHCP/DNS/forwarding. Returns the zone ("" if none)."""
    if runner.dry_run or not runner.which("firewall-cmd"):
        return ""
    if runner.run(["firewall-cmd", "--state"], timeout=10).out.strip() != "running":
        return ""
    zone = runner.run(["firewall-cmd", f"--get-zone-of-interface={iface}"], timeout=10).out.strip()
    if not zone or zone == "no zone":
        return ""
    perm = runner.run(["firewall-cmd", "--permanent", f"--zone={zone}", "--list-interfaces"], timeout=10)
    if iface in perm.out.split():
        return zone
    res = runner.run(["firewall-cmd", "--permanent", f"--zone={zone}", f"--change-interface={iface}"], timeout=15)
    if res.ok:
        log.info(f"firewalld: {iface} saved permanently in zone '{zone}' (survives reboot without NetworkManager)")
    else:
        log.warning(f"firewalld: could not save {iface} in zone '{zone}': {(res.err or res.out).strip()}")
    return zone


def open_lan_tcp_port(iface: str, ip: str, port: int, runner: Runner, log) -> List[str]:
    """Allow the Web UI port from the LAN port only, in firewalld (the LAN port's zone, runtime
    and permanent) and ufw, when they are active. Returns where it was opened."""
    opened: List[str] = []
    if runner.dry_run:
        return opened
    spec = f"{port}/tcp"
    if runner.which("firewall-cmd") and runner.run(["firewall-cmd", "--state"], timeout=10).out.strip() == "running":
        zone = runner.run(["firewall-cmd", f"--get-zone-of-interface={iface}"], timeout=10).out.strip()
        if zone and zone != "no zone":
            for perm in ([], ["--permanent"]):
                q = runner.run(["firewall-cmd", *perm, f"--zone={zone}", f"--query-port={spec}"], timeout=10)
                if q.out.strip() != "yes":
                    res = runner.run(["firewall-cmd", *perm, f"--zone={zone}", f"--add-port={spec}"], timeout=15)
                    if not res.ok:
                        log.warning(f"firewalld: could not open {spec} in zone '{zone}': {(res.err or res.out).strip()}")
            opened.append(f"firewalld zone '{zone}'")
        else:
            log.warning(f"firewalld is running but {iface} has no zone; Web UI port {spec} may be blocked")
    if runner.which("ufw") and "Status: active" in runner.run(["ufw", "status"], timeout=10).out:
        res = runner.run(["ufw", "allow", "in", "on", iface, "to", ip, "port", str(port), "proto", "tcp",
                          "comment", "multiwan web ui"], timeout=15)
        if res.ok:
            opened.append("ufw")
        else:
            log.warning(f"ufw: could not allow {spec} on {iface}: {(res.err or res.out).strip()}")
    if opened:
        log.info(f"Web UI port {spec} allowed from {iface} in {', '.join(opened)}")
    return opened


def allow_wan_forward(lan: str, wan: str, runner: Runner, log) -> List[str]:
    """Let LAN traffic be forwarded out of one WAN adapter through host firewalls that default
    to dropping forwarded traffic (ufw's route policy, Docker's FORWARD DROP). Idempotent."""
    done: List[str] = []
    if runner.dry_run:
        return done
    if runner.which("ufw") and "Status: active" in runner.run(["ufw", "status"], timeout=10).out:
        res = runner.run(["ufw", "route", "allow", "in", "on", lan, "out", "on", wan, "comment", "multiwan"],
                         timeout=15)
        if res.ok:
            done.append("ufw")
        else:
            log.warning(f"ufw: could not allow forwarding {lan} -> {wan}: {(res.err or res.out).strip()}")
    if runner.which("iptables") and runner.run(["iptables", "-n", "-L", "DOCKER-USER"], timeout=10).ok:
        for rule in (["-i", wan, "-o", lan, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
                     ["-i", lan, "-o", wan, "-j", "ACCEPT"]):
            if not runner.run(["iptables", "-C", "DOCKER-USER", *rule], timeout=10).ok:
                res = runner.run(["iptables", "-I", "DOCKER-USER", *rule], timeout=10)
                if not res.ok:
                    log.warning(f"iptables DOCKER-USER: {(res.err or res.out).strip()}")
        done.append("docker")
    if done:
        log.info(f"forwarding {lan} -> {wan} allowed in {', '.join(done)}")
    return done
