"""Installer pre-flight: make a fresh (or an old, messy) Linux install ready for MultiWAN.

Run by install.sh as root, after the files are copied:

    python3 -m multiwan.setup_system [--dry-run]

Steps, each reported on the terminal:

1. Package manager: waits for a running apt/dpkg (fresh Ubuntu runs unattended-upgrades
   at first boot), finishes an interrupted dpkg run, replaces a Debian "cdrom" source with
   the network mirror and refreshes the package lists.
2. Required programs: installs whatever is missing (iproute2, nftables, conntrack, iw,
   dnsmasq, wpa_supplicant, a DHCP client, git, CA certificates, ping, regulatory database,
   rfkill, kmod), trying alternative package names per distribution.
3. Wi-Fi firmware for the adapters that are plugged in (Intel, Realtek, Atheros/Qualcomm,
   MediaTek/Ralink, Broadcom). On Debian, the non-free-firmware section is enabled when
   needed. USB adapters that failed to start are re-plugged in software.
4. Conflicting services: Wi-Fi managers (iwd, connman) and DHCP/DNS servers that are
   installed but not running (so they can't start later) are stopped, masked and
   uninstalled with the conflict guard's safety rules. Servers running on the LAN right
   now are left to the daemon, which takes them over and imports their settings first. A
   DNS server serving only this machine (loopback) is kept.
5. Wi-Fi credentials: the network this machine is connected to right now is copied into
   MultiWAN, whatever manages it (NetworkManager, iwd, connman, netplan, ifupdown,
   wpa_supplicant), so the adapters can connect straight away.
6. SSH: the OpenSSH server is installed and switched on, so the router can be managed
   from a computer on the LAN (``--no-ssh`` skips this). MultiWAN's firewall drops
   everything arriving from the Wi-Fi WAN side, so SSH is not reachable from there.
7. Wi-Fi radios are unblocked (rfkill), and the kernel is checked for the nftables
   features MultiWAN needs.

Exit code 1 only if something MultiWAN can't run without is still missing.
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from .bootstrap import detect_os, detect_pkg_manager
from .enrich import OUI_FILES
from .util import Runner, read_file, write_file

APT_ENV = ["env", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"]
APT_LOCK = ["-o", "DPkg::Lock::Timeout=600"]


@dataclass
class Need:
    key: str
    why: str
    present: Callable[[Runner], bool]
    packages: Dict[str, List[str]]  # package manager -> alternatives, first that installs wins
    critical: bool = True


def _bin(*names: str) -> Callable[[Runner], bool]:
    return lambda r: any(r.which(n) for n in names)


def _file(*paths: str) -> Callable[[Runner], bool]:
    return lambda r: any(os.path.exists(p) for p in paths)


def _sqlite(r: Runner) -> bool:
    import importlib.util
    return importlib.util.find_spec("_sqlite3") is not None


def _same(pkg: str, **over: List[str]) -> Dict[str, List[str]]:
    d = {pm: [pkg] for pm in ("apt", "dnf", "yum", "pacman", "zypper", "apk")}
    d.update(over)
    return d


NEEDS: List[Need] = [
    Need("python3-sqlite", "settings database", _sqlite,
         _same("python3", dnf=["python3-libs"], yum=["python3-libs"], pacman=["python"], apk=["python3"])),
    Need("iproute2", "routing (ip, ss)", _bin("ip", "ss"),
         _same("iproute2", dnf=["iproute"], yum=["iproute"])),
    Need("nftables", "firewall, NAT and load balancing", _bin("nft"), _same("nftables")),
    Need("conntrack", "moving connections off an adapter", _bin("conntrack"),
         _same("conntrack-tools", apt=["conntrack"])),
    Need("iw", "Wi-Fi adapter control", _bin("iw"), _same("iw")),
    Need("dnsmasq", "LAN DHCP and DNS server", _bin("dnsmasq"), _same("dnsmasq", apt=["dnsmasq-base"])),
    Need("wpa_supplicant", "joining Wi-Fi networks", _bin("wpa_supplicant"),
         _same("wpa_supplicant", apt=["wpasupplicant"])),
    Need("dhcp-client", "getting addresses on the Wi-Fi adapters", _bin("udhcpc", "dhclient", "dhcpcd", "busybox"),
         {"apt": ["udhcpc", "isc-dhcp-client"], "dnf": ["dhcpcd", "dhcp-client"], "yum": ["dhclient", "dhcp-client"],
          "pacman": ["dhcpcd"], "zypper": ["dhcpcd", "dhcp-client"], "apk": ["busybox"]}),
    Need("git", "automatic updates", _bin("git"), _same("git"), critical=False),
    Need("ca-certificates", "automatic updates over https",
         _file("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
               "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"), _same("ca-certificates"), critical=False),
    Need("ping", "diagnostics", _bin("ping"), _same("iputils", apt=["iputils-ping"]), critical=False),
    Need("wireless-regdb", "5 GHz channels allowed in your country",
         _file("/lib/firmware/regulatory.db", "/usr/lib/firmware/regulatory.db"), _same("wireless-regdb"),
         critical=False),
    Need("rfkill", "switching blocked Wi-Fi radios on", _bin("rfkill"),
         _same("util-linux", apt=["rfkill"], apk=["rfkill", "util-linux-misc"]), critical=False),
    Need("kmod", "loading kernel modules", _bin("modprobe"), _same("kmod"), critical=False),
    Need("oui-list", "device makers in the connection log (IEEE MAC list)", _file(*OUI_FILES),
         _same("hwdata", apt=["ieee-data"], pacman=["hwdata"], apk=["hwdata-oui", "hwdata"]), critical=False),
]
SSH_NEED = Need("openssh-server", "remote terminal access (SSH) from the LAN", _bin("sshd"),
                _same("openssh-server", pacman=["openssh"], apk=["openssh"]), critical=False)

# Wi-Fi chip vendors: PCI wireless controllers (class 0x0280) and USB devices.
VENDORS = {
    "intel": {"pci": {"8086"}, "usb": set()},
    "realtek": {"pci": {"10ec"}, "usb": {"0bda", "2357", "7392", "2001"}},  # + TP-Link, Edimax, D-Link sticks
    "atheros": {"pci": {"168c", "17cb"}, "usb": {"0cf3"}},
    "mediatek": {"pci": {"14c3", "1814"}, "usb": {"0e8d", "148f"}},  # incl. Ralink
    "broadcom": {"pci": {"14e4"}, "usb": {"0a5c"}},
}
FIRMWARE: Dict[str, Dict[str, List[str]]] = {
    "debian": {"intel": ["firmware-iwlwifi"], "realtek": ["firmware-realtek"], "atheros": ["firmware-atheros"],
               "mediatek": ["firmware-misc-nonfree"], "broadcom": ["firmware-brcm80211"]},
    "ubuntu": {v: ["linux-firmware"] for v in VENDORS},
    "dnf": {"intel": ["iwlwifi-mvm-firmware", "linux-firmware"], "realtek": ["realtek-firmware", "linux-firmware"],
            "atheros": ["atheros-firmware", "linux-firmware"], "mediatek": ["mt7xxx-firmware", "linux-firmware"],
            "broadcom": ["brcmfmac-firmware", "linux-firmware"]},
    "pacman": {v: ["linux-firmware"] for v in VENDORS},
    "zypper": {"intel": ["kernel-firmware-iwlwifi"], "realtek": ["kernel-firmware-realtek"],
               "atheros": ["kernel-firmware-ath10k", "kernel-firmware-ath11k"],
               "mediatek": ["kernel-firmware-mediatek"], "broadcom": ["kernel-firmware-brcm"]},
    "apk": {v: ["linux-firmware"] for v in VENDORS},
}

# Services that fight MultiWAN; checked by the conflict sweep.
DHCP_SERVER_UNITS = ("isc-dhcp-server.service", "kea-dhcp4-server.service", "kea-dhcp4.service",
                     "udhcpd.service", "dhcpd.service", "dhcpd4.service")
DNS_SERVER_UNITS = ("dnsmasq.service", "unbound.service", "named.service", "bind9.service",
                    "pdns-recursor.service")
WIFI_MANAGER_UNITS = ("iwd.service", "connman.service")


class Report:
    def __init__(self, out=sys.stdout):
        self.out = out
        self.rows: List[Tuple[str, str, str]] = []

    def step(self, title: str) -> None:
        print(f"\n==> {title}", file=self.out, flush=True)

    def add(self, status: str, what: str, detail: str = "") -> None:
        self.rows.append((status, what, detail))
        mark = {"ok": "ok  ", "fix": "done", "warn": "WARN", "fail": "FAIL", "info": "    "}.get(status, status)
        print(f"  [{mark}] {what}" + (f": {detail}" if detail else ""), file=self.out, flush=True)

    def failed(self) -> bool:
        return any(s == "fail" for s, _, _ in self.rows)


class SystemSetup:
    def __init__(self, runner: Runner, report: Report, os_info: Optional[Dict[str, str]] = None,
                 pm: Optional[str] = None, root: str = "/", state_dir: str = "/var/lib/multiwan"):
        self.r = runner
        self.rep = report
        self.os = os_info or detect_os()
        self.pm = pm if pm is not None else (detect_pkg_manager(runner) or "")
        self.root = root  # tests point this at a temp dir
        self.state_dir = state_dir
        self.updated = False
        self.update_failed = ""
        self.reboot_needed: List[str] = []

    def p(self, path: str) -> str:
        return os.path.join(self.root, path.lstrip("/"))

    @property
    def family(self) -> str:
        """debian | ubuntu (and derivatives) for apt; else the package manager."""
        if self.pm != "apt":
            return self.pm
        like = (self.os.get("id", "") + " " + self.os.get("id_like", "")).split()
        return "ubuntu" if "ubuntu" in like else "debian"

    # ----------------------------------------------------------- packages
    def is_installed(self, pkg: str) -> bool:
        if self.pm == "apt":
            res = self.r.run(["dpkg-query", "-W", "-f=${Status}", pkg], timeout=20)
            return res.ok and "install ok installed" in res.out
        if self.pm in ("dnf", "yum", "zypper"):
            return self.r.run(["rpm", "-q", pkg], timeout=20).ok
        if self.pm == "pacman":
            return self.r.run(["pacman", "-Q", pkg], timeout=20).ok
        if self.pm == "apk":
            return self.r.run(["apk", "info", "-e", pkg], timeout=20).ok
        return False

    def _install_cmd(self, pkgs: List[str]) -> List[str]:
        return {
            "apt": APT_ENV + ["apt-get"] + APT_LOCK + ["install", "-y", "-q", "--no-install-recommends"],
            "dnf": ["dnf", "install", "-y"],
            "yum": ["yum", "install", "-y"],
            "pacman": ["pacman", "-S", "--noconfirm", "--needed"],
            "zypper": ["zypper", "--non-interactive", "install", "--no-recommends"],
            "apk": ["apk", "add"],
        }[self.pm] + pkgs

    def install(self, pkgs: List[str]) -> bool:
        if not pkgs or not self.pm:
            return False
        self.refresh()
        return self.r.run(self._install_cmd(pkgs), timeout=1800).ok

    def install_first(self, alternatives: List[str]) -> str:
        """Install the first alternative that works; returns its name ('' if none did)."""
        for pkg in alternatives:
            if self.is_installed(pkg) or self.install([pkg]):
                return pkg
        return ""

    def refresh(self) -> None:
        """Get the package manager ready and its lists fresh, once."""
        if self.updated or not self.pm:
            return
        self.updated = True
        if self.pm == "apt":
            self.fix_apt_sources()
            self.r.run(APT_ENV + ["dpkg", "--configure", "-a"], timeout=1800)  # an interrupted earlier run
            res = self.r.run(APT_ENV + ["apt-get"] + APT_LOCK + ["update", "-q"], timeout=900)
        elif self.pm == "pacman":
            # Arch: installing on top of an old package database breaks; refresh keys + system.
            res = self.r.run(["pacman", "-Syu", "--noconfirm", "--needed", "archlinux-keyring"], timeout=3600)
        elif self.pm == "apk":
            res = self.r.run(["apk", "update"], timeout=600)
        elif self.pm == "zypper":
            res = self.r.run(["zypper", "--non-interactive", "refresh"], timeout=900)
        else:
            res = self.r.run([self.pm, "makecache", "-y"], timeout=900)
        if not res.ok:
            self.update_failed = (res.err or res.out).strip()[-300:]
            self.rep.add("warn", "package lists could not be refreshed",
                         "is this machine online? " + self.update_failed.splitlines()[-1:][0] if self.update_failed else "")

    # ------------------------------------------------------- apt sources
    def _sources_list(self) -> str:
        return self.p("/etc/apt/sources.list")

    def _apt_source_files(self) -> List[str]:
        return [f for f in [self._sources_list()] + sorted(glob.glob(self.p("/etc/apt/sources.list.d/*")))
                if f.endswith((".list", ".sources")) and os.path.isfile(f)]

    @staticmethod
    def _backup(path: str) -> None:
        bak = path + ".multiwan-bak"
        if not os.path.exists(bak):
            write_file(bak, read_file(path) + "\n")

    def fix_apt_sources(self) -> None:
        """Debian installed from a DVD/USB stick only lists the "cdrom": use the mirror instead."""
        if self.family != "debian":
            return
        path = self._sources_list()
        text = read_file(path)
        if not re.search(r"^\s*deb\s+(\[[^]]*\]\s+)?cdrom:", text, re.M):
            return
        self._backup(path)
        lines = [("# " + ln + "  # disabled by multiwan") if re.match(r"^\s*deb\s+(\[[^]]*\]\s+)?cdrom:", ln) else ln
                 for ln in text.splitlines()]
        others = any(re.match(r"^\s*(deb\s|Types:)", read_file(f), re.M) for f in self._apt_source_files() if f != path)
        if not any(re.match(r"^\s*deb\s", ln) for ln in lines) and not others:
            code = self.os.get("codename", "")
            if code:
                comps = "main non-free-firmware"
                lines += ["", "# Added by multiwan (this install only listed the installation disc)",
                          f"deb http://deb.debian.org/debian {code} {comps}",
                          f"deb http://deb.debian.org/debian {code}-updates {comps}",
                          f"deb http://security.debian.org/debian-security {code}-security {comps}"]
        write_file(path, "\n".join(lines) + "\n")
        self.rep.add("fix", "apt sources", "the installation disc is no longer used as a package source")

    def enable_debian_firmware_section(self) -> bool:
        """Debian keeps Wi-Fi firmware in the non-free-firmware section; switch it on."""
        changed = False
        for f in self._apt_source_files():
            text = read_file(f)
            if "debian" not in text:
                continue
            if f.endswith(".sources"):
                new = re.sub(r"^(Components:(?!.*non-free-firmware).*\bmain\b.*)$", r"\1 non-free-firmware", text, flags=re.M)
            else:
                new = re.sub(r"^(\s*deb(?:-src)?\s+(?:\[[^]]*\]\s+)?\S*debian\S*\s+\S+(?!.*non-free-firmware).*\bmain\b.*)$",
                             r"\1 non-free-firmware", text, flags=re.M)
            if new != text:
                self._backup(f)
                write_file(f, new + "\n")
                changed = True
        if changed:
            self.updated = False  # lists must be fetched again
            self.rep.add("fix", "apt sources", "enabled Debian's non-free-firmware section for Wi-Fi firmware")
        return changed

    # ---------------------------------------------------------- requirements
    def ensure_packages(self) -> List[str]:
        """Install missing requirements; returns the keys still missing afterwards."""
        self.rep.step("Required programs")
        missing = [n for n in NEEDS if not n.present(self.r)]
        if missing and self.pm and not self.r.dry_run:
            batch = [n.packages[self.pm][0] for n in missing if self.pm in n.packages]
            if not self.install(sorted(set(batch))):
                for n in missing:  # one by one, with alternatives, so one bad name doesn't block the rest
                    if not n.present(self.r):
                        self.install_first(n.packages.get(self.pm, []))
        still = []
        for n in NEEDS:
            if n.present(self.r):
                self.rep.add("fix" if n in missing else "ok", n.key, n.why)
            else:
                still.append(n.key)
                pkgs = " or ".join(n.packages.get(self.pm, [])) or "?"
                self.rep.add("fail" if n.critical else "warn", n.key,
                             f"missing ({n.why}); install the package {pkgs}"
                             + ("" if n.critical else " -- MultiWAN runs without it"))
        return still

    # ------------------------------------------------------------- firmware
    def wifi_vendors(self) -> Dict[str, List[str]]:
        """vendor -> sysfs device paths of Wi-Fi hardware that is plugged in."""
        found: Dict[str, List[str]] = {}
        for dev in glob.glob(self.p("/sys/bus/pci/devices/*")):
            if not read_file(os.path.join(dev, "class")).startswith("0x0280"):
                continue
            vid = read_file(os.path.join(dev, "vendor")).lower().replace("0x", "")
            for name, ids in VENDORS.items():
                if vid in ids["pci"]:
                    found.setdefault(name, []).append(dev)
        for dev in glob.glob(self.p("/sys/bus/usb/devices/*")):
            vid = read_file(os.path.join(dev, "idVendor")).lower()
            for name, ids in VENDORS.items():
                if vid and vid in ids["usb"]:
                    found.setdefault(name, []).append(dev)
        return found

    def ensure_firmware(self) -> None:
        self.rep.step("Wi-Fi firmware")
        vendors = self.wifi_vendors()
        table = FIRMWARE.get(self.family, {})
        if not vendors:
            self.rep.add("info", "no Wi-Fi adapters found yet", "plug them in any time; run install.sh again "
                                                                 "if one needs firmware")
            return
        new = False
        for vendor in sorted(vendors):
            alts = table.get(vendor, [])
            if not alts:
                self.rep.add("info", f"{vendor} Wi-Fi", f"no firmware package known for {self.pm or 'this system'}")
                continue
            have = [p for p in alts if self.is_installed(p)]
            if have:
                self.rep.add("ok", f"{vendor} Wi-Fi firmware", have[0])
                continue
            if self.r.dry_run:
                self.rep.add("info", f"{vendor} Wi-Fi firmware", f"would install {alts[0]}")
                continue
            got = self.install_first(alts)
            if not got and self.family == "debian" and self.enable_debian_firmware_section():
                got = self.install_first(alts)
            if got:
                new = True
                self.rep.add("fix", f"{vendor} Wi-Fi firmware", f"installed {got}")
            else:
                self.rep.add("warn", f"{vendor} Wi-Fi firmware", f"could not install {' or '.join(alts)}; "
                                                                 "that adapter may not start")
        if new:
            self.restart_adapters(vendors)

    def restart_adapters(self, vendors: Dict[str, List[str]]) -> None:
        """New firmware is only loaded when the driver starts again: re-plug USB adapters that
        have no network interface (they failed to start) in software; PCI cards need a reboot."""
        for devs in vendors.values():
            for dev in devs:
                if glob.glob(os.path.join(dev, "**", "net", "*"), recursive=True):
                    continue  # already running
                auth = os.path.join(dev, "authorized")
                if "/usb/" in dev and os.path.exists(auth):
                    try:
                        write_file_plain(auth, "0")
                        time.sleep(1)
                        write_file_plain(auth, "1")
                        self.rep.add("fix", f"re-plugged USB device {os.path.basename(dev)}", "to load its new firmware")
                    except OSError:
                        self.reboot_needed.append(os.path.basename(dev))
                elif "/pci/" in dev:
                    self.reboot_needed.append(os.path.basename(dev))

    # ------------------------------------------------------------ conflicts
    def _unit(self, unit: str) -> Dict[str, str]:
        res = self.r.run(["systemctl", "show", "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState",
                          "-p", "MainPID", unit], timeout=10)
        return dict(ln.split("=", 1) for ln in res.out.splitlines() if "=" in ln)

    def _loopback_only(self, pid: str) -> bool:
        """Does process ``pid`` listen on port 53 only on loopback (a resolver for this machine)?"""
        hosts = []
        for proto in ("-lnpu", "-lnpt"):
            for line in self.r.run(["ss", "-H", proto, "sport = :53"], timeout=5).out.splitlines():
                if f"pid={pid}," in line:
                    toks = line.split()
                    hosts.append(toks[3].rpartition(":")[0].split("%")[0].strip("[]") if len(toks) > 3 else "")
        return bool(hosts) and all(h.startswith("127.") or h == "::1" for h in hosts)

    def sweep_conflicts(self, guard) -> None:
        """Stop, mask and uninstall services that would fight MultiWAN later."""
        self.rep.step("Conflicting services")
        if not self.r.which("systemctl"):
            self.rep.add("info", "no systemd", "conflicting services are not checked")
            return
        st = guard.state()
        nm_iwd = guard.nm_backend_iwd
        found = False
        for unit in WIFI_MANAGER_UNITS + DHCP_SERVER_UNITS + DNS_SERVER_UNITS:
            u = self._unit(unit)
            if u.get("LoadState") != "loaded" or u.get("UnitFileState") == "masked":
                continue
            active = u.get("ActiveState") == "active"
            if unit == "iwd.service" and nm_iwd:
                self.rep.add("ok", unit, "NetworkManager's Wi-Fi backend; kept")
                continue
            if unit in DNS_SERVER_UNITS and active and self._loopback_only(u.get("MainPID", "")):
                self.rep.add("ok", unit, "answers DNS for this machine only (loopback); kept")
                continue
            if active and unit not in WIFI_MANAGER_UNITS:
                # serving the LAN right now: the daemon takes it over and imports its settings first
                self.rep.add("info", unit, "running; MultiWAN takes it over when it starts (boss mode)")
                continue
            found = True
            if self.r.dry_run:
                self.rep.add("info", unit, "would be stopped, masked and uninstalled")
                continue
            before = {p["name"] for p in st["removed"]}
            guard.neutralize_unit(st, unit, "it conflicts with MultiWAN (found by install.sh)")
            gone = sorted({p["name"] for p in st["removed"]} - before)
            self.rep.add("fix", unit, "stopped, disabled and masked" + (f"; uninstalled {', '.join(gone)}" if gone else ""))
        if not self.r.dry_run:
            guard._save(st)
        if not found:
            self.rep.add("ok", "nothing conflicting installed")

    # ------------------------------------------------------------------ SSH
    def ensure_ssh(self) -> None:
        self.rep.step("SSH (remote terminal from the LAN)")
        if not SSH_NEED.present(self.r) and self.pm and not self.r.dry_run:
            self.install_first(SSH_NEED.packages.get(self.pm, []))
        if not SSH_NEED.present(self.r):
            self.rep.add("warn", "OpenSSH server", "could not be installed; install "
                         + " or ".join(SSH_NEED.packages.get(self.pm, ["openssh-server"])) + " by hand")
            return
        if self.r.dry_run:
            self.rep.add("info", "OpenSSH server", "installed; would be switched on")
            return
        if self.r.which("systemctl") and os.path.isdir(self.p("/run/systemd/system")):
            # Debian/Ubuntu call it ssh, everyone else sshd. Ubuntu 22.10+ starts it from ssh.socket.
            for unit in ("ssh.service", "sshd.service"):
                load = self.r.run(["systemctl", "show", "-P", "LoadState", unit], timeout=10).out.strip()
                if load == "masked":
                    self.r.run(["systemctl", "unmask", unit], timeout=15)
                elif load != "loaded":
                    continue
                res = self.r.run(["systemctl", "enable", "--now", unit], timeout=60)
                if res.ok:
                    self.rep.add("ok", "OpenSSH server", f"running and starts on every boot ({unit})")
                else:
                    self.rep.add("warn", "OpenSSH server", f"could not start {unit}: {(res.err or res.out).strip()[-150:]}")
                return
            self.rep.add("warn", "OpenSSH server", "installed, but no ssh/sshd service was found")
        elif self.r.which("rc-update"):  # Alpine / OpenRC
            self.r.run(["rc-update", "add", "sshd", "default"], timeout=15)
            self.r.run(["rc-service", "sshd", "start"], timeout=60)
            self.rep.add("ok", "OpenSSH server", "switched on (OpenRC)")
        else:
            self.rep.add("warn", "OpenSSH server", "installed; start sshd by hand (no systemd running)")

    # --------------------------------------------------------- Wi-Fi radios
    def unblock_wifi(self) -> None:
        self.rep.step("Wi-Fi radios")
        if not self.r.which("rfkill"):
            self.rep.add("warn", "rfkill missing", "blocked radios can't be checked")
            return
        res = self.r.run(["rfkill", "list", "wifi"], timeout=10)
        soft = "Soft blocked: yes" in res.out
        hard = "Hard blocked: yes" in res.out
        if soft and not self.r.dry_run:
            self.r.run(["rfkill", "unblock", "wifi"], timeout=10)
            self.rep.add("fix", "Wi-Fi was switched off in software", "switched on")
        if hard:
            self.rep.add("warn", "a Wi-Fi radio is switched off by a hardware switch or key",
                         "flip the switch / press the Wi-Fi key")
        if not soft and not hard:
            self.rep.add("ok", "no Wi-Fi radio is blocked")

    # --------------------------------------------------------------- kernel
    def check_kernel(self) -> None:
        self.rep.step("Kernel features")
        if self.r.which("modprobe"):
            for mod in ("nf_tables", "nf_conntrack", "nf_nat", "nft_ct", "nft_numgen", "nft_masq"):
                self.r.run(["modprobe", "-q", mod], timeout=20)  # most are built in or autoloaded
        if not self.r.which("nft"):
            self.rep.add("fail", "nftables", "nft is missing")
            return
        test = ("table ip multiwan_selftest {\n"
                " chain c {\n"
                "  type filter hook prerouting priority -300; policy accept;\n"
                "  ct state new ct mark set numgen inc mod 2 map { 0 : 1, 1 : 2 }\n"
                "  meta mark set ct mark\n"
                " }\n"
                " chain n {\n"
                "  type nat hook postrouting priority 100;\n"
                "  oifname \"lo\" masquerade\n"
                " }\n"
                "}\n")
        res = self.r.run(["nft", "-c", "-f", "-"], input=test, timeout=20)
        if res.ok:
            self.rep.add("ok", "nftables: connection marks, load balancing and NAT supported")
        else:
            self.rep.add("fail", "this kernel lacks nftables features MultiWAN needs",
                         (res.err or res.out).strip()[-200:])

    # ---------------------------------------------------------- Wi-Fi import
    def connected_ssids(self) -> List[str]:
        res = self.r.run(["iw", "dev"], timeout=10) if self.r.which("iw") else None
        return re.findall(r"^\s*ssid (.+)$", res.out, re.M) if res and res.ok else []

    def wifi_credentials(self) -> List[Tuple[str, str, str]]:
        """(ssid, psk, source) for every saved Wi-Fi network found, current one first."""
        out: List[Tuple[str, str, str]] = []
        if self.r.which("nmcli"):
            res = self.r.run(["nmcli", "-t", "-f", "UUID,TYPE", "connection", "show", "--active"], timeout=10)
            for line in res.out.splitlines():
                uuid, _, typ = line.partition(":")
                if typ != "802-11-wireless":
                    continue
                get = lambda k: self.r.run(["nmcli", "-s", "-g", k, "connection", "show", uuid], timeout=10).out.strip()  # noqa: E731
                if get("802-11-wireless-security.key-mgmt") in ("", "none", "wpa-psk", "sae"):
                    out.append((get("802-11-wireless.ssid"), get("802-11-wireless-security.psk"), "NetworkManager"))
        for f in sorted(glob.glob(self.p("/var/lib/iwd/*.psk")) + glob.glob(self.p("/var/lib/iwd/*.open")),
                        key=lambda f: -os.path.getmtime(f)):
            name = os.path.basename(f).rsplit(".", 1)[0]
            ssid = bytes.fromhex(name[1:]).decode("utf-8", "replace") if name.startswith("=") else name
            m = re.search(r"^Passphrase=(.*)$", read_file(f), re.M) or re.search(r"^PreSharedKey=([0-9a-fA-F]{64})$", read_file(f), re.M)
            out.append((ssid, m.group(1) if m else "", "iwd"))
        for f in glob.glob(self.p("/var/lib/connman/wifi_*/settings")):
            t = read_file(f)
            name, psk = re.search(r"^Name=(.*)$", t, re.M), re.search(r"^Passphrase=(.*)$", t, re.M)
            if name:
                out.append((name.group(1), psk.group(1) if psk else "", "connman"))
        for f in sorted(glob.glob(self.p("/etc/netplan/*.yaml"))):
            out += [(ssid, psk, "netplan") for ssid, psk in netplan_access_points(read_file(f))]
        t = read_file(self.p("/etc/network/interfaces"))
        for ssid, psk in re.findall(r"^\s*wpa-ssid\s+\"?([^\"\n]+?)\"?\s*\n(?:\s*wpa-[a-z-]+.*\n)*?\s*wpa-psk\s+\"?([^\"\n]+?)\"?\s*$", t, re.M):
            out.append((ssid, psk, "ifupdown"))
        for f in glob.glob(self.p("/etc/wpa_supplicant/*.conf")):
            for block in re.findall(r"network\s*=\s*\{(.*?)\}", read_file(f), re.S):
                ssid = re.search(r'^\s*ssid="(.*)"\s*$', block, re.M)
                psk = re.search(r'^\s*psk=(?:"(.*)"|([0-9a-fA-F]{64}))\s*$', block, re.M)
                if ssid and "key_mgmt=WPA-EAP" not in block:
                    out.append((ssid.group(1), (psk.group(1) or psk.group(2)) if psk else "", "wpa_supplicant"))
        current = self.connected_ssids()
        out = [c for c in out if c[0]]
        return sorted(out, key=lambda c: c[0] not in current)

    def import_wifi(self, db) -> None:
        self.rep.step("Wi-Fi network for the router")
        if db.get_wifi_config().get("ssid"):
            self.rep.add("ok", "already set", f"'{db.get_wifi_config()['ssid']}' (change it in the Web UI)")
            return
        creds = self.wifi_credentials()
        current = self.connected_ssids()
        pick = next((c for c in creds if c[0] in current), creds[0] if creds else None)
        if not pick:
            self.rep.add("info", "no saved Wi-Fi network found", "enter the Wi-Fi name and password in the Web UI")
            return
        ssid, psk, src = pick
        band = "any"
        res = self.r.run(["iw", "dev"], timeout=10) if self.r.which("iw") else None
        m = re.search(r"channel \d+ \((\d+) MHz\)", res.out if res else "")
        if m and int(m.group(1)) >= 5000 and ssid in current:
            band = "5ghz"
        try:
            if not self.r.dry_run:
                db.set_wifi_config(ssid, psk, band, 86400, 900)
                db.log("info", "install", f"using Wi-Fi '{ssid}' ({band}) from {src} for the router adapters")
            self.rep.add("fix", f"the router adapters will join '{ssid}'", f"copied from {src}; change it in the Web UI")
        except ValueError as exc:
            self.rep.add("warn", f"could not use '{ssid}' from {src}", f"{exc}; enter it in the Web UI")

    # ------------------------------------------------------------------ all
    def summary(self) -> int:
        self.rep.step("Summary")
        bad = [(s, w, d) for s, w, d in self.rep.rows if s in ("fail", "warn")]
        if self.reboot_needed:
            self.rep.add("warn", "reboot once to start Wi-Fi cards with their new firmware",
                         ", ".join(self.reboot_needed))
        if not bad:
            self.rep.add("ok", "this machine is ready for MultiWAN")
        return 1 if self.rep.failed() else 0


def netplan_access_points(text: str) -> List[Tuple[str, str]]:
    """(ssid, password) under every ``access-points:`` of a netplan file (no YAML library needed)."""
    out: List[List[str]] = []
    ap_indent: Optional[int] = None
    ssid_indent: Optional[int] = None
    unq = lambda v: v.strip().strip("'\"")  # noqa: E731
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        ind = len(line) - len(line.lstrip())
        if s.startswith("access-points:"):
            ap_indent, ssid_indent = ind, None
            continue
        if ap_indent is None:
            continue
        if ind <= ap_indent:
            ap_indent = None
            continue
        if ssid_indent is None or ind <= ssid_indent:
            if s.endswith(":"):
                ssid_indent = ind
                out.append([unq(s[:-1]), ""])
            continue
        if s.startswith("password:") and out:
            out[-1][1] = unq(s.split(":", 1)[1])
    return [(a, b) for a, b in out]


def write_file_plain(path: str, value: str) -> None:
    """Write to a sysfs attribute (no temp file + rename there)."""
    with open(path, "w") as fh:
        fh.write(value)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Prepare this machine for MultiWAN (run by install.sh)")
    ap.add_argument("--dry-run", action="store_true", help="only report, change nothing")
    ap.add_argument("--db", default="/var/lib/multiwan/multiwan.db")
    ap.add_argument("--state-dir", default="/var/lib/multiwan")
    ap.add_argument("--skip-firmware", action="store_true")
    ap.add_argument("--no-ssh", action="store_true", help="do not install / switch on the SSH server")
    args = ap.parse_args(argv)
    if os.geteuid() != 0 and not args.dry_run:
        print("run as root (sudo)", file=sys.stderr)
        return 2
    runner = Runner(dry_run=args.dry_run)
    report = Report()
    setup = SystemSetup(runner, report, state_dir=args.state_dir)
    report.step(f"System: {setup.os.get('name', '?')}, package manager: {setup.pm or 'none found'}")
    if not setup.pm:
        report.add("warn", "no supported package manager", "missing programs must be installed by hand")
    setup.ensure_packages()
    if not args.skip_firmware:
        setup.ensure_firmware()
    from .db import Database
    from .guard import Guard
    from .db import DbLogger
    from .daemon import guard_settings
    os.makedirs(args.state_dir, exist_ok=True)
    db = Database(args.db)
    db.init_schema()
    if guard_settings(db).get("enabled", True):
        guard = Guard(runner, DbLogger(db, "guard"), os.path.join(args.state_dir, "guard.json"),
                      lambda: guard_settings(db), my_unit="")
        setup.sweep_conflicts(guard)
    if not args.no_ssh:
        setup.ensure_ssh()
    setup.unblock_wifi()
    setup.check_kernel()
    setup.import_wifi(db)
    return setup.summary()


if __name__ == "__main__":
    sys.exit(main())
