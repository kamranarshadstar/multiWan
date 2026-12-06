"""Wi-Fi WAN adapter control: discovery, wpa_supplicant, MAC rotation, DHCP and metrics.

Vendor-neutral: interfaces are discovered from sysfs, drivers are only used to pick
association timeouts. One wpa_supplicant + one DHCP client per interface, both owned
by this daemon (no competing network managers).
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import signal
import time
from dataclasses import dataclass
from typing import Dict, List, Optional

from .config import Config, valid_iface
from .util import Runner, pid_alive, read_file, read_pidfile, write_file

HOOK_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dhcp_hook.sh")

FREQS_5GHZ = [5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5500, 5520, 5540, 5560, 5580,
              5600, 5620, 5640, 5660, 5680, 5700, 5720, 5745, 5765, 5785, 5805, 5825, 5845, 5865,
              5885]
FREQS_24GHZ = [2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472, 2484]

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def random_mac() -> str:
    """Valid unicast, locally administered MAC: first octet (b0 | 0x02) & 0xFE."""
    b = bytearray(secrets.token_bytes(6))
    b[0] = (b[0] | 0x02) & 0xFE
    if all(x == 0 for x in b[1:]):  # paranoia: avoid degenerate addresses
        b[5] = 1
    return ":".join(f"{x:02x}" for x in b)


def is_valid_local_unicast(mac: str) -> bool:
    if not MAC_RE.match(mac):
        return False
    b0 = int(mac[:2], 16)
    return bool(b0 & 0x02) and not (b0 & 0x01)


def freq_to_channel(freq: int) -> Optional[int]:
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 < freq < 5925:
        return (freq - 5000) // 5
    if 5925 < freq <= 7125:
        return (freq - 5950) // 5
    return None


def parse_iw_link(text: str) -> Dict[str, object]:
    info: Dict[str, object] = {"connected": False}
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Connected to"):
            info["connected"] = True
            parts = s.split()
            if len(parts) >= 3:
                info["bssid"] = parts[2]
        elif s.startswith("SSID:"):
            info["ssid"] = s[5:].strip()
        elif s.startswith("freq:"):
            try:
                info["freq_mhz"] = int(float(s[5:].strip().split()[0]))
            except (ValueError, IndexError):
                pass
        elif s.startswith("signal:"):
            try:
                info["signal_dbm"] = int(float(s[7:].strip().split()[0]))
            except (ValueError, IndexError):
                pass
        elif s.startswith("tx bitrate:"):
            info["tx_bitrate"] = s[11:].strip()
            try:
                info["link_mbps"] = float(info["tx_bitrate"].split()[0])
            except (ValueError, IndexError):
                pass
    if "freq_mhz" in info:
        info["channel"] = freq_to_channel(int(info["freq_mhz"]))  # type: ignore[arg-type]
    return info


def parse_kv(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def wpa_psk_hex(ssid: str, passphrase: str) -> str:
    if len(passphrase) == 64 and all(c in "0123456789abcdefABCDEF" for c in passphrase):
        return passphrase.lower()
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32).hex()


def build_wpa_conf(ctrl_dir: str, ssid: str, psk: str, band: str) -> str:
    """wpa_supplicant config. SSID and PSK are hex-encoded so no escaping issues exist."""
    lines = [
        f"ctrl_interface=DIR={ctrl_dir} GROUP=0",
        "update_config=0",
        "ap_scan=1",
        "fast_reauth=1",
        "mac_addr=0",
        "preassoc_mac_addr=0",
        "p2p_disabled=1",
        "",
        "network={",
        f"    ssid={ssid.encode('utf-8').hex()}",
        "    scan_ssid=1",
    ]
    if psk:
        lines.append(f"    psk={wpa_psk_hex(ssid, psk)}")
        lines.append("    key_mgmt=WPA-PSK WPA-PSK-SHA256")
        lines.append("    ieee80211w=1")
    else:
        lines.append("    key_mgmt=NONE")
    if band == "5ghz":
        lines.append("    freq_list=" + " ".join(str(f) for f in FREQS_5GHZ))
    elif band == "2.4ghz":
        lines.append("    freq_list=" + " ".join(str(f) for f in FREQS_24GHZ))
    lines.append("}")
    return "\n".join(lines) + "\n"


@dataclass
class Lease:
    ip: str
    prefix: int
    gateway: str
    dns: List[str]
    ts: float


class WifiManager:
    def __init__(self, cfg: Config, runner: Runner, log):
        self.cfg = cfg
        self.r = runner
        self.log = log
        self.run_dir = cfg.run_dir
        self.ctrl_dir = os.path.join(cfg.run_dir, "wpa")
        self._dhcp_client: Optional[str] = None

    # -- discovery --------------------------------------------------------
    def discover(self) -> List[str]:
        """Physical Wi-Fi interfaces (one per radio/phy). Virtual STA siblings are skipped."""
        root = self.cfg.sysfs_net
        try:
            names = sorted(os.listdir(root))
        except OSError:
            return []
        found: List[str] = []
        phys_seen: Dict[str, str] = {}
        for name in names:
            if name == self.cfg.lan_iface or name in self.cfg.exclude_ifaces or not valid_iface(name):
                continue
            base = os.path.join(root, name)
            if not (os.path.isdir(os.path.join(base, "wireless")) or os.path.exists(os.path.join(base, "phy80211"))):
                continue
            phy = self.phy(name)
            if phy and phy in phys_seen:
                self.log.debug(f"{name}: shares {phy} with {phys_seen[phy]}; skipping virtual sub-interface")
                continue
            if phy:
                phys_seen[phy] = name
            found.append(name)
        return found

    def phy(self, iface: str) -> str:
        p = os.path.join(self.cfg.sysfs_net, iface, "phy80211")
        try:
            return os.path.basename(os.readlink(p))
        except OSError:
            return read_file(os.path.join(p, "name"))

    def driver(self, iface: str) -> str:
        p = os.path.join(self.cfg.sysfs_net, iface, "device", "driver")
        try:
            return os.path.basename(os.readlink(p))
        except OSError:
            return "unknown"

    def mac(self, iface: str) -> str:
        return read_file(os.path.join(self.cfg.sysfs_net, iface, "address")).lower()

    def operstate(self, iface: str) -> str:
        return read_file(os.path.join(self.cfg.sysfs_net, iface, "operstate"), "unknown")

    def stats(self, iface: str) -> Dict[str, int]:
        base = os.path.join(self.cfg.sysfs_net, iface, "statistics")
        out = {}
        for k in ("rx_bytes", "tx_bytes"):
            try:
                out[k] = int(read_file(os.path.join(base, k), "0"))
            except ValueError:
                out[k] = 0
        return out

    def link_info(self, iface: str) -> Dict[str, object]:
        res = self.r.run(["iw", "dev", iface, "link"], timeout=5)
        return parse_iw_link(res.out) if res.ok else {"connected": False}

    # -- link / MAC -------------------------------------------------------
    def link_down(self, iface: str) -> bool:
        return self.r.run(["ip", "link", "set", "dev", iface, "down"]).ok

    def link_up(self, iface: str) -> bool:
        return self.r.run(["ip", "link", "set", "dev", iface, "up"]).ok

    def set_mac(self, iface: str, mac: str) -> bool:
        if not is_valid_local_unicast(mac):
            raise ValueError(f"refusing non locally-administered/unicast MAC {mac}")
        res = self.r.run(["ip", "link", "set", "dev", iface, "address", mac])
        if not res.ok:
            self.log.error(f"{iface}: set MAC failed: {res.err.strip()}")
        return res.ok

    def mac_applied(self, iface: str, mac: str) -> bool:
        return self.r.dry_run or self.mac(iface) == mac.lower()

    # -- wpa_supplicant ---------------------------------------------------
    def _wpa_paths(self, iface: str):
        return (os.path.join(self.run_dir, f"wpa-{iface}.conf"),
                os.path.join(self.run_dir, f"wpa-{iface}.pid"))

    def write_wpa_conf(self, iface: str, ssid: str, psk: str, band: str) -> str:
        conf, _ = self._wpa_paths(iface)
        write_file(conf, build_wpa_conf(self.ctrl_dir, ssid, psk, band), mode=0o600)
        return conf

    def supplicant_running(self, iface: str) -> bool:
        _, pidf = self._wpa_paths(iface)
        return pid_alive(read_pidfile(pidf))

    def start_supplicant(self, iface: str, ssid: str, psk: str, band: str) -> bool:
        conf = self.write_wpa_conf(iface, ssid, psk, band)
        _, pidf = self._wpa_paths(iface)
        os.makedirs(self.ctrl_dir, mode=0o700, exist_ok=True)
        if self.supplicant_running(iface):
            return self.reconfigure(iface)
        res = self.r.run(["wpa_supplicant", "-B", "-i", iface, "-c", conf, "-P", pidf,
                          "-D", "nl80211,wext"], timeout=15)
        if not res.ok:
            self.log.error(f"{iface}: wpa_supplicant failed: {(res.err or res.out).strip()[:300]}")
        return res.ok

    def reconfigure(self, iface: str) -> bool:
        res = self.r.run(["wpa_cli", "-p", self.ctrl_dir, "-i", iface, "reconfigure"], timeout=10)
        return res.ok and "FAIL" not in res.out

    def stop_supplicant(self, iface: str) -> None:
        _, pidf = self._wpa_paths(iface)
        self.r.run(["wpa_cli", "-p", self.ctrl_dir, "-i", iface, "terminate"], timeout=5)
        self._kill_pidfile(pidf)

    def wpa_state(self, iface: str) -> str:
        if self.r.dry_run:
            return "COMPLETED"
        res = self.r.run(["wpa_cli", "-p", self.ctrl_dir, "-i", iface, "status"], timeout=5)
        if not res.ok:
            return "NOT_RUNNING"
        return parse_kv(res.out).get("wpa_state", "UNKNOWN")

    # -- DHCP ---------------------------------------------------------------
    def dhcp_client(self) -> str:
        if self._dhcp_client:
            return self._dhcp_client
        pref = self.cfg.dhcp_client
        order = ["udhcpc", "dhclient", "dhcpcd"] if pref == "auto" else [pref]
        for name in order:
            if self.r.which(name) or (name == "udhcpc" and self.r.which("busybox")):
                self._dhcp_client = name
                return name
        return ""

    def _dhcp_paths(self, iface: str):
        return (os.path.join(self.run_dir, f"dhcp-{iface}.pid"),
                os.path.join(self.run_dir, f"lease-{iface}.env"))

    def start_dhcp(self, iface: str) -> bool:
        self.stop_dhcp(iface)
        client = self.dhcp_client()
        pidf, _ = self._dhcp_paths(iface)
        env_prefix = ["env", f"MULTIWAN_RUN_DIR={self.run_dir}"]
        if client == "udhcpc":
            exe = ["udhcpc"] if self.r.which("udhcpc") else ["busybox", "udhcpc"]
            # -b: background quickly if no lease, -R: release on exit; no hostname is sent.
            args = env_prefix + exe + ["-i", iface, "-s", HOOK_PATH, "-p", pidf, "-b", "-R",
                                       "-t", "2", "-T", "2", "-A", "5"]
        elif client == "dhclient":
            conf = os.path.join(self.run_dir, "dhclient.conf")
            write_file(conf, "request subnet-mask, broadcast-address, routers, domain-name-servers;\n")
            args = env_prefix + ["dhclient", "-4", "-nw", "-cf", conf, "-sf", HOOK_PATH, "-pf", pidf,
                                 "-lf", os.path.join(self.run_dir, f"dhclient-{iface}.leases"), iface]
        elif client == "dhcpcd":
            conf = os.path.join(self.run_dir, "dhcpcd.conf")
            write_file(conf, "clientid\nipv4only\nnoipv4ll\nnogateway\nnohook resolv.conf\n"
                             "option domain_name_servers, routers, subnet_mask\n")
            args = env_prefix + ["dhcpcd", "-4", "-b", "-f", conf, "-c", HOOK_PATH, iface]
        else:
            self.log.error(f"{iface}: no DHCP client available (udhcpc/dhclient/dhcpcd)")
            return False
        res = self.r.run(args, timeout=20)
        if not res.ok:
            self.log.error(f"{iface}: {client} failed: {(res.err or res.out).strip()[:300]}")
        return res.ok

    def stop_dhcp(self, iface: str) -> None:
        pidf, lease = self._dhcp_paths(iface)
        if self._dhcp_client == "dhcpcd":
            self.r.run(["dhcpcd", "-x", iface], timeout=5)
        self._kill_pidfile(pidf)
        try:
            os.unlink(lease)
        except OSError:
            pass
        self.r.run(["ip", "-4", "addr", "flush", "dev", iface, "scope", "global"])

    def read_lease(self, iface: str) -> Optional[Lease]:
        _, lease = self._dhcp_paths(iface)
        kv = parse_kv(read_file(lease))
        try:
            ip, prefix, gw = kv["ip"], int(kv["prefix"]), kv["gateway"]
        except (KeyError, ValueError):
            return None
        if not ip or not gw or not (0 < prefix <= 32):
            return None
        dns = [d for d in kv.get("dns", "").split() if d]
        try:
            ts = float(kv.get("ts", "0"))
        except ValueError:
            ts = 0.0
        return Lease(ip=ip, prefix=prefix, gateway=gw, dns=dns, ts=ts)

    def iface_has_ip(self, iface: str, ip: str) -> bool:
        if self.r.dry_run:
            return True
        res = self.r.run(["ip", "-4", "-o", "addr", "show", "dev", iface])
        return res.ok and f" {ip}/" in res.out

    # -- helpers ------------------------------------------------------------
    def _kill_pidfile(self, pidf: str, timeout: float = 3.0) -> None:
        pid = read_pidfile(pidf)
        if pid_alive(pid) and not self.r.dry_run:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + timeout
            while pid_alive(pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            if pid_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        try:
            os.unlink(pidf)
        except OSError:
            pass

    def release_from_other_managers(self, iface: str) -> None:
        """Make sure no other manager fights over this interface."""
        if self.r.which("nmcli"):
            self.r.run(["nmcli", "device", "set", iface, "managed", "no"], timeout=10)

    def teardown(self, iface: str) -> None:
        self.stop_dhcp(iface)
        self.stop_supplicant(iface)
