"""LAN side: static IPv4 on the Ethernet port + an eth0-scoped dnsmasq (DHCP + DNS)."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from typing import List, Optional

import ipaddress

from .config import DEFAULT_LAN_CIDR, Config, valid_iface
from .util import Runner, read_file, write_file

VIRTUAL_PREFIXES = ("lo", "wl", "veth", "docker", "br-", "virbr", "vnet", "tun", "tap", "wg",
                    "tailscale", "zt", "vmnet", "vboxnet", "ppp", "bond", "team", "dummy")
ARPHRD_ETHER = "1"


def ethernet_candidates(sysfs: str, exclude: List[str] = ()) -> List[str]:
    """Physical wired Ethernet ports: real device behind it, ARP type Ethernet, not Wi-Fi,
    not a bridge/bond/tunnel/container interface."""
    try:
        names = sorted(os.listdir(sysfs))
    except OSError:
        return []
    out = []
    for name in names:
        if name in exclude or not valid_iface(name) or name.startswith(VIRTUAL_PREFIXES):
            continue
        base = os.path.join(sysfs, name)
        if not os.path.exists(os.path.join(base, "device")):
            continue  # virtual interface (no hardware behind it)
        if read_file(os.path.join(base, "type")) != ARPHRD_ETHER:
            continue
        if any(os.path.exists(os.path.join(base, d))
               for d in ("wireless", "phy80211", "bridge", "bonding", "tun_flags")):
            continue
        out.append(name)
    return out


def has_carrier(sysfs: str, name: str) -> bool:
    return read_file(os.path.join(sysfs, name, "carrier"), "0") == "1"


def detect_lan_iface(cfg: Config, runner: Runner, log=None, carrier_wait: float = 5.0) -> Optional[str]:
    """Pick the LAN Ethernet port automatically.

    Order: the port chosen last time (stable across reboots) -> a port with a cable
    plugged in -> first port by name. With several unplugged ports, links are brought up
    briefly so a just-connected cable can be seen.
    """
    sysfs = cfg.sysfs_net
    cands = ethernet_candidates(sysfs, list(cfg.exclude_ifaces))
    if not cands:
        return None
    saved = read_file(os.path.join(cfg.state_dir, "lan_iface"))
    if saved in cands:
        return saved
    if len(cands) > 1 and not any(has_carrier(sysfs, c) for c in cands) and not runner.dry_run:
        for c in cands:
            runner.run(["ip", "link", "set", "dev", c, "up"])
        deadline = time.monotonic() + carrier_wait
        while time.monotonic() < deadline and not any(has_carrier(sysfs, c) for c in cands):
            time.sleep(0.2)
    with_cable = [c for c in cands if has_carrier(sysfs, c)]
    choice = (with_cable or cands)[0]
    if log:
        log.info(f"auto-detected LAN Ethernet port {choice} (candidates: {', '.join(cands)}"
                 f"{'; cable detected' if with_cable else '; no cable detected yet'})")
    return choice


def parse_ipv4_addrs(ip_o_output: str) -> List[tuple]:
    """Parse `ip -4 -o addr show` into [(cidr, is_dynamic)]."""
    out = []
    for line in ip_o_output.splitlines():
        toks = line.split()
        if "inet" in toks:
            cidr = toks[toks.index("inet") + 1]
            out.append((cidr, "dynamic" in toks))
    return out


def choose_lan_cidr(cfg: Config, runner: Runner, log=None) -> tuple:
    """Pick the LAN address for lan_cidr="auto". Returns (cidr, source).

    1. the address chosen on an earlier start (stable across reboots);
    2. a static IPv4 address already configured on the LAN port (keep the user's setup);
    3. DEFAULT_LAN_CIDR (192.168.50.254/24).
    An address handed out by another DHCP server on the LAN ("dynamic") is NOT adopted:
    running a second DHCP server on that network would conflict.
    """
    saved = read_file(os.path.join(cfg.state_dir, "lan_cidr"))
    if saved and _usable_cidr(saved):
        return saved, "remembered from first start"
    if not runner.dry_run:
        res = runner.run(["ip", "-4", "-o", "addr", "show", "dev", cfg.lan_iface])
        addrs = parse_ipv4_addrs(res.out) if res.ok else []
        static = [c for c, dyn in addrs if not dyn and _usable_cidr(c)]
        if static:
            return static[0], "existing address on the port"
        dynamic = [c for c, dyn in addrs if dyn]
        if dynamic and log:
            log.warning(f"{cfg.lan_iface} got {dynamic[0]} from another DHCP server on the LAN; "
                        f"not reusing it (two DHCP servers would conflict) -- using {DEFAULT_LAN_CIDR}. "
                        "Turn off DHCP on the other device.")
    return DEFAULT_LAN_CIDR, "default"


def _usable_cidr(cidr: str) -> bool:
    try:
        i = ipaddress.ip_interface(cidr)
    except ValueError:
        return False
    return (i.version == 4 and 16 <= i.network.prefixlen <= 30 and not i.ip.is_link_local
            and not i.ip.is_loopback and i.ip not in (i.network.network_address, i.network.broadcast_address))


def remember_lan_cidr(cfg: Config, cidr: str) -> None:
    try:
        write_file(os.path.join(cfg.state_dir, "lan_cidr"), cidr + "\n")
    except OSError:
        pass


def remember_lan_iface(cfg: Config, name: str) -> None:
    try:
        write_file(os.path.join(cfg.state_dir, "lan_iface"), name + "\n")
    except OSError:
        pass


def build_dnsmasq_conf(cfg: Config, servers_file: str, leases_file: str) -> str:
    mask = str(cfg.lan_network.netmask)
    ranges = [f"dhcp-range={a},{b},{mask},{cfg.dhcp_lease_time}" for a, b in cfg.effective_dhcp_ranges()]
    return "\n".join([
        "# Managed by multiwan -- scoped to the LAN interface only",
        f"interface={cfg.lan_iface}",
        "bind-interfaces",
        f"listen-address={cfg.lan_ip}",
        "no-resolv",
        "no-hosts",
        f"servers-file={servers_file}",
        "domain-needed",
        "bogus-priv",
        "stop-dns-rebind",
        "rebind-localhost-ok",
        "cache-size=1000",
        *ranges,
        f"dhcp-option=option:router,{cfg.lan_ip}",
        f"dhcp-option=option:dns-server,{cfg.lan_ip}",
        "dhcp-authoritative",
        f"dhcp-leasefile={leases_file}",
        "",
    ])


def build_servers_file(dns: List[str]) -> str:
    return "".join(f"server={d}\n" for d in dns)


class LanManager:
    def __init__(self, cfg: Config, runner: Runner, log):
        self.cfg = cfg
        self.r = runner
        self.log = log
        self.conf_path = os.path.join(cfg.run_dir, "dnsmasq.conf")
        self.servers_path = os.path.join(cfg.run_dir, "dnsmasq-servers.conf")
        self.leases_path = os.path.join(cfg.state_dir, "dnsmasq.leases")
        self.proc: Optional[subprocess.Popen] = None
        self.current_dns: List[str] = []

    def configure_interface(self) -> bool:
        iface = self.cfg.lan_iface
        if not self.r.dry_run and not os.path.exists(os.path.join(self.cfg.sysfs_net, iface)):
            self.log.error(f"LAN interface {iface} not found")
            return False
        if self.r.which("nmcli"):
            self.r.run(["nmcli", "device", "set", iface, "managed", "no"], timeout=10)
        self.r.run(["ip", "link", "set", "dev", iface, "up"])
        res = self.r.run(["ip", "-4", "addr", "replace", self.cfg.lan_cidr, "dev", iface])
        if not res.ok:
            self.log.error(f"failed to set {self.cfg.lan_cidr} on {iface}: {res.err.strip()}")
            return False
        return True

    def has_ip(self) -> bool:
        if self.r.dry_run:
            return True
        res = self.r.run(["ip", "-4", "-o", "addr", "show", "dev", self.cfg.lan_iface])
        return res.ok and f" {self.cfg.lan_cidr} " in res.out

    def set_upstream_dns(self, dns: List[str]) -> None:
        dns = [d for d in dns if d] or list(self.cfg.fallback_dns)
        if dns == self.current_dns and os.path.exists(self.servers_path):
            return
        write_file(self.servers_path, build_servers_file(dns))
        self.current_dns = dns
        if self.running():
            self.proc.send_signal(signal.SIGHUP)  # re-reads servers-file
        self.log.info(f"dnsmasq upstream DNS: {', '.join(dns)}")

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def ensure_dnsmasq(self) -> bool:
        if self.running():
            return True
        if self.proc is not None:
            self.log.error(f"dnsmasq exited with code {self.proc.returncode}; restarting")
            self.proc = None
        if not self.r.which("dnsmasq"):
            return False
        os.makedirs(self.cfg.state_dir, exist_ok=True)
        if not os.path.exists(self.servers_path):
            write_file(self.servers_path, build_servers_file(self.current_dns or self.cfg.fallback_dns))
        write_file(self.conf_path, build_dnsmasq_conf(self.cfg, self.servers_path, self.leases_path))
        if self.r.dry_run:
            return True
        test = self.r.run(["dnsmasq", "--test", "-C", self.conf_path])
        if not test.ok:
            self.log.error(f"dnsmasq config test failed: {(test.err or test.out).strip()}")
            return False
        self.proc = subprocess.Popen(
            ["dnsmasq", "-k", "-C", self.conf_path, "--log-facility=-"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.log.info(f"dnsmasq started on {self.cfg.lan_iface} ({self.cfg.lan_ip}) pid {self.proc.pid}")
        return True

    def lease_count(self) -> int:
        return len([l for l in read_file(self.leases_path).splitlines() if l.strip()])

    def stop(self) -> None:
        if self.running():
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
