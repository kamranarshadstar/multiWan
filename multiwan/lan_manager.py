"""LAN side: static IPv4 on the Ethernet port + an eth0-scoped dnsmasq (DHCP + DNS)."""

from __future__ import annotations

import os
import signal
import subprocess
from typing import List, Optional

from .config import Config
from .util import Runner, read_file, write_file


def build_dnsmasq_conf(cfg: Config, servers_file: str, leases_file: str) -> str:
    start, end = cfg.effective_dhcp_range()
    mask = str(cfg.lan_network.netmask)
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
        f"dhcp-range={start},{end},{mask},{cfg.dhcp_lease_time}",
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
