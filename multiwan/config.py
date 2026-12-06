"""Static router configuration (file-based). Wi-Fi credentials live in SQLite."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Dict, List

IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")

DEFAULT_CONFIG_PATH = "/etc/multiwan/multiwan.json"
DEFAULT_LAN_CIDR = "192.168.50.254/24"


def valid_iface(name: str) -> bool:
    return bool(IFACE_RE.match(name or ""))


@dataclass
class Config:
    # LAN side
    lan_iface: str = "auto"  # "auto" = detect the physical Ethernet port
    # "auto": keep a static address already on the LAN port, else DEFAULT_LAN_CIDR.
    lan_cidr: str = "auto"
    dhcp_range: str = ""  # "start,end" -- derived from lan_cidr when empty
    dhcp_lease_time: str = "12h"
    fallback_dns: List[str] = field(default_factory=lambda: ["1.1.1.1", "9.9.9.9"])

    # Web UI (bound ONLY to the LAN IP; never 0.0.0.0)
    ui_port: int = 8080

    # Paths
    db_path: str = "/var/lib/multiwan/multiwan.db"
    state_dir: str = "/var/lib/multiwan"
    run_dir: str = "/run/multiwan"
    sysfs_net: str = "/sys/class/net"

    # WAN behaviour
    exclude_ifaces: List[str] = field(default_factory=list)
    max_wans: int = 16
    randomize_mac_on_start: bool = True
    dhcp_client: str = "auto"  # auto | udhcpc | dhclient | dhcpcd
    health_targets: List[str] = field(default_factory=lambda: ["1.1.1.1:443", "9.9.9.9:443"])
    health_interval_sec: int = 30
    # Weighted round-robin: give adapters with better signal / more spare speed more new
    # connections. False = plain equal round-robin.
    weighted_balancing: bool = True
    health_fail_threshold: int = 3
    drain_timeout_sec: int = 120
    dhcp_timeout_sec: int = 45
    default_assoc_timeout_sec: int = 30
    # Per-driver association timeouts (mixed vendors). Keys are kernel driver names.
    driver_assoc_timeouts: Dict[str, int] = field(
        default_factory=lambda: {
            "rtl88xxau": 60,
            "rtl8812au": 60,
            "88XXau": 60,
            "rtl8821cu": 50,
            "rtw88_8821cu": 50,
            "rtw88_8822bu": 50,
            "rtw89_8852be": 45,
            "mt76x2u": 40,
            "mt7921u": 40,
            "ath9k_htc": 40,
            "iwlwifi": 25,
            "brcmfmac": 40,
        }
    )

    # Bootstrap
    auto_install: bool = True

    # Loop
    tick_sec: float = 1.0

    @property
    def lan_ip(self) -> str:
        return str(ipaddress.ip_interface(self.lan_cidr).ip)

    @property
    def lan_network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_interface(self.lan_cidr).network

    def effective_dhcp_range(self) -> tuple:
        if self.dhcp_range:
            start, end = [x.strip() for x in self.dhcp_range.split(",")[:2]]
            return start, end
        net = self.lan_network
        if net.prefixlen == 24:
            base = int(net.network_address)
            return str(ipaddress.IPv4Address(base + 100)), str(ipaddress.IPv4Address(base + 250))
        size = net.num_addresses
        start = ipaddress.IPv4Address(int(net.network_address) + max(2, size // 4))
        end = ipaddress.IPv4Address(int(net.broadcast_address) - 1)
        return str(start), str(end)

    def effective_dhcp_ranges(self) -> list:
        """DHCP pool(s), split around the router's own address so it is never handed out."""
        start, end = (int(ipaddress.IPv4Address(x)) for x in self.effective_dhcp_range())
        me = int(ipaddress.IPv4Address(self.lan_ip))
        pieces = [(start, end)] if not start <= me <= end else [(start, me - 1), (me + 1, end)]
        return [(str(ipaddress.IPv4Address(a)), str(ipaddress.IPv4Address(b))) for a, b in pieces if a <= b]

    def assoc_timeout(self, driver: str) -> int:
        return int(self.driver_assoc_timeouts.get(driver, self.default_assoc_timeout_sec))

    def validate(self) -> None:
        if self.lan_iface != "auto" and not valid_iface(self.lan_iface):
            raise ValueError(f"invalid lan_iface {self.lan_iface!r}")
        if self.lan_iface.startswith("wl"):
            raise ValueError("LAN interface must not be a Wi-Fi interface")
        if self.lan_cidr != "auto":
            iface = ipaddress.ip_interface(self.lan_cidr)
            if iface.version != 4:
                raise ValueError("lan_cidr must be IPv4")
            if str(iface.ip) == "0.0.0.0" or iface.ip == iface.network.network_address:
                raise ValueError("lan_cidr must be a concrete host address")
        for name in self.exclude_ifaces:
            if not valid_iface(name):
                raise ValueError(f"invalid exclude_ifaces entry {name!r}")
        if not 1 <= int(self.ui_port) <= 65535:
            raise ValueError("ui_port out of range")

    def to_dict(self) -> dict:
        return asdict(self)


def load_config(path: str | None = None) -> Config:
    path = path or os.environ.get("MULTIWAN_CONFIG", DEFAULT_CONFIG_PATH)
    data: dict = {}
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    known = {f for f in Config.__dataclass_fields__}
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    cfg = Config(**data)
    cfg.validate()
    return cfg
