"""LAN DHCP settings (validated, stored in SQLite) and dnsmasq config/lease parsing."""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Dict, List

from .util import read_file

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
LEASE_RE = re.compile(r"^(\d+[smhdw]?|infinite)$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")

DEFAULTS: Dict[str, Any] = {
    "range_start": "",     # empty = derived from the LAN subnet (.100-.250 on a /24)
    "range_end": "",
    "lease_time": "12h",
    "dns_mode": "router",  # router = LAN IP (router's DNS); custom = dns_servers
    "dns_servers": [],
    "static_leases": [],   # [{"mac": "...", "ip": "...", "name": "..."}]
}


def validate_dhcp(data: Dict[str, Any], lan_cidr: str) -> Dict[str, Any]:
    """Return a clean settings dict or raise ValueError with a user-readable message."""
    net = ipaddress.ip_interface(lan_cidr).network
    router = str(ipaddress.ip_interface(lan_cidr).ip)
    out = dict(DEFAULTS)

    def lan_ip(v: str, what: str) -> str:
        try:
            ip = ipaddress.IPv4Address(str(v).strip())
        except ValueError:
            raise ValueError(f"{what}: '{v}' is not an IPv4 address")
        if ip not in net or ip in (net.network_address, net.broadcast_address):
            raise ValueError(f"{what}: {ip} is not a usable address in the LAN {net}")
        return str(ip)

    start, end = str(data.get("range_start") or "").strip(), str(data.get("range_end") or "").strip()
    if start or end:
        if not (start and end):
            raise ValueError("give both the first and the last address of the range, or neither")
        start, end = lan_ip(start, "Range start"), lan_ip(end, "Range end")
        if int(ipaddress.IPv4Address(start)) > int(ipaddress.IPv4Address(end)):
            raise ValueError("range start must not be after range end")
    out["range_start"], out["range_end"] = start, end

    lease = str(data.get("lease_time") or "12h").strip().lower()
    if not LEASE_RE.match(lease):
        raise ValueError("lease time must look like 30m, 12h, 7d, 3600 or 'infinite'")
    if lease != "infinite":
        secs = int(lease[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[lease[-1]] \
            if lease[-1].isalpha() else int(lease)
        if secs < 120:
            raise ValueError("lease time must be at least 2 minutes")
    out["lease_time"] = lease

    mode = str(data.get("dns_mode") or "router")
    if mode not in ("router", "custom"):
        raise ValueError("DNS mode must be 'router' or 'custom'")
    servers: List[str] = []
    if mode == "custom":
        raw = data.get("dns_servers") or []
        if isinstance(raw, str):
            raw = re.split(r"[\s,]+", raw)
        for s in raw:
            s = str(s).strip()
            if not s:
                continue
            try:
                servers.append(str(ipaddress.IPv4Address(s)))
            except ValueError:
                raise ValueError(f"DNS server '{s}' is not an IPv4 address")
        if not servers or len(servers) > 4:
            raise ValueError("custom DNS needs 1 to 4 server addresses")
        from .net_engine import blocked_for_lan
        for srv in servers:
            if blocked_for_lan(srv, lan_cidr):
                raise ValueError(f"DNS server {srv} is a private address outside the LAN; LAN devices "
                                 "are not allowed to reach those through the Wi-Fi adapters. Use a public "
                                 "DNS server (e.g. 1.1.1.1) or the router's own address.")
    out["dns_mode"], out["dns_servers"] = mode, servers

    statics, seen_mac, seen_ip = [], set(), set()
    for i, h in enumerate(data.get("static_leases") or [], 1):
        mac = str(h.get("mac", "")).strip().lower().replace("-", ":")
        if not MAC_RE.match(mac):
            raise ValueError(f"fixed address {i}: '{h.get('mac')}' is not a MAC address")
        ip = lan_ip(h.get("ip", ""), f"fixed address {i}")
        if ip == router:
            raise ValueError(f"fixed address {i}: {ip} is the router's own address")
        name = str(h.get("name") or "").strip()
        if name and not NAME_RE.match(name):
            raise ValueError(f"fixed address {i}: name may use letters, digits and '-' only")
        if mac in seen_mac or ip in seen_ip:
            raise ValueError(f"fixed address {i}: duplicate MAC or IP")
        seen_mac.add(mac)
        seen_ip.add(ip)
        statics.append({"mac": mac, "ip": ip, "name": name})
    if len(statics) > 256:
        raise ValueError("at most 256 fixed addresses")
    out["static_leases"] = statics
    return out


def parse_leases(path: str) -> List[Dict[str, Any]]:
    """dnsmasq lease file: '<expiry> <mac> <ip> <hostname|*> <client-id|*>' per line."""
    out = []
    for line in read_file(path).splitlines():
        f = line.split()
        if len(f) >= 4 and f[0].isdigit():
            out.append({"expires": int(f[0]) or None, "mac": f[1], "ip": f[2],
                        "name": "" if f[3] == "*" else f[3]})
    return sorted(out, key=lambda x: tuple(int(p) for p in x["ip"].split(".")) if x["ip"].count(".") == 3 else ())


def conf_file_of(pid: int) -> str:
    """The config file a running dnsmasq was started with."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            args = [a.decode(errors="replace") for a in fh.read().split(b"\0") if a]
    except OSError:
        return ""
    for i, a in enumerate(args):
        if a.startswith("--conf-file="):
            return a.split("=", 1)[1]
        if a in ("-C", "--conf-file") and i + 1 < len(args):
            return args[i + 1]
    return "/etc/dnsmasq.conf" if args and os.path.basename(args[0]) == "dnsmasq" else ""


def parse_dnsmasq_conf(path: str) -> Dict[str, Any]:
    """Pull the DHCP-relevant settings out of a dnsmasq config file (read-only view)."""
    info: Dict[str, Any] = {"conf_file": path, "ranges": [], "router": "", "dns": [], "static_leases": [],
                            "lease_file": "/var/lib/misc/dnsmasq.leases", "lease_time": ""}
    for raw in read_file(path).splitlines():
        line = raw.split("#", 1)[0].strip()
        if "=" not in line:
            continue
        key, val = (x.strip() for x in line.split("=", 1))
        parts = [p.strip() for p in val.split(",")]
        if key == "dhcp-range":
            ips = [p for p in parts if re.match(r"^\d+\.\d+\.\d+\.\d+$", p)]
            if len(ips) >= 2:
                info["ranges"].append(f"{ips[0]} – {ips[1]}")
            last = parts[-1]
            if LEASE_RE.match(last.lower()):
                info["lease_time"] = last
        elif key in ("dhcp-leasefile", "dhcp-lease-file"):
            info["lease_file"] = val
        elif key == "dhcp-option":
            if re.match(r"^(option:router|3)$", parts[0]):
                info["router"] = ",".join(parts[1:])
            elif re.match(r"^(option:dns-server|6)$", parts[0]):
                info["dns"] = parts[1:]
        elif key == "dhcp-host":
            mac = next((p for p in parts if MAC_RE.match(p.lower())), "")
            ip = next((p for p in parts if re.match(r"^\d+\.\d+\.\d+\.\d+$", p)), "")
            if mac or ip:
                info["static_leases"].append({"mac": mac, "ip": ip, "name": ""})
    return info


def dnsmasq_dhcp_lines(settings: Dict[str, Any], ranges: List[tuple], mask: str) -> List[str]:
    lines = [f"dhcp-range={a},{b},{mask},{settings['lease_time']}" for a, b in ranges]
    for h in settings.get("static_leases") or []:
        name = f",{h['name']}" if h.get("name") else ""
        lines.append(f"dhcp-host={h['mac']},{h['ip']}{name}")
    return lines
