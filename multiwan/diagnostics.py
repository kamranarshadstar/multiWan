"""Step-by-step diagnostics for one Wi-Fi WAN adapter and for the router as a whole.

Every probe is read-only and bounded by a short timeout. Each step returns
{"name", "status": ok|warn|fail|skip, "detail", "ms", "hint"} so the Web UI can show
exactly where a connection breaks and what to do about it.
"""

from __future__ import annotations

import os
import random
import re
import socket
import struct
import time
from typing import Callable, Dict, List, Optional

from .util import Runner, read_file

DNS_TEST_NAME = "example.com"


def step(name: str, status: str, detail: str, ms: float = 0.0, hint: str = "") -> Dict[str, object]:
    return {"name": name, "status": status, "detail": detail, "ms": round(ms, 1), "hint": hint}


def _timed(fn: Callable[[], object]):
    t = time.monotonic()
    try:
        return fn(), (time.monotonic() - t) * 1000, None
    except Exception as exc:  # probes report failures, never raise
        return None, (time.monotonic() - t) * 1000, exc


def build_dns_query(name: str, qid: int) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # recursion desired, 1 question
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)  # type A, class IN


def dns_query(server: str, name: str, source_ip: str = "", timeout: float = 2.0) -> int:
    """Send one A query; return the number of answers. Raises on timeout/error."""
    qid = random.randint(0, 0xFFFF)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        if source_ip:
            s.bind((source_ip, 0))
        s.sendto(build_dns_query(name, qid), (server, 53))
        data, _ = s.recvfrom(1500)
    rid, flags, _, ancount = struct.unpack("!HHHH", data[:8])
    if rid != qid:
        raise ValueError("mismatched DNS reply")
    rcode = flags & 0x000F
    if rcode:
        raise ValueError(f"DNS error code {rcode}")
    return ancount


def tcp_connect(source_ip: str, target: str, timeout: float = 3.0) -> None:
    host, _, port = target.rpartition(":")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.bind((source_ip, 0))
        s.connect((host, int(port)))


_PING_RTT = re.compile(r"= [\d.]+/([\d.]+)/")
_PING_LOSS = re.compile(r"(\d+)% packet loss")


def ping(runner: Runner, args: List[str]) -> Dict[str, Optional[float]]:
    res = runner.run(["ping", "-n", "-q", *args], timeout=10)
    rtt = _PING_RTT.search(res.out)
    loss = _PING_LOSS.search(res.out)
    return {"ok": res.ok, "rtt": float(rtt.group(1)) if rtt else None,
            "loss": float(loss.group(1)) if loss else None, "err": (res.err or res.out).strip()[-200:]}


def forward_blocks(runner: Runner, lan_iface: str, iface: str, minutes: int = 10) -> Optional[int]:
    """Count host-firewall (ufw/iptables LOG) drops of LAN -> ``iface`` forwarding in the kernel log."""
    res = runner.run(["journalctl", "-k", "-q", "-o", "cat", "--no-pager", "--since", f"-{minutes}min"], timeout=10)
    if not res.ok:
        return None
    return sum(1 for line in res.out.splitlines()
               if "BLOCK" in line and f"IN={lan_iface} " in line and f"OUT={iface} " in line)


def adapter_diagnostics(info: Dict[str, object], runner: Runner, wpa_state: Callable[[str], str],
                        route_ok: Callable[[], bool], health_targets: List[str],
                        lan_iface: str = "") -> List[Dict[str, object]]:
    """``info`` is a snapshot: iface, state, ipv4, gateway, dns (list), signal_dbm, freq_mhz, driver."""
    iface = str(info["iface"])
    ip, gw = str(info.get("ipv4") or ""), str(info.get("gateway") or "")
    dns = [d for d in info.get("dns") or [] if d]
    out: List[Dict[str, object]] = []

    st = wpa_state(iface)
    sig = info.get("signal_dbm")
    if st != "COMPLETED":
        out.append(step("Wi-Fi association", "fail", f"wpa_state={st}",
                        hint="Check the SSID/password in Settings and that the adapter is in range. "
                             "Use Reconnect to retry now."))
        return out
    detail = f"connected, {info.get('freq_mhz') or '?'} MHz, signal {sig if sig is not None else '?'} dBm"
    weak = isinstance(sig, (int, float)) and sig < -75
    out.append(step("Wi-Fi association", "warn" if weak else "ok", detail,
                    hint="Signal is weak: move the adapter or use a USB extension cable." if weak else ""))

    if not ip or not gw:
        out.append(step("DHCP lease", "fail", "no IPv4 address/gateway",
                        hint="The access point did not hand out an address. Use Reconnect; if it keeps "
                             "failing the AP may limit the number of clients or block this MAC."))
        return out
    out.append(step("DHCP lease", "ok", f"{ip} via gateway {gw}"))

    ok, ms, exc = _timed(route_ok)
    out.append(step("Routing table & rules", "ok" if ok else "fail",
                    "policy table, fwmark and source rules present" if ok else f"missing ({exc or 'not found'})", ms,
                    hint="" if ok else "Use 'Re-apply network rules' to rebuild them."))

    p = ping(runner, ["-c", "3", "-i", "0.3", "-W", "1", "-I", iface, gw])
    if p["ok"]:
        loss = p["loss"] or 0
        out.append(step("Gateway reachable", "warn" if loss else "ok",
                        f"{p['rtt']} ms average, {loss:.0f}% loss",
                        hint="Packet loss to the access point: interference or weak signal." if loss else ""))
    else:
        out.append(step("Gateway reachable", "warn", f"no ping reply from {gw}",
                        hint="Some access points do not answer ping; continue with the next tests."))

    if lan_iface:
        n = forward_blocks(runner, lan_iface, iface)
        if n is None:
            out.append(step("LAN forwarding", "skip", "kernel log not readable"))
        elif n:
            out.append(step("LAN forwarding", "fail",
                            f"host firewall dropped {n} LAN connection(s) to {iface} in the last 10 min",
                            hint="ufw/Docker block forwarding to this adapter. Use 'Re-apply network rules'; "
                                 "MultiWAN then adds 'ufw route allow' and DOCKER-USER rules for it."))
        else:
            out.append(step("LAN forwarding", "ok", f"no host-firewall drops {lan_iface} -> {iface}"))

    tcp_ok = False
    for t in health_targets:
        _, ms, exc = _timed(lambda t=t: tcp_connect(ip, t))
        if exc is None:
            out.append(step("Internet (TCP)", "ok", f"connected to {t} in {ms:.0f} ms", ms))
            tcp_ok = True
            break
    if not tcp_ok:
        out.append(step("Internet (TCP)", "fail", f"no TCP connection to {', '.join(health_targets)}",
                        hint="Associated and addressed but no internet: the network may need a captive-portal "
                             "login, or it blocks these targets."))

    servers = dns or ["1.1.1.1"]
    dns_res = []
    for srv in servers[:2]:
        n, ms, exc = _timed(lambda srv=srv: dns_query(srv, DNS_TEST_NAME, ip))
        dns_res.append((srv, n, ms, exc))
        if exc is None:
            break
    srv, n, ms, exc = dns_res[-1]
    out.append(step("DNS through this adapter", "ok" if exc is None else "warn",
                    f"{srv} answered {DNS_TEST_NAME} ({n} records) in {ms:.0f} ms" if exc is None
                    else f"{', '.join(s for s, *_ in dns_res)}: {exc}", ms,
                    hint="" if exc is None else "LAN DNS can still work via other servers; check the DNS tab of "
                                                "your existing DNS server if clients cannot resolve names."))

    if tcp_ok:
        m = ping(runner, ["-c", "1", "-W", "2", "-M", "do", "-s", "1472", "-I", ip, "1.1.1.1"])
        if m["ok"]:
            out.append(step("Path MTU", "ok", "1500-byte packets pass without fragmentation"))
        else:
            small = ping(runner, ["-c", "1", "-W", "2", "-M", "do", "-s", "1392", "-I", ip, "1.1.1.1"])
            out.append(step("Path MTU", "warn" if small["ok"] else "skip",
                            "1500 blocked, 1420 passes: path MTU is below 1500" if small["ok"]
                            else "ICMP echo to 1.1.1.1 not answered; MTU not measured",
                            hint="TCP MSS clamping is active, so most traffic is fine." if small["ok"] else ""))
    return out


def system_diagnostics(lan_iface: str, lan_ip: str, sysfs_net: str = "/sys/class/net",
                       proc_sys: str = "/proc/sys", db_path: str = "") -> List[Dict[str, object]]:
    out: List[Dict[str, object]] = []
    fwd = read_file(os.path.join(proc_sys, "net/ipv4/ip_forward"), "?")
    out.append(step("IPv4 forwarding", "ok" if fwd == "1" else "fail", f"ip_forward={fwd}",
                    hint="" if fwd == "1" else "Self-repair re-applies sysctls; or use 'Re-apply network rules'."))
    carrier = read_file(os.path.join(sysfs_net, lan_iface, "carrier"), "0")
    out.append(step("LAN cable", "ok" if carrier == "1" else "warn",
                    f"{lan_iface}: {'link up' if carrier == '1' else 'no cable / link down'}",
                    hint="" if carrier == "1" else "Plug the LAN device into the Ethernet port."))
    count = read_file(os.path.join(proc_sys, "net/netfilter/nf_conntrack_count"), "")
    cmax = read_file(os.path.join(proc_sys, "net/netfilter/nf_conntrack_max"), "")
    if count.isdigit() and cmax.isdigit() and int(cmax):
        pct = 100 * int(count) / int(cmax)
        out.append(step("Connection table", "ok" if pct < 80 else "warn", f"{count}/{cmax} ({pct:.0f}%)",
                        hint="" if pct < 80 else "Nearly full: new connections may be dropped."))
    if db_path:
        try:
            st = os.statvfs(os.path.dirname(db_path))
            free_mb = st.f_bavail * st.f_frsize / 1e6
            size_mb = sum(os.path.getsize(db_path + s) for s in ("", "-wal") if os.path.exists(db_path + s)) / 1e6
            out.append(step("Database storage", "ok" if free_mb > 100 else "warn",
                            f"database {size_mb:.1f} MB, {free_mb:.0f} MB free",
                            hint="" if free_mb > 100 else "Disk almost full: free some space."))
        except OSError as exc:
            out.append(step("Database storage", "warn", str(exc)))
    try:
        n = dns_query(lan_ip, DNS_TEST_NAME, timeout=2)
        out.append(step("LAN DNS server", "ok", f"{lan_ip} resolved {DNS_TEST_NAME} ({n} records)"))
    except Exception as exc:
        out.append(step("LAN DNS server", "warn", f"{lan_ip}: {exc}",
                        hint="LAN devices may not resolve names; check the DNS server on the LAN address."))
    return out


def summarize(steps: List[Dict[str, object]]) -> str:
    worst = "ok"
    for s in steps:
        if s["status"] == "fail":
            return "fail"
        if s["status"] == "warn":
            worst = "warn"
    return worst
