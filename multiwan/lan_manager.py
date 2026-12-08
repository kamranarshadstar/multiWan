"""LAN side: static IPv4 on the Ethernet port + an eth0-scoped dnsmasq (DHCP + DNS)."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from typing import List, Optional

import ipaddress
import json
import re
import shutil

from .config import DEFAULT_LAN_CIDR, Config, valid_iface
from .dhcp import conf_file_of, dnsmasq_dhcp_lines, parse_dnsmasq_conf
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


def effective_ranges(cfg: Config, dhcp: Optional[dict]) -> List[tuple]:
    if dhcp and dhcp.get("range_start") and dhcp.get("range_end"):
        c = Config(lan_iface=cfg.lan_iface, lan_cidr=cfg.lan_cidr,
                   dhcp_range=f"{dhcp['range_start']},{dhcp['range_end']}")
        return c.effective_dhcp_ranges()
    return cfg.effective_dhcp_ranges()


def build_dnsmasq_conf(cfg: Config, servers_file: str, leases_file: str,
                       dhcp_only: bool = False, client_dns: Optional[List[str]] = None,
                       dhcp: Optional[dict] = None, log_queries: bool = False) -> str:
    """dnsmasq scoped to the LAN port. ``dhcp_only`` disables its DNS server (port=0) when
    another program already owns port 53; clients are then given the upstream DNS directly.
    ``dhcp`` holds the user's DHCP settings from the Web UI (range, lease time, DNS, fixed IPs)."""
    mask = str(cfg.lan_network.netmask)
    settings = dict(dhcp or {})
    settings.setdefault("lease_time", cfg.dhcp_lease_time)
    if not settings.get("lease_time"):
        settings["lease_time"] = cfg.dhcp_lease_time
    ranges = dnsmasq_dhcp_lines(settings, effective_ranges(cfg, dhcp), mask)
    custom_dns = settings.get("dns_mode") == "custom" and settings.get("dns_servers")
    lines = [
        "# Managed by multiwan -- scoped to the LAN interface only",
        f"interface={cfg.lan_iface}",
        "bind-interfaces",
        f"listen-address={cfg.lan_ip}",
    ]
    if dhcp_only:
        dns = ",".join(custom_dns or lan_reachable_dns(cfg, client_dns or []))
        lines += ["port=0", f"dhcp-option=option:dns-server,{dns}"]
    else:
        lines += [
            "no-resolv",
            "no-hosts",
            f"servers-file={servers_file}",
            "domain-needed",
            "bogus-priv",
            "stop-dns-rebind",
            "rebind-localhost-ok",
            "cache-size=1000",
            *(["log-queries"] if log_queries else []),  # DNS answers -> names in the connection log
            f"dhcp-option=option:dns-server,{','.join(custom_dns or [cfg.lan_ip])}",
        ]
    lines += [
        *ranges,
        f"dhcp-option=option:router,{cfg.lan_ip}",
        "dhcp-authoritative",
        f"dhcp-leasefile={leases_file}",
        "",
    ]
    return "\n".join(lines)


_SS_USER_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


def _local_host(local: str) -> str:
    host = local.rsplit(":", 1)[0]
    return host.split("%", 1)[0].strip("[]")


def port_listeners(runner: Runner, port: int, udp: bool = True, addresses: Optional[List[str]] = None,
                   exclude_pids: Optional[List[int]] = None) -> List[tuple]:
    """[(process name, pid, local address)] listening on a local port. With ``addresses``, only
    sockets bound to one of them or to a wildcard count (127.0.0.53 does not block 192.168.50.254)."""
    res = runner.run(["ss", "-H", "-lnp" + ("u" if udp else "t"), f"sport = :{port}"], timeout=5)
    wild = {"0.0.0.0", "*", ""}
    out = []
    for line in res.out.splitlines():
        toks = line.split()
        local = toks[3] if len(toks) > 3 else "?"
        if addresses is not None and _local_host(local) not in wild | set(addresses):
            continue
        for name, pid in _SS_USER_RE.findall(line) or [("unknown process", "0")]:
            if exclude_pids and int(pid) in exclude_pids:
                continue
            out.append((name, int(pid), local))
    return out


def _unit_of(pid: int) -> str:
    unit = ""
    for cg in read_file(f"/proc/{pid}/cgroup").splitlines():
        last = cg.rsplit("/", 1)[-1]
        if last.endswith(".service"):
            unit = last
    return unit


def port_owners(runner: Runner, port: int, udp: bool = True, addresses: Optional[List[str]] = None,
                exclude_pids: Optional[List[int]] = None) -> List[str]:
    """Describe processes listening on a local port, e.g. 'unbound (pid 945, unbound.service) on
    192.168.50.254:53'."""
    out = []
    for name, pid, local in port_listeners(runner, port, udp, addresses, exclude_pids):
        unit = _unit_of(pid)
        out.append(f"{name} (pid {pid}{', ' + unit if unit else ''}) on {local}")
    return sorted(set(out))


def lan_reachable_dns(cfg: Config, servers: List[str]) -> List[str]:
    """DNS servers LAN devices can actually reach. Upstream Wi-Fi DNS is usually the access
    point (e.g. 192.168.1.1), a private address the firewall blocks for forwarded LAN
    traffic, so those are replaced by fallback_dns."""
    from .net_engine import blocked_for_lan
    ok = [s for s in servers if not blocked_for_lan(s, cfg.lan_cidr)]
    return ok or list(cfg.fallback_dns)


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
        self.err_path = os.path.join(cfg.run_dir, "dnsmasq.err")
        self.proc: Optional[subprocess.Popen] = None
        self.current_dns: List[str] = []
        self.dhcp_only = False
        self.problem = ""
        self.fail_count = 0
        self.next_start = 0.0
        self.started_at = 0.0
        self._restart_now = False
        self.external = False
        self.external_detail = ""
        self._checked_external = False
        self.dns_on_lan_ip = False
        self.external_dhcp: dict = {}
        self.dhcp: Optional[dict] = None
        self.log_queries = False
        self.takeover_path = os.path.join(cfg.state_dir, "lan_takeover.json")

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
            if self.dhcp_only and not self.dns_on_lan_ip:
                self._restart_now = True  # DNS servers are in the DHCP options: regenerate
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            else:
                self.proc.send_signal(signal.SIGHUP)  # re-reads servers-file
        self.log.info(f"upstream DNS: {', '.join(dns)}")

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _kill_orphans(self) -> None:
        """Stop dnsmasq instances left over from an earlier multiwan run (same config file)."""
        res = self.r.run(["pgrep", "-f", f"dnsmasq .*-C {self.conf_path}"], timeout=5)
        mine = self.proc.pid if self.proc else -1
        for tok in res.out.split():
            if tok.isdigit() and int(tok) != mine:
                try:
                    os.kill(int(tok), signal.SIGTERM)
                    self.log.warning(f"stopped leftover dnsmasq pid {tok}")
                except OSError:
                    pass

    def _detect_external_lan_services(self) -> bool:
        """Another DHCP server already serves this LAN port (e.g. an existing router setup):
        leave LAN DHCP/DNS to it instead of running a second, conflicting DHCP server."""
        dhcp = port_owners(self.r, 67, udp=True, addresses=[self.cfg.lan_ip])
        if not dhcp:
            return False
        if self.took_over():
            # the user chose MultiWAN for LAN DHCP/DNS: stop the old services again if they came back
            try:
                units = self._external_units()
            except RuntimeError:
                units = []
            ok, msg = self._stop_external(units or self.took_over().get("units", []))
            self.log.warning(f"LAN services taken over earlier were running again; {msg}")
            if ok:
                return False
        dns = sorted(set(port_owners(self.r, 53, True, [self.cfg.lan_ip]) +
                         port_owners(self.r, 53, False, [self.cfg.lan_ip])))
        lst = port_listeners(self.r, 67, udp=True, addresses=[self.cfg.lan_ip])
        name, pid, _ = lst[0] if lst else ("unknown", 0, "")
        info = {"server": name, "pid": pid, "unit": _unit_of(pid) if pid else ""}
        if name == "dnsmasq" and pid:
            conf = conf_file_of(pid)
            if conf:
                info.update(parse_dnsmasq_conf(conf))
        self.external_dhcp = info
        self.external = True
        self.problem = ""
        self.external_detail = (f"LAN DHCP already served by {'; '.join(dhcp)}"
                                + (f"; DNS by {'; '.join(dns)}" if dns else "; no DNS server on the LAN address")
                                + ". MultiWAN does not run its own DHCP/DNS on this port.")
        self.log.warning(self.external_detail)
        return True

    def _diagnose_exit(self) -> None:
        err = read_file(self.err_path)
        code = self.proc.returncode if self.proc else "?"
        if "listening socket" in err and "in use" in err and not self.dhcp_only:
            lan = [self.cfg.lan_ip]
            owners = sorted(set(port_owners(self.r, 53, True, lan) + port_owners(self.r, 53, False, lan)))
            who = "; ".join(owners) or "another program"
            self.dhcp_only = True
            self.dns_on_lan_ip = bool(owners)
            self.problem = (f"DNS port 53 on {self.cfg.lan_ip} is used by {who}. Running dnsmasq for DHCP only; "
                            + ("LAN devices use that DNS server." if owners
                               else "LAN devices get the upstream DNS servers directly."))
            self.log.warning(self.problem)
            self.fail_count = 0
            return
        if "DHCP" in err and "in use" in err:
            who = "; ".join(port_owners(self.r, 67, udp=True)) or "another program"
            self.problem = (f"DHCP port 67 is used by {who}. LAN devices cannot get addresses until "
                            "it is stopped (it is another DHCP server on this machine).")
        else:
            last = err.strip().splitlines()[-1] if err.strip() else "no output"
            self.problem = f"dnsmasq exited with code {code}: {last}"
        self.fail_count += 1
        delay = min(60, 2 ** self.fail_count)
        self.next_start = time.monotonic() + delay
        self.log.error(f"{self.problem} (retry in {delay}s)")

    def ensure_dnsmasq(self) -> bool:
        if self.running():
            return True
        if self.proc is not None:
            if self._restart_now:
                self._restart_now = False
            else:
                self._diagnose_exit()
            self.proc = None
        if time.monotonic() < self.next_start:
            return False
        if self.external:
            return True
        if not self.r.dry_run and not self._checked_external:
            self._checked_external = True
            self._kill_orphans()
            if self._detect_external_lan_services():
                return True
        if not self.r.which("dnsmasq"):
            return False
        os.makedirs(self.cfg.state_dir, exist_ok=True)
        if not os.path.exists(self.servers_path):
            write_file(self.servers_path, build_servers_file(self.current_dns or self.cfg.fallback_dns))
        client_dns = [self.cfg.lan_ip] if self.dns_on_lan_ip else self.current_dns
        write_file(self.conf_path, build_dnsmasq_conf(self.cfg, self.servers_path, self.leases_path,
                                                      self.dhcp_only, client_dns, self.dhcp, self.log_queries))
        if self.r.dry_run:
            return True
        test = self.r.run(["dnsmasq", "--test", "-C", self.conf_path])
        if not test.ok:
            self.problem = f"dnsmasq config test failed: {(test.err or test.out).strip()}"
            self.log.error(self.problem)
            self.next_start = time.monotonic() + 60
            return False
        self._kill_orphans()
        # O_APPEND: the connection log trims this file while dnsmasq keeps writing to it
        fd = os.open(self.err_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_APPEND, 0o600)
        with os.fdopen(fd, "w") as err:
            self.proc = subprocess.Popen(
                ["dnsmasq", "-k", "-C", self.conf_path, "--log-facility=-"],
                stdout=subprocess.DEVNULL, stderr=err,
            )
        self.started_at = time.monotonic()
        mode = "DHCP only" if self.dhcp_only else "DHCP + DNS"
        self.log.info(f"dnsmasq started on {self.cfg.lan_iface} ({self.cfg.lan_ip}, {mode}) pid {self.proc.pid}")
        return True

    # ------------------------------------------------- take over / give back
    def took_over(self) -> dict:
        """The record of an earlier takeover ({} if MultiWAN never took over the LAN services)."""
        try:
            return json.loads(read_file(self.takeover_path) or "{}")
        except ValueError:
            return {}

    def _external_units(self) -> List[str]:
        """systemd units of whatever serves DHCP (port 67) and DNS (port 53) on the LAN address."""
        lan = [self.cfg.lan_ip]
        pids = [pid for _, pid, _ in port_listeners(self.r, 67, True, lan) + port_listeners(self.r, 53, True, lan)
                + port_listeners(self.r, 53, False, lan) if pid]
        units, missing = [], []
        for pid in sorted(set(pids)):
            unit = _unit_of(pid)
            if unit and unit != "multiwan.service":
                if unit not in units:
                    units.append(unit)
            elif not unit:
                missing.append(pid)
        if missing:
            raise RuntimeError(f"process(es) {missing} serve the LAN but are not systemd services; "
                               "stop them by hand, then try again")
        return units

    def _ports_free(self) -> bool:
        lan = [self.cfg.lan_ip]
        mine = [self.proc.pid] if self.running() else []
        return not (port_listeners(self.r, 67, True, lan, mine) or port_listeners(self.r, 53, True, lan, mine)
                    or port_listeners(self.r, 53, False, lan, mine))

    def _stop_external(self, units: List[str]) -> tuple:
        for u in units:
            res = self.r.run(["systemctl", "disable", "--now", u], timeout=60)
            if not res.ok:
                return False, f"could not stop {u}: {(res.err or res.out).strip()[:200]}"
        deadline = time.monotonic() + 10
        while not self._ports_free() and time.monotonic() < deadline:
            time.sleep(0.2)
        if not self._ports_free():
            return False, "stopped " + ", ".join(units) + " but something still uses port 53 or 67 on the LAN"
        return True, "stopped and disabled " + ", ".join(units)

    def imported_settings(self) -> dict:
        """DHCP settings of the existing LAN service, in the Web UI's format (not yet validated)."""
        ext = self.external_dhcp
        out: dict = {"dns_mode": "router", "dns_servers": [], "static_leases": ext.get("static_leases") or []}
        ranges = ext.get("ranges") or []
        if ranges:
            parts = [p.strip() for p in re.split(r"[–-]", ranges[0]) if p.strip()]
            if len(parts) == 2:
                out["range_start"], out["range_end"] = parts
        if ext.get("lease_time"):
            out["lease_time"] = ext["lease_time"]
        return out

    def take_over(self) -> tuple:
        """Stop the existing LAN DHCP/DNS services and let MultiWAN's dnsmasq do both.

        Copies the old lease file first so devices keep their addresses. Returns (ok, message)."""
        if not self.external:
            return False, "MultiWAN already serves DHCP and DNS on the LAN"
        if self.r.dry_run or not self.r.which("systemctl"):
            return False, "taking over needs systemd"
        try:
            units = self._external_units()
        except RuntimeError as exc:
            return False, str(exc)
        old_leases = self.external_dhcp.get("lease_file") or ""
        if old_leases and os.path.isfile(old_leases) and self.lease_count() == 0:
            os.makedirs(os.path.dirname(self.leases_path), exist_ok=True)
            shutil.copyfile(old_leases, self.leases_path)
        ok, msg = self._stop_external(units)
        if not ok:
            self._start_units(units)  # leave the LAN as it was
            return False, msg + "; the old services were started again"
        write_file(self.takeover_path, json.dumps({"units": units, "at": time.time(),
                                                   "server": self.external_dhcp.get("server", "")}) + "\n")
        self.external, self.external_dhcp, self.external_detail = False, {}, ""
        self.dhcp_only = self.dns_on_lan_ip = False
        self.problem, self.fail_count, self.next_start = "", 0, 0.0
        self._checked_external = True
        self.log.info(f"took over LAN DHCP and DNS: {msg}; MultiWAN's dnsmasq now serves both")
        return True, f"{msg}. MultiWAN's dnsmasq now hands out addresses and answers DNS on {self.cfg.lan_ip}."

    def _start_units(self, units: List[str]) -> None:
        for u in units:
            self.r.run(["systemctl", "enable", "--now", u], timeout=60)

    def give_back(self) -> tuple:
        """Undo take_over: stop MultiWAN's dnsmasq and start the old services again."""
        rec = self.took_over()
        if not rec:
            return False, "MultiWAN never took over the LAN services, so there is nothing to give back"
        units = rec.get("units") or []
        self.stop()
        self._start_units(units)
        try:
            os.unlink(self.takeover_path)
        except OSError:
            pass
        deadline = time.monotonic() + 10
        lan = [self.cfg.lan_ip]
        while not port_listeners(self.r, 67, True, lan) and time.monotonic() < deadline:
            time.sleep(0.2)
        self.next_start = 0.0
        self._checked_external = True
        self._detect_external_lan_services()  # hand control to them right away
        self.log.info("gave LAN DHCP and DNS back to " + ", ".join(units))
        return True, "started " + ", ".join(units) + " again; MultiWAN no longer runs DHCP/DNS on the LAN"

    def retry_full_dns(self) -> None:
        """Port 53 was freed (e.g. by the conflict guard): leave DHCP-only mode."""
        if not self.dhcp_only:
            return
        self.dhcp_only = self.dns_on_lan_ip = False
        self.problem = ""
        if self.running():
            self._restart_now = True
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.next_start = 0.0
        self.log.info("DNS port 53 is free again; dnsmasq restarting with DNS")

    def set_query_log(self, on: bool) -> None:
        """Log DNS answers (for names in the connection log); restarts dnsmasq if it changes."""
        if on == self.log_queries:
            return
        self.log_queries = on
        if self.running():
            self._restart_now = True
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.log.info(f"DNS answer logging {'on' if on else 'off'}; dnsmasq restarting")

    def apply_dhcp_settings(self, settings: dict) -> None:
        """New DHCP settings from the Web UI: regenerate and restart our dnsmasq if it runs."""
        self.dhcp = settings
        if self.running():
            self._restart_now = True
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.log.info("DHCP settings changed; dnsmasq restarting")

    def dhcp_status(self) -> dict:
        """What actually serves DHCP on the LAN right now, for the Web UI."""
        if self.external:
            ext = dict(self.external_dhcp)
            return {"mode": "external", "lan_iface": self.cfg.lan_iface, "lan_cidr": self.cfg.lan_cidr,
                    "server": ext.pop("server", "?"), "pid": ext.pop("pid", 0), "unit": ext.pop("unit", ""),
                    "effective": ext, "lease_file": ext.get("lease_file", "")}
        d = dict(self.dhcp or {})
        rng = effective_ranges(self.cfg, d) if self.cfg.lan_cidr != "auto" else []
        dns = d.get("dns_servers") if d.get("dns_mode") == "custom" else \
            ([self.cfg.lan_ip] if not self.dhcp_only or self.dns_on_lan_ip
             else lan_reachable_dns(self.cfg, self.current_dns))
        return {"mode": "multiwan" if self.running() else "stopped", "lan_iface": self.cfg.lan_iface,
                "took_over": self.took_over().get("units", []),
                "lan_cidr": self.cfg.lan_cidr, "server": "dnsmasq (MultiWAN)",
                "pid": self.proc.pid if self.running() else 0, "unit": "multiwan.service",
                "effective": {"ranges": [f"{a} – {b}" for a, b in rng],
                              "lease_time": d.get("lease_time") or self.cfg.dhcp_lease_time,
                              "router": self.cfg.lan_ip, "dns": dns or [],
                              "static_leases": d.get("static_leases") or []},
                "lease_file": self.leases_path, "problem": self.problem}

    def healthy(self) -> bool:
        """Running for a few seconds = it bound its sockets successfully."""
        if self.external:
            return True
        ok = self.running() and time.monotonic() - self.started_at > 3
        if ok and self.fail_count:
            self.fail_count = 0
        if ok and self.problem and not self.dhcp_only:
            self.problem = ""
        return ok

    def status(self) -> str:
        if self.r.dry_run:
            return "dry-run"
        if self.external:
            return self.external_detail
        mode = "DHCP only" if self.dhcp_only else "DHCP + DNS"
        state = f"running ({mode})" if self.running() else "not running"
        return f"{state} on {self.cfg.lan_iface}; {self.lease_count()} LAN lease(s)" + \
            (f". {self.problem}" if self.problem else "")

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
