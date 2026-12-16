import os

from multiwan.bootstrap import persist_nm_unmanaged
from multiwan.config import Config
from multiwan.daemon import Router
from multiwan.db import Database
from multiwan.lan_manager import detect_lan_iface, ethernet_candidates, remember_lan_iface
from tests.fakes import Clock, FakeLan, FakeNet, FakeRunner, FakeWifi, NullLog


def mk(sysfs, name, device=True, typ="1", carrier=None, extra=()):
    d = sysfs / name
    d.mkdir()
    (d / "type").write_text(typ + "\n")
    if device:
        (d / "device").mkdir()
    if carrier is not None:
        (d / "carrier").write_text(carrier + "\n")
    for e in extra:
        (d / e).mkdir()


def laptop_sysfs(tmp_path):
    s = tmp_path / "net"
    s.mkdir()
    mk(s, "lo", device=False, typ="772")
    mk(s, "wlp2s0", extra=("wireless",))           # built-in Wi-Fi
    mk(s, "wlx00c0ca1234", extra=("phy80211",))   # USB Wi-Fi
    mk(s, "docker0", device=False, extra=("bridge",))
    mk(s, "veth12ab", device=False)
    mk(s, "br0", device=False, extra=("bridge",))
    mk(s, "tailscale0", device=False, typ="65534")
    mk(s, "enp3s0", carrier="0")                  # on-board Ethernet, no cable
    mk(s, "enx00e04c680001", carrier="1")         # USB Ethernet with cable
    return s


def test_candidates_are_only_physical_ethernet(tmp_path):
    s = laptop_sysfs(tmp_path)
    assert ethernet_candidates(str(s)) == ["enp3s0", "enx00e04c680001"]
    assert ethernet_candidates(str(s), ["enp3s0"]) == ["enx00e04c680001"]


def test_prefers_cable_then_remembers_choice(tmp_path):
    s = laptop_sysfs(tmp_path)
    cfg = Config(sysfs_net=str(s), state_dir=str(tmp_path / "state"))
    r = FakeRunner()
    assert detect_lan_iface(cfg, r, carrier_wait=0) == "enx00e04c680001"
    remember_lan_iface(cfg, "enp3s0")
    assert detect_lan_iface(cfg, r, carrier_wait=0) == "enp3s0"  # stable across reboots


def test_single_port_without_cable_and_no_port(tmp_path):
    s = tmp_path / "net"
    s.mkdir()
    cfg = Config(sysfs_net=str(s), state_dir=str(tmp_path / "state"))
    assert detect_lan_iface(cfg, FakeRunner(), carrier_wait=0) is None
    mk(s, "eno1", carrier="0")
    assert detect_lan_iface(cfg, FakeRunner(), carrier_wait=0) == "eno1"


def test_nm_unmanaged_file_accumulates(tmp_path):
    conf_dir = tmp_path / "NetworkManager" / "conf.d"
    conf_dir.mkdir(parents=True)
    r = FakeRunner(which={"nmcli"})
    assert persist_nm_unmanaged(["enp3s0", "wlan0"], r, NullLog(), str(conf_dir))
    assert not persist_nm_unmanaged(["wlan0", "enp3s0"], r, NullLog(), str(conf_dir))
    assert persist_nm_unmanaged(["wlan1"], r, NullLog(), str(conf_dir))
    text = (conf_dir / "99-multiwan.conf").read_text()
    assert "unmanaged-devices=interface-name:enp3s0;interface-name:wlan0;interface-name:wlan1" in text
    assert ["nmcli", "general", "reload", "conf"] in r.history


def test_lan_port_vanishing_triggers_restart_to_switch(tmp_path):
    s = laptop_sysfs(tmp_path)
    cfg = Config(sysfs_net=str(s), lan_iface="enx00e04c680001", lan_cidr="192.168.50.254/24", db_path=str(tmp_path / "d.db"),
                 run_dir=str(tmp_path / "run"), state_dir=str(tmp_path))
    db = Database(cfg.db_path)
    db.init_schema()
    clock = Clock()
    r = Router(cfg, db, FakeRunner(), FakeWifi([]), FakeNet(), FakeLan(), NullLog(), clock=clock)
    r.lan_auto = True
    r.check_lan(clock())
    assert not r.restart_requested
    os.rename(s / "enx00e04c680001", tmp_path / "unplugged")
    for _ in range(5):
        clock.advance(5)
        r.check_lan(clock())
    assert r.restart_requested


class IpRunner(FakeRunner):
    def __init__(self, out):
        super().__init__()
        self.out = out

    def run(self, args, input=None, timeout=30):
        from multiwan.util import CmdResult
        return CmdResult(0, self.out, "")


STATIC = "2: enp3s0    inet 192.168.1.1/24 brd 192.168.1.255 scope global noprefixroute enp3s0\\       valid_lft forever preferred_lft forever\n"
DYNAMIC = "2: enp3s0    inet 10.0.0.57/24 brd 10.0.0.255 scope global dynamic noprefixroute enp3s0\\       valid_lft 86000sec preferred_lft 86000sec\n"
LINKLOCAL = "2: enp3s0    inet 169.254.10.2/16 brd 169.254.255.255 scope link enp3s0\n"


def _cfg(tmp_path):
    return Config(lan_iface="enp3s0", state_dir=str(tmp_path / "st"))


def test_lan_cidr_default(tmp_path):
    from multiwan.lan_manager import choose_lan_cidr
    assert choose_lan_cidr(_cfg(tmp_path), IpRunner("")) == ("192.168.50.254/24", "default")
    assert choose_lan_cidr(_cfg(tmp_path), IpRunner(LINKLOCAL))[0] == "192.168.50.254/24"


def test_lan_cidr_keeps_existing_static_and_remembers(tmp_path):
    from multiwan.lan_manager import choose_lan_cidr, remember_lan_cidr
    cfg = _cfg(tmp_path)
    cidr, src = choose_lan_cidr(cfg, IpRunner(STATIC))
    assert (cidr, src) == ("192.168.1.1/24", "existing address on the port")
    remember_lan_cidr(cfg, cidr)
    # after reboot the port has no address any more -- the remembered one is used
    assert choose_lan_cidr(cfg, IpRunner(""))[0] == "192.168.1.1/24"


def test_lan_cidr_ignores_address_from_other_dhcp_server(tmp_path):
    from multiwan.lan_manager import choose_lan_cidr
    log = NullLog()
    assert choose_lan_cidr(_cfg(tmp_path), IpRunner(DYNAMIC), log)[0] == "192.168.50.254/24"
    assert any("another DHCP server" in m for _, m in log.lines)


def test_upstream_overlapping_lan_is_reported(tmp_path):
    from multiwan.wifi_manager import Lease
    cfg = Config(lan_cidr="192.168.1.1/24", db_path=str(tmp_path / "d.db"), run_dir=str(tmp_path / "r"),
                 state_dir=str(tmp_path))
    db = Database(cfg.db_path)
    db.init_schema()
    db.set_wifi_config("Net", "password1", "5ghz", 86400, 900)
    clock = Clock()
    wifi = FakeWifi(["wlan0"])
    r = Router(cfg, db, FakeRunner(), wifi, FakeNet(), FakeLan(), NullLog(), clock=clock, health=lambda a: True)
    r.supervise_web_ui = lambda now: None
    wifi.leases["wlan0"] = Lease("192.168.1.20", 24, "192.168.1.1", [], 0)
    for _ in range(5):
        r.tick()
        clock.advance(1)
    assert "overlaps LAN" in r.adapters["wlan0"].last_error
    checks = {c["check_key"]: c for c in db.list_build_checks()}
    assert checks["lan_wan_overlap"]["status"] == "fail"


def test_dnsmasq_dhcp_only_conf():
    from multiwan.lan_manager import build_dnsmasq_conf
    cfg = Config(lan_iface="enp0s25", lan_cidr="192.168.50.254/24")
    conf = build_dnsmasq_conf(cfg, "/s", "/l", dhcp_only=True, client_dns=["1.1.1.1", "9.9.9.9"])
    assert "port=0" in conf and "dhcp-option=option:dns-server,1.1.1.1,9.9.9.9" in conf
    assert "servers-file" not in conf and "dhcp-option=option:router,192.168.50.254" in conf
    full = build_dnsmasq_conf(cfg, "/s", "/l")
    assert "port=0" not in full and "dhcp-option=option:dns-server,192.168.50.254" in full


def test_port_owners_parses_ss(tmp_path):
    from multiwan.lan_manager import port_owners
    out = ('UNCONN 0      0            0.0.0.0:53        0.0.0.0:*    users:(("named",pid=812,fd=7))\n'
           'UNCONN 0      0          127.0.0.53%lo:53    0.0.0.0:*    users:(("systemd-resolve",pid=600,fd=13))\n')
    owners = port_owners(IpRunner(out), 53)
    assert any(o.startswith("named (pid 812") and o.endswith("on 0.0.0.0:53") for o in owners)
    assert len(owners) == 2


class SsRunner(FakeRunner):
    def __init__(self, by_port):
        super().__init__(which={"dnsmasq"})
        self.by_port = by_port

    def run(self, args, input=None, timeout=30):
        from multiwan.util import CmdResult
        self.history.append(list(args))
        if args[0] == "ss":
            return CmdResult(0, self.by_port.get(args[-1], ""), "")
        return CmdResult(0, "", "")


LANROUTER_67 = 'UNCONN 0 0 0.0.0.0%enp0s25:67 0.0.0.0:* users:(("dnsmasq",pid=931,fd=4))\n'
LANROUTER_53 = ('UNCONN 0 0 192.168.50.254:53 0.0.0.0:* users:(("unbound",pid=945,fd=3))\n'
                'UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=323,fd=13))\n')


def test_existing_lan_router_is_left_alone(tmp_path):
    from multiwan.lan_manager import LanManager
    cfg = Config(lan_iface="enp0s25", lan_cidr="192.168.50.254/24", run_dir=str(tmp_path / "r"),
                 state_dir=str(tmp_path / "s"))
    r = SsRunner({"sport = :67": LANROUTER_67, "sport = :53": LANROUTER_53})
    lan = LanManager(cfg, r, NullLog())
    assert lan.ensure_dnsmasq() and lan.external and lan.healthy()
    assert lan.proc is None  # no second DHCP server started
    st = lan.status()
    assert "dnsmasq (pid 931" in st and "unbound (pid 945" in st and "systemd-resolve" not in st


def test_port_owner_address_filter():
    from multiwan.lan_manager import port_owners
    r = SsRunner({"sport = :53": LANROUTER_53})
    owners = port_owners(r, 53, addresses=["192.168.50.254"])
    assert len(owners) == 1 and owners[0].startswith("unbound (pid 945") and owners[0].endswith("on 192.168.50.254:53")
    assert port_owners(r, 53, addresses=["10.0.0.1"]) == []


class FwRunner(FakeRunner):
    def __init__(self, permanent=""):
        super().__init__(which={"firewall-cmd"})
        self.permanent = permanent

    def run(self, args, input=None, timeout=30):
        from multiwan.util import CmdResult
        self.history.append(list(args))
        a = " ".join(args)
        if "--state" in a:
            return CmdResult(0, "running\n", "")
        if "--get-zone-of-interface" in a:
            return CmdResult(0, "lan\n", "")
        if "--list-interfaces" in a:
            return CmdResult(0, self.permanent, "")
        return CmdResult(0, "success\n", "")


def test_firewalld_zone_is_made_permanent():
    from multiwan.bootstrap import persist_firewalld_zone
    r = FwRunner()
    assert persist_firewalld_zone("enp0s25", r, NullLog()) == "lan"
    assert ["firewall-cmd", "--permanent", "--zone=lan", "--change-interface=enp0s25"] in r.history
    r2 = FwRunner(permanent="enp0s25\n")
    persist_firewalld_zone("enp0s25", r2, NullLog())
    assert not any("--change-interface=enp0s25" in c for c in r2.history)


class FwUfwRunner(FwRunner):
    def run(self, args, input=None, timeout=30):
        from multiwan.util import CmdResult
        if args[0] == "ufw":
            self.history.append(list(args))
            return CmdResult(0, "Status: active\n" if args[1] == "status" else "Rule added\n", "")
        if any("--query-port" in a for a in args):
            self.history.append(list(args))
            return CmdResult(1, "no\n", "")
        return super().run(args, input, timeout)


def test_web_ui_port_opened_in_firewalld_and_ufw():
    from multiwan.bootstrap import open_lan_tcp_port
    r = FwUfwRunner()
    r._which |= {"ufw"}
    assert open_lan_tcp_port("enp0s25", "192.168.50.254", 8080, r, NullLog()) == ["firewalld zone 'lan'", "ufw"]
    assert ["firewall-cmd", "--zone=lan", "--add-port=8080/tcp"] in r.history
    assert ["firewall-cmd", "--permanent", "--zone=lan", "--add-port=8080/tcp"] in r.history
    assert ["ufw", "allow", "in", "on", "enp0s25", "to", "192.168.50.254", "port", "8080", "proto", "tcp",
            "comment", "multiwan web ui"] in r.history


def test_dhcp_only_never_hands_out_blocked_private_dns():
    from multiwan.lan_manager import build_dnsmasq_conf, lan_reachable_dns
    cfg = Config(lan_iface="enp0s25", lan_cidr="192.168.50.254/24")
    # upstream AP DNS is private -> LAN devices could not reach it through the WAN
    assert lan_reachable_dns(cfg, ["192.168.1.1"]) == cfg.fallback_dns
    assert lan_reachable_dns(cfg, ["192.168.1.1", "8.8.8.8"]) == ["8.8.8.8"]
    assert lan_reachable_dns(cfg, ["192.168.50.2"]) == ["192.168.50.2"]  # on the LAN itself
    conf = build_dnsmasq_conf(cfg, "/s", "/l", dhcp_only=True, client_dns=["192.168.1.1"])
    assert "dhcp-option=option:dns-server,1.1.1.1,9.9.9.9" in conf


def test_custom_dns_must_be_reachable_from_lan():
    import pytest
    from multiwan.dhcp import validate_dhcp
    with pytest.raises(ValueError, match="private address outside the LAN"):
        validate_dhcp({"dns_mode": "custom", "dns_servers": "192.168.1.1"}, "192.168.50.254/24")
    ok = validate_dhcp({"dns_mode": "custom", "dns_servers": "1.1.1.1, 192.168.50.10"}, "192.168.50.254/24")
    assert ok["dns_servers"] == ["1.1.1.1", "192.168.50.10"]


class LanRouterMachine(FakeRunner):
    """lan-router's dnsmasq (DHCP, pid 931) and unbound (DNS, pid 945) as systemd services."""
    UNITS = {931: "lan-router.service", 945: "unbound.service"}

    def __init__(self, stop_fails=False):
        super().__init__(which={"dnsmasq", "systemctl"})
        self.running = set(self.UNITS.values())
        self.stop_fails = stop_fails

    def run(self, args, input=None, timeout=30):
        from multiwan.util import CmdResult
        self.history.append(list(args))
        if args[0] == "systemctl" and args[1] in ("disable", "enable"):
            if args[1] == "disable" and self.stop_fails:
                return CmdResult(1, "", "Access denied")
            (self.running.discard if args[1] == "disable" else self.running.add)(args[-1])
            return CmdResult(0, "", "")
        if args[0] == "ss":
            out = ""
            if args[-1] == "sport = :67" and "lan-router.service" in self.running:
                out += LANROUTER_67
            if args[-1] == "sport = :53":
                out += 'UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=323,fd=13))\n'
                if "unbound.service" in self.running:
                    out += 'UNCONN 0 0 192.168.50.254:53 0.0.0.0:* users:(("unbound",pid=945,fd=3))\n'
            return CmdResult(0, out, "")
        return CmdResult(0, "", "")


def _takeover_env(tmp_path, monkeypatch, **kw):
    import multiwan.lan_manager as lm
    monkeypatch.setattr(lm, "_unit_of", lambda pid: LanRouterMachine.UNITS.get(pid, ""))
    old_leases = tmp_path / "old.leases"
    old_leases.write_text("1796636428 00:a0:98:67:23:e6 192.168.50.190 OPNsense *\n")
    cfg = Config(lan_iface="enp0s25", lan_cidr="192.168.50.254/24", run_dir=str(tmp_path / "r"),
                 state_dir=str(tmp_path / "s"))
    r = LanRouterMachine(**kw)
    lan = lm.LanManager(cfg, r, NullLog())
    lan.ensure_dnsmasq()
    assert lan.external
    lan.external_dhcp.update({"ranges": ["192.168.50.190 – 192.168.50.190"], "lease_time": "12h",
                              "lease_file": str(old_leases),
                              "static_leases": [{"mac": "d4:ca:6d:0d:e3:e5", "ip": "192.168.50.190", "name": ""}]})
    return lan, r


def test_take_over_stops_old_services_and_keeps_leases(tmp_path, monkeypatch):
    from multiwan.dhcp import validate_dhcp
    lan, r = _takeover_env(tmp_path, monkeypatch)
    imported = validate_dhcp(lan.imported_settings(), "192.168.50.254/24")
    assert (imported["range_start"], imported["range_end"]) == ("192.168.50.190", "192.168.50.190")
    assert imported["static_leases"][0]["mac"] == "d4:ca:6d:0d:e3:e5"
    ok, msg = lan.take_over()
    assert ok, msg
    assert ["systemctl", "disable", "--now", "lan-router.service"] in r.history
    assert ["systemctl", "disable", "--now", "unbound.service"] in r.history
    assert not lan.external and lan.took_over()["units"] == ["lan-router.service", "unbound.service"]
    assert "192.168.50.190" in open(lan.leases_path).read()  # devices keep their addresses
    assert lan.dhcp_status()["took_over"] == ["lan-router.service", "unbound.service"]


def test_take_over_failure_restores_old_services(tmp_path, monkeypatch):
    lan, r = _takeover_env(tmp_path, monkeypatch, stop_fails=True)
    ok, msg = lan.take_over()
    assert not ok and "Access denied" in msg and lan.external
    assert not lan.took_over()


def test_give_back_restarts_old_services(tmp_path, monkeypatch):
    lan, r = _takeover_env(tmp_path, monkeypatch)
    assert lan.take_over()[0]
    ok, msg = lan.give_back()
    assert ok and r.running == {"lan-router.service", "unbound.service"}
    assert not lan.took_over()
    lan.ensure_dnsmasq()
    assert lan.external  # left in charge again
    assert not lan.give_back()[0]


class _FakeDnsmasq:
    """Stands in for the real dnsmasq process (the test must not start a real DNS server,
    and must pass on machines where dnsmasq is not installed)."""
    pid, returncode = 4242, None
    def poll(self): return self.returncode
    def terminate(self): self.returncode = -15
    def kill(self): self.returncode = -9
    def wait(self, timeout=None): return self.returncode
    def send_signal(self, sig): pass


def test_taken_over_services_are_stopped_again_if_they_return(tmp_path, monkeypatch):
    import multiwan.lan_manager as lm
    started = []
    monkeypatch.setattr(lm.subprocess, "Popen", lambda args, **kw: started.append(args) or _FakeDnsmasq())
    lan, r = _takeover_env(tmp_path, monkeypatch)
    assert lan.take_over()[0]
    r.running.add("unbound.service")
    r.running.add("lan-router.service")  # e.g. re-enabled by another tool, then a reboot
    lan._checked_external = False
    lan.ensure_dnsmasq()
    assert not lan.external and not r.running
    assert started and started[-1][0] == "dnsmasq"  # MultiWAN's own dnsmasq is (re)started instead
