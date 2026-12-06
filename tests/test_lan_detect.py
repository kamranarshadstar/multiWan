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
