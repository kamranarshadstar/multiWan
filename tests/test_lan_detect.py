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
    cfg = Config(sysfs_net=str(s), lan_iface="enx00e04c680001", db_path=str(tmp_path / "d.db"),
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
