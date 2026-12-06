import os
import subprocess

from multiwan.config import Config
from multiwan.wifi_manager import (HOOK_PATH, WifiManager, build_wpa_conf, freq_to_channel,
                                   is_valid_local_unicast, parse_iw_link, random_mac, wpa_psk_hex)
from tests.fakes import FakeRunner, NullLog


def test_random_mac_is_local_unicast():
    seen = set()
    for _ in range(2000):
        m = random_mac()
        b0 = int(m[:2], 16)
        assert b0 & 0x02 and not b0 & 0x01 and is_valid_local_unicast(m)
        seen.add(m)
    assert len(seen) > 1990
    assert not is_valid_local_unicast("01:00:5e:00:00:01")
    assert not is_valid_local_unicast("00:11:22:33:44:55")


def test_psk_derivation_ieee_vector():
    assert wpa_psk_hex("IEEE", "password") == \
        "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"


def test_wpa_conf_hex_encodes_and_restricts_band():
    conf = build_wpa_conf("/run/x", 'my "net"', "pa$$\"word", "5ghz")
    assert 'my "net"'.encode().hex() in conf
    assert "pa$$" not in conf
    assert "freq_list=5180" in conf and "2412" not in conf
    open_conf = build_wpa_conf("/run/x", "open", "", "any")
    assert "key_mgmt=NONE" in open_conf and "freq_list" not in open_conf


def test_parse_iw_link():
    text = """Connected to aa:bb:cc:dd:ee:ff (on wlan0)
\tSSID: Upstream
\tfreq: 5180.0
\tRX: 1 bytes (1 packets)
\tsignal: -61 dBm
\ttx bitrate: 433.3 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 1
"""
    info = parse_iw_link(text)
    assert info == {"connected": True, "bssid": "aa:bb:cc:dd:ee:ff", "ssid": "Upstream", "freq_mhz": 5180,
                    "signal_dbm": -61, "tx_bitrate": "433.3 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 1", "link_mbps": 433.3,
                    "channel": 36}
    assert parse_iw_link("Not connected.") == {"connected": False}
    assert freq_to_channel(2437) == 6 and freq_to_channel(5745) == 149 and freq_to_channel(2484) == 14


def _mk(sysfs, name, phy=None, wireless=True, driver="mt7921u"):
    d = sysfs / name
    d.mkdir()
    (d / "address").write_text("00:11:22:33:44:55\n")
    if wireless:
        (d / "wireless").mkdir()
    if phy:
        (sysfs / f"_{phy}").mkdir(exist_ok=True)
        os.symlink(sysfs / f"_{phy}", d / "phy80211")
    (d / "device").mkdir()
    (sysfs / f"_drv_{driver}").mkdir(exist_ok=True)
    os.symlink(sysfs / f"_drv_{driver}", d / "device" / "driver")


def test_discover_skips_lan_nonwifi_and_virtual_siblings(tmp_path):
    sysfs = tmp_path / "net"
    sysfs.mkdir()
    _mk(sysfs, "eth0", wireless=False)
    _mk(sysfs, "wlan0", phy="phy0")
    _mk(sysfs, "wlan0sta1", phy="phy0")  # virtual STA on same radio
    _mk(sysfs, "wlx00c0ca", phy="phy1", driver="rtl88xxau")
    _mk(sysfs, "wlan9", phy="phy9")
    cfg = Config(sysfs_net=str(sysfs), exclude_ifaces=["wlan9"], run_dir=str(tmp_path / "run"))
    wm = WifiManager(cfg, FakeRunner(), NullLog())
    assert wm.discover() == ["wlan0", "wlx00c0ca"]
    assert wm.driver("wlx00c0ca") == "_drv_rtl88xxau"
    assert cfg.assoc_timeout("rtl88xxau") == 60 and cfg.assoc_timeout("nope") == 30


def _fake_ip(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "ip.log"
    (bindir / "ip").write_text(f"""#!/bin/sh
echo "$@" >> {log}
case "$*" in *"-o addr show"*) echo "3: wlan0    inet 192.168.1.23/24 brd 192.168.1.255 scope global wlan0";; esac
""")
    (bindir / "ip").chmod(0o755)
    return bindir, log


def test_dhcp_hook_udhcpc_and_dhclient(tmp_path):
    bindir, iplog = _fake_ip(tmp_path)
    run = tmp_path / "run"
    base = {"MULTIWAN_RUN_DIR": str(run), "MULTIWAN_HOOK_PATH": f"{bindir}:/usr/bin:/bin"}
    env = dict(base, interface="wlan0", ip="192.168.1.23", subnet="255.255.255.0",
               router="192.168.1.1 192.168.1.2", dns="192.168.1.1 9.9.9.9")
    assert subprocess.run(["sh", HOOK_PATH, "bound"], env=env).returncode == 0
    cfg = Config(run_dir=str(run))
    wm = WifiManager(cfg, FakeRunner(), NullLog())
    lease = wm.read_lease("wlan0")
    assert (lease.ip, lease.prefix, lease.gateway, lease.dns) == \
        ("192.168.1.23", 24, "192.168.1.1", ["192.168.1.1", "9.9.9.9"])
    assert "addr replace 192.168.1.23/255.255.255.0 brd + dev wlan0" in iplog.read_text()
    assert "route" not in iplog.read_text()  # never installs routes
    subprocess.run(["sh", HOOK_PATH, "deconfig"], env=dict(base, interface="wlan0"))
    assert wm.read_lease("wlan0") is None
    env = dict(base, reason="BOUND", interface="wlan0", new_ip_address="192.168.1.23",
               new_subnet_mask="255.255.255.0", new_routers="192.168.1.1",
               new_domain_name_servers="1.1.1.1")
    assert subprocess.run(["sh", HOOK_PATH], env=env).returncode == 0
    assert wm.read_lease("wlan0").dns == ["1.1.1.1"]
