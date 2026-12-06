import shutil
import subprocess

import pytest

from multiwan.net_engine import WanSpec, build_route_batch, build_ruleset

WANS = [
    WanSpec("wlan0", 1, "192.168.1.20", 24, "192.168.1.1", balanced=True),
    WanSpec("wlx00c0ca1234", 2, "192.168.1.21", 24, "192.168.1.1", balanced=True),
    WanSpec("wlan2", 3, "192.168.1.22", 24, "192.168.1.1", balanced=False),  # draining
]


def test_balances_new_connections_only_across_active_wans():
    rs = build_ruleset("eth0", "10.50.0.1/24", WANS)
    assert "ct state new ct mark 0 ct mark set numgen inc mod 2 map { 0 : 100, 1 : 200 }" in rs
    assert "ct mark != 0 meta mark set ct mark" in rs
    assert "300" not in rs.split("chain mark_pre")[1].split("}")[1]
    # no per-packet balancing anywhere
    assert rs.count("numgen") == 1


def test_masquerade_per_wan_and_privacy_filter():
    rs = build_ruleset("eth0", "10.50.0.1/24", WANS)
    for w in WANS:
        assert f'oifname "{w.iface}" meta l4proto {{ tcp, udp }} masquerade to :32768-60999 random' in rs
    assert "meta pkttype { broadcast, multicast } drop" in rs
    assert 'iifname "wlan0" ip daddr 192.168.1.255 drop' in rs
    assert "meta l4proto { tcp, udp } accept" in rs
    assert "destination-unreachable" in rs  # PMTUD kept
    assert "bridge" not in rs


def test_firewall_blocks_wan_management():
    rs = build_ruleset("eth0", "10.50.0.1/24", WANS)
    inp = rs.split("chain input {")[1].split("}")[0]
    assert "iifname != @wan_ifs return" in inp and inp.strip().endswith("drop")
    assert "type filter hook forward priority filter; policy drop;" in rs


def test_no_wans_is_valid():
    rs = build_ruleset("eth0", "10.50.0.1/24", [])
    assert "numgen" not in rs and "set wan_ifs { type ifname; }" in rs


def test_rejects_injection_in_iface_name():
    with pytest.raises(ValueError):
        build_ruleset("eth0", "10.50.0.1/24", [WanSpec('wlan0"; flush ruleset', 1)])


def _nft_check_works():
    if not shutil.which("nft"):
        return False
    p = subprocess.run(["nft", "-c", "-f", "-"], input="table ip t_probe {}\n", capture_output=True, text=True)
    return p.returncode == 0


@pytest.mark.skipif(not _nft_check_works(), reason="nft -c not usable here")
@pytest.mark.parametrize("wans", [WANS, [], WANS[:1]])
def test_ruleset_passes_nft_check(wans):
    rs = build_ruleset("eth0", "10.50.0.1/24", wans)
    p = subprocess.run(["nft", "-c", "-f", "-"], input=rs, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


def test_route_batch():
    b = build_route_batch(WANS[1])
    assert "route add 192.168.1.0/24 dev wlx00c0ca1234 src 192.168.1.21 scope link table 200" in b
    assert "route add default via 192.168.1.1 dev wlx00c0ca1234 src 192.168.1.21 table 200" in b
    assert "rule add priority 1002 fwmark 200 lookup 200" in b
    assert "rule add priority 2002 from 192.168.1.21 lookup 200" in b


def test_stealth_parity_on_all_wans():
    from multiwan.net_engine import WanSpec, build_ruleset
    rs = build_ruleset("eth0", "192.168.50.254/24", [WanSpec(iface="wlan0", slot=1)])
    assert "oifname @wan_ifs ip ttl set 64" in rs
    assert 'iifname "eth0" oifname @wan_ifs ip daddr { 10.0.0.0/8' in rs
    assert rs.index("ip daddr { 10.0.0.0/8") < rs.index('iifname "eth0" oifname @wan_ifs accept')
