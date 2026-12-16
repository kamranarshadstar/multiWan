"""MultiWAN against a real (simulated) network: real kernel, real nftables rules, real routes.

A LAN client, the router and three uplinks each live in their own network namespace, joined by
virtual cables (veth). The router is configured by MultiWAN's own NetEngine, exactly as the
daemon does it. See tests/netlab.py for the layout. Not Wi-Fi: the radios are out of scope here.

Needs root; skipped otherwise (GitHub runs it in its own job with sudo).
"""

from collections import Counter

import pytest

from tests import netlab as N
from tests.netlab import INTERNET, PORT, wan

WHY_NOT = N.available()
pytestmark = pytest.mark.skipif(WHY_NOT is not None, reason=f"network lab: {WHY_NOT}")

ALL = ("upA", "upB", "upC")


@pytest.fixture(scope="module")
def lab():
    with N.Lab() as lab:
        yield lab


@pytest.fixture
def net(lab):
    """Every test starts with all three cables plugged in."""
    for i in range(len(N.UPLINKS)):
        lab.ex("router", "ip", "link", "set", f"wlan{i}", "up")
    yield lab


def configure(lab, *wans):
    """Apply the WANs MultiWAN would use; routes of the others are removed, as the daemon does."""
    used = {w.slot for w in wans}
    for i in range(len(N.UPLINKS)):
        if i + 1 not in used:
            lab.engine.teardown_wan_routes(f"wlan{i}", i + 1)
    lab.configure(list(wans))


def uplinks(replies):
    assert all(not r.startswith("ERR") for r in replies), replies
    return Counter(N.Lab.uplink_of(r) for r in replies)


# ---------------------------------------------------------------- balancing
def test_new_connections_take_turns_across_uplinks(net):
    configure(net, wan(0), wan(1), wan(2))
    assert uplinks(net.tcp(30)) == {"upA": 10, "upB": 10, "upC": 10}


def test_weights_set_each_uplinks_share(net):
    configure(net, wan(0, weight=3), wan(1, weight=2), wan(2, weight=1))
    assert uplinks(net.tcp(60)) == {"upA": 30, "upB": 20, "upC": 10}


def test_uplink_taken_out_of_balancing_gets_no_new_connections(net):
    configure(net, wan(0), wan(1, balanced=False), wan(2))
    assert uplinks(net.tcp(20)) == {"upA": 10, "upC": 10}


def test_udp_is_balanced_too(net):
    configure(net, wan(0), wan(1), wan(2))
    replies = net.ask(op="udp", host=INTERNET, port=PORT, n=9)
    assert uplinks(replies) == {"upA": 3, "upB": 3, "upC": 3}


# ---------------------------------------------------------------- stickiness
def test_open_connection_stays_on_its_uplink(net):
    configure(net, wan(0), wan(1), wan(2))
    first = {i: net.ask(op="open", host=INTERNET, port=PORT, id=f"stay{i}") for i in range(3)}
    assert sorted(N.Lab.uplink_of(r) for r in first.values()) == list(ALL)
    uplinks(net.tcp(30))  # lots of new connections in between
    for i, hello in first.items():
        assert net.ask(op="send", id=f"stay{i}") == hello  # same uplink, same address and port
    # taking an uplink out of balancing does not move or break what is already open on it
    configure_keep = [wan(0, balanced=False), wan(1), wan(2)]
    net.engine.apply_ruleset(configure_keep, force=True)
    assert uplinks(net.tcp(10)) == {"upB": 5, "upC": 5}
    for i, hello in first.items():
        assert net.ask(op="send", id=f"stay{i}") == hello
        net.ask(op="close", id=f"stay{i}")


# ---------------------------------------------------------------- failures
def test_unplugged_uplink_loses_no_new_connections(net):
    configure(net, wan(0), wan(1), wan(2))
    net.ex("router", "ip", "link", "set", "wlan0", "down")
    # before MultiWAN reacts, its share falls through to the other uplinks instead of failing
    got = uplinks(net.tcp(12))
    assert set(got) <= {"upB", "upC"} and sum(got.values()) == 12
    # once MultiWAN drops it, the others share the new connections evenly
    configure(net, wan(1), wan(2))
    assert uplinks(net.tcp(20)) == {"upB": 10, "upC": 10}


def test_kill_connections_resets_only_that_uplinks_connections(net):
    configure(net, wan(0), wan(1), wan(2))
    hellos = {N.Lab.uplink_of(net.ask(op="open", host=INTERNET, port=PORT, id=f"kill{i}")): f"kill{i}"
              for i in range(3)}
    assert sorted(hellos) == list(ALL)
    net.engine.apply_ruleset([wan(0, balanced=False, kill_sec=30), wan(1), wan(2)], force=True)
    assert net.ask(op="send", id=hellos["upA"]).startswith("ERR")  # reset at once, no hanging
    for up in ("upB", "upC"):
        assert N.Lab.uplink_of(net.ask(op="send", id=hellos[up])) == up
    assert uplinks(net.tcp(10)) == {"upB": 5, "upC": 5}
    for conn in hellos.values():
        net.ask(op="close", id=conn)


# ---------------------------------------------------------------- address translation
def test_internet_sees_the_uplink_address_never_the_lan_address(net):
    configure(net, wan(0), wan(1), wan(2))
    for reply in net.tcp(9) + net.ask(op="udp", host=INTERNET, port=PORT, n=9):
        name, src_ip, src_port = reply.split()[:3]
        assert src_ip == N.uplink_ip(ALL.index(name))
        assert src_ip != N.CLIENT_IP
        assert 32768 <= int(src_port) <= 60999  # the router picks the port, not the device


def test_forwarded_packets_leave_with_a_normal_ttl(net):
    configure(net, wan(0), wan(1), wan(2))
    for reply in net.ask(op="udp", host=INTERNET, port=PORT, n=3):
        assert reply.split()[3] == "64"  # not 63: the hop through the router is not visible


# ---------------------------------------------------------------- firewall
def test_internet_side_cannot_reach_the_router(net):
    configure(net, wan(0), wan(1), wan(2))
    assert net.ask(op="try", host="192.168.77.1", port=N.ADMIN_PORT) == "ok"  # LAN can
    for i, up in enumerate(ALL):
        assert net.once(up, op="try", host=N.uplink_ip(i), port=N.ADMIN_PORT, timeout=1) != "ok"


def test_internet_side_cannot_reach_lan_devices(net):
    configure(net, wan(0), wan(1), wan(2))
    assert net.once("router", op="try", host=N.CLIENT_IP, port=N.CLIENT_PORT) == "ok"
    net.ex("upA", "ip", "route", "add", "192.168.77.0/24", "via", N.uplink_ip(0))
    try:  # even a neighbour that routes the LAN range at the router gets nowhere
        assert net.once("upA", op="try", host=N.CLIENT_IP, port=N.CLIENT_PORT, timeout=1) != "ok"
    finally:
        net.ex("upA", "ip", "route", "del", "192.168.77.0/24")


def test_lan_devices_cannot_reach_the_uplinks_own_networks(net):
    configure(net, wan(0), wan(1), wan(2))
    for i, up in enumerate(ALL):
        # the hotspot's own address answers the router itself ...
        assert net.once("router", op="try", host=N.uplink_gw(i), port=PORT) == "ok"
        # ... but LAN devices are kept out of the Wi-Fi networks MultiWAN joins
        assert net.ask(op="try", host=N.uplink_gw(i), port=PORT, timeout=1) != "ok"
