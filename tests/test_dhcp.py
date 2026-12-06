import json

import pytest

from multiwan.config import Config
from multiwan.dhcp import parse_dnsmasq_conf, parse_leases, validate_dhcp
from multiwan.lan_manager import build_dnsmasq_conf

LAN = "192.168.50.254/24"


def test_validate_good_and_defaults():
    c = validate_dhcp({}, LAN)
    assert c["range_start"] == "" and c["lease_time"] == "12h" and c["dns_mode"] == "router"
    c = validate_dhcp({"range_start": "192.168.50.20", "range_end": "192.168.50.60", "lease_time": "1D",
                       "dns_mode": "custom", "dns_servers": "1.1.1.1, 9.9.9.9",
                       "static_leases": [{"mac": "AA-BB-CC-DD-EE-FF", "ip": "192.168.50.190", "name": "opnsense"}]}, LAN)
    assert c["lease_time"] == "1d" and c["dns_servers"] == ["1.1.1.1", "9.9.9.9"]
    assert c["static_leases"] == [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.190", "name": "opnsense"}]


@pytest.mark.parametrize("bad, msg", [
    ({"range_start": "192.168.50.20"}, "both"),
    ({"range_start": "10.0.0.1", "range_end": "10.0.0.9"}, "not a usable address"),
    ({"range_start": "192.168.50.90", "range_end": "192.168.50.10"}, "after"),
    ({"lease_time": "forever"}, "lease time"),
    ({"lease_time": "30s"}, "at least"),
    ({"dns_mode": "custom", "dns_servers": ""}, "1 to 4"),
    ({"dns_mode": "custom", "dns_servers": "dns.google"}, "not an IPv4"),
    ({"static_leases": [{"mac": "zz", "ip": "192.168.50.5"}]}, "MAC"),
    ({"static_leases": [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.254"}]}, "router's own"),
    ({"static_leases": [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.5"},
                        {"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.6"}]}, "duplicate"),
    ({"static_leases": [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.5", "name": "a b\ninjected"}]}, "letters"),
])
def test_validate_rejects(bad, msg):
    with pytest.raises(ValueError, match=msg):
        validate_dhcp(bad, LAN)


def test_conf_uses_settings():
    cfg = Config(lan_iface="enp0s25", lan_cidr=LAN)
    s = validate_dhcp({"range_start": "192.168.50.20", "range_end": "192.168.50.60", "lease_time": "1h",
                       "dns_mode": "custom", "dns_servers": ["9.9.9.9"],
                       "static_leases": [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.190", "name": "box"}]}, LAN)
    conf = build_dnsmasq_conf(cfg, "/s", "/l", dhcp=s)
    assert "dhcp-range=192.168.50.20,192.168.50.60,255.255.255.0,1h" in conf
    assert "dhcp-host=aa:bb:cc:dd:ee:ff,192.168.50.190,box" in conf
    assert "dhcp-option=option:dns-server,9.9.9.9" in conf
    assert "dhcp-range=192.168.50.100,192.168.50.250,255.255.255.0,12h" in build_dnsmasq_conf(cfg, "/s", "/l")


def test_parse_leases_and_conf(tmp_path):
    lf = tmp_path / "leases"
    lf.write_text("1796636428 00:a0:98:67:23:e6 192.168.50.190 OPNsense 01:00:a0:98:67:23:e6\n"
                  "0 aa:bb:cc:dd:ee:ff 192.168.50.20 * *\n")
    leases = parse_leases(str(lf))
    assert [l["ip"] for l in leases] == ["192.168.50.20", "192.168.50.190"]
    assert leases[0]["expires"] is None and leases[0]["name"] == "" and leases[1]["name"] == "OPNsense"
    conf = tmp_path / "dnsmasq.conf"
    conf.write_text("port=0\ninterface=enp0s25\ndhcp-range=192.168.50.190,192.168.50.190,255.255.255.0,12h\n"
                    "dhcp-option=option:router,192.168.50.254\ndhcp-option=option:dns-server,192.168.50.254\n"
                    "dhcp-host=d4:ca:6d:0d:e3:e5,192.168.50.190\n# dhcp-range=1.2.3.4,1.2.3.5\n"
                    "dhcp-leasefile=/var/lib/misc/dnsmasq.lan-router.leases\n")
    info = parse_dnsmasq_conf(str(conf))
    assert info["ranges"] == ["192.168.50.190 – 192.168.50.190"] and info["lease_time"] == "12h"
    assert info["router"] == "192.168.50.254" and info["dns"] == ["192.168.50.254"]
    assert info["lease_file"] == "/var/lib/misc/dnsmasq.lan-router.leases"
    assert info["static_leases"] == [{"mac": "d4:ca:6d:0d:e3:e5", "ip": "192.168.50.190", "name": ""}]


def test_real_lan_router_conf_if_present():
    import os
    p = "/etc/lan-router/dnsmasq.conf"
    if not os.path.exists(p):
        pytest.skip("no lan-router on this machine")
    info = parse_dnsmasq_conf(p)
    assert info["ranges"] and info["router"]


def test_dhcp_api(tmp_path):
    import http.client
    import threading
    from multiwan.db import Database
    from multiwan.web_ui import make_server
    db = Database(str(tmp_path / "d.db"))
    db.init_schema()
    srv = make_server(db, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    hdr = {"Content-Type": "application/json", "X-Requested-With": "multiwan"}

    def req(method, body=None):
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.request(method, "/api/dhcp", body=json.dumps(body) if body is not None else None, headers=hdr)
        r = c.getresponse()
        return r.status, json.loads(r.read())

    assert req("POST", {})[0] == 503  # daemon has not published the LAN yet
    lf = tmp_path / "leases"
    lf.write_text("0 aa:bb:cc:dd:ee:ff 192.168.50.20 laptop *\n")
    db.set_state("dhcp", {"mode": "multiwan", "lan_cidr": LAN, "lease_file": str(lf), "effective": {}})
    st, body = req("POST", {"lease_time": "2h", "static_leases": [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.50.20"}]})
    assert st == 200 and db.get_dhcp_config()["lease_time"] == "2h"
    st, body = req("POST", {"lease_time": "nope"})
    assert st == 400 and "lease time" in body["error"]
    st, body = req("GET")
    assert body["leases"][0]["name"] == "laptop" and body["settings"]["static_leases"][0]["ip"] == "192.168.50.20"
    srv.shutdown()
