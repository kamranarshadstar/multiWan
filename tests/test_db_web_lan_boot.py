import http.client
import json
import threading

import pytest

from multiwan.bootstrap import SYSCTLS, Bootstrap, detect_pkg_manager
from multiwan.config import Config
from multiwan.db import Database
from multiwan.lan_manager import build_dnsmasq_conf
from multiwan.web_ui import check_bind_address, make_server
from tests.fakes import FakeRunner, NullLog


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "x.db"))
    d.init_schema()
    return d


def test_db_pragmas(db):
    c = db.conn()
    assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert c.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
    assert c.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert c.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL


def test_wifi_config_validation_and_keep_password(db):
    db.set_wifi_config("Net", "password123", "5ghz", 86400, 900)
    db.set_wifi_config("Net2", None, "any", 3600, 60)
    cfg = db.get_wifi_config()
    assert (cfg["ssid"], cfg["psk"], cfg["band"]) == ("Net2", "password123", "any")
    for bad in [("x" * 33, "password1", "5ghz", 86400, 0), ("n", "short", "5ghz", 86400, 0),
                ("n", "password1", "6ghz", 86400, 0), ("n", "password1", "5ghz", 30, 0)]:
        with pytest.raises(ValueError):
            db.set_wifi_config(*bad)


def test_concurrent_writers(tmp_path):
    path = str(tmp_path / "c.db")
    Database(path).init_schema()
    errors = []

    def worker(n):
        d = Database(path)
        try:
            for i in range(50):
                d.log("info", f"w{n}", f"msg {i}")
                d.upsert_adapter(f"wlan{n}", state="active", rx_bytes=i)
        except Exception as e:  # pragma: no cover
            errors.append(e)

    ts = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errors
    assert len(Database(path).recent_logs(1000)) == 200


def test_bind_address_guard():
    with pytest.raises(ValueError):
        check_bind_address("0.0.0.0", "eth0", ["10.50.0.1"])
    with pytest.raises(ValueError):
        check_bind_address("10.50.0.1", "wlan0", ["10.50.0.1"])
    with pytest.raises(ValueError):
        check_bind_address("192.168.1.20", "eth0", ["10.50.0.1"])
    check_bind_address("10.50.0.1", "eth0", ["10.50.0.1"])


@pytest.fixture
def server(db):
    srv = make_server(db, "127.0.0.1", 0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()


def _req(srv, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    return r.status, data


def test_web_ui_status_never_leaks_password(db, server):
    db.set_wifi_config("Net", "topsecretpw", "5ghz", 86400, 900)
    db.upsert_adapter("wlan0", state="active", ipv4="192.168.1.20", slot=1)
    st, data = _req(server, "GET", "/api/status")
    assert st == 200 and b"topsecretpw" not in data
    js = json.loads(data)
    assert js["wifi_config"]["psk_set"] is True and js["adapters"][0]["iface"] == "wlan0"
    st, html = _req(server, "GET", "/")
    assert st == 200 and b"MultiWAN Router" in html


def test_web_ui_post_requires_same_origin(db, server):
    body = {"ssid": "X", "psk": "password99", "band": "5ghz", "rotation_interval_sec": 86400, "stagger_sec": 600}
    st, _ = _req(server, "POST", "/api/wifi", body, {"Content-Type": "application/json"})
    assert st == 403
    hdr = {"Content-Type": "application/json", "X-Requested-With": "multiwan"}
    st, _ = _req(server, "POST", "/api/wifi", body, dict(hdr, Origin="http://evil.example"))
    assert st == 403
    st, _ = _req(server, "POST", "/api/wifi", body, hdr)
    assert st == 200 and db.get_wifi_config()["ssid"] == "X"
    st, data = _req(server, "POST", "/api/wifi", dict(body, psk="bad"), hdr)
    assert st == 400
    st, data = _req(server, "POST", "/api/actions", {"action": "rotate", "target": "wlan0"}, hdr)
    assert st == 200
    st, _ = _req(server, "POST", "/api/actions", {"action": "rm -rf", "target": "wlan0"}, hdr)
    assert st == 400
    st, _ = _req(server, "POST", "/api/actions", {"action": "diagnose", "target": "wlan0; reboot"}, hdr)
    assert st == 400
    st, _ = _req(server, "POST", "/api/actions", {"action": "diagnose", "target": "all"})
    assert st == 403  # CSRF header required
    st, data = _req(server, "GET", "/api/actions")
    assert [a["action"] for a in json.loads(data)] == ["rotate"]
    st, data = _req(server, "GET", "/api/live")
    assert st == 200 and "counters" in json.loads(data)


def test_actions_queue_dedup_and_claim(db):
    a = db.queue_action("diagnose", "all")
    assert db.queue_action("diagnose", "all") == a  # no duplicates while pending
    db.queue_action("reconnect", "wlan0")
    claimed = db.take_actions(exclude=("diagnose",))
    assert [c["action"] for c in claimed] == ["reconnect"]
    db.finish_action(claimed[0]["id"], True, {"x": 1})
    rows = {r["action"]: r for r in db.recent_actions()}
    assert rows["reconnect"]["status"] == "done" and rows["diagnose"]["status"] == "queued"
    db.reset_running_actions()
    assert all(r["status"] in ("done", "failed") for r in db.recent_actions())


def test_live_payload_reads_counters(tmp_path, db):
    from multiwan.web_ui import live_payload
    for i, (rx, tx) in {"wlan0": (100, 200), "eth0": (5, 6)}.items():
        d = tmp_path / "net" / i / "statistics"
        d.mkdir(parents=True)
        (d / "rx_bytes").write_text(f"{rx}\n")
        (d / "tx_bytes").write_text(f"{tx}\n")
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "arp").write_text("IP address HW type Flags HW address Mask Device\n"
                                      "10.0.0.5 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n"
                                      "10.0.0.6 0x1 0x0 00:00:00:00:00:00 * eth0\n")
    db.upsert_adapter("wlan0", state="active", present=1)
    p = live_payload(db, "eth0", str(tmp_path / "net"), str(proc))
    assert p["counters"]["wlan0"] == {"rx": 100, "tx": 200} and p["counters"]["eth0"]["tx"] == 6
    assert p["lan_clients"] == [{"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:ff"}]


def test_index_page_is_served(db, server):
    st, html = _req(server, "GET", "/")
    assert st == 200 and b'data-tab="diagnostics"' in html


def test_dnsmasq_conf_scoped_to_lan():
    cfg = Config(lan_iface="eth0", lan_cidr="192.168.50.254/24")
    conf = build_dnsmasq_conf(cfg, "/run/s", "/var/l")
    assert "interface=eth0\nbind-interfaces\nlisten-address=192.168.50.254" in conf
    assert "dhcp-range=192.168.50.100,192.168.50.250,255.255.255.0,12h" in conf
    assert "dhcp-option=option:router,192.168.50.254" in conf
    # router address inside the pool is carved out
    cfg2 = Config(lan_iface="eth0", lan_cidr="192.168.1.150/24")
    assert cfg2.effective_dhcp_ranges() == [("192.168.1.100", "192.168.1.149"), ("192.168.1.151", "192.168.1.250")]


def test_config_rejects_wifi_lan():
    with pytest.raises(ValueError):
        Config(lan_iface="wlan0").validate()


def test_sysctls_and_missing_packages(tmp_path, db):
    proc = tmp_path / "proc"
    for k, _ in SYSCTLS:
        p = proc.joinpath(*k.split("."))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("0")
    r = FakeRunner(which={"apt-get", "ip", "nft", "iw"})
    b = Bootstrap(db, r, NullLog(), auto_install=False, proc_sys=str(proc),
                  sysctl_file=str(tmp_path / "99-multiwan.conf"))
    assert detect_pkg_manager(r) == "apt"
    res = b.ensure_packages()
    assert res["iproute2"] and not res["dnsmasq"]
    checks = {c["check_key"]: c for c in db.list_build_checks()}
    assert checks["pkg:dnsmasq"]["status"] == "fail" and "dnsmasq-base" in checks["pkg:dnsmasq"]["detail"]
    assert b.apply_sysctls() and b.check_sysctls()
    assert (proc / "net/ipv4/ip_forward").read_text() == "1"
    assert "net.ipv4.conf.all.rp_filter = 2" in (tmp_path / "99-multiwan.conf").read_text()


def test_web_ui_reports_version(db, server):
    import multiwan
    st, data = _req(server, "GET", "/api/version")
    assert st == 200 and json.loads(data)["version"] == multiwan.__version__
    st, data = _req(server, "GET", "/api/status")
    assert json.loads(data)["build"]["version"] == multiwan.__version__


def test_update_settings_api(db, server):
    hdr = {"Content-Type": "application/json", "X-Requested-With": "multiwan"}
    st, _ = _req(server, "POST", "/api/update/settings", {"auto": False, "window": "02:00-04:00"}, hdr)
    assert st == 200
    st, data = _req(server, "GET", "/api/update")
    js = json.loads(data)
    assert js["settings"]["auto"] is False and js["settings"]["window"] == "02:00-04:00"
    st, _ = _req(server, "POST", "/api/update/settings", {"auto": True, "window": "soon"}, hdr)
    assert st == 400
    st, _ = _req(server, "POST", "/api/update/settings", {"auto": True, "window": "any"})  # no CSRF header
    assert st == 403
    st, _ = _req(server, "POST", "/api/actions", {"action": "update_install"}, hdr)
    assert st == 200
    st, _ = _req(server, "POST", "/api/actions", {"action": "update_force"}, hdr)
    assert st == 200
    # the test-results gate is on by default; it and the channel can be changed
    assert json.loads(_req(server, "GET", "/api/update")[1])["settings"]["require_tests"] is True
    st, _ = _req(server, "POST", "/api/update/settings", {"auto": True, "window": "any", "require_tests": False,
                                                           "channel": "stable"}, hdr)
    assert st == 200
    s = json.loads(_req(server, "GET", "/api/update")[1])["settings"]
    assert s["require_tests"] is False and s["channel"] == "stable"
    st, _ = _req(server, "POST", "/api/update/settings", {"auto": True, "window": "any", "channel": "nightly"}, hdr)
    assert st == 400
    st, _ = _req(server, "POST", "/api/update/settings", {"auto": True, "window": "any", "require_tests": "no"}, hdr)
    assert st == 400


def test_live_includes_router_health(db, server):
    st, data = _req(server, "GET", "/api/live")
    sysinfo = json.loads(data)["system"]
    assert sysinfo["mem"]["total"] > 0 and "warnings" in sysinfo and sysinfo["cpus"] >= 1


def test_balance_api(db, server):
    hdr = {"Content-Type": "application/json", "X-Requested-With": "multiwan"}
    db.upsert_adapter("wlan0", state="active", slot=1, present=1)
    db.upsert_adapter("wlan1", state="active", slot=2, present=1)
    body = {"mode": "manual", "use_load": True, "adapters": {"wlan0": {"enabled": True, "weight": 5},
                                                             "wlan1": {"enabled": False, "weight": 1}}}
    st, _ = _req(server, "POST", "/api/balance", body, hdr)
    assert st == 200 and db.get_state("balance_settings")["adapters"]["wlan0"]["weight"] == 5
    body["adapters"]["wlan0"]["enabled"] = False
    st, data = _req(server, "POST", "/api/balance", body, hdr)
    assert st == 400 and b"at least one" in data
    st, _ = _req(server, "POST", "/api/balance", {"mode": "nope"}, hdr)
    assert st == 400
    st, _ = _req(server, "POST", "/api/actions", {"action": "kill", "target": "wlan0"}, hdr)
    assert st == 200


def test_web_ui_does_not_leak_db_connections(db, server):
    """Each request runs on its own thread; its SQLite connection must be closed when the
    request ends, or the UI runs out of file handles ("Too many open files") after a while."""
    import gc
    import os

    def fds():
        return len(os.listdir("/proc/self/fd"))

    gc.disable()  # the leak hid behind whenever the garbage collector happened to run
    try:
        for _ in range(5):
            _req(server, "GET", "/api/status")
        before = fds()
        for _ in range(60):
            assert _req(server, "GET", "/api/status")[0] == 200
        assert fds() - before < 10
    finally:
        gc.enable()
