"""Connection log: parsing real conntrack output, recording, repair, names, search, Web API."""

import json
import threading
import urllib.request

import pytest

from multiwan import conntrace as ct
from multiwan.db import Database
from tests.fakes import NullLog

# Real lines captured from conntrack-tools 1.4.8 (addresses changed to a LAN behind the router)
NEW_TCP = ("[1796702384.809545]\t    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=192.168.50.20 dst=151.101.0.223 "
           "sport=42580 dport=443 [UNREPLIED] src=151.101.0.223 dst=10.0.0.7 sport=443 dport=42580 mark=1001 id=674951128")
END_TCP = ("[1796702390.100000]\t[DESTROY] ipv4     2 tcp      6 TIME_WAIT src=192.168.50.20 dst=151.101.0.223 sport=42580 "
           "dport=443 packets=14 bytes=1531 src=151.101.0.223 dst=10.0.0.7 sport=443 dport=42580 packets=14 bytes=33823 "
           "[ASSURED] mark=1001 id=674951128")
NEW_DNS = ("[1796702384.805411]\t    [NEW] ipv4     2 udp      17 30 src=192.168.50.20 dst=192.168.50.254 sport=35843 "
           "dport=53 [UNREPLIED] src=192.168.50.254 dst=192.168.50.20 sport=53 dport=35843 id=1958520895")
END_NOANSWER = ("[1796702400.0]\t[DESTROY] ipv4     2 tcp      6 CLOSE src=192.168.50.21 dst=203.0.113.9 sport=5000 "
                "dport=8443 packets=3 bytes=180 [UNREPLIED] src=203.0.113.9 dst=10.0.0.8 sport=8443 dport=5000 "
                "packets=0 bytes=0 mark=1002 id=42")
LIST_TCP = ("ipv4     2 tcp      6 431998 ESTABLISHED src=192.168.50.20 dst=151.101.0.223 sport=42580 dport=443 "
            "packets=3 bytes=10000 src=151.101.0.223 dst=10.0.0.7 sport=443 dport=42580 packets=3 bytes=50000 "
            "[ASSURED] mark=1001 use=1 id=674951128")
ICMP = ("ipv4     2 icmp     1 29 src=192.168.50.20 dst=1.1.1.1 type=8 code=0 id=7 packets=1 bytes=84 src=1.1.1.1 "
        "dst=10.0.0.5 type=0 code=0 id=7 packets=1 bytes=84 mark=1001 use=1 id=99887766")


def test_parse_real_lines():
    r = ct.parse_line(NEW_TCP)
    assert (r["event"], r["ts"], r["proto"], r["state"], r["src"], r["dst"], r["sport"], r["dport"],
            r["mark"], r["ct_id"], r["reply_dst"]) == ("NEW", 1796702384.809545, "tcp", "SYN_SENT", "192.168.50.20",
                                                       "151.101.0.223", 42580, 443, 1001, 674951128, "10.0.0.7")
    e = ct.parse_line(END_TCP)
    assert (e["event"], e["bytes_out"], e["bytes_in"], e["pkts_in"], e["flags"], e["unreplied"]) == \
        ("DESTROY", 1531, 33823, 14, "ASSURED", False)
    i = ct.parse_line(ICMP)
    assert (i["proto"], i["dport"], i["sport"], i["ct_id"], i["mark"]) == ("icmp", 8, None, 99887766, 1001)
    assert ct.parse_line("conntrack v1.4.8 (conntrack-tools): 4 flow entries have been shown.") is None
    assert ct.parse_line("") is None


def test_classify():
    import ipaddress
    lan = ipaddress.ip_network("192.168.50.0/24")
    c = lambda s, d: ct.classify(s, d, lan, "192.168.50.254")  # noqa: E731
    assert c("192.168.50.20", "1.1.1.1") == "internet"
    assert c("192.168.50.20", "192.168.50.254") == "to-router"
    assert c("10.0.0.7", "1.1.1.1") == "router"
    assert c("203.0.113.5", "192.168.50.20") == "inbound"
    assert c("127.0.0.1", "127.0.0.1") == "" and c("192.168.50.20", "192.168.50.30") == ""
    assert c("192.168.50.20", "224.0.0.251") == ""


class Clock:
    def __init__(self, t=1796702384.0): self.t = t
    def __call__(self): return self.t


class Lister:
    """Fake 'conntrack -L' / 'ip neigh'."""

    def __init__(self): self.table, self.neigh = [], ""

    def __call__(self, args, **kw):
        out = "\n".join(self.table) if args[:2] == ["conntrack", "-L"] else self.neigh
        return type("R", (), {"returncode": 0, "stdout": out})()


@pytest.fixture
def tracer(tmp_path):
    store = ct.TraceStore(str(tmp_path / "conntrace.db"))
    store.init_schema()
    lister, clock = Lister(), Clock()
    leases = tmp_path / "leases"
    leases.write_text("1796790000 aa:bb:cc:dd:ee:20 192.168.50.20 kamrans-phone 01:aa\n")
    dnslog = tmp_path / "dnsmasq.err"
    dnslog.write_text("dnsmasq[9]: query[A] github.com from 192.168.50.20\n"
                      "dnsmasq[9]: reply github.com is 151.101.0.223\n")
    settings = {}
    t = ct.ConnTracer(store, lambda: settings, "192.168.50.254/24", "192.168.50.254", NullLog(),
                      leases_path=lambda: str(leases), dns_log_path=str(dnslog), lan_iface="eth0",
                      proc_sys=str(tmp_path / "sys"), popen=lambda *a, **k: None, run=lister, clock=clock)
    t.marks = {1001: "wlan0", 1002: "wlan1"}
    t._refresh_devices()
    t._read_dns_log()
    return t, store, lister, clock, settings, dnslog


def test_connection_recorded_with_names_and_counters(tracer):
    t, store, lister, clock, *_ = tracer
    t.handle_events([ct.parse_line(NEW_TCP)])
    row = store.search({})["rows"][0]
    assert (row["kind"], row["src_name"], row["src_mac"], row["dst_name"], row["wan"], row["nat_ip"], row["ended_at"]) == \
        ("internet", "kamrans-phone", "aa:bb:cc:dd:ee:20", "github.com", "wlan0", "10.0.0.7", None)
    lister.table = [LIST_TCP]
    clock.t += 5
    t.poll(clock.t)
    row = store.get(row["id"])
    assert (row["bytes_out"], row["bytes_in"], row["state"]) == (10000, 50000, "ESTABLISHED")
    assert row["rate_in"] == pytest.approx(10000)  # 50000 bytes in 5 s
    t.handle_events([ct.parse_line(END_TCP)])
    row = store.get(row["id"])
    assert row["ended_at"] == 1796702390.1 and row["bytes_in"] == 33823 and row["rate_in"] == 0
    assert row["end_reason"] == "closed" and not t.open


def test_short_connection_and_no_answer(tracer):
    t, store, *_ = tracer
    t.handle_events([ct.parse_line(NEW_DNS), ct.parse_line(NEW_DNS.replace("NEW", "DESTROY")),  # same batch
                     ct.parse_line(END_NOANSWER)])
    rows = {r["dport"]: r for r in store.search({})["rows"]}
    assert rows[53]["kind"] == "to-router" and rows[53]["ended_at"] is not None
    assert rows[8443]["end_reason"] == "no answer" and "start not seen" in rows[8443]["flags"]
    assert rows[8443]["wan"] == "wlan1" and not t.open


def test_poll_repairs_missed_events_and_uses_closing_time(tracer):
    t, store, lister, clock, *_ = tracer
    lister.table = [LIST_TCP]  # already open when recording started
    t.poll(clock.t)
    row = store.search({})["rows"][0]
    assert "start not seen" in row["flags"] and row["ended_at"] is None
    clock.t += 5
    lister.table = [LIST_TCP.replace("ESTABLISHED", "TIME_WAIT")]
    t.poll(clock.t)
    closing = clock.t
    clock.t += 60
    lister.table = []  # gone, and its DESTROY event was lost
    t.poll(clock.t)
    row = store.get(row["id"])
    assert row["ended_at"] == closing and "missed" in row["end_reason"]


def test_turning_off_closes_open_rows_and_restart_closes_dangling(tracer):
    t, store, lister, clock, settings, _ = tracer
    t.step()  # enables
    t.handle_events([ct.parse_line(NEW_TCP)])
    settings["enabled"] = False
    t.step()
    assert store.search({"state": "open"})["total"] == 0
    assert store.search({})["rows"][0]["end_reason"] == "recording turned off"
    store.insert([{"started_at": 1.0, "last_seen": 2.0, "kind": "internet", "proto": "tcp", "src": "192.168.50.9",
                   "dst": "1.1.1.1"}])
    assert store.close_dangling("router restarted") == 1
    assert store.search({"q": "192.168.50.9"})["rows"][0]["ended_at"] == 2.0


def test_dns_log_trimmed_when_large(tracer, monkeypatch):
    t, store, lister, clock, settings, dnslog = tracer
    monkeypatch.setattr(ct, "DNS_LOG_MAX", 10)
    with open(dnslog, "a") as fh:
        fh.write("dnsmasq[9]: cached example.org is 93.184.216.34\n")
    t._read_dns_log()
    assert t.dns["93.184.216.34"] == "example.org"
    assert dnslog.read_text() == "" and t.dns_off == 0


def test_search_filters_and_prune(tmp_path):
    store = ct.TraceStore(str(tmp_path / "c.db"))
    store.init_schema()
    base = {"kind": "internet", "proto": "tcp", "src": "192.168.50.20", "dst": "1.1.1.1", "dport": 443, "wan": "wlan0"}
    store.insert([dict(base, started_at=100.0, ended_at=110.0, dst_name="one.one.one.one"),
                  dict(base, started_at=200.0, ended_at=None, src="192.168.50.21", wan="wlan1", proto="udp", dport=53),
                  dict(base, started_at=300.0, ended_at=305.0, dst="8.8.8.8", dst_name="dns.google")])
    n = lambda **f: store.search(f)["total"]  # noqa: E731
    assert n() == 3 and n(state="open") == 1 and n(state="closed") == 2
    assert n(src="192.168.50.21") == 1 and n(wan="wlan0") == 2 and n(proto="udp") == 1 and n(port=443) == 2
    assert n(q="google") == 1 and n(q="53") == 1 and n(q="1.1.1") == 2 and n(q="%") == 0
    assert n(**{"from": 250.0}) == 2  # overlapping: the open one and the one starting at 300
    assert n(**{"from": 105.0, "to": 150.0}) == 1
    page = store.search({}, limit=2)
    assert [r["started_at"] for r in page["rows"]] == [300.0, 200.0] and page["more"]
    assert [r["started_at"] for r in store.search({"before_id": page["rows"][-1]["id"]})["rows"]] == [100.0]
    assert "dns.google" in store.csv({"q": "google"})
    assert store.prune(1, 10, now=86400 + 200) == 1  # ended at 110 -> older than a day
    store.insert([dict(base, started_at=400.0 + i, ended_at=401.0 + i) for i in range(5)])
    assert store.prune(365, 3, now=1000) == 4 and n() == 3  # the open one is never pruned


def test_filters_from_query_rejects_bad_values():
    assert ct.filters_from_query({"src": ["192.168.50.2"], "port": ["443"], "state": ["open"]}) == \
        {"src": "192.168.50.2", "port": 443, "state": "open"}
    for bad in ({"src": ["x; drop"]}, {"wan": ["a b"]}, {"kind": ["evil"]}, {"port": ["x"]}):
        with pytest.raises(ValueError):
            ct.filters_from_query(bad)


def test_web_api(tmp_path):
    from multiwan.web_ui import make_server
    db = Database(str(tmp_path / "multiwan.db"))
    db.init_schema()
    store = ct.TraceStore(ct.trace_db_path(db.path))
    store.init_schema()
    store.insert([{"started_at": 100.0, "kind": "internet", "proto": "tcp", "src": "192.168.50.20", "dst": "1.1.1.1",
                   "dport": 443, "src_name": "phone", "wan": "wlan0"}])
    srv = make_server(db, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    get = lambda p: json.loads(urllib.request.urlopen(base + p).read())  # noqa: E731

    def post(p, body):
        req = urllib.request.Request(base + p, json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "X-Requested-With": "multiwan"})
        try:
            return json.loads(urllib.request.urlopen(req).read())
        except urllib.error.HTTPError as exc:
            return {"status": exc.code}
    try:
        d = get("/api/connections?q=phone&state=open")
        assert d["total"] == 1 and d["rows"][0]["dst"] == "1.1.1.1"
        assert get(f"/api/connections/{d['rows'][0]['id']}")["src_name"] == "phone"
        s = get("/api/connections/summary?since=0")
        assert s["open"] == 1 and s["devices"][0]["name"] == "phone" and s["settings"]["enabled"] is True
        csv_text = urllib.request.urlopen(base + "/api/connections.csv").read().decode()
        assert csv_text.startswith("id,started,ended") and "phone" in csv_text
        assert post("/api/conntrace/settings", {"enabled": False, "dns_names": True, "retention_days": 30}) == {"ok": True}
        assert db.get_state("conntrace_settings")["retention_days"] == 30
        assert post("/api/conntrace/settings", {"enabled": True, "dns_names": True, "retention_days": 0})["status"] == 400
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(base + "/api/connections?src=not-an-ip")
        assert post("/api/conntrace/clear", {})["deleted"] == 0  # the open connection stays
    finally:
        srv.shutdown()


def test_dnsmasq_logs_dns_answers_only_when_asked():
    from multiwan.config import Config
    from multiwan.lan_manager import build_dnsmasq_conf
    cfg = Config(lan_iface="eth0", lan_cidr="192.168.50.254/24")
    assert "log-queries" in build_dnsmasq_conf(cfg, "/s", "/l", log_queries=True).splitlines()
    assert "log-queries" not in build_dnsmasq_conf(cfg, "/s", "/l")
    assert "log-queries" not in build_dnsmasq_conf(cfg, "/s", "/l", dhcp_only=True, log_queries=True)  # no DNS server
