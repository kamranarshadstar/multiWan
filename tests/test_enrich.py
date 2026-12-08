"""Connection enrichment: services, owners (DNS), device makers, CNAME chains, joins and summaries."""

import json
import struct
import threading
import urllib.request

from multiwan import conntrace as ct
from multiwan import enrich as en
from multiwan.db import Database
from tests.fakes import NullLog


def _name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"


def response(tid, qname, qtype, answers, rcode=0):
    """A DNS reply as a server would send it; answers use a pointer to the question name."""
    hdr = struct.pack(">HHHHHH", tid, 0x8180 | rcode, 1, len(answers), 0, 0)
    q = _name(qname) + struct.pack(">HH", qtype, 1)
    body = b""
    for a in answers:
        if qtype == 16:
            rd = bytes([len(a)]) + a.encode()
        else:
            rd = _name(a)
        body += b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 300, len(rd)) + rd
    return hdr + q + body


def test_parse_dns_responses():
    q = "9.9.9.9.origin.asn.cymru.com"
    assert en.parse_response(response(7, q, 16, ["19281 | 9.9.9.0/24 | US | arin | 2017-09-13"]), 7, 16) == \
        ["19281 | 9.9.9.0/24 | US | arin | 2017-09-13"]
    assert en.parse_response(response(7, "1.1.1.1.in-addr.arpa", 12, ["one.one.one.one"]), 7, 12) == ["one.one.one.one"]
    assert en.parse_response(response(7, q, 16, [], rcode=3), 7, 16) == []  # NXDOMAIN: nothing known
    assert en.parse_response(response(8, q, 16, ["x"]), 7, 16) is None  # someone else's reply
    assert en.parse_response(b"\x00\x07", 7, 16) is None


def test_dns_query_over_fake_socket():
    sent = []

    class Sock:
        def __init__(self, *a): pass
        def settimeout(self, t): pass
        def sendto(self, data, addr): sent.append((data, addr))
        def recvfrom(self, n):
            tid = struct.unpack(">H", sent[-1][0][:2])[0]
            return response(tid, "1.1.1.1.in-addr.arpa", 12, ["one.one.one.one"]), ("x", 53)
        def close(self): pass
    assert en.dns_query("1.1.1.1.in-addr.arpa", 12, ["192.0.2.53"], sock_factory=Sock) == ["one.one.one.one"]
    assert sent[0][1] == ("192.0.2.53", 53)


def test_lookup_owner_and_cache():
    answers = {"34.216.58.142.origin.asn.cymru.com": ["15169 | 142.250.0.0/15 | US | arin | 2012-05-24"],
               "AS15169.asn.cymru.com": ["15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US"],
               "34.216.58.142.in-addr.arpa": ["lhr25s34-in-f2.1e100.net."]}
    asked = []

    def query(name, qtype, servers):
        asked.append(name)
        return answers.get(name, [])
    cache = {}
    info = en.lookup_owner("142.58.216.34", ["x"], cache, query=query)
    assert info == {"asn": 15169, "prefix": "142.250.0.0/15", "cc": "US", "org": "Google LLC",
                    "ptr": "lhr25s34-in-f2.1e100.net"}
    en.lookup_owner("142.58.216.34", ["x"], cache, query=query)
    assert asked.count("AS15169.asn.cymru.com") == 1  # org names are cached per AS
    assert en.lookup_owner("1.2.3.4", ["x"], {}, query=lambda *a: None) is None
    assert en.clean_org("CLOUDFLARENET, US") == "CLOUDFLARENET"


def test_services_and_addresses():
    assert en.service_for("rr3---sn-abc.googlevideo.com")[:2] == ("YouTube", "Video")
    assert en.service_for("mmg.whatsapp.net")[0] == "WhatsApp"
    assert en.service_for("", org="Netflix Streaming Services Inc.")[0] == "Netflix"
    assert en.service_for("", port=123)[0] == "Time sync (NTP)"
    assert en.service_for("")[0] == ""
    assert "googlevideo.com" in en.services_matching("youtube")
    assert en.special_address("192.168.1.5")
    assert en.special_address("100.64.1.1")
    assert en.special_address("142.250.1.1") == ""
    assert en.is_public("8.8.8.8") and not en.is_public("10.0.0.1")
    assert en.flag("US") == "\U0001F1FA\U0001F1F8" and en.flag("") == ""


def test_mac_vendor():
    table = en.parse_oui("00-1A-11   (hex)\t\tGoogle, Inc.\n001A11     (base 16)\t\tGoogle, Inc.\n"
                         "3C-5A-B4   (hex)\t\tGoogle Inc.\n")
    assert en.mac_vendor("00:1a:11:22:33:44", table) == "Google"
    assert en.mac_vendor("3c:5a:b4:00:00:01", table) == "Google"
    assert en.mac_vendor("da:a1:19:00:00:01", table).startswith("private")  # randomised (local bit)
    assert en.mac_vendor("00:00:00:00:00:01", table) == ""


def test_cname_chain_names_what_the_device_asked_for():
    log = ("dnsmasq[9]: query[A] www.youtube.com from 192.168.50.20\n"
           "dnsmasq[9]: forwarded www.youtube.com to 1.1.1.1\n"
           "dnsmasq[9]: reply www.youtube.com is <CNAME>\n"
           "dnsmasq[9]: reply youtube-ui.l.google.com is 142.250.1.1\n"
           "dnsmasq[9]: reply youtube-ui.l.google.com is 142.250.1.2\n"
           "dnsmasq[9]: query[A] github.com from 192.168.50.20\n"
           "dnsmasq[9]: cached github.com is 140.82.112.4\n")
    assert ct.parse_dns_log(log) == [("142.250.1.1", "www.youtube.com"), ("142.250.1.2", "www.youtube.com"),
                                     ("140.82.112.4", "github.com")]


class Store(dict):
    def ipinfo(self, ip): return self.get(ip)
    def put_ipinfo(self, ip, info): self[ip] = dict(info)


def test_enricher_caches_and_retries():
    store, calls, now = Store(), [], [1000.0]
    result = {"asn": 13335, "prefix": "1.1.1.0/24", "cc": "AU", "org": "Cloudflare, Inc.", "ptr": "one.one.one.one"}

    def lookup(ip, servers, cache):
        calls.append(ip)
        return result
    settings = {"ip_lookups": True}
    e = en.Enricher(store, lambda: settings, NullLog(), servers=["x"], lookup=lookup, clock=lambda: now[0])
    assert e.process("1.1.1.1") and store["1.1.1.1"]["org"] == "Cloudflare, Inc."
    assert not e.process("1.1.1.1")  # fresh
    now[0] += en.Enricher.FRESH_SEC + 1
    result = None  # DNS down: keep what we knew, retry in 10 minutes
    assert e.process("1.1.1.1") and store["1.1.1.1"]["org"] == "Cloudflare, Inc." and e.fails == 1
    assert not e.process("1.1.1.1")
    now[0] += 601
    assert e.process("1.1.1.1")
    settings["ip_lookups"] = False
    now[0] += 10 ** 7
    assert not e.process("1.1.1.1")
    e.want("10.0.0.1")
    e.want("8.8.8.8")
    e.want("8.8.8.8")
    assert e.q.qsize() == 1


def _seed(store):
    store.init_schema()
    store.insert([
        {"started_at": 100.0, "kind": "internet", "proto": "tcp", "src": "192.168.50.20", "src_mac": "aa:bb:cc:dd:ee:20",
         "dst": "142.250.1.1", "dport": 443, "dst_name": "rr1---sn-x.googlevideo.com", "wan": "wlan0",
         "bytes_in": 9_000_000, "bytes_out": 100_000},
        {"started_at": 101.0, "kind": "internet", "proto": "tcp", "src": "192.168.50.21", "dst": "104.16.1.1",
         "dport": 443, "wan": "wlan1", "bytes_in": 5000, "bytes_out": 700},
        {"started_at": 102.0, "kind": "router", "proto": "udp", "src": "10.0.0.7", "dst": "162.159.200.1",
         "dport": 123, "wan": "wlan0", "bytes_in": 76, "bytes_out": 76},
    ])
    store.put_ipinfo("104.16.1.1", {"asn": 13335, "org": "Cloudflare, Inc.", "cc": "US", "ptr": "", "updated_at": 1})
    store.upsert_devices([("aa:bb:cc:dd:ee:20", "kamrans-phone", "Samsung", "192.168.50.20"),
                          ("ip:192.168.50.21", "", "", "192.168.50.21")], 100.0)


def test_search_is_enriched_and_aliases_stick(tmp_path):
    store = ct.TraceStore(str(tmp_path / "c.db"))
    _seed(store)
    rows = {r["dst"]: r for r in store.search({})["rows"]}
    yt, cf, ntp = rows["142.250.1.1"], rows["104.16.1.1"], rows["162.159.200.1"]
    assert (yt["service"], yt["category"], yt["src_label"], yt["src_vendor"]) == \
        ("YouTube", "Video", "kamrans-phone", "Samsung")
    assert (cf["service"], cf["dst_org"], cf["dst_asn"], cf["dst_cc"], cf["service_from"]) == \
        ("Cloudflare", "Cloudflare, Inc.", 13335, "US", "owner")
    assert ntp["service"] == "Time sync (NTP)" and ntp["src_label"] == "this router"
    # search by service, owner and AS number
    assert [r["dst"] for r in store.search({"q": "youtube"})["rows"]] == ["142.250.1.1"]
    assert [r["dst"] for r in store.search({"q": "cloudflare"})["rows"]] == ["104.16.1.1"]
    assert [r["dst"] for r in store.search({"q": "AS13335"})["rows"]] == ["104.16.1.1"]
    store.set_alias("ip:192.168.50.21", "Living room TV")
    store.upsert_devices([("ip:192.168.50.21", "", "", "192.168.50.21")], 200.0)  # refresh keeps the alias
    assert store.get(cf["id"])["src_label"] == "Living room TV"
    assert [r["dst"] for r in store.search({"q": "living room"})["rows"]] == ["104.16.1.1"]
    csv_text = store.csv({})
    assert "YouTube" in csv_text and "Cloudflare, Inc." in csv_text and "Living room TV" in csv_text


def test_top_destinations_and_devices(tmp_path):
    store = ct.TraceStore(str(tmp_path / "c.db"))
    _seed(store)
    top = store.top({})
    assert [d["label"] for d in top["destinations"]][:2] == ["YouTube", "Cloudflare"]
    assert top["destinations"][0]["bytes_in"] == 9_000_000 and top["destinations"][1]["cc"] == ["US"]
    assert top["devices"][0]["label"] == "kamrans-phone"
    assert store.top({"src": "192.168.50.21"})["devices"][0]["src"] == "192.168.50.21"


def test_recorder_queues_lookups_and_saves_devices(tmp_path):
    store = ct.TraceStore(str(tmp_path / "c.db"))
    store.init_schema()
    wanted = []

    class E:
        def want(self, ip): wanted.append(ip)
    run = lambda args, **k: type("R", (), {"returncode": 0, "stdout":  # noqa: E731
                                           "192.168.50.20 dev eth0 lladdr aa:bb:cc:dd:ee:20 REACHABLE\n"})()
    t = ct.ConnTracer(store, lambda: {}, "192.168.50.254/24", "192.168.50.254", NullLog(), lan_iface="eth0",
                      proc_sys=str(tmp_path / "sys"), popen=lambda *a, **k: None, run=run, enricher=E())
    t._refresh_devices()
    t.handle_events([ct.parse_line(
        "[1796702384.8]\t    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=192.168.50.20 dst=151.101.0.223 "
        "sport=42580 dport=443 [UNREPLIED] src=151.101.0.223 dst=10.0.0.7 sport=443 dport=42580 mark=1001 id=5")])
    assert wanted == ["151.101.0.223"]
    dev = store.conn().execute("SELECT * FROM devices").fetchone()
    assert (dev["key"], dev["last_ip"]) == ("aa:bb:cc:dd:ee:20", "192.168.50.20")


def test_web_top_and_device_name(tmp_path):
    from multiwan.web_ui import make_server
    db = Database(str(tmp_path / "multiwan.db"))
    db.init_schema()
    store = ct.TraceStore(ct.trace_db_path(db.path))
    _seed(store)
    srv = make_server(db, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def post(p, body):
        req = urllib.request.Request(base + p, json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "X-Requested-With": "multiwan"})
        try:
            return json.loads(urllib.request.urlopen(req).read())
        except urllib.error.HTTPError as exc:
            return {"status": exc.code}
    try:
        top = json.loads(urllib.request.urlopen(base + "/api/connections/top?kind=internet").read())
        assert top["destinations"][0]["label"] == "YouTube"
        assert post("/api/conntrace/device", {"key": "aa:bb:cc:dd:ee:20", "name": "Kamran's phone"}) == {"ok": True}
        assert post("/api/conntrace/device", {"key": "; DROP", "name": "x"})["status"] == 400
        rows = json.loads(urllib.request.urlopen(base + "/api/connections?q=googlevideo").read())["rows"]
        assert rows[0]["src_label"] == "Kamran's phone"
        assert post("/api/conntrace/settings", {"enabled": True, "dns_names": True, "ip_lookups": False,
                                                "retention_days": 7}) == {"ok": True}
        assert db.get_state("conntrace_settings")["ip_lookups"] is False
    finally:
        srv.shutdown()
