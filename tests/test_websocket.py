"""WebSocket live updates: protocol framing, handshake security, subscriptions, deltas, requests."""

import base64
import io
import json
import os
import socket
import struct
import threading
import time

import pytest

from multiwan import conntrace as ct
from multiwan import websocket as wsm
from multiwan import ws_hub
from multiwan.db import Database


# ------------------------------------------------------------------ framing
def test_accept_key_matches_rfc_example():
    assert wsm.accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    assert wsm.valid_client_key("dGhlIHNhbXBsZSBub25jZQ==") and not wsm.valid_client_key("short")


class Pipe:
    def __init__(self, data=b""): self.r, self.out = io.BytesIO(data), bytearray()
    def read(self, n): return self.r.read(n)
    def write(self, b): self.out += b


def masked(op, payload, fin=True):
    return wsm.encode_frame(op, payload, fin=fin, mask=os.urandom(4))


def test_fragmented_message_ping_and_close():
    data = (masked(wsm.OP_TEXT, b'{"op":', fin=False) + masked(wsm.OP_PING, b"x") +
            masked(wsm.OP_CONT, b'"hb"}') + masked(wsm.OP_TEXT, "é".encode() * 70000)[:0] +
            masked(wsm.OP_CLOSE, struct.pack(">H", 1000)))
    p = Pipe(data)
    ws = wsm.WebSocket(p, p)
    assert ws.recv() == '{"op":"hb"}'
    assert bytes(p.out[:3]) == b"\x8a\x01x"  # pong with the ping's payload
    with pytest.raises(wsm.WsClosed) as e:
        ws.recv()
    assert e.value.code == 1000 and ws.closed


def test_large_unmasked_and_binary_frames_are_refused():
    big = masked(wsm.OP_TEXT, b"a" * 70000)
    with pytest.raises(wsm.WsClosed) as e:
        wsm.WebSocket(Pipe(big), Pipe()).recv()
    assert e.value.code == 1009
    with pytest.raises(wsm.WsClosed) as e:
        wsm.WebSocket(Pipe(wsm.encode_frame(wsm.OP_TEXT, b"hi")), Pipe()).recv()
    assert e.value.code == 1002
    with pytest.raises(wsm.WsClosed) as e:
        wsm.WebSocket(Pipe(masked(wsm.OP_BINARY, b"\x00")), Pipe()).recv()
    assert e.value.code == 1003
    p = Pipe(masked(wsm.OP_TEXT, b"x" * 300))  # 16-bit length
    assert wsm.WebSocket(p, p).recv() == "x" * 300


# ------------------------------------------------------------------ hub (no network)
class FakeWs:
    def __init__(self): self.sent = []
    def send(self, t): self.sent.append(json.loads(t))
    def ping(self): pass
    def close(self, *a): pass


def test_hub_shares_one_computation_and_sends_only_changes():
    calls, value = [], {"x": 1}
    clock = [0.0]

    def compute(path):
        calls.append(path)
        return 200, dict(value, now=clock[0])
    hub = ws_hub.Hub(compute, clock=lambda: clock[0])
    sessions = [ws_hub.Session(FakeWs(), hub, None, f"p{i}") for i in range(3)]
    for s in sessions:
        hub.add_session(s)
        s.handle(json.dumps({"op": "sub", "sid": "st", "path": "/api/status", "every": 2}))
    hub.tick()
    assert calls == ["/api/status"]  # three browsers, one read
    got = [s.q.get_nowait() for s in sessions]
    assert all(json.loads(g)["body"]["x"] == 1 for g in got)
    clock[0] = 2.5
    hub.tick()  # only "now" changed: nothing sent
    assert all(s.q.empty() for s in sessions)
    value["x"] = 2
    clock[0] = 5
    hub.tick()
    assert json.loads(sessions[0].q.get_nowait())["body"]["x"] == 2
    hub.drop(sessions[0]); hub.drop(sessions[1]); hub.drop(sessions[2])
    assert hub.entries == {}


def test_delta_rows():
    rows = [{"id": 3, "b": 1}, {"id": 2, "b": 1}]
    hub = ws_hub.Hub(lambda p: (200, {"rows": [dict(r) for r in rows], "total": len(rows)}), clock=lambda: 0.0)
    s = ws_hub.Session(FakeWs(), hub, None, "p")
    hub.add_session(s)
    s.handle(json.dumps({"op": "sub", "sid": "c", "path": "/api/connections?from_ago=60", "every": 1, "delta": True}))
    hub.tick()
    m = json.loads(s.q.get_nowait())
    assert m["reset"] and m["ids"] == [3, 2] and len(m["changed"]) == 2 and "rows" not in m["body"]
    rows[1]["b"] = 5
    rows.insert(0, {"id": 4, "b": 0})
    hub.entries[("/api/connections?from_ago=60", 1.0)].next = 0
    hub.tick()
    m = json.loads(s.q.get_nowait())
    assert not m["reset"] and m["ids"] == [4, 3, 2] and [r["id"] for r in m["changed"]] == [4, 2]


def test_session_rejects_bad_subscriptions_and_slow_readers():
    hub = ws_hub.Hub(lambda p: (200, {}))
    s = ws_hub.Session(FakeWs(), hub, lambda m, p, b: (200, {"ok": True}), "p")
    s.handle(json.dumps({"op": "sub", "sid": "x", "path": "/api/connections.csv"}))
    s.handle(json.dumps({"op": "sub", "sid": "x", "path": "/"}))
    s.handle("not json")
    s.handle(json.dumps({"op": "req", "id": 1, "method": "DELETE", "path": "/api/x"}))
    msgs = [json.loads(s.q.get_nowait()) for _ in range(4)]
    assert [m["op"] for m in msgs] == ["error", "error", "error", "res"] and msgs[3]["code"] == 400
    for i in range(ws_hub.QUEUE_MAX + 5):
        s._put({"op": "x", "i": i})
    assert s.dead.is_set()


# ------------------------------------------------------------------ end to end over a real socket
class Client:
    def __init__(self, port, origin=True, path="/ws"):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        key = base64.b64encode(os.urandom(16)).decode()
        hdr = (f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n")
        if origin:
            hdr += f"Origin: http://127.0.0.1:{port}\r\n" if origin is True else f"Origin: {origin}\r\n"
        self.sock.sendall((hdr + "\r\n").encode())
        self.f = self.sock.makefile("rb")
        self.status = self.f.readline().decode()
        while self.f.readline() not in (b"\r\n", b""):
            pass
        self.ws = wsm.WebSocket(self.f, self.sock.makefile("wb"), require_mask=False)

    def send(self, obj):
        self.sock.sendall(masked(wsm.OP_TEXT, json.dumps(obj).encode()))

    def recv(self, op=None, sid=None, timeout=5):
        end = time.time() + timeout
        while time.time() < end:
            m = json.loads(self.ws.recv())
            if (op is None or m["op"] == op) and (sid is None or m.get("sid") == sid):
                return m
        raise TimeoutError


@pytest.fixture
def server(tmp_path):
    from multiwan.web_ui import make_server
    db = Database(str(tmp_path / "multiwan.db"))
    db.init_schema()
    store = ct.TraceStore(ct.trace_db_path(db.path))
    store.init_schema()
    srv = make_server(db, "127.0.0.1", 0, lan_iface="lo")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, db, store
    srv.hub.stop()
    srv.shutdown()


def test_handshake_refuses_other_sites(server):
    srv, *_ = server
    port = srv.server_address[1]
    assert " 403 " in Client(port, origin="http://evil.example").status
    assert " 403 " in Client(port, origin=False).status
    assert " 101 " in Client(port).status


def test_one_connection_carries_live_data_requests_and_actions(server):
    srv, db, store = server
    c = Client(srv.server_address[1])
    assert c.recv("hello")["hb"] == ws_hub.HEARTBEAT_SEC
    c.send({"op": "sub", "sid": "status", "path": "/api/status", "every": 2})
    assert c.recv("data", "status")["body"]["adapters"] == []
    c.send({"op": "sub", "sid": "conns", "path": "/api/connections?from_ago=60&limit=200", "every": 1, "delta": True})
    first = c.recv("data", "conns")
    assert first["reset"] and first["ids"] == []
    store.insert([{"started_at": time.time(), "kind": "internet", "proto": "tcp", "src": "192.168.50.20",
                   "dst": "1.1.1.1", "dport": 443}])
    m = c.recv("data", "conns")
    assert len(m["ids"]) == 1 and m["changed"][0]["dst"] == "1.1.1.1"
    # actions and settings go over the same connection
    c.send({"op": "req", "id": 1, "method": "POST", "path": "/api/actions", "body": {"action": "diagnose", "target": "all"}})
    r = c.recv("res")
    assert r["id"] == 1 and r["code"] == 200 and r["body"]["ok"]
    c.send({"op": "req", "id": 2, "method": "POST", "path": "/api/balance", "body": {"mode": "nonsense"}})
    assert c.recv("res")["code"] == 400
    c.send({"op": "req", "id": 3, "method": "GET", "path": "/api/connections/summary?since_ago=3600"})
    assert c.recv("res")["body"]["open"] == 1
    assert srv.hub.session_count == 1
    c.sock.shutdown(socket.SHUT_RDWR)
    c.sock.close()
    for _ in range(50):
        if srv.hub.session_count == 0:
            break
        time.sleep(0.05)
    assert srv.hub.session_count == 0 and srv.hub.entries == {}


def test_http_keep_alive_reuses_one_connection(server):
    import http.client
    srv, *_ = server
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
    socks = set()
    for _ in range(5):
        conn.request("GET", "/api/version")
        r = conn.getresponse()
        assert r.status == 200 and r.version == 11
        r.read()
        socks.add(id(conn.sock))
    assert len(socks) == 1
