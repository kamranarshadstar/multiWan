"""Ethernet-only Web UI (stdlib http.server).

Binds ONLY to the LAN interface's IPv4 address. Refuses 0.0.0.0 / wildcard and any
address that is not assigned to the LAN interface. The daemon's nftables input chain
additionally drops all unsolicited traffic arriving on wlan*.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .balancer import validate_settings as validate_balance
from .sysmon import SystemSampler, health_warnings
from .updater import CHANNELS as UPDATE_CHANNELS, settings as update_settings, valid_window
from .version import build_info
from .config import valid_iface
from .conntrace import DEFAULT_SETTINGS as TRACE_DEFAULTS, TraceStore, filters_from_query, trace_db_path
from .db import Database
from .dhcp import parse_leases, validate_dhcp
from .websocket import WebSocket, accept_key, valid_client_key
from .ws_hub import READ_TIMEOUT_SEC, Hub, Session

log = logging.getLogger("multiwan.web_ui")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
SYSFS_NET = "/sys/class/net"


def read_counter(path: str) -> int:
    try:
        with open(path) as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return 0


def lan_clients(lan_iface: str, arp_path: str = "/proc/net/arp") -> list:
    """Devices currently seen on the LAN port (ARP table, complete entries only)."""
    out = []
    try:
        with open(arp_path) as fh:
            for line in fh.read().splitlines()[1:]:
                f = line.split()
                if len(f) >= 6 and f[5] == lan_iface and f[2] != "0x0":
                    out.append({"ip": f[0], "mac": f[3]})
    except OSError:
        pass
    return out


SAMPLER = SystemSampler(disk_path="/var/lib/multiwan" if os.path.isdir("/var/lib/multiwan") else "/")


def _system() -> dict:
    s = SAMPLER.sample()
    s["warnings"] = health_warnings(s)
    return s


def live_payload(db: Database, lan_iface: str, sysfs: str = SYSFS_NET, proc: str = "/proc") -> dict:
    """Cheap, per-second data: raw byte counters (the browser turns them into rates)."""
    ifaces = [a["iface"] for a in db.query("SELECT iface FROM adapters WHERE present=1")]
    counters = {}
    for i in ifaces + [lan_iface]:
        if not valid_iface(i):
            continue
        base = os.path.join(sysfs, i, "statistics")
        counters[i] = {"rx": read_counter(os.path.join(base, "rx_bytes")),
                       "tx": read_counter(os.path.join(base, "tx_bytes"))}
    return {
        "t": time.time(),
        "counters": counters,
        "conntrack": read_counter(os.path.join(proc, "sys/net/netfilter/nf_conntrack_count")),
        "conntrack_max": read_counter(os.path.join(proc, "sys/net/netfilter/nf_conntrack_max")),
        "lan_clients": lan_clients(lan_iface, os.path.join(proc, "net/arp")),
        "system": _system(),
    }
MAX_BODY = 16 * 1024
STATIC_TYPES = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}
STATIC_RE = re.compile(r"^(js/)?[a-z0-9_-]{1,40}\.(js|css)$")


def js_bundle(static_dir: str = STATIC_DIR) -> bytes:
    """static/js/*.js joined in the order of static/js/bundle.txt (one download for the page)."""
    out = []
    with open(os.path.join(static_dir, "js", "bundle.txt")) as fh:
        names = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    for name in names:
        with open(os.path.join(static_dir, "js", name), encoding="utf-8") as fh:
            out.append(f"/* ---- {name} ---- */\n" + fh.read())
    return "\n".join(out).encode()


def static_file(rel: str) -> Optional[tuple]:
    """(bytes, content type) for a file of the Web UI, or None. Only plain names under
    static/ and static/js/: no path tricks can reach anything else."""
    if rel == "app.js":
        try:
            return js_bundle(), STATIC_TYPES[".js"]
        except OSError:
            return None
    if not STATIC_RE.match(rel):
        return None
    try:
        with open(os.path.join(STATIC_DIR, rel), "rb") as fh:
            return fh.read(), STATIC_TYPES[os.path.splitext(rel)[1]]
    except OSError:
        return None


def check_bind_address(bind: str, lan_iface: str, iface_addrs: Optional[list] = None) -> None:
    ip = ipaddress.ip_address(bind)
    if ip.version != 4:
        raise ValueError("Web UI is IPv4-only")
    if ip.is_unspecified:
        raise ValueError("refusing to bind the Web UI to 0.0.0.0")
    if not valid_iface(lan_iface) or lan_iface.startswith("wl"):
        raise ValueError(f"refusing to bind the Web UI to non-Ethernet interface {lan_iface!r}")
    if iface_addrs is None:
        res = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", lan_iface],
                             capture_output=True, text=True, check=False)
        iface_addrs = [tok.split("/")[0] for line in res.stdout.splitlines()
                       for i, tok in enumerate(line.split()) if i > 0 and line.split()[i - 1] == "inet"]
    if bind not in iface_addrs:
        raise ValueError(f"{bind} is not assigned to {lan_iface}; refusing to bind")


BUILD = build_info()  # read once at start: shows the build that is actually running


def status_payload(db: Database, lan_iface: str = "") -> dict:
    cfg = db.get_wifi_config()
    return {
        "now": time.time(),
        "lan_iface": lan_iface,
        "build": BUILD,
        "update": db.get_state("update", {}) or {},
        "update_settings": update_settings(db),
        "balance_settings": db.get_state("balance_settings", None) or {},
        "guard": dict(db.get_state("guard", {}) or {},
                      settings={"enabled": True, "remove_packages": True, "boss": True, **(db.get_state("guard_settings", {}) or {})}),
        "wifi_config": {
            "ssid": cfg.get("ssid", ""),
            "psk_set": bool(cfg.get("psk")),
            "band": cfg.get("band", "5ghz"),
            "rotation_interval_sec": cfg.get("rotation_interval_sec"),
            "stagger_sec": cfg.get("stagger_sec"),
            "updated_at": cfg.get("updated_at"),
        },
        "adapters": db.list_adapters(),
        "balance": db.get_state("balance", {}) or {},
        "build_checks": db.list_build_checks(),
        "logs": db.recent_logs(300),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "multiwan"
    sys_version = ""
    # HTTP/1.1: a browser keeps its connection open and reuses it (HTTP/1.0 closes it after
    # every answer, which costs a new TCP connection per request). Idle ones close after 30 s.
    protocol_version = "HTTP/1.1"
    timeout = 30
    db: Database  # set on the subclass
    trace: TraceStore  # connection log (its own SQLite file)
    hub: Hub  # live updates over WebSocket
    lan_iface: str = "eth0"
    _capture: Optional[list] = None  # set when a request is answered over the WebSocket

    def log_message(self, fmt, *args):  # quieter access log
        log.debug("%s %s", self.address_string(), fmt % args)

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        if self._capture is not None:
            self._capture.append((code, None))
            return
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         # scripts only from the router's own files: no inline JavaScript can run
                         "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        if self._capture is not None:
            self._capture.append((code, obj))
            return
        self._send(code, json.dumps(obj).encode(), "application/json")

    @classmethod
    def answer(cls, method: str, path: str, body, peer: str = "websocket"):
        """Run one API request without HTTP (WebSocket requests and live updates) -> (code, obj)."""
        v = cls.__new__(cls)
        v._capture, v.path, v.client_address, v.headers = [], path, (peer, 0), {}
        if method == "GET":
            v.do_GET()
        elif not isinstance(body, dict):
            return 400, {"error": "body must be a JSON object"}
        else:
            v._post_route(urlparse(path).path, body)
        return v._capture[0] if v._capture else (500, {"error": "no answer"})

    def _websocket(self) -> None:
        """Upgrade to a WebSocket: one long-lived connection for all live data and actions."""
        self.close_connection = True
        h = self.headers
        origin = h.get("Origin")
        key = h.get("Sec-WebSocket-Key", "")
        if h.get("Upgrade", "").lower() != "websocket" or "upgrade" not in h.get("Connection", "").lower() \
                or h.get("Sec-WebSocket-Version") != "13" or not valid_client_key(key):
            return self._json(400, {"error": "WebSocket upgrade expected"})
        if origin is None or urlparse(origin).netloc != h.get("Host", ""):
            return self._json(403, {"error": "cross-origin WebSocket refused"})
        peer = self.client_address[0]
        ws = WebSocket(self.rfile, self.wfile)
        session = Session(ws, self.hub, lambda m, p, b: type(self).answer(m, p, b, peer), peer)
        if not self.hub.add_session(session):
            return self._json(503, {"error": "too many open Web UI pages"})
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept_key(key))
        self.end_headers()
        self.wfile.flush()
        self.connection.settimeout(READ_TIMEOUT_SEC)

        def on_dead():
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        ws.on_dead = on_dead
        session.run({"build": BUILD})

    def _same_origin(self) -> bool:
        """CSRF guard: state-changing requests must come from this page."""
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if self.headers.get("X-Requested-With") != "multiwan":
            return False
        if origin is not None and urlparse(origin).netloc != host:
            return False
        return True

    def handle(self):
        # ThreadingHTTPServer runs each connection on a new thread, and Database keeps one
        # SQLite connection per thread. Close it when the thread's work is done: left to the
        # garbage collector, they pile up until the process runs out of file handles.
        try:
            super().handle()
        finally:
            self.db.close()
            self.trace.close()

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path)
        if path.path == "/ws" and self._capture is None:
            self._websocket()
        elif path.path in ("/", "/index.html"):
            with open(os.path.join(STATIC_DIR, "index.html"), "rb") as fh:
                self._send(200, fh.read(), "text/html; charset=utf-8")
        elif path.path.startswith("/static/") and self._capture is None:
            body = static_file(path.path[len("/static/"):])
            if body is None:
                self._json(404, {"error": "not found"})
            else:
                self._send(200, body[0], body[1])
        elif path.path == "/api/status":
            self._json(200, status_payload(self.db, self.lan_iface))
        elif path.path == "/api/dhcp":
            st = self.db.get_state("dhcp", {}) or {}
            lf = st.get("lease_file") or ""
            self._json(200, {"status": st, "settings": self.db.get_dhcp_config(),
                             "leases": parse_leases(lf) if lf.startswith("/") else []})
        elif path.path == "/api/live":
            self._json(200, live_payload(self.db, self.lan_iface))
        elif path.path == "/api/actions":
            rows = self.db.recent_actions(30)
            for r in rows:
                if r["result"].startswith("{"):
                    try:
                        r["result"] = json.loads(r["result"])
                    except json.JSONDecodeError:
                        pass
            self._json(200, rows)
        elif path.path == "/api/logs":
            q = parse_qs(path.query)
            level = q.get("level", [None])[0]
            limit = int(q.get("limit", ["200"])[0] or 200)
            self._json(200, self.db.recent_logs(limit, level or None))
        elif path.path == "/api/version":
            self._json(200, BUILD)
        elif path.path == "/api/update":
            self._json(200, {"status": self.db.get_state("update", {}) or {},
                             "settings": update_settings(self.db), "build": BUILD})
        elif path.path in ("/api/connections", "/api/connections.csv"):
            q = parse_qs(path.query)
            try:
                f = filters_from_query(q)
                limit = int(q.get("limit", ["200"])[0] or 200)
            except ValueError:
                return self._json(400, {"error": "invalid filter"})
            if not os.path.exists(self.trace.path):
                return self._json(200, {"rows": [], "total": 0, "more": False, "now": time.time()})
            if path.path.endswith(".csv"):
                body = self.trace.csv(f).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition",
                                 f'attachment; filename="connections-{time.strftime("%Y%m%d-%H%M%S")}.csv"')
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return
            res = self.trace.search(f, limit)
            res["now"] = time.time()
            self._json(200, res)
        elif path.path == "/api/connections/top":
            try:
                f = filters_from_query(parse_qs(path.query))
            except ValueError:
                return self._json(400, {"error": "invalid filter"})
            self._json(200, self.trace.top(f) if os.path.exists(self.trace.path)
                       else {"destinations": [], "devices": []})
        elif path.path == "/api/connections/summary":
            q = parse_qs(path.query)
            try:
                since = (time.time() - float(q["since_ago"][0])) if q.get("since_ago") else \
                    float(q.get("since", [str(time.time() - 86400)])[0])
            except ValueError:
                return self._json(400, {"error": "invalid since"})
            summary = self.trace.summary(since) if os.path.exists(self.trace.path) else \
                {"open": 0, "recorded": 0, "oldest": None, "db_bytes": 0, "devices": [], "wans": []}
            summary["settings"] = {**TRACE_DEFAULTS, **(self.db.get_state("conntrace_settings", {}) or {})}
            self._json(200, summary)
        elif path.path.startswith("/api/connections/"):
            rid = path.path.rsplit("/", 1)[1]
            row = self.trace.get(int(rid)) if rid.isdigit() and os.path.exists(self.trace.path) else None
            self._json(200, row) if row else self._json(404, {"error": "not found"})
        elif path.path == "/healthz":
            self._json(200, {"ok": True})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if not self._same_origin():
            self.close_connection = True  # the body was not read
            return self._json(403, {"error": "cross-origin request refused"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self.close_connection = True
            return self._json(413, {"error": "body too large"})
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            return self._json(400, {"error": "invalid JSON"})
        if not isinstance(data, dict):
            return self._json(400, {"error": "body must be a JSON object"})
        self._post_route(urlparse(self.path).path, data)

    def _post_route(self, path: str, data: dict) -> None:
        if path == "/api/wifi":
            try:
                psk = data.get("psk")
                if psk == "" and not data.get("open_network"):
                    psk = None  # blank = keep existing password
                if data.get("open_network"):
                    psk = ""
                self.db.set_wifi_config(
                    ssid=str(data.get("ssid", "")).strip(),
                    psk=psk,
                    band=str(data.get("band", "5ghz")),
                    rotation_interval_sec=int(data.get("rotation_interval_sec", 86400)),
                    stagger_sec=int(data.get("stagger_sec", 900)),
                )
            except (ValueError, TypeError) as exc:
                return self._json(400, {"error": str(exc)})
            self.db.log("info", "web_ui", f"Wi-Fi settings updated from {self.client_address[0]}")
            return self._json(200, {"ok": True})
        if path == "/api/dhcp":
            st = self.db.get_state("dhcp", {}) or {}
            if not st.get("lan_cidr") or st["lan_cidr"] == "auto":
                return self._json(503, {"error": "router is still starting; try again in a few seconds"})
            try:
                clean = validate_dhcp(data, st["lan_cidr"])
            except (ValueError, TypeError, AttributeError) as exc:
                return self._json(400, {"error": str(exc)})
            self.db.set_dhcp_config(clean)
            self.db.log("info", "web_ui", f"LAN DHCP settings updated from {self.client_address[0]}")
            return self._json(200, {"ok": True, "settings": clean})
        if path == "/api/balance":
            try:
                clean = validate_balance(data)
            except ValueError as exc:
                return self._json(400, {"error": str(exc)})
            present = [r["iface"] for r in self.db.query("SELECT iface FROM adapters WHERE present=1")]
            if present and all(not clean["adapters"].get(i, {}).get("enabled", True) for i in present):
                return self._json(400, {"error": "at least one adapter must stay enabled for new connections"})
            self.db.set_state("balance_settings", clean)
            self.db.log("info", "web_ui", f"load balancing: mode {clean['mode']}"
                        + ("" if clean["use_load"] else ", ignoring current load")
                        + "".join(f", {i} off" for i, v in clean["adapters"].items() if not v["enabled"]))
            return self._json(200, {"ok": True, "settings": clean})
        if path == "/api/update/settings":
            auto, window = data.get("auto"), str(data.get("window", "")).strip()
            cur = update_settings(self.db)
            tests, channel = data.get("require_tests", cur["require_tests"]), data.get("channel", cur["channel"])
            if not isinstance(auto, bool) or not valid_window(window) or not isinstance(tests, bool) \
                    or channel not in UPDATE_CHANNELS:
                return self._json(400, {"error": "auto and require_tests must be true/false; window like 03:00-05:00 "
                                                 "or 'any'; channel 'main' or 'stable'"})
            s = dict(self.db.get_state("update_settings", {}) or {}, auto=auto, window=window or "any",
                     require_tests=tests, channel=channel)
            self.db.set_state("update_settings", s)
            self.db.log("warning" if not tests else "info", "web_ui",
                        f"automatic updates {'on' if auto else 'off'}, window {s['window']}, "
                        f"{'releases only' if channel == 'stable' else 'every change on main'}, "
                        f"{'only versions that passed their tests' if tests else 'WITHOUT checking test results'} "
                        f"(from {self.client_address[0]})")
            return self._json(200, {"ok": True, "settings": update_settings(self.db)})
        if path == "/api/guard/settings":
            on, rm, boss = data.get("enabled"), data.get("remove_packages"), data.get("boss", True)
            if not all(isinstance(v, bool) for v in (on, rm, boss)):
                return self._json(400, {"error": "enabled, remove_packages and boss must be true/false"})
            self.db.set_state("guard_settings", {"enabled": on, "remove_packages": rm, "boss": boss})
            self.db.log("info", "web_ui", f"conflict guard {'on' if on else 'off'}, "
                                          f"package removal {'on' if rm else 'off'}, boss mode {'on' if boss else 'off'} "
                                          f"(from {self.client_address[0]})")
            return self._json(200, {"ok": True})
        if path == "/api/conntrace/settings":
            on, names, days = data.get("enabled"), data.get("dns_names"), data.get("retention_days")
            lookups = data.get("ip_lookups", True)
            if not isinstance(on, bool) or not isinstance(names, bool) or not isinstance(lookups, bool) \
                    or not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 365:
                return self._json(400, {"error": "enabled/dns_names/ip_lookups true or false; retention_days 1-365"})
            self.db.set_state("conntrace_settings", {**(self.db.get_state("conntrace_settings", {}) or {}),
                                                     "enabled": on, "dns_names": names, "ip_lookups": lookups,
                                                     "retention_days": days})
            self.db.log("info", "web_ui", f"connection log {'on' if on else 'off'}, keep {days} days, "
                                          f"names {'on' if names else 'off'}, owner lookups "
                                          f"{'on' if lookups else 'off'} (from {self.client_address[0]})")
            return self._json(200, {"ok": True})
        if path == "/api/conntrace/device":
            key, name = data.get("key"), data.get("name", "")
            if not isinstance(key, str) or not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}|ip:[0-9.]{7,15}", key) \
                    or not isinstance(name, str) or len(name) > 64 or any(ord(ch) < 32 for ch in name):
                return self._json(400, {"error": "key must be a MAC or ip:<address>; name up to 64 characters"})
            self.trace.set_alias(key, name.strip())
            self.db.log("info", "web_ui", f"device {key} named '{name.strip()}' (from {self.client_address[0]})")
            return self._json(200, {"ok": True})
        if path == "/api/conntrace/clear":
            if os.path.exists(self.trace.path):
                with self.trace.conn() as c:
                    n = c.execute("DELETE FROM conns WHERE ended_at IS NOT NULL").rowcount
            else:
                n = 0
            self.db.log("warning", "web_ui", f"connection log cleared: {n} finished connections deleted "
                                             f"(from {self.client_address[0]})")
            return self._json(200, {"ok": True, "deleted": n})
        if path == "/api/actions":
            action, target = str(data.get("action", "")), str(data.get("target", ""))
            if target and target != "all" and not valid_iface(target):
                return self._json(400, {"error": "invalid interface"})
            try:
                aid = self.db.queue_action(action, target)
            except ValueError as exc:
                return self._json(400, {"error": str(exc)})
            self.db.log("info", "web_ui", f"{action} {target or ''} requested from {self.client_address[0]}".strip())
            return self._json(200, {"ok": True, "id": aid})
        return self._json(404, {"error": "not found"})


def make_server(db: Database, bind: str, port: int, lan_iface: str = "eth0") -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"db": db, "lan_iface": lan_iface,
                                                "trace": TraceStore(trace_db_path(db.path))})
    handler.hub = Hub(lambda path: handler.answer("GET", path, None, "live"))
    handler.hub.start()
    srv = ThreadingHTTPServer((bind, port), handler)
    srv.daemon_threads = True
    srv.hub = handler.hub
    return srv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="MultiWAN Ethernet-only Web UI")
    ap.add_argument("--db", required=True)
    ap.add_argument("--bind", required=True, help="LAN (eth0) IPv4 address")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--lan-iface", default="eth0")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        check_bind_address(args.bind, args.lan_iface)
    except ValueError as exc:
        log.error("%s", exc)
        return 2
    db = Database(args.db)
    db.init_schema()
    srv = make_server(db, args.bind, args.port, args.lan_iface)
    log.info("Web UI listening on http://%s:%d/ (%s only)", args.bind, args.port, args.lan_iface)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0



if __name__ == "__main__":
    sys.exit(main())
