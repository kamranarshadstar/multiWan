"""Live updates for the Web UI over one WebSocket per browser tab.

Protocol (JSON text messages):

browser -> router
  {"op": "sub",   "sid": "conns", "path": "/api/connections?...", "every": 2, "delta": true}
  {"op": "unsub", "sid": "conns"}
  {"op": "req",   "id": 7, "method": "GET"|"POST", "path": "/api/...", "body": {...}}
  {"op": "hb"}                                     (keep-alive, every 20 s)
router -> browser
  {"op": "hello", "build": {...}, "hb": 20}
  {"op": "data", "sid": "...", "code": 200, "body": {...}}            only when it changed
  {"op": "data", "sid": "...", "code": 200, "body": {... no rows},     delta subscriptions:
   "ids": [...], "changed": [...], "reset": true|false}               rows that changed + order
  {"op": "res",  "id": 7, "code": 200, "body": {...}}
  {"op": "hb"}

One hub thread computes each distinct subscription (path + interval) once per interval and
hands the result to every session subscribed to it, so ten open browsers cost one database
read, not ten. Each session keeps what it last sent and sends only differences. Every
session has a bounded outgoing queue: a browser that stops reading is disconnected (it
reconnects and resynchronises) instead of making the router buffer without limit.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .websocket import WebSocket, WsClosed

log = logging.getLogger("multiwan.ws")

HEARTBEAT_SEC = 20
READ_TIMEOUT_SEC = 65  # a browser sends a heartbeat every 20 s; three missed = gone
MAX_SESSIONS = 32
MAX_SUBS = 16
QUEUE_MAX = 256
SUB_PATHS = ("/api/status", "/api/live", "/api/actions", "/api/dhcp", "/api/logs", "/api/update", "/api/version",
             "/api/connections", "/api/connections/top", "/api/connections/summary")
VOLATILE = ("now",)  # changes every time; not a reason to send

Compute = Callable[[str], Tuple[int, Any]]


def allowed_path(path: str) -> bool:
    base = path.split("?", 1)[0]
    return base in SUB_PATHS or (base.startswith("/api/connections/") and base[len("/api/connections/"):].isdigit())


def _stable(body: Any) -> str:
    if isinstance(body, dict):
        body = {k: v for k, v in body.items() if k not in VOLATILE}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)


class _Sub:
    __slots__ = ("key", "delta", "last", "rows")

    def __init__(self, key: Tuple[str, float], delta: bool):
        self.key, self.delta = key, delta
        self.last: Optional[str] = None
        self.rows: Optional[Dict[Any, str]] = None  # delta: row id -> its JSON as last sent


class Session:
    """One browser tab's WebSocket."""

    def __init__(self, ws: WebSocket, hub: "Hub", request: Callable[[str, str, Any], Tuple[int, Any]], peer: str):
        self.ws, self.hub, self.request, self.peer = ws, hub, request, peer
        self.q: "queue.Queue[Optional[str]]" = queue.Queue(maxsize=QUEUE_MAX)
        self.subs: Dict[str, _Sub] = {}
        self.lock = threading.Lock()
        self.dead = threading.Event()

    # --- outgoing
    def _put(self, msg: Dict[str, Any]) -> None:
        if self.dead.is_set():
            return
        try:
            self.q.put_nowait(json.dumps(msg, separators=(",", ":"), default=str))
        except queue.Full:
            log.warning("web UI client %s is not reading; disconnecting it", self.peer)
            self.kill()

    def offer(self, sid: str, key: Tuple[str, float], code: int, body: Any) -> None:
        """New data for subscription ``sid`` (hub thread, or the reader on subscribe)."""
        with self.lock:
            sub = self.subs.get(sid)
            if sub is None or sub.key != key:
                return  # unsubscribed or re-subscribed meanwhile
            if sub.delta and code == 200 and isinstance(body, dict) and isinstance(body.get("rows"), list):
                rows = body["rows"]
                rest = {k: v for k, v in body.items() if k != "rows"}
                cur = {r.get("id"): json.dumps(r, sort_keys=True, default=str) for r in rows}
                old = sub.rows
                changed = [r for r in rows if old is None or old.get(r.get("id")) != cur[r.get("id")]]
                ids = [r.get("id") for r in rows]
                stamp = _stable(rest) + "|" + ",".join(map(str, ids))
                if old is not None and not changed and stamp == sub.last:
                    return
                sub.rows, sub.last = cur, stamp
                msg = {"op": "data", "sid": sid, "code": code, "body": rest, "ids": ids, "changed": changed,
                       "reset": old is None}
            else:
                stamp = f"{code}|{_stable(body)}"
                if stamp == sub.last:
                    return
                sub.last = stamp
                msg = {"op": "data", "sid": sid, "code": code, "body": body}
        self._put(msg)

    def kill(self) -> None:
        if not self.dead.is_set():
            self.dead.set()
            try:
                self.q.put_nowait(None)
            except queue.Full:
                pass

    def _writer(self) -> None:
        next_hb = time.monotonic() + HEARTBEAT_SEC
        try:
            while not self.dead.is_set():
                try:
                    msg = self.q.get(timeout=max(0.05, next_hb - time.monotonic()))
                except queue.Empty:
                    msg = ""
                if msg is None:
                    break
                if time.monotonic() >= next_hb:
                    self.ws.ping()
                    self.ws.send('{"op":"hb"}')
                    next_hb = time.monotonic() + HEARTBEAT_SEC
                if msg:
                    self.ws.send(msg)
        except WsClosed:
            pass
        finally:
            self.dead.set()
            self.ws.close(1001 if self.q.full() else 1000)
            # unblock the reader thread: closing the socket makes its read fail
            closer = getattr(self.ws, "on_dead", None)
            if closer:
                closer()

    # --- incoming
    def handle(self, raw: str) -> None:
        try:
            m = json.loads(raw)
        except json.JSONDecodeError:
            return self._put({"op": "error", "error": "invalid JSON"})
        if not isinstance(m, dict):
            return self._put({"op": "error", "error": "expected an object"})
        op = m.get("op")
        if op == "hb":
            return
        if op == "sub":
            sid, path = m.get("sid"), m.get("path")
            if not (isinstance(sid, str) and 0 < len(sid) <= 32 and isinstance(path, str) and len(path) <= 2048
                    and allowed_path(path)):
                return self._put({"op": "error", "sid": sid, "error": "cannot subscribe to that"})
            try:
                every = min(60.0, max(1.0, float(m.get("every", 2))))
            except (TypeError, ValueError):
                every = 2.0
            with self.lock:
                if sid not in self.subs and len(self.subs) >= MAX_SUBS:
                    return self._put({"op": "error", "sid": sid, "error": "too many subscriptions"})
                old = self.subs.get(sid)
                key = (path, every)
                self.subs[sid] = _Sub(key, bool(m.get("delta")))
            if old is not None:
                self.hub.unsubscribe(self, sid, old.key)
            self.hub.subscribe(self, sid, key)
            return
        if op == "unsub":
            sid = m.get("sid")
            with self.lock:
                old = self.subs.pop(sid, None) if isinstance(sid, str) else None
            if old is not None:
                self.hub.unsubscribe(self, sid, old.key)
            return
        if op == "req":
            rid, method, path = m.get("id"), m.get("method", "GET"), m.get("path")
            if not isinstance(rid, int) or method not in ("GET", "POST") or not isinstance(path, str) \
                    or not path.startswith("/api/") or len(path) > 2048:
                return self._put({"op": "res", "id": rid, "code": 400, "body": {"error": "bad request"}})
            if method == "GET" and not allowed_path(path):
                return self._put({"op": "res", "id": rid, "code": 404, "body": {"error": "not found"}})
            try:
                code, body = self.request(method, path, m.get("body") or {})
            except Exception as exc:  # never let one bad request end the session
                log.exception("web UI request %s %s failed", method, path)
                code, body = 500, {"error": f"internal error: {exc.__class__.__name__}"}
            if method == "POST":
                self.hub.poke()  # settings changed: refresh what browsers see now, not in 2 s
            return self._put({"op": "res", "id": rid, "code": code, "body": body})
        self._put({"op": "error", "error": f"unknown op {op!r}"})

    def run(self, hello: Dict[str, Any]) -> None:
        """Serve until the browser leaves (runs on the HTTP handler's thread)."""
        writer = threading.Thread(target=self._writer, name="ws-writer", daemon=True)
        writer.start()
        self._put({"op": "hello", "hb": HEARTBEAT_SEC, **hello})
        try:
            while not self.dead.is_set():
                self.handle(self.ws.recv())
        except WsClosed as exc:
            if exc.code not in (1000, 1001, 1005, 1006):
                log.info("web UI client %s closed: %s", self.peer, exc)
        except OSError:
            pass  # timeout (no heartbeat) or reset
        finally:
            self.kill()
            self.hub.drop(self)
            writer.join(timeout=5)


class _Entry:
    __slots__ = ("subs", "next", "cache")

    def __init__(self):
        self.subs: Dict[Tuple[int, str], Tuple[Session, str]] = {}
        self.next = 0.0
        self.cache: Optional[Tuple[float, int, Any]] = None


class Hub:
    """Computes every distinct subscription once per interval and fans the result out."""

    def __init__(self, compute: Compute, clock: Callable[[], float] = time.monotonic):
        self.compute = compute
        self.clock = clock
        self.entries: Dict[Tuple[str, float], _Entry] = {}
        self.sessions: List[Session] = []
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.stop_ev = threading.Event()
        self.thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self.thread is None:
            self.thread = threading.Thread(target=self._main, name="ws-hub", daemon=True)
            self.thread.start()

    def stop(self) -> None:
        self.stop_ev.set()
        self.wake.set()

    # --- sessions
    def add_session(self, s: Session) -> bool:
        with self.lock:
            if len(self.sessions) >= MAX_SESSIONS:
                return False
            self.sessions.append(s)
            return True

    def drop(self, s: Session) -> None:
        with self.lock:
            if s in self.sessions:
                self.sessions.remove(s)
            for key in [k for k, e in self.entries.items() if any(v[0] is s for v in e.subs.values())]:
                e = self.entries[key]
                for k in [k for k, v in e.subs.items() if v[0] is s]:
                    del e.subs[k]
                if not e.subs:
                    del self.entries[key]

    def subscribe(self, s: Session, sid: str, key: Tuple[str, float]) -> None:
        with self.lock:
            e = self.entries.setdefault(key, _Entry())
            e.subs[(id(s), sid)] = (s, sid)
            cache = e.cache
            fresh = cache is not None and self.clock() - cache[0] < key[1]
            if not fresh:
                e.next = 0.0
        if fresh:
            s.offer(sid, key, cache[1], cache[2])  # answer at once from the shared result
        else:
            self.wake.set()

    def unsubscribe(self, s: Session, sid: str, key: Tuple[str, float]) -> None:
        with self.lock:
            e = self.entries.get(key)
            if e is not None:
                e.subs.pop((id(s), sid), None)
                if not e.subs:
                    del self.entries[key]

    def poke(self) -> None:
        """Recompute everything now (after a change made through the UI)."""
        with self.lock:
            for e in self.entries.values():
                e.next = 0.0
        self.wake.set()

    @property
    def session_count(self) -> int:
        with self.lock:
            return len(self.sessions)

    # --- the loop
    def tick(self) -> float:
        """Compute what is due; returns seconds until the next thing is due."""
        now = self.clock()
        with self.lock:
            due = [(k, e) for k, e in self.entries.items() if e.next <= now]
            for k, e in due:
                e.next = now + k[1]
        for key, e in due:
            try:
                code, body = self.compute(key[0])
            except Exception as exc:
                log.exception("live update %s failed", key[0])
                code, body = 500, {"error": f"internal error: {exc.__class__.__name__}"}
            with self.lock:
                e.cache = (self.clock(), code, body)
                targets = list(e.subs.values())
            for s, sid in targets:
                s.offer(sid, key, code, body)
        with self.lock:
            nxt = min((e.next for e in self.entries.values()), default=now + 1.0)
        return max(0.05, nxt - self.clock())

    def _main(self) -> None:
        while not self.stop_ev.is_set():
            try:
                wait = self.tick()
            except Exception:
                log.exception("live update loop")
                wait = 1.0
            self.wake.wait(min(wait, 1.0))
            self.wake.clear()
