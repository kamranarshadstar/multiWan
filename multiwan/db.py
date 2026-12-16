"""SQLite persistence. WAL mode + busy_timeout on every connection; BEGIN IMMEDIATE for writes.

Shared by the daemon and the Web UI (separate processes).
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS wifi_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    ssid TEXT NOT NULL DEFAULT '',
    psk TEXT NOT NULL DEFAULT '',
    band TEXT NOT NULL DEFAULT '5ghz' CHECK (band IN ('5ghz', '2.4ghz', 'any')),
    rotation_interval_sec INTEGER NOT NULL DEFAULT 86400 CHECK (rotation_interval_sec >= 0),
    stagger_sec INTEGER NOT NULL DEFAULT 900 CHECK (stagger_sec >= 0),
    updated_at REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS adapters (
    iface TEXT PRIMARY KEY,
    driver TEXT NOT NULL DEFAULT '',
    phy TEXT NOT NULL DEFAULT '',
    perm_mac TEXT NOT NULL DEFAULT '',
    mac TEXT NOT NULL DEFAULT '',
    ipv4 TEXT NOT NULL DEFAULT '',
    gateway TEXT NOT NULL DEFAULT '',
    dns TEXT NOT NULL DEFAULT '',
    freq_mhz INTEGER,
    channel INTEGER,
    signal_dbm INTEGER,
    state TEXT NOT NULL DEFAULT 'new',
    slot INTEGER,
    mark INTEGER,
    route_table INTEGER,
    active_conns INTEGER NOT NULL DEFAULT 0,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    last_rot_at REAL,
    next_rot_at REAL,
    rotate_requested INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    present INTEGER NOT NULL DEFAULT 1,
    updated_at REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS build_checks (
    check_key TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('ok', 'warn', 'fail', 'info')),
    detail TEXT NOT NULL DEFAULT '',
    checked_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    level TEXT NOT NULL,
    component TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS logs_created_idx ON logs(created_at);
CREATE INDEX IF NOT EXISTS logs_level_idx ON logs(level);

CREATE TABLE IF NOT EXISTS dhcp_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    data TEXT NOT NULL DEFAULT '{}',
    updated_at REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    result TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    finished_at REAL
);
"""

# Columns added after the first release: (table, column, definition)
MIGRATIONS = [
    ("adapters", "link_mbps", "REAL"),
]

ACTIONS = ("diagnose", "reconnect", "rotate", "reapply", "update_check", "update_install", "update_force", "kill",
           "lan_takeover", "lan_giveback", "adapter_off", "adapter_on")

ADAPTER_COLUMNS = (
    "driver", "phy", "perm_mac", "mac", "ipv4", "gateway", "dns", "freq_mhz", "channel",
    "signal_dbm", "state", "slot", "mark", "route_table", "active_conns", "rx_bytes",
    "tx_bytes", "last_rot_at", "next_rot_at", "error_count", "last_error", "present", "link_mbps",
)

LEVELS = ("debug", "info", "warning", "error")


class Database:
    def __init__(self, path: str):
        self.path = path
        self._local = threading.local()
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)

    # -- connections -----------------------------------------------------
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=5.0, isolation_level=None, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA busy_timeout=5000")
            self._local.conn = c
        return c

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        c = self.conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            yield c
        except BaseException:
            c.execute("ROLLBACK")
            raise
        else:
            c.execute("COMMIT")

    def query(self, sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
        return [dict(r) for r in self.conn().execute(sql, params).fetchall()]

    def init_schema(self) -> None:
        c = self.conn()
        c.executescript(SCHEMA)
        for table, col, decl in MIGRATIONS:
            cols = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
            if col not in cols:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        with self.write() as w:
            w.execute("INSERT OR IGNORE INTO wifi_config (id, updated_at) VALUES (1, ?)", (time.time(),))
        # the Wi-Fi password lives here: owner-only permissions
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(self.path + suffix, 0o600)
            except OSError:
                pass

    def journal_mode(self) -> str:
        return self.conn().execute("PRAGMA journal_mode").fetchone()[0]

    # -- wifi config -----------------------------------------------------
    def get_wifi_config(self) -> Dict[str, Any]:
        rows = self.query("SELECT * FROM wifi_config WHERE id = 1")
        return rows[0] if rows else {}

    def set_wifi_config(self, ssid: str, psk: Optional[str], band: str,
                        rotation_interval_sec: int, stagger_sec: int) -> None:
        validate_wifi(ssid, psk, band, rotation_interval_sec, stagger_sec)
        with self.write() as w:
            if psk is None:  # keep existing password
                w.execute(
                    "UPDATE wifi_config SET ssid=?, band=?, rotation_interval_sec=?, stagger_sec=?, "
                    "updated_at=? WHERE id=1",
                    (ssid, band, int(rotation_interval_sec), int(stagger_sec), time.time()),
                )
            else:
                w.execute(
                    "UPDATE wifi_config SET ssid=?, psk=?, band=?, rotation_interval_sec=?, "
                    "stagger_sec=?, updated_at=? WHERE id=1",
                    (ssid, psk, band, int(rotation_interval_sec), int(stagger_sec), time.time()),
                )

    # -- adapters --------------------------------------------------------
    def upsert_adapter(self, iface: str, **fields: Any) -> None:
        cols = [k for k in fields if k in ADAPTER_COLUMNS]
        now = time.time()
        with self.write() as w:
            w.execute("INSERT OR IGNORE INTO adapters (iface, updated_at) VALUES (?, ?)", (iface, now))
            if cols:
                sets = ", ".join(f"{k}=?" for k in cols)
                w.execute(
                    f"UPDATE adapters SET {sets}, updated_at=? WHERE iface=?",
                    tuple(fields[k] for k in cols) + (now, iface),
                )

    def mark_all_adapters_absent(self) -> None:
        with self.write() as w:
            w.execute("UPDATE adapters SET present=0, state='removed', active_conns=0")

    def list_adapters(self) -> List[Dict[str, Any]]:
        return self.query("SELECT * FROM adapters ORDER BY present DESC, slot, iface")

    def request_rotation(self, iface: str) -> bool:
        with self.write() as w:
            cur = w.execute(
                "UPDATE adapters SET rotate_requested=1 WHERE iface=? AND present=1", (iface,)
            )
            return cur.rowcount > 0

    def take_rotation_requests(self) -> List[str]:
        with self.write() as w:
            rows = w.execute("SELECT iface FROM adapters WHERE rotate_requested=1").fetchall()
            w.execute("UPDATE adapters SET rotate_requested=0 WHERE rotate_requested=1")
        return [r[0] for r in rows]

    # -- build checks ----------------------------------------------------
    def set_build_check(self, key: str, status: str, detail: str = "") -> None:
        with self.write() as w:
            w.execute(
                "INSERT INTO build_checks (check_key, status, detail, checked_at) VALUES (?,?,?,?) "
                "ON CONFLICT(check_key) DO UPDATE SET status=excluded.status, "
                "detail=excluded.detail, checked_at=excluded.checked_at",
                (key, status, detail, time.time()),
            )

    def list_build_checks(self) -> List[Dict[str, Any]]:
        return self.query("SELECT * FROM build_checks ORDER BY check_key")

    # -- logs ------------------------------------------------------------
    def log(self, level: str, component: str, message: str) -> None:
        level = level if level in LEVELS else "info"
        with self.write() as w:
            w.execute(
                "INSERT INTO logs (level, component, message, created_at) VALUES (?,?,?,?)",
                (level, component, message[:4000], time.time()),
            )

    def recent_logs(self, limit: int = 200, level: Optional[str] = None) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 2000))
        if level:
            return self.query(
                "SELECT * FROM logs WHERE level=? ORDER BY id DESC LIMIT ?", (level, limit)
            )
        return self.query("SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limit,))

    def prune_logs(self, keep: int = 10000) -> None:
        with self.write() as w:
            w.execute(
                "DELETE FROM logs WHERE id <= (SELECT COALESCE(MAX(id), 0) - ? FROM logs)", (keep,)
            )


    # -- LAN DHCP settings ------------------------------------------------
    def get_dhcp_config(self) -> Dict[str, Any]:
        from .dhcp import DEFAULTS
        rows = self.query("SELECT data, updated_at FROM dhcp_config WHERE id=1")
        data = dict(DEFAULTS)
        if rows:
            data.update(json.loads(rows[0]["data"] or "{}"))
            data["updated_at"] = rows[0]["updated_at"]
        else:
            data["updated_at"] = 0
        return data

    def set_dhcp_config(self, clean: Dict[str, Any]) -> None:
        with self.write() as w:
            w.execute("INSERT INTO dhcp_config (id, data, updated_at) VALUES (1, ?, ?) "
                      "ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at",
                      (json.dumps(clean), time.time()))

    # -- small JSON state shared from the daemon to the Web UI -----------
    def set_state(self, key: str, value: Any) -> None:
        with self.write() as w:
            w.execute("INSERT INTO state (key, value, updated_at) VALUES (?,?,?) ON CONFLICT(key) "
                      "DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                      (key, json.dumps(value), time.time()))

    def get_state(self, key: str, default: Any = None) -> Any:
        rows = self.query("SELECT value FROM state WHERE key=?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    # -- actions (Web UI -> daemon queue) ----------------------------------
    def queue_action(self, action: str, target: str = "") -> int:
        if action not in ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        with self.write() as w:
            dup = w.execute("SELECT id FROM actions WHERE action=? AND target=? AND status IN ('queued','running')",
                            (action, target)).fetchone()
            if dup:
                return dup[0]
            cur = w.execute("INSERT INTO actions (action, target, created_at) VALUES (?,?,?)",
                            (action, target, time.time()))
            return cur.lastrowid

    def take_actions(self, exclude: tuple = ()) -> List[Dict[str, Any]]:
        """Claim queued actions (marks them running). ``exclude`` action names stay queued."""
        with self.write() as w:
            rows = [dict(r) for r in w.execute("SELECT * FROM actions WHERE status='queued' ORDER BY id")]
            rows = [r for r in rows if r["action"] not in exclude]
            for r in rows:
                w.execute("UPDATE actions SET status='running' WHERE id=?", (r["id"],))
        return rows

    def finish_action(self, action_id: int, ok: bool, result: Any) -> None:
        text = result if isinstance(result, str) else json.dumps(result)
        with self.write() as w:
            w.execute("UPDATE actions SET status=?, result=?, finished_at=? WHERE id=?",
                      ("done" if ok else "failed", text, time.time(), action_id))

    def recent_actions(self, limit: int = 30) -> List[Dict[str, Any]]:
        return self.query("SELECT * FROM actions ORDER BY id DESC LIMIT ?", (max(1, min(int(limit), 200)),))

    def reset_running_actions(self) -> None:
        """At daemon start nothing can be running: fail leftovers from a crash."""
        with self.write() as w:
            w.execute("UPDATE actions SET status='failed', result='daemon restarted', finished_at=? "
                      "WHERE status IN ('queued','running')", (time.time(),))
            w.execute("DELETE FROM actions WHERE id <= (SELECT COALESCE(MAX(id),0) - 500 FROM actions)")


def validate_wifi(ssid: str, psk: Optional[str], band: str, interval: int, stagger: int) -> None:
    if not isinstance(ssid, str) or len(ssid.encode("utf-8")) > 32:
        raise ValueError("SSID must be 0-32 bytes")
    if "\n" in ssid or "\r" in ssid or "\x00" in ssid:
        raise ValueError("SSID contains invalid characters")
    if psk is not None and psk != "":
        if len(psk) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in psk):
            pass
        elif not (8 <= len(psk) <= 63) or any(not (32 <= ord(ch) <= 126) for ch in psk):
            raise ValueError("Password must be 8-63 printable ASCII characters (or 64 hex digits)")
    if band not in ("5ghz", "2.4ghz", "any"):
        raise ValueError("band must be 5ghz, 2.4ghz or any")
    if int(interval) != 0 and int(interval) < 600:
        raise ValueError("rotation interval must be 0 (disabled) or >= 600 seconds")
    if int(stagger) < 0 or int(stagger) > 86400:
        raise ValueError("stagger must be between 0 and 86400 seconds")


class DbLogger:
    """Logs to both Python logging and the SQLite logs table (never raises)."""

    def __init__(self, db: Optional[Database], component: str):
        self.db = db
        self.component = component
        import logging

        self._py = logging.getLogger(f"multiwan.{component}")

    def _emit(self, level: str, msg: str) -> None:
        getattr(self._py, level if level != "warning" else "warning")(msg)
        if self.db is not None and level != "debug":
            try:
                self.db.log(level, self.component, msg)
            except Exception as exc:  # pragma: no cover - db failures must not kill the router
                self._py.error("failed to write log to db: %s", exc)

    def debug(self, msg: str) -> None:
        self._emit("debug", msg)

    def info(self, msg: str) -> None:
        self._emit("info", msg)

    def warning(self, msg: str) -> None:
        self._emit("warning", msg)

    def error(self, msg: str) -> None:
        self._emit("error", msg)
