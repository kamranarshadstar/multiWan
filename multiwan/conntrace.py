"""Connection tracing: every connection through (and from) the router, recorded in SQLite.

Sources
  * ``conntrack -E`` (kernel connection events): the exact start and end of every
    connection, even ones that last milliseconds (DNS, failed connects). The end event
    carries the final byte/packet counters (``nf_conntrack_acct`` is switched on).
  * ``conntrack -L`` every ``POLL_SEC``: byte counters and current speed of the connections
    that are open, and repair after missed events (a full netlink buffer, a restart).

Each connection gets: device (IP, DHCP name, MAC), destination (IP, port, the name it was
looked up under in dnsmasq's DNS answers), protocol and TCP state, the Wi-Fi WAN adapter it
was balanced to (from its conntrack mark), the public IP it left with (NAT), start, end,
bytes/packets each way and speed.

Stored in its own database file (``conntrace.db`` next to the main one), so heavy traffic
never slows the main database down. Old rows are pruned by age and by count.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import os
import queue
import re
import sqlite3
import subprocess
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

POLL_SEC = 5.0
NAMES_SEC = 30.0
PRUNE_SEC = 600.0
DNS_LOG_MAX = 8 * 1024 * 1024
DEFAULT_SETTINGS = {"enabled": True, "retention_days": 7, "max_rows": 2_000_000, "dns_names": True,
                    "ip_lookups": True}

SCHEMA = """
CREATE TABLE IF NOT EXISTS conns (
    id INTEGER PRIMARY KEY,
    ct_id INTEGER,
    started_at REAL NOT NULL,
    ended_at REAL,
    last_seen REAL,
    kind TEXT NOT NULL DEFAULT '',
    proto TEXT NOT NULL DEFAULT '',
    src TEXT NOT NULL DEFAULT '',
    sport INTEGER,
    dst TEXT NOT NULL DEFAULT '',
    dport INTEGER,
    src_name TEXT NOT NULL DEFAULT '',
    src_mac TEXT NOT NULL DEFAULT '',
    dst_name TEXT NOT NULL DEFAULT '',
    nat_ip TEXT NOT NULL DEFAULT '',
    wan TEXT NOT NULL DEFAULT '',
    mark INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT '',
    flags TEXT NOT NULL DEFAULT '',
    bytes_out INTEGER NOT NULL DEFAULT 0,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    pkts_out INTEGER NOT NULL DEFAULT 0,
    pkts_in INTEGER NOT NULL DEFAULT 0,
    rate_out REAL NOT NULL DEFAULT 0,
    rate_in REAL NOT NULL DEFAULT 0,
    end_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS conns_started ON conns(started_at);
CREATE INDEX IF NOT EXISTS conns_open ON conns(ended_at);
CREATE INDEX IF NOT EXISTS conns_src ON conns(src, started_at);
CREATE INDEX IF NOT EXISTS conns_dst ON conns(dst);
CREATE INDEX IF NOT EXISTS conns_wan ON conns(wan, started_at);
-- who owns each public destination address (cached lookups, see enrich.py)
CREATE TABLE IF NOT EXISTS ipinfo (
    ip TEXT PRIMARY KEY,
    ptr TEXT NOT NULL DEFAULT '',
    asn INTEGER,
    org TEXT NOT NULL DEFAULT '',
    cc TEXT NOT NULL DEFAULT '',
    prefix TEXT NOT NULL DEFAULT '',
    ok INTEGER NOT NULL DEFAULT 1,
    updated_at REAL NOT NULL
);
-- LAN devices by MAC ('ip:<address>' when no MAC is known): DHCP name, maker, your name for it
CREATE TABLE IF NOT EXISTS devices (
    key TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    alias TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    last_ip TEXT NOT NULL DEFAULT '',
    seen_at REAL
);
"""
# Columns added to search results by joining the lookup tables
JOINED = ("SELECT c.*, i.ptr AS dst_ptr, i.asn AS dst_asn, i.org AS dst_org, i.cc AS dst_cc, "
          "d.alias AS src_alias, d.name AS dev_name, d.vendor AS src_vendor FROM conns c "
          "LEFT JOIN ipinfo i ON i.ip = c.dst "
          "LEFT JOIN devices d ON d.key = (CASE WHEN c.src_mac != '' THEN c.src_mac ELSE 'ip:' || c.src END)")

COLUMNS = ("id", "ct_id", "started_at", "ended_at", "last_seen", "kind", "proto", "src", "sport", "dst",
           "dport", "src_name", "src_mac", "dst_name", "nat_ip", "wan", "mark", "state", "flags",
           "bytes_out", "bytes_in", "pkts_out", "pkts_in", "rate_out", "rate_in", "end_reason")
KINDS = ("internet", "router", "to-router", "inbound")
# TCP is over in these states; the kernel keeps the entry up to 2 minutes longer (TIME_WAIT)
CLOSING_STATES = ("FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE")


def trace_db_path(main_db_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(main_db_path)), "conntrace.db")


# ------------------------------------------------------------------ parsing
_TS_RE = re.compile(r"^\[(\d+(?:\.\d+)?)\]\s*")
_EV_RE = re.compile(r"^\[(NEW|UPDATE|DESTROY)\]\s*")
_STATE_RE = re.compile(r"^[A-Z][A-Z_]+$")


def parse_line(line: str) -> Optional[Dict[str, Any]]:
    """One line of ``conntrack -E -o timestamp,extended,id`` or ``conntrack -L -o extended,id``."""
    s = line.strip()
    out: Dict[str, Any] = {}
    m = _TS_RE.match(s)
    if m:
        out["ts"] = float(m.group(1))
        s = s[m.end():]
    m = _EV_RE.match(s)
    if m:
        out["event"] = m.group(1)
        s = s[m.end():]
    toks = s.split()
    if len(toks) < 4 or toks[0] != "ipv4":
        return None
    out["proto"] = toks[2]
    orig: Dict[str, str] = {}
    reply: Dict[str, str] = {}
    cur = orig
    flags = []
    for t in toks[4:]:
        if "=" not in t:
            if t.startswith("[") and t.endswith("]"):
                flags.append(t[1:-1])
            elif _STATE_RE.match(t) and cur is orig and not orig:
                out["state"] = t
            continue
        k, v = t.split("=", 1)
        if k == "src" and "src" in cur:
            cur = reply
        if k == "id":
            out["ct_id"] = int(v) if v.isdigit() else 0  # the last id= is conntrack's own
            cur.setdefault("icmp_id", v)
        elif k in ("mark", "use", "zone", "secctx", "labels", "delta-time"):
            out[k] = v
        else:
            cur.setdefault(k, v)
    if "src" not in orig or "ct_id" not in out:
        return None
    num = lambda d, k: int(d[k]) if d.get(k, "").isdigit() else None  # noqa: E731
    out.update(src=orig["src"], dst=orig.get("dst", ""), sport=num(orig, "sport"), dport=num(orig, "dport"),
               bytes_out=num(orig, "bytes") or 0, pkts_out=num(orig, "packets") or 0,
               bytes_in=num(reply, "bytes") or 0, pkts_in=num(reply, "packets") or 0,
               reply_dst=reply.get("dst", ""), flags=",".join(f for f in flags if f != "UNREPLIED") or "",
               unreplied="UNREPLIED" in flags,
               mark=int(out["mark"]) if str(out.get("mark", "")).isdigit() else 0)
    if out["proto"] == "icmp":
        out["dport"] = num(orig, "type")
        out["sport"] = None
    return out


def classify(src: str, dst: str, lan_net, lan_ip: str) -> str:
    """internet: a LAN device through a WAN; to-router: a LAN device to the router itself;
    router: the router's own traffic; inbound: from outside to the router. '' = ignore."""
    try:
        s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    except ValueError:
        return ""
    if s.is_loopback or d.is_loopback or d.is_multicast or str(d) == "255.255.255.255":
        return ""
    s_lan = lan_net is not None and s in lan_net
    d_lan = lan_net is not None and d in lan_net
    if s_lan and dst == lan_ip:
        return "to-router"
    if s_lan and not d_lan:
        return "internet"
    if s_lan and d_lan:
        return ""  # LAN to LAN: never passes the router
    if d_lan and src != lan_ip:
        return "inbound"
    return "router"


def parse_leases(text: str) -> Dict[str, Tuple[str, str]]:
    """dnsmasq leases: 'expiry mac ip hostname clientid' -> {ip: (hostname, mac)}."""
    out = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) >= 4:
            out[p[2]] = ("" if p[3] == "*" else p[3], p[1])
    return out


_DNS_RE = re.compile(r"\b(?:reply|cached|config|/etc/hosts)\s+(\S+)\s+is\s+(\d{1,3}(?:\.\d{1,3}){3})\b")


_ANSWER_RE = re.compile(r"\b(reply|cached|config|/etc/hosts)\s+(\S+)\s+is\s+(\S+)")


def parse_dns_log(text: str) -> List[Tuple[str, str]]:
    """dnsmasq log-queries lines -> [(ip, name)]. The name is the one the device asked for:
    'reply www.youtube.com is <CNAME>' then 'reply youtube-ui.l.google.com is 142.250.1.1'
    gives 142.250.1.1 -> www.youtube.com, not Google's internal alias."""
    out = []
    head = ""
    for line in text.splitlines():
        m = _ANSWER_RE.search(line)
        if not m:
            head = ""  # a new query, forward or anything else ends a CNAME chain
            continue
        name, val = m.group(2).rstrip("."), m.group(3)
        if val == "<CNAME>":
            head = head or name
        elif re.match(r"^\d{1,3}(\.\d{1,3}){3}$", val):
            out.append((val, head or name))
    return out


# ------------------------------------------------------------------ storage
class TraceStore:
    """The connection database (one SQLite connection per thread)."""

    def __init__(self, path: str):
        self.path = path
        self._local = threading.local()
        self._schema_ok = False

    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            c = sqlite3.connect(self.path, timeout=30)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA busy_timeout=30000")
            self._local.conn = c
            if not self._schema_ok:  # the Web UI may open a file an older version made
                try:
                    c.executescript(SCHEMA)
                    self._schema_ok = True
                except sqlite3.Error:
                    pass
        return c

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    def init_schema(self) -> None:
        self.conn().executescript(SCHEMA)
        try:
            os.chmod(self.path, 0o600)  # who talked to whom: private
        except OSError:
            pass

    # --- writes (recorder thread)
    def insert(self, rows: List[Dict[str, Any]]) -> List[int]:
        c = self.conn()
        ids = []
        cols = [k for k in COLUMNS if k != "id"]
        sql = f"INSERT INTO conns ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
        nullable = ("ended_at", "last_seen", "sport", "dport", "ct_id")
        numeric = ("mark", "bytes_out", "bytes_in", "pkts_out", "pkts_in", "rate_out", "rate_in")
        with c:
            for r in rows:
                vals = [r.get(k) if k in nullable else r.get(k, 0 if k in numeric else "") for k in cols]
                ids.append(c.execute(sql, vals).lastrowid)
        return ids

    def update(self, rows: List[Tuple[int, Dict[str, Any]]]) -> None:
        if not rows:
            return
        c = self.conn()
        with c:
            for rid, fields in rows:
                keys = [k for k in fields if k in COLUMNS and k != "id"]
                c.execute(f"UPDATE conns SET {', '.join(k + '=?' for k in keys)} WHERE id=?",
                          [fields[k] for k in keys] + [rid])

    def close_dangling(self, reason: str) -> int:
        """Connections left open by a stop/crash: end them at the time they were last seen."""
        with self.conn() as c:
            return c.execute("UPDATE conns SET ended_at=COALESCE(last_seen, started_at), rate_in=0, rate_out=0, "
                             "end_reason=? WHERE ended_at IS NULL", (reason,)).rowcount

    def prune(self, keep_days: float, max_rows: int, now: Optional[float] = None) -> int:
        now = time.time() if now is None else now
        c = self.conn()
        gone = 0
        with c:
            gone += c.execute("DELETE FROM conns WHERE ended_at IS NOT NULL AND ended_at < ?",
                              (now - keep_days * 86400,)).rowcount
            n = c.execute("SELECT COUNT(*) FROM conns").fetchone()[0]
            if n > max_rows:
                gone += c.execute("DELETE FROM conns WHERE id IN (SELECT id FROM conns WHERE ended_at IS NOT NULL "
                                  "ORDER BY id LIMIT ?)", (n - max_rows,)).rowcount
        return gone

    # --- reads (Web UI)
    # --- lookup tables
    def ipinfo(self, ip: str) -> Optional[Dict[str, Any]]:
        r = self.conn().execute("SELECT * FROM ipinfo WHERE ip=?", (ip,)).fetchone()
        return dict(r) if r else None

    def put_ipinfo(self, ip: str, info: Dict[str, Any]) -> None:
        with self.conn() as c:
            c.execute("INSERT INTO ipinfo (ip, ptr, asn, org, cc, prefix, ok, updated_at) VALUES (?,?,?,?,?,?,?,?) "
                      "ON CONFLICT(ip) DO UPDATE SET ptr=excluded.ptr, asn=excluded.asn, org=excluded.org, "
                      "cc=excluded.cc, prefix=excluded.prefix, ok=excluded.ok, updated_at=excluded.updated_at",
                      (ip, info.get("ptr", ""), info.get("asn"), info.get("org", ""), info.get("cc", ""),
                       info.get("prefix", ""), int(info.get("ok", 1)), float(info["updated_at"])))

    def upsert_devices(self, devs: List[Tuple[str, str, str, str]], now: float) -> None:
        """[(key, dhcp_name, vendor, ip)]; keeps a name once learned and never touches the alias."""
        if not devs:
            return
        with self.conn() as c:
            c.executemany("INSERT INTO devices (key, name, vendor, last_ip, seen_at) VALUES (?,?,?,?,?) "
                          "ON CONFLICT(key) DO UPDATE SET name=CASE WHEN excluded.name != '' THEN excluded.name "
                          "ELSE devices.name END, vendor=excluded.vendor, last_ip=excluded.last_ip, "
                          "seen_at=excluded.seen_at", [(k, n, v, ip, now) for k, n, v, ip in devs])

    def set_alias(self, key: str, alias: str) -> None:
        with self.conn() as c:
            c.execute("INSERT INTO devices (key, alias, seen_at) VALUES (?,?,?) "
                      "ON CONFLICT(key) DO UPDATE SET alias=excluded.alias", (key, alias, time.time()))

    # --- reads (Web UI)
    @staticmethod
    def _where(f: Dict[str, Any]) -> Tuple[str, list]:
        w, p = [], []
        if f.get("from") is not None:
            w.append("(c.ended_at IS NULL OR c.ended_at >= ?)")
            p.append(float(f["from"]))
        if f.get("to") is not None:
            w.append("c.started_at <= ?")
            p.append(float(f["to"]))
        for col in ("src", "wan", "proto", "kind", "dst"):
            if f.get(col):
                w.append(f"c.{col} = ?")
                p.append(f[col])
        if f.get("port") not in (None, ""):
            w.append("c.dport = ?")
            p.append(int(f["port"]))
        if f.get("state") == "open":
            w.append("c.ended_at IS NULL")
        elif f.get("state") == "closed":
            w.append("c.ended_at IS NOT NULL")
        if f.get("q"):
            from .enrich import services_matching
            q = str(f["q"]).strip()
            esc = lambda v: v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")  # noqa: E731
            like = "%" + esc(q) + "%"
            cols = ("c.src", "c.dst", "c.src_name", "c.dst_name", "c.src_mac", "c.nat_ip", "i.org", "i.ptr",
                    "d.alias", "d.name", "d.vendor")
            ors = [f"{col} LIKE ? ESCAPE '\\'" for col in cols] + ["CAST(c.dport AS TEXT) = ?",
                                                                   "CAST(i.asn AS TEXT) = ?"]
            p += [like] * len(cols) + [q.lstrip("ASas") if q[:2].upper() == "AS" else q] * 2
            for suffix in services_matching(q):  # "youtube" finds googlevideo.com too
                ors += ["c.dst_name = ?", "c.dst_name LIKE ? ESCAPE '\\'"]
                p += [suffix, "%." + esc(suffix)]
            w.append("(" + " OR ".join(ors) + ")")
        if f.get("before_id"):
            w.append("c.id < ?")
            p.append(int(f["before_id"]))
        return (" WHERE " + " AND ".join(w)) if w else "", p

    def enrich(self, r: Dict[str, Any], lan_net=None, lan_ip: str = "") -> Dict[str, Any]:
        """Add plain-language fields: service, destination owner, device label."""
        from .enrich import flag, mac_vendor, service_for, special_address
        svc, cat, how = service_for(r.get("dst_name") or "", r.get("dst_org") or "", r.get("dport"),
                                    r.get("dst_ptr") or "")
        special = special_address(r["dst"], lan_net, lan_ip)
        if r.get("kind") == "to-router" and not svc:
            svc, cat, how = "the router itself", "Router", "address"
        r.update(service=svc, category=cat, service_from=how, dst_special=special, dst_flag=flag(r.get("dst_cc") or ""))
        vendor = r.get("src_vendor") or (mac_vendor(r["src_mac"]) if r.get("src_mac") else "")
        r["src_vendor"] = vendor
        r["src_label"] = ("this router" if r.get("kind") == "router" else
                          r.get("src_alias") or r.get("src_name") or r.get("dev_name") or
                          (vendor + " device" if vendor and not vendor.startswith("private") else "") or r["src"])
        r["dst_label"] = (r.get("dst_name") or r.get("dst_ptr") or special or r.get("dst_org") or r["dst"])
        return r

    def search(self, f: Dict[str, Any], limit: int = 200, lan_net=None, lan_ip: str = "") -> Dict[str, Any]:
        where, p = self._where(f)
        limit = max(1, min(int(limit), 1000))
        rows = [self.enrich(dict(r), lan_net, lan_ip) for r in self.conn().execute(
            f"{JOINED}{where} ORDER BY c.id DESC LIMIT ?", p + [limit])]
        count_f = {k: v for k, v in f.items() if k != "before_id"}
        cw, cp = self._where(count_f)
        total = self.conn().execute(
            f"SELECT COUNT(*) FROM (SELECT 1 FROM ({JOINED}{cw} LIMIT 100001))", cp).fetchone()[0]
        return {"rows": rows, "total": total, "total_capped": total > 100000, "more": len(rows) == limit}

    def get(self, rid: int, lan_net=None, lan_ip: str = "") -> Optional[Dict[str, Any]]:
        r = self.conn().execute(f"{JOINED} WHERE c.id=?", (int(rid),)).fetchone()
        return self.enrich(dict(r), lan_net, lan_ip) if r else None

    def top(self, f: Dict[str, Any], lan_net=None, lan_ip: str = "", n: int = 10) -> Dict[str, Any]:
        """Where the data goes (by service, else owner) and which devices use it, for the filters."""
        f = {k: v for k, v in f.items() if k != "before_id"}
        where, p = self._where(f)
        dests: Dict[str, Dict[str, Any]] = {}
        for r in self.conn().execute(
                f"SELECT c.dst, c.dport, c.kind, MAX(c.dst_name) AS dst_name, MAX(i.org) AS dst_org, MAX(i.ptr) AS dst_ptr, "
                f"MAX(i.cc) AS dst_cc, SUM(c.bytes_in) AS bin, SUM(c.bytes_out) AS bout, COUNT(*) AS n "
                f"FROM conns c LEFT JOIN ipinfo i ON i.ip = c.dst LEFT JOIN devices d ON d.key = "
                f"(CASE WHEN c.src_mac != '' THEN c.src_mac ELSE 'ip:' || c.src END){where} "
                f"GROUP BY c.dst, c.dport ORDER BY SUM(c.bytes_in + c.bytes_out) DESC LIMIT 3000", p):
            e = self.enrich({**dict(r), "src": "", "src_mac": ""}, lan_net, lan_ip)
            label = e["service"] or e["dst_org"] or e["dst_name"] or e["dst_special"] or e["dst"]
            d = dests.setdefault(label, {"label": label, "category": e["category"], "bytes_in": 0, "bytes_out": 0,
                                         "conns": 0, "cc": set(), "org": e["dst_org"] or ""})
            d["bytes_in"] += r["bin"] or 0
            d["bytes_out"] += r["bout"] or 0
            d["conns"] += r["n"]
            if e["dst_cc"]:
                d["cc"].add(e["dst_cc"])
        top_dst = sorted(dests.values(), key=lambda d: -(d["bytes_in"] + d["bytes_out"]))[:n]
        for d in top_dst:
            d["cc"] = sorted(d["cc"])[:4]
        devs = []
        for r in self.conn().execute(
                f"SELECT c.src, c.kind, MAX(c.src_mac) AS src_mac, MAX(c.src_name) AS src_name, MAX(d.alias) AS src_alias, "
                f"MAX(d.name) AS dev_name, MAX(d.vendor) AS src_vendor, SUM(c.bytes_in) AS bin, SUM(c.bytes_out) AS bout, "
                f"COUNT(*) AS n FROM conns c LEFT JOIN ipinfo i ON i.ip = c.dst LEFT JOIN devices d ON d.key = "
                f"(CASE WHEN c.src_mac != '' THEN c.src_mac ELSE 'ip:' || c.src END){where} "
                f"GROUP BY c.src ORDER BY SUM(c.bytes_in + c.bytes_out) DESC LIMIT ?", p + [n]):
            e = self.enrich({**dict(r), "dst": "", "dport": None}, lan_net, lan_ip)
            devs.append({"src": r["src"], "label": e["src_label"], "vendor": e["src_vendor"],
                         "bytes_in": r["bin"] or 0, "bytes_out": r["bout"] or 0, "conns": r["n"]})
        return {"destinations": top_dst, "devices": devs}

    def summary(self, since: float) -> Dict[str, Any]:
        c = self.conn()
        one = lambda sql, p=(): c.execute(sql, p).fetchone()[0]  # noqa: E731
        devices = []
        for r in c.execute(
                "SELECT c.src, MAX(c.src_name) AS src_name, MAX(c.src_mac) AS src_mac, MAX(d.alias) AS src_alias, "
                "MAX(d.name) AS dev_name, MAX(d.vendor) AS src_vendor, COUNT(*) AS n FROM conns c LEFT JOIN devices d "
                "ON d.key = (CASE WHEN c.src_mac != '' THEN c.src_mac ELSE 'ip:' || c.src END) "
                "WHERE c.started_at >= ? AND c.kind IN ('internet','to-router') GROUP BY c.src ORDER BY n DESC LIMIT 100",
                (since,)):
            e = self.enrich({**dict(r), "dst": "", "kind": "internet"})
            devices.append({"src": r["src"], "name": e["src_label"] if e["src_label"] != r["src"] else "", "n": r["n"]})
        wans = [r[0] for r in c.execute("SELECT DISTINCT wan FROM conns WHERE started_at >= ? AND wan != ''", (since,))]
        try:
            size = sum(os.path.getsize(self.path + x) for x in ("", "-wal") if os.path.exists(self.path + x))
        except OSError:
            size = 0
        return {"open": one("SELECT COUNT(*) FROM conns WHERE ended_at IS NULL"),
                "recorded": one("SELECT COUNT(*) FROM conns"),
                "oldest": one("SELECT MIN(started_at) FROM conns"),
                "looked_up": one("SELECT COUNT(*) FROM ipinfo WHERE ok=1"),
                "db_bytes": size, "devices": devices, "wans": sorted(wans)}

    def csv(self, f: Dict[str, Any], limit: int = 100000, lan_net=None, lan_ip: str = "") -> str:
        where, p = self._where(f)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "started", "ended", "duration_s", "direction", "proto", "device", "device_ip", "device_mac",
                    "device_maker", "src_port", "service", "category", "destination", "destination_ip",
                    "destination_port", "owner", "asn", "country", "reverse_dns", "wan", "public_ip", "state",
                    "bytes_up", "bytes_down", "packets_up", "packets_down", "end_reason"])
        iso = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) if t else ""  # noqa: E731
        for row in self.conn().execute(f"{JOINED}{where} ORDER BY c.id DESC LIMIT ?", p + [int(limit)]):
            r = self.enrich(dict(row), lan_net, lan_ip)
            dur = (r["ended_at"] or r["last_seen"] or r["started_at"]) - r["started_at"]
            w.writerow([r["id"], iso(r["started_at"]), iso(r["ended_at"]), round(dur, 1), r["kind"], r["proto"],
                        r["src_label"], r["src"], r["src_mac"], r["src_vendor"], r["sport"], r["service"], r["category"],
                        r["dst_label"], r["dst"], r["dport"], r["dst_org"] or r["dst_special"], r["dst_asn"] or "",
                        r["dst_cc"] or "", r["dst_ptr"] or "", r["wan"], r["nat_ip"],
                        r["state"] or ("open" if r["ended_at"] is None else "closed"),
                        r["bytes_out"], r["bytes_in"], r["pkts_out"], r["pkts_in"], r["end_reason"]])
        return buf.getvalue()


# ------------------------------------------------------------------ recorder
class ConnTracer:
    """Background recorder. ``settings()`` returns the current settings; ``marks`` (mark ->
    adapter name) is refreshed by the daemon each tick."""

    def __init__(self, store: TraceStore, settings: Callable[[], Dict[str, Any]], lan_cidr: str, lan_ip: str,
                 log, leases_path: Callable[[], str] = lambda: "", dns_log_path: str = "",
                 lan_iface: str = "", proc_sys: str = "/proc/sys", popen=subprocess.Popen,
                 run=subprocess.run, clock: Callable[[], float] = time.time, enricher=None):
        self.store = store
        self.enricher = enricher  # enrich.Enricher: owner / reverse-DNS lookups of destinations
        self.settings = settings
        self.lan_net = ipaddress.ip_network(lan_cidr, strict=False) if lan_cidr else None
        self.lan_ip = lan_ip
        self.log = log
        self.leases_path = leases_path
        self.dns_log_path = dns_log_path
        self.lan_iface = lan_iface
        self.proc_sys = proc_sys
        self.popen = popen
        self.run_cmd = run
        self.clock = clock
        self.marks: Dict[int, str] = {}
        self.open: Dict[int, Dict[str, Any]] = {}   # ct_id -> {"row", "bytes_out", "bytes_in", "t"}
        self.devices: Dict[str, Tuple[str, str]] = {}
        self.dns: "OrderedDict[str, str]" = OrderedDict()
        self.dns_off = 0
        self.lines: "queue.Queue[str]" = queue.Queue(maxsize=200000)
        self.proc = None
        self.proc_retry = 0.0
        self.next_poll = self.next_names = self.next_prune = 0.0
        self.stop_ev = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.enabled = False
        self.events_ok = False

    # --- lifecycle
    def start(self) -> None:
        self.thread = threading.Thread(target=self._main, name="conntrace", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_ev.set()
        self._stop_events()
        if self.thread:
            self.thread.join(timeout=10)

    def _main(self) -> None:
        try:
            self.store.init_schema()
            n = self.store.close_dangling("router restarted")
            if n:
                self.log.info(f"connection log: closed {n} connections left open by the last run")
        except Exception as exc:
            self.log.error(f"connection log: database unusable: {exc!r}")
            return
        while not self.stop_ev.is_set():
            try:
                self.step()
            except Exception as exc:  # recording must never take the router down
                self.log.error(f"connection log: {exc!r}")
                self.stop_ev.wait(5)
            self.stop_ev.wait(0.5)
        self._stop_events()
        self._close_all("recording stopped")
        self.store.close()

    def cfg(self) -> Dict[str, Any]:
        return {**DEFAULT_SETTINGS, **(self.settings() or {})}

    # --- one loop iteration (also called directly by tests)
    def step(self) -> None:
        cfg = self.cfg()
        now = self.clock()
        if not cfg["enabled"]:
            if self.enabled:
                self.enabled = False
                self._stop_events()
                self._close_all("recording turned off")
                self.log.info("connection log: recording turned off")
            return
        if not self.enabled:
            self.enabled = True
            self._enable_accounting()
            self.next_poll = 0.0
            self.log.info("connection log: recording")
        self._ensure_events(now)
        self._read_dns_log()
        if now >= self.next_names:
            self.next_names = now + NAMES_SEC
            self._refresh_devices()
        self.handle_events(self._drain())
        if now >= self.next_poll:
            self.next_poll = now + POLL_SEC
            self.poll(now)
        if now >= self.next_prune:
            self.next_prune = now + PRUNE_SEC
            gone = self.store.prune(float(cfg["retention_days"]), int(cfg["max_rows"]), now)
            if gone:
                self.log.debug(f"connection log: pruned {gone} old connections")

    def _enable_accounting(self) -> None:
        """Byte/packet counters per connection (off by default in the kernel)."""
        for key in ("net/netfilter/nf_conntrack_acct", "net/netfilter/nf_conntrack_events"):
            path = os.path.join(self.proc_sys, key)
            try:
                with open(path) as fh:
                    if fh.read().strip() not in ("1", "2"):
                        with open(path, "w") as wh:
                            wh.write("1")
            except OSError:
                pass

    # --- event stream
    def _ensure_events(self, now: float) -> None:
        if self.proc is not None and self.proc.poll() is None:
            return
        if self.proc is not None:
            self.log.warning(f"connection log: conntrack event stream ended (code {self.proc.returncode}); restarting")
            self.proc = None
            self.next_poll = 0.0  # repair what was missed
        if now < self.proc_retry:
            return
        self.proc_retry = now + 10
        try:
            self.proc = self.popen(["conntrack", "-E", "-e", "NEW,DESTROY", "-o", "timestamp,extended,id",
                                    "-b", "8388608"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   text=True, bufsize=1)
        except OSError as exc:
            self.log.error(f"connection log: cannot run conntrack: {exc}")
            self.proc = None
            return
        if self.proc is None or self.proc.stdout is None:
            self.proc = None
            return
        threading.Thread(target=self._reader, args=(self.proc,), name="conntrace-events", daemon=True).start()

    def _reader(self, proc) -> None:
        for line in proc.stdout:
            try:
                self.lines.put(line, timeout=1)
            except queue.Full:
                pass  # the 5 s poll repairs what is dropped here
        proc.stdout.close()

    def _stop_events(self) -> None:
        p, self.proc = self.proc, None
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()

    def _drain(self, limit: int = 20000) -> List[Dict[str, Any]]:
        out = []
        while len(out) < limit:
            try:
                rec = parse_line(self.lines.get_nowait())
            except queue.Empty:
                break
            if rec:
                out.append(rec)
        return out

    # --- recording
    def _row(self, rec: Dict[str, Any], started: float) -> Optional[Dict[str, Any]]:
        kind = classify(rec["src"], rec["dst"], self.lan_net, self.lan_ip)
        if not kind:
            return None
        name, mac = self.devices.get(rec["src"], ("", "")) if kind in ("internet", "to-router") else ("", "")
        nat = rec.get("reply_dst", "")
        if self.enricher is not None and kind in ("internet", "router"):
            self.enricher.want(rec["dst"])
        elif self.enricher is not None and kind == "inbound":
            self.enricher.want(rec["src"])
        return {"ct_id": rec["ct_id"], "started_at": started, "last_seen": rec.get("ts") or started,
                "kind": kind, "proto": rec["proto"], "src": rec["src"], "sport": rec["sport"], "dst": rec["dst"],
                "dport": rec["dport"], "src_name": name, "src_mac": mac, "dst_name": self.dns.get(rec["dst"], ""),
                "nat_ip": nat if nat and nat != rec["src"] else "", "wan": self.marks.get(rec["mark"], ""),
                "mark": rec["mark"], "state": rec.get("state", ""), "flags": rec.get("flags", ""),
                "bytes_out": rec["bytes_out"], "bytes_in": rec["bytes_in"], "pkts_out": rec["pkts_out"],
                "pkts_in": rec["pkts_in"]}

    def _open_rows(self, recs: List[Tuple[Dict[str, Any], Dict[str, Any]]], now: float) -> None:
        if not recs:
            return
        ids = self.store.insert([row for _, row in recs])
        for (rec, row), rid in zip(recs, ids):
            if row.get("ended_at") is None:
                self.open[rec["ct_id"]] = {"row": rid, "bytes_out": row["bytes_out"], "bytes_in": row["bytes_in"],
                                           "t": now, "named": bool(row["dst_name"]), "wan": row["wan"]}

    def handle_events(self, recs: Iterable[Dict[str, Any]]) -> None:
        now = self.clock()
        new: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
        ends: List[Tuple[int, Dict[str, Any]]] = []
        pending = {}  # ct_id -> index in new, for connections that start and end in one batch
        for rec in recs:
            ts = rec.get("ts") or now
            if rec.get("event") == "NEW":
                if rec["ct_id"] in self.open or rec["ct_id"] in pending:
                    continue
                row = self._row(rec, ts)
                if row:
                    pending[rec["ct_id"]] = len(new)
                    new.append((rec, row))
            elif rec.get("event") == "DESTROY":
                fin = {"ended_at": ts, "last_seen": ts, "state": rec.get("state", ""), "rate_out": 0, "rate_in": 0,
                       "end_reason": "closed"}
                if rec["bytes_out"] or rec["bytes_in"]:
                    fin.update(bytes_out=rec["bytes_out"], bytes_in=rec["bytes_in"],
                               pkts_out=rec["pkts_out"], pkts_in=rec["pkts_in"])
                if rec.get("unreplied"):
                    fin["end_reason"] = "no answer"
                if rec["ct_id"] in pending:
                    new[pending.pop(rec["ct_id"])][1].update(fin)
                elif rec["ct_id"] in self.open:
                    o = self.open.pop(rec["ct_id"])
                    if o.get("closing"):
                        fin["ended_at"] = min(ts, o["closing"])
                    ends.append((o["row"], fin))
                else:  # started before we were watching (or its start was dropped)
                    row = self._row(rec, ts)
                    if row:
                        row.update(fin, flags=(row["flags"] + ",start not seen").strip(","))
                        new.append((rec, row))
        self._open_rows(new, now)
        self.store.update(ends)

    def poll(self, now: float) -> None:
        """Counters, speed and repair, from the full connection table."""
        try:
            res = self.run_cmd(["conntrack", "-L", "-o", "extended,id"], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.log.warning(f"connection log: conntrack -L failed: {exc}")
            return
        if res.returncode != 0:
            return
        self.handle_events(self._drain())  # apply queued events first, so nothing is double-counted
        seen = set()
        new: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
        upd: List[Tuple[int, Dict[str, Any]]] = []
        for line in res.stdout.splitlines():
            rec = parse_line(line)
            if not rec:
                continue
            seen.add(rec["ct_id"])
            o = self.open.get(rec["ct_id"])
            if o is None:
                row = self._row(rec, now)
                if row:
                    row["flags"] = (row["flags"] + ",start not seen").strip(",")
                    new.append((rec, row))
                continue
            dt = max(0.001, now - o["t"])
            f = {"last_seen": now, "bytes_out": rec["bytes_out"], "bytes_in": rec["bytes_in"],
                 "pkts_out": rec["pkts_out"], "pkts_in": rec["pkts_in"], "state": rec.get("state", ""),
                 "rate_out": max(0.0, (rec["bytes_out"] - o["bytes_out"]) / dt),
                 "rate_in": max(0.0, (rec["bytes_in"] - o["bytes_in"]) / dt)}
            if not o["named"] and rec["dst"] in self.dns:
                f["dst_name"] = self.dns[rec["dst"]]
                o["named"] = True
            wan = self.marks.get(rec["mark"], "")
            if wan and wan != o["wan"]:
                f["wan"] = o["wan"] = wan
            if rec.get("state") in CLOSING_STATES and not o.get("closing"):
                o["closing"] = now
            o.update(bytes_out=rec["bytes_out"], bytes_in=rec["bytes_in"], t=now)
            upd.append((o["row"], f))
        for ct_id in [c for c in self.open if c not in seen]:
            o = self.open.pop(ct_id)
            upd.append((o["row"], {"ended_at": o.get("closing") or now, "rate_out": 0, "rate_in": 0,
                                   "end_reason": "closed (end event missed)"}))
        self._open_rows(new, now)
        self.store.update(upd)

    def _close_all(self, reason: str) -> None:
        now = self.clock()
        self.store.update([(o["row"], {"ended_at": now, "rate_out": 0, "rate_in": 0, "end_reason": reason})
                           for o in self.open.values()])
        self.open.clear()

    # --- names
    def _refresh_devices(self) -> None:
        devs: Dict[str, Tuple[str, str]] = {}
        if self.lan_iface:
            try:
                res = self.run_cmd(["ip", "-4", "neigh", "show", "dev", self.lan_iface],
                                   capture_output=True, text=True, timeout=10)
                for line in res.stdout.splitlines():
                    p = line.split()
                    if "lladdr" in p:
                        devs[p[0]] = ("", p[p.index("lladdr") + 1])
            except (OSError, subprocess.TimeoutExpired):
                pass
        path = self.leases_path() or ""
        if path:
            try:
                with open(path) as fh:
                    devs.update(parse_leases(fh.read()))
            except OSError:
                pass
        self.devices = devs
        from .enrich import mac_vendor
        rows = [(mac or "ip:" + ip, name, mac_vendor(mac) if mac else "", ip) for ip, (name, mac) in devs.items()
                if self.lan_net is None or self._in_lan(ip)]
        try:
            self.store.upsert_devices(rows, self.clock())
        except sqlite3.Error as exc:
            self.log.warning(f"connection log: saving device names failed: {exc}")

    def _in_lan(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in self.lan_net
        except ValueError:
            return False

    def _read_dns_log(self) -> None:
        if not self.dns_log_path:
            return
        try:
            size = os.path.getsize(self.dns_log_path)
            if size < self.dns_off:
                self.dns_off = 0  # truncated or recreated
            if size == self.dns_off:
                return
            with open(self.dns_log_path, "r", errors="replace") as fh:
                fh.seek(self.dns_off)
                text = fh.read(4 * 1024 * 1024)
                self.dns_off = fh.tell()
            for ip, name in parse_dns_log(text):
                self.dns[ip] = name
                self.dns.move_to_end(ip)
            while len(self.dns) > 50000:
                self.dns.popitem(last=False)
            if size > DNS_LOG_MAX:
                os.truncate(self.dns_log_path, 0)  # dnsmasq writes with O_APPEND: safe
                self.dns_off = 0
        except OSError:
            pass


def filters_from_query(q: Dict[str, List[str]]) -> Dict[str, Any]:
    """Web UI query string -> search filters (validated)."""
    g = lambda k: (q.get(k, [""])[0] or "").strip()  # noqa: E731
    f: Dict[str, Any] = {}
    for k in ("from", "to"):
        if g(k):
            f[k] = float(g(k))
    if g("from_ago"):  # relative ("the last 60 s"), for live updates that keep moving
        f["from"] = time.time() - min(float(g("from_ago")), 400 * 86400)
    for k in ("src", "dst"):
        if g(k):
            ipaddress.ip_address(g(k))
            f[k] = g(k)
    if g("wan"):
        if not re.match(r"^[\w.-]{1,15}$", g("wan")):
            raise ValueError("bad wan")
        f["wan"] = g("wan")
    if g("proto"):
        if not re.match(r"^[a-z0-9]{1,10}$", g("proto")):
            raise ValueError("bad proto")
        f["proto"] = g("proto")
    if g("kind"):
        if g("kind") not in KINDS:
            raise ValueError("bad kind")
        f["kind"] = g("kind")
    if g("port"):
        f["port"] = int(g("port"))
    if g("state") in ("open", "closed"):
        f["state"] = g("state")
    if g("q"):
        f["q"] = g("q")[:100]
    if g("before_id"):
        f["before_id"] = int(g("before_id"))
    return f
