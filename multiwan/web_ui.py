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
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .config import valid_iface
from .db import Database

log = logging.getLogger("multiwan.web_ui")
MAX_BODY = 16 * 1024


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


def status_payload(db: Database) -> dict:
    cfg = db.get_wifi_config()
    return {
        "now": time.time(),
        "wifi_config": {
            "ssid": cfg.get("ssid", ""),
            "psk_set": bool(cfg.get("psk")),
            "band": cfg.get("band", "5ghz"),
            "rotation_interval_sec": cfg.get("rotation_interval_sec"),
            "stagger_sec": cfg.get("stagger_sec"),
            "updated_at": cfg.get("updated_at"),
        },
        "adapters": db.list_adapters(),
        "build_checks": db.list_build_checks(),
        "logs": db.recent_logs(150),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "multiwan"
    sys_version = ""
    db: Database  # set on the subclass

    def log_message(self, fmt, *args):  # quieter access log
        log.debug("%s %s", self.address_string(), fmt % args)

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _same_origin(self) -> bool:
        """CSRF guard: state-changing requests must come from this page."""
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if self.headers.get("X-Requested-With") != "multiwan":
            return False
        if origin is not None and urlparse(origin).netloc != host:
            return False
        return True

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path)
        if path.path in ("/", "/index.html"):
            self._send(200, INDEX_HTML.encode(), "text/html; charset=utf-8")
        elif path.path == "/api/status":
            self._json(200, status_payload(self.db))
        elif path.path == "/api/logs":
            q = parse_qs(path.query)
            level = q.get("level", [None])[0]
            limit = int(q.get("limit", ["200"])[0] or 200)
            self._json(200, self.db.recent_logs(limit, level or None))
        elif path.path == "/healthz":
            self._json(200, {"ok": True})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if not self._same_origin():
            return self._json(403, {"error": "cross-origin request refused"})
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._json(413, {"error": "body too large"})
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": "invalid JSON"})
        path = urlparse(self.path).path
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
        if path.startswith("/api/adapters/") and path.endswith("/rotate"):
            iface = path[len("/api/adapters/"):-len("/rotate")]
            if not valid_iface(iface):
                return self._json(400, {"error": "invalid interface"})
            if not self.db.request_rotation(iface):
                return self._json(404, {"error": "adapter not present"})
            self.db.log("info", "web_ui", f"MAC rotation of {iface} requested from {self.client_address[0]}")
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "not found"})


def make_server(db: Database, bind: str, port: int) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"db": db})
    srv = ThreadingHTTPServer((bind, port), handler)
    srv.daemon_threads = True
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
    srv = make_server(db, args.bind, args.port)
    log.info("Web UI listening on http://%s:%d/ (%s only)", args.bind, args.port, args.lan_iface)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MultiWAN Router</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--mut:#687083;--line:#e3e6eb;--ok:#1f8a4c;--warn:#b7791f;--fail:#c53030;--acc:#2b5fd9}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--fg:#e6e9ef;--mut:#99a2b3;--line:#2a313d;--acc:#7aa2ff}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
header{display:flex;align-items:baseline;gap:16px;padding:16px 24px;border-bottom:1px solid var(--line);background:var(--card)}
header h1{font-size:18px;margin:0}header .sub{color:var(--mut)}
main{max-width:1280px;margin:0 auto;padding:20px 24px;display:grid;gap:20px}
h2{font-size:15px;margin:0 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.grid{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(300px,1fr))}
.ad h3{margin:0;font-size:15px;display:flex;justify-content:space-between;align-items:center}
.kv{display:grid;grid-template-columns:110px 1fr;gap:2px 10px;margin:10px 0;font-variant-numeric:tabular-nums}
.kv span:nth-child(odd){color:var(--mut)}
.pill{font-size:12px;padding:2px 8px;border-radius:999px;border:1px solid currentColor;white-space:nowrap}
.s-ok{color:var(--ok)}.s-warn{color:var(--warn)}.s-fail{color:var(--fail)}.s-info{color:var(--mut)}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:500}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
form{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:12px;align-items:end}
label{display:grid;gap:4px;color:var(--mut);font-size:12.5px}
input,select{font:inherit;padding:7px 9px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
button{font:inherit;padding:7px 14px;border-radius:6px;border:1px solid var(--acc);background:var(--acc);color:#fff;cursor:pointer}
button.ghost{background:transparent;color:var(--acc)}
.two{display:grid;gap:20px;grid-template-columns:minmax(0,1fr) minmax(0,1.4fr)}
@media (max-width:900px){.two{grid-template-columns:1fr}}
.logs{max-height:420px;overflow:auto}.msg{color:var(--mut)}#flash{min-height:1.2em}
.bar{height:6px;border-radius:3px;background:var(--line);overflow:hidden;margin-top:3px}.bar i{display:block;height:100%;background:var(--acc)}
</style></head><body>
<header><h1>MultiWAN Router</h1><span class="sub" id="summary">loading…</span></header>
<main>
<section class="card"><h2>Wi-Fi WAN settings</h2>
<form id="wifi">
<label>SSID<input name="ssid" maxlength="32" required></label>
<label><span>Password <span id="pskhint"></span></span><input name="psk" type="password" autocomplete="new-password" placeholder="leave blank to keep"></label>
<label>Band<select name="band"><option value="5ghz">5 GHz</option><option value="2.4ghz">2.4 GHz</option><option value="any">Any</option></select></label>
<label>MAC rotation interval (s, 0 = off)<input name="rotation_interval_sec" type="number" min="0"></label>
<label>Stagger between adapters (s)<input name="stagger_sec" type="number" min="0"></label>
<label><span><input type="checkbox" name="open_network"> Open network (no password)</span><button type="submit">Save &amp; push to adapters</button></label>
</form><div id="flash" class="msg"></div></section>

<section><h2>Wi-Fi adapters</h2><div class="grid" id="adapters"></div></section>

<div class="two">
<section class="card"><h2>Router build health</h2><table id="checks"></table></section>
<section class="card"><h2>Logs <select id="lvl"><option value="">all</option><option>error</option><option>warning</option><option>info</option></select></h2>
<div class="logs"><table id="logs"></table></div></section>
</div>
</main>
<script>
const $=s=>document.querySelector(s);let formLoaded=false;
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const bytes=n=>{n=+n||0;const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]};
const ago=t=>{if(!t)return '—';const d=Math.round(t-Date.now()/1000),a=Math.abs(d);const s=a<90?a+'s':a<5400?Math.round(a/60)+'m':(a/3600).toFixed(1)+'h';return d>=0?'in '+s:s+' ago'};
const ts=t=>new Date(t*1000).toLocaleString();
const cls=st=>/^active/.test(st)?'s-ok':/error|removed/.test(st)?'s-fail':/degraded|rotat|drain/.test(st)?'s-warn':'s-info';
const sig=d=>d==null?'—':`${d} dBm<div class="bar"><i style="width:${Math.max(0,Math.min(100,(d+90)*2))}%"></i></div>`;
async function api(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'multiwan'},body:JSON.stringify(body||{})});const j=await r.json();if(!r.ok)throw new Error(j.error||r.status);return j}
async function rotate(i){try{await api('/api/adapters/'+encodeURIComponent(i)+'/rotate');flash('Rotation of '+i+' queued (runs when no other adapter is rotating).')}catch(e){flash('Error: '+e.message,1)}}
function flash(m,bad){const f=$('#flash');f.textContent=m;f.className=bad?'s-fail':'msg'}
function render(d){
 const ad=d.adapters,act=ad.filter(a=>a.present&&a.state==='active').length;
 $('#summary').textContent=`${act}/${ad.filter(a=>a.present).length} WAN adapters active · updated ${new Date().toLocaleTimeString()}`;
 $('#adapters').innerHTML=ad.length?ad.map(a=>`<div class="card ad"><h3><span class="mono">${esc(a.iface)}</span><span class="pill ${cls(a.state)}">${esc(a.state)}</span></h3>
 <div class="kv"><span>Driver</span><span>${esc(a.driver)} ${esc(a.phy)}</span>
 <span>MAC</span><span class="mono">${esc(a.mac)}</span>
 <span>IPv4 / GW</span><span class="mono">${esc(a.ipv4||'—')} → ${esc(a.gateway||'—')}</span>
 <span>Channel</span><span>${a.channel??'—'} ${a.freq_mhz?'('+a.freq_mhz+' MHz)':''}</span>
 <span>Signal</span><span>${sig(a.signal_dbm)}</span>
 <span>Mark / table</span><span>${a.mark??'—'} / ${a.route_table??'—'}</span>
 <span>Connections</span><span>${a.active_conns}</span>
 <span>Traffic</span><span>↓ ${bytes(a.rx_bytes)} · ↑ ${bytes(a.tx_bytes)}</span>
 <span>Last rotation</span><span>${ago(a.last_rot_at)}</span>
 <span>Next rotation</span><span>${ago(a.next_rot_at)}</span>
 <span>Errors</span><span class="${a.error_count?'s-fail':''}">${a.error_count}${a.last_error?' · '+esc(a.last_error):''}</span></div>
 ${a.present?`<button class="ghost" onclick="rotate('${esc(a.iface)}')">Rotate MAC now</button>`:''}</div>`).join(''):'<div class="card msg">No Wi-Fi adapters detected. Plug one in — hotplug is automatic.</div>';
 $('#checks').innerHTML='<tr><th>Check</th><th>Status</th><th>Detail</th></tr>'+d.build_checks.map(c=>`<tr><td class="mono">${esc(c.check_key)}</td><td><span class="pill s-${esc(c.status)}">${esc(c.status)}</span></td><td>${esc(c.detail)}</td></tr>`).join('');
 const lvl=$('#lvl').value,logs=d.logs.filter(l=>!lvl||l.level===lvl);
 $('#logs').innerHTML=logs.map(l=>`<tr><td class="mono msg">${ts(l.created_at)}</td><td><span class="pill ${l.level==='error'?'s-fail':l.level==='warning'?'s-warn':'s-info'}">${esc(l.level)}</span></td><td class="msg">${esc(l.component)}</td><td>${esc(l.message)}</td></tr>`).join('')||'<tr><td class="msg">No log entries.</td></tr>';
 const w=d.wifi_config;$('#pskhint').textContent=w.psk_set?'(set)':'(not set)';
 if(!formLoaded){const f=$('#wifi');f.ssid.value=w.ssid;f.band.value=w.band;f.rotation_interval_sec.value=w.rotation_interval_sec;f.stagger_sec.value=w.stagger_sec;formLoaded=true}
}
async function refresh(){try{const r=await fetch('/api/status');render(await r.json())}catch(e){$('#summary').textContent='daemon unreachable: '+e.message}}
$('#wifi').addEventListener('submit',async e=>{e.preventDefault();const f=e.target;
 try{await api('/api/wifi',{ssid:f.ssid.value,psk:f.psk.value,band:f.band.value,rotation_interval_sec:+f.rotation_interval_sec.value,stagger_sec:+f.stagger_sec.value,open_network:f.open_network.checked});f.psk.value='';flash('Saved. Adapters are reconnecting with the new settings.');refresh()}catch(err){flash('Error: '+err.message,1)}});
$('#lvl').addEventListener('change',refresh);refresh();setInterval(refresh,3000);
</script></body></html>
"""

if __name__ == "__main__":
    sys.exit(main())
