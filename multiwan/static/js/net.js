/* MultiWAN Web UI: The one long-lived WebSocket to the router: subscriptions, requests, reconnect, fallback. */
"use strict";
/* ---------- one long-lived connection to the router (WebSocket) ----------
   All live data and every request go over a single WebSocket per page: the router pushes
   what changed, the page sends requests on the same connection. If WebSockets cannot be
   used at all (blocked by a proxy), the page falls back to requests over one reused
   HTTP/1.1 connection and tries the WebSocket again every minute. */
const net = {ws: null, up: false, mode: "ws", everUp: false, tries: 0, seq: 0, lastMsg: 0, hb: 20,
             subs: new Map(), pending: new Map()};
function netBadge(){
  const b = $("#netstate"); if (!b) return;
  b.hidden = net.up;
  b.textContent = net.mode === "poll" ? "live connection unavailable: refreshing every few seconds" : "reconnecting to the router…";
  b.className = "pill " + (net.mode === "poll" ? "s-info" : "s-warn");
}
function netSend(m){ if (net.ws && net.up) { try { net.ws.send(JSON.stringify(m)) } catch {} } }
function netSubMsg(sid, s){ return {op: "sub", sid, path: s.path, every: s.every, delta: s.delta} }
function netConnect(){
  let ws;
  try { ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws") }
  catch { return netFallback() }
  net.ws = ws;
  ws.onopen = () => {
    net.up = net.everUp = true; net.tries = 0; net.lastMsg = Date.now();
    if (net.mode === "poll") { net.mode = "ws"; for (const s of net.subs.values()) clearTimeout(s.timer) }
    for (const [sid, s] of net.subs) { s.rows = null; netSend(netSubMsg(sid, s)) }  // the router resends everything
    netBadge();
  };
  ws.onmessage = e => { net.lastMsg = Date.now(); let m; try { m = JSON.parse(e.data) } catch { return } netOnMessage(m) };
  ws.onclose = () => {
    if (net.ws !== ws) return;
    net.ws = null; net.up = false;
    for (const p of net.pending.values()) p.reject(new Error("connection to the router was lost; try again"));
    net.pending.clear(); net.tries++;
    if (!net.everUp && net.tries >= 3 && net.mode !== "poll") netFallback();
    netBadge();
    const wait = net.mode === "poll" ? 60000 : Math.min(15000, 500 * 2 ** Math.min(net.tries, 5)) * (0.75 + Math.random() / 2);
    setTimeout(netConnect, wait);
  };
}
function netFallback(){
  net.mode = "poll"; netBadge();
  for (const [sid] of net.subs) netPoll(sid);
}
async function netPoll(sid){
  const s = net.subs.get(sid); if (!s || net.mode !== "poll" || net.up) return;
  clearTimeout(s.timer);
  try { const body = await api(s.path); if (net.subs.get(sid) === s) s.fn(body, 200) } catch {}
  if (net.subs.get(sid) === s && net.mode === "poll" && !net.up) s.timer = setTimeout(() => netPoll(sid), s.every * 1000);
}
function netOnMessage(m){
  if (m.op === "data") {
    const s = net.subs.get(m.sid); if (!s) return;
    let body = m.body;
    if (m.ids) {  // delta: only changed rows were sent, plus the order of all rows
      const map = (m.reset || !s.rows) ? new Map() : s.rows;
      for (const r of m.changed) map.set(r.id, r);
      const rows = m.ids.map(id => map.get(id)).filter(Boolean);
      s.rows = new Map(rows.map(r => [r.id, r]));
      body = Object.assign({}, m.body, {rows});
    }
    if (m.code < 400) s.fn(body, m.code);
  } else if (m.op === "res") {
    const p = net.pending.get(m.id); if (!p) return;
    net.pending.delete(m.id); p.resolve(m);
  } else if (m.op === "hello") { net.hb = m.hb || 20 }
  else if (m.op === "error") console.warn("router:", m.error);
}
// subscribe(sid, path, seconds, fn(body), delta): the router sends fn new data whenever it changes
function subscribe(sid, path, every, fn, delta){
  const old = net.subs.get(sid);
  if (old && old.path === path && old.every === every) { old.fn = fn; return }
  if (old) clearTimeout(old.timer);
  const s = {path, every, fn, delta: !!delta, rows: null, timer: null};
  net.subs.set(sid, s);
  if (net.up) netSend(netSubMsg(sid, s)); else if (net.mode === "poll") netPoll(sid);
}
function unsubscribe(sid){
  const s = net.subs.get(sid); if (!s) return;
  clearTimeout(s.timer); net.subs.delete(sid); netSend({op: "unsub", sid});
}
async function api(path, method, body){
  method = method || "GET";
  if (net.up) {
    const id = ++net.seq;
    const r = await new Promise((resolve, reject) => {
      net.pending.set(id, {resolve, reject});
      setTimeout(() => { if (net.pending.delete(id)) reject(new Error("the router did not answer")) }, 20000);
      netSend({op: "req", id, method, path, body: body || {}});
    });
    if (r.code >= 400) throw new Error((r.body && r.body.error) || "HTTP " + r.code);
    return r.body;
  }
  const r = await fetch(path, method === "POST" ? {method, headers: {"Content-Type": "application/json", "X-Requested-With": "multiwan"},
                                                   body: JSON.stringify(body || {})} : {});
  const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || ("HTTP " + r.status)); return j;
}
const post = (path, body) => api(path, "POST", body);
setInterval(() => {  // heartbeat both ways: a connection that went silent is replaced
  if (!net.up) return;
  if (Date.now() - net.lastMsg > net.hb * 2500) { try { net.ws.close() } catch {} net.ws.onclose && net.ws.onclose(); return }
  netSend({op: "hb"});
}, 10000);
