/* MultiWAN Web UI: Shared helpers, DOM updates that keep text selections, tabs and action buttons. */
"use strict";
const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const store = {get(k, d){try{const v = localStorage.getItem(k); return v == null ? d : JSON.parse(v)}catch{return d}},
               set(k, v){try{localStorage.setItem(k, JSON.stringify(v))}catch{}}};
const fmtBytes = n => {n = +n || 0; const u = ["B","KB","MB","GB","TB"]; let i = 0; while (n >= 1024 && i < 4) {n /= 1024; i++} return n.toFixed(i ? 1 : 0) + " " + u[i]};
const fmtRate = bps => {const b = bps * 8; if (b >= 1e9) return (b/1e9).toFixed(2) + " Gbit/s"; if (b >= 1e6) return (b/1e6).toFixed(b >= 1e8 ? 0 : 1) + " Mbit/s"; if (b >= 1e3) return (b/1e3).toFixed(0) + " kbit/s"; return b.toFixed(0) + " bit/s"};
const ago = t => {if (!t) return "—"; const d = Math.round(t - Date.now()/1000), a = Math.abs(d);
  const s = a < 90 ? a + "s" : a < 5400 ? Math.round(a/60) + " min" : (a/3600).toFixed(1) + " h"; return d >= 0 ? "in " + s : s + " ago"};
const ts = t => t ? new Date(t*1000).toLocaleString([], {month:"short",day:"numeric",hour:"2-digit",minute:"2-digit",second:"2-digit"}) : "—";
const stateCls = st => /^active/.test(st) ? "s-ok" : /error|removed/.test(st) ? "s-fail" : /degraded|rotat|drain|disabled/.test(st) ? "s-warn" : "s-info";
// [label, bar %, colour]: green = strong ... red = weak
const sigQuality = d => d == null ? ["no signal", 0, "var(--info)"]
  : d >= -55 ? ["excellent", 100, "var(--sig5)"] : d >= -65 ? ["good", 78, "var(--sig4)"]
  : d >= -72 ? ["fair", 55, "var(--sig3)"] : d >= -80 ? ["weak", 32, "var(--sig2)"] : ["very weak", 12, "var(--sig1)"];

let status = null, live = {prev: null, rates: {}, hist: {}, peak: store.get("peak", {})};
let actions = [], logFilter = {level:"", comp:"", text:""};

function toast(msg, bad){const t = $("#toast"); t.textContent = msg; t.className = "toast show" + (bad ? " bad" : ""); clearTimeout(toast.h); toast.h = setTimeout(() => t.className = "toast", 3800)}


/* ---------- DOM updates that never destroy a text selection ---------- */
// Refreshing replaces text, which clears whatever the user highlighted. So: only touch
// an element when its content really changed, and leave it alone while it holds a selection.
function selIn(el){
  const s = window.getSelection && window.getSelection();
  return !!(s && !s.isCollapsed && s.rangeCount && s.containsNode(el, true));
}
function setHTML(el, h){ if (!el || el._h === h || selIn(el)) return; el.innerHTML = h; el._h = h }
function setText(el, t){ t = String(t); if (!el || el.textContent === t || selIn(el)) return; el.textContent = t }

/* ---------- tabs ---------- */
function showTab(name){
  document.querySelectorAll("nav.tabs button").forEach(b => b.setAttribute("aria-selected", b.dataset.tab === name));
  document.querySelectorAll("main > section").forEach(s => s.hidden = s.id !== "tab-" + name);
  store.set("tab", name); if (location.hash !== "#" + name) history.replaceState(null, "", "#" + name);
  ctSubscribe();
}
document.querySelector("nav.tabs").addEventListener("click", e => {const b = e.target.closest("button[data-tab]"); if (b) showTab(b.dataset.tab)});

/* ---------- actions (buttons anywhere with data-act) ---------- */
document.addEventListener("click", async e => {
  const b = e.target.closest("button[data-act]"); if (!b) return;
  if (b.dataset.confirm && !confirm(b.dataset.confirm)) return;
  b.disabled = true;
  try {
    await post("/api/actions", {action: b.dataset.act, target: b.dataset.target || ""});
    const what = {diagnose:"Diagnostics started", reconnect:"Reconnect queued", rotate:"MAC rotation queued", reapply:"Re-applying network rules", kill:"Killing connections", adapter_off:"Turning off", adapter_on:"Turning on"}[b.dataset.act];
    toast(what + (b.dataset.target && b.dataset.target !== "all" ? " for " + b.dataset.target : ""));
    if (b.dataset.act === "diagnose") showTab("diagnostics");
    refreshActions();
  } catch (err) { toast("Error: " + err.message, true) }
  setTimeout(() => b.disabled = false, 1500);
});
