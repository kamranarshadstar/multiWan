/* MultiWAN Web UI: Diagnostics tab: report and recent actions. */
"use strict";
/* ---------- diagnostics report & actions (2 s while relevant) ---------- */
function renderReport(rep, when){
  const icon = s => ({ok:"✓", warn:"!", fail:"✕", skip:"–"}[s] || "·");
  const stepRows = steps => `<ul class="steps">${steps.map(s => `<li><span class="ic s-${esc(s.status)}">${icon(s.status)}</span><span>${esc(s.name)}</span><span class="det">${esc(s.detail)}</span><span class="ms">${s.ms ? s.ms + " ms" : ""}</span>${s.hint ? `<span class="hint">${esc(s.hint)}</span>` : ""}</li>`).join("")}</ul>`;
  const parts = [];
  if (rep.system) parts.push(`<details class="rep" open><summary><span class="pill s-${esc(rep.system.some(s => s.status === "fail") ? "fail" : rep.system.some(s => s.status === "warn") ? "warn" : "ok")}">router</span><b>Router &amp; LAN</b></summary>${stepRows(rep.system)}</details>`);
  for (const a of rep.adapters || []) parts.push(`<details class="rep" open><summary><span class="pill s-${esc(a.status)}">${esc(a.status)}</span><b class="mono">${esc(a.iface)}</b></summary>${stepRows(a.steps)}</details>`);
  setHTML($("#diag-report"), `<div class="pad row between"><h2>Latest result</h2><span class="mut">${ts(when)}</span></div>` + (parts.join("") || '<div class="empty">No adapters to test.</div>'));
}
async function refreshActions(){ try { applyActions(await api("/api/actions")) } catch {} }
function applyActions(d){
  actions = d;
  const names = {diagnose:"Diagnostics", reconnect:"Reconnect", rotate:"Rotate MAC", reapply:"Re-apply rules", adapter_off:"Turn off", adapter_on:"Turn on", lan_takeover:"Take over LAN DHCP & DNS", lan_giveback:"Give back LAN DHCP & DNS"};
  setHTML($("#actions"), actions.length ? actions.slice(0, 15).map(a => {
    const res = typeof a.result === "object" ? `overall: ${a.result.status}` : a.result;
    const cls = a.status === "failed" ? "s-fail" : a.status === "done" ? "s-ok" : "s-warn";
    return `<tr><td class="mono mut">${ts(a.created_at)}</td><td>${esc(names[a.action] || a.action)}</td><td class="mono">${esc(a.target || "router")}</td><td><span class="pill ${cls}">${esc(a.status)}</span></td><td>${esc(res)}</td></tr>`}).join("")
    : '<tr><td colspan="5" class="empty">Nothing yet.</td></tr>');
  const lastDiag = actions.find(a => a.action === "diagnose" && typeof a.result === "object");
  const running = actions.find(a => a.action === "diagnose" && (a.status === "queued" || a.status === "running"));
  if (running) setHTML($("#diag-report"), `<div class="empty">Running diagnostics for ${esc(running.target || "all")}… (about 5–15 seconds)</div>`);
  else if (lastDiag && lastDiag.id !== refreshActions.shown) { refreshActions.shown = lastDiag.id; renderReport(lastDiag.result, lastDiag.finished_at) }
}
