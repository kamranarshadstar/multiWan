/* MultiWAN Web UI: Connections tab: live connection log, enrichment, top destinations, recording settings. */
"use strict";
/* ---------- connections (conntrack log) ---------- */
const SERVICES = {20:"FTP",21:"FTP",22:"SSH",25:"SMTP",53:"DNS",67:"DHCP",80:"HTTP",110:"POP3",123:"NTP",143:"IMAP",443:"HTTPS",
  465:"SMTPS",587:"SMTP",853:"DNS-over-TLS",993:"IMAPS",995:"POP3S",1194:"OpenVPN",1935:"RTMP",3389:"RDP",3478:"STUN",
  5060:"SIP",5222:"XMPP",5223:"Apple push",5228:"Google push",8080:"HTTP",8443:"HTTPS",19302:"Google STUN",51820:"WireGuard"};
const KIND_LABEL = {internet:"device → internet", "to-router":"device → router", router:"router's own", inbound:"inbound"};
const ct = {rows: [], live: [], older: [], olderMore: false, limit: 200, more: false, total: 0, skew: 0, sel: null, summary: null, aliasKey: "",
            f: store.get("ctf", {range: "live"})};
const fmtDur = s => {s = Math.max(0, Math.round(s)); return s < 60 ? s + "s" : s < 3600 ? Math.floor(s/60) + "m " + (s%60) + "s"
  : s < 86400 ? Math.floor(s/3600) + "h " + Math.floor(s%3600/60) + "m" : Math.floor(s/86400) + "d " + Math.floor(s%86400/3600) + "h"};
const ctTime = t => {const d = new Date(t*1000), today = new Date().toDateString() === d.toDateString();
  return d.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"}) + (today ? "" : `<div class="sub">${d.toLocaleDateString([], {month:"short",day:"numeric"})}</div>`)};
const toLocalInput = t => {const d = new Date(t*1000 - new Date().getTimezoneOffset()*60000); return d.toISOString().slice(0,19)};
const fromLocalInput = v => v ? new Date(v).getTime()/1000 : null;
function ctParams(extra){
  const f = ct.f, p = new URLSearchParams(), now = Date.now()/1000;
  if (f.range === "live") p.set("from_ago", 60);  // relative: the router moves the window itself
  else if (f.range === "custom") { if (f.from) p.set("from", f.from); if (f.to) p.set("to", f.to) }
  else if (f.range !== "all") p.set("from_ago", +f.range);
  for (const k of ["q","src","wan","proto","kind","state","port"]) if (f[k]) p.set(k, f[k]);
  for (const [k, v] of Object.entries(extra || {})) p.set(k, v);
  return p;
}
function ctState(r){
  if (r.ended_at == null) return '<span class="pill s-ok">open</span>';
  if (r.end_reason === "no answer") return '<span class="pill s-warn" title="the destination never answered">no answer</span>';
  return `<span class="pill s-info" title="${esc(r.end_reason || "closed")}">closed</span>`;
}
const ctOwner = r => [r.dst_org || r.dst_special, r.dst_asn ? "AS" + r.dst_asn : "", r.dst_cc ? (r.dst_flag || "") + " " + r.dst_cc : ""]
  .filter(Boolean).join(" · ");
function ctDst(r){  // "YouTube [Video]" / "rr3---sn.googlevideo.com" / "Google LLC · AS15169 · 🇺🇸 US"
  const name = r.dst_name || r.dst_ptr || "", owner = ctOwner(r);
  const head = r.service ? `<b>${esc(r.service)}</b>${r.category ? `<span class="cat">${esc(r.category)}</span>` : ""}`
    : esc(name || owner || r.dst);
  const lines = [r.service ? name : "", r.service || name ? owner : ""].filter(Boolean);
  return `<div>${head}</div>` + lines.map(l => `<div class="sub">${esc(l)}</div>`).join("");
}
function ctRow(r){
  const end = r.ended_at ?? ctNow(), svc = SERVICES[r.dport], dur = end - r.started_at;
  const dev = r.src_label || r.src;
  const devsub = (r.src_label && r.src_label !== r.src ? r.src : "") + (r.src_vendor && !dev.startsWith(r.src_vendor) ? (r.src_label !== r.src ? " · " : "") + r.src_vendor : "");
  const port = r.proto === "icmp" ? "ping" : (r.dport ?? "") + (svc ? " " + svc : "");
  return `<tr data-id="${r.id}" class="${ct.sel === r.id ? "sel" : ""}">
    <td class="mono">${ctTime(r.started_at)}</td>
    <td class="nowrap">${r.ended_at == null ? '<span class="live-dot"></span>' : ""}${fmtDur(dur)}</td>
    <td><div>${esc(dev)}</div><div class="sub">${esc(devsub || r.src)}</div></td>
    <td>${ctDst(r)}<div class="sub mono">${esc(r.dst)} · ${esc(port)}</div></td>
    <td class="mono">${esc((r.proto || "").toUpperCase())}</td>
    <td class="mono">${esc(r.wan || "—")}</td>
    <td class="nowrap"><div>↓ ${fmtBytes(r.bytes_in)}${r.ended_at == null && r.rate_in > 0 ? ` <span class="sub">${fmtRate(r.rate_in)}</span>` : ""}</div><div>↑ ${fmtBytes(r.bytes_out)}${r.ended_at == null && r.rate_out > 0 ? ` <span class="sub">${fmtRate(r.rate_out)}</span>` : ""}</div></td>
    <td>${ctState(r)}</td></tr>`;
}
function renderConns(){
  setHTML($("#ct-rows"), ct.rows.length ? ct.rows.map(ctRow).join("")
    : `<tr><td colspan="8" class="empty">${ct.summary && !ct.summary.settings.enabled ? "Recording is off (see Recording below)." : "No connections match these filters."}</td></tr>`);
  $("#ct-more").hidden = !ct.more;
  setText($("#ct-count"), `Showing ${ct.rows.length} of ${ct.total.toLocaleString()}${ct.total_capped ? "+" : ""} matching connections, newest first`);
  if (ct.sel != null) renderConnDetail(ct.rows.find(r => r.id === ct.sel));
}
const ctNow = () => Date.now()/1000 + ct.skew;
function ctSubscribe(){
  if ($("#tab-conns").hidden || $("#ct-pause").checked) { unsubscribe("conns"); unsubscribe("ctop"); unsubscribe("csum"); return }
  subscribe("conns", "/api/connections?" + ctParams({limit: ct.limit}), 2, ctApply, true);
  subscribe("ctop", "/api/connections/top?" + ctParams(), 10, applyConnTop);
  subscribe("csum", "/api/connections/summary?since_ago=" + 7*86400, 15, applyConnSummary);
}
function ctApply(d){
  ct.skew = d.now - Date.now()/1000; ct.total = d.total; ct.total_capped = d.total_capped;
  ct.live = d.rows; const ids = new Set(d.rows.map(r => r.id));
  ct.rows = d.rows.concat(ct.older.filter(r => !ids.has(r.id)));
  ct.more = ct.older.length ? ct.olderMore : d.more;
  renderConns();
}
async function ctLoadOlder(){
  if (ct.limit < 1000 && !ct.older.length) { ct.limit = Math.min(1000, ct.limit + 200); return ctSubscribe() }
  const last = ct.rows[ct.rows.length - 1]; if (!last) return;
  try { const d = await api("/api/connections?" + ctParams({before_id: last.id, limit: 200}));
        ct.older = ct.older.concat(d.rows); ct.olderMore = d.more; ctApply(Object.assign({}, d, {rows: ct.live, now: ctNow(), total: ct.total})) }
  catch (err) { toast("Error: " + err.message, true) }
}
function applyConnTop(t){
  const bars = (list, key, label, sub, click) => { const max = Math.max(1, ...list.map(x => x.bytes_in + x.bytes_out));
    return list.length ? list.map(x => `<div class="tbar" data-${key}="${esc(click(x))}" title="${esc(sub(x))}">
      <span class="lbl">${label(x)}</span><span class="mono nowrap">↓ ${fmtBytes(x.bytes_in)} · ↑ ${fmtBytes(x.bytes_out)}</span>
      <span class="bar"><i style="width:${Math.max(1, 100 * (x.bytes_in + x.bytes_out) / max).toFixed(1)}%"></i></span></div>`).join("")
      : '<div class="help">Nothing recorded for these filters.</div>' };
  setHTML($("#ct-topdst"), bars(t.destinations, "q", d => `<b>${esc(d.label)}</b>${d.category ? `<span class="cat">${esc(d.category)}</span>` : ""}` +
      (d.org && d.org !== d.label ? ` <span class="mut">${esc(d.org)}</span>` : "") + (d.cc.length ? ` <span class="mut">${esc(d.cc.join(" "))}</span>` : ""),
    d => `${d.conns.toLocaleString()} connections`, d => d.label));
  setHTML($("#ct-topdev"), bars(t.devices, "src", d => `<b>${esc(d.label)}</b> <span class="mut">${esc(d.label !== d.src ? d.src : "")}${d.vendor && !d.label.startsWith(d.vendor) ? " · " + esc(d.vendor) : ""}</span>`,
    d => `${d.conns.toLocaleString()} connections`, d => d.src));
}
function applyConnSummary(s){
  ct.summary = s;
  const opt = (sel, list, first) => { const el = $(sel), cur = ct.f[el.id.slice(3)] || "";
    const vals = list.slice(); if (cur && !vals.some(v => v[0] === cur)) vals.unshift([cur, cur]);
    setHTML(el, `<option value="">${first}</option>` + vals.map(([v, t]) => `<option value="${esc(v)}">${esc(t)}</option>`).join("")); el.value = cur };
  opt("#ct-src", s.devices.map(d => [d.src, (d.name ? d.name + " · " : "") + d.src]), "All devices");
  const wans = new Set(s.wans.concat((status?.adapters || []).filter(a => a.present).map(a => a.iface)));
  opt("#ct-wan", [...wans].sort().map(w => [w, w]), "All WAN adapters");
  setHTML($("#ct-sum"), `<span><span class="live-dot"></span><b>${s.open.toLocaleString()}</b> open now</span><span>· ${s.recorded.toLocaleString()} recorded</span>`);
  const st = s.settings;
  if (document.activeElement !== $("#ct-on")) $("#ct-on").checked = st.enabled;
  if (document.activeElement !== $("#ct-names")) $("#ct-names").checked = st.dns_names;
  if (document.activeElement !== $("#ct-lookups")) $("#ct-lookups").checked = st.ip_lookups !== false;
  if (document.activeElement !== $("#ct-days")) $("#ct-days").value = st.retention_days;
  setHTML($("#ct-dbinfo"), [["Status", st.enabled ? "recording" : "off"], ["Recorded since", s.oldest ? ts(s.oldest) : "—"],
    ["Database size", fmtBytes(s.db_bytes)], ["Addresses identified", (s.looked_up || 0).toLocaleString()], ["Kept", `${st.retention_days} days (at most ${(+st.max_rows).toLocaleString()} connections)`]]
    .map(([k, v]) => `<span>${k}</span><span>${esc(v)}</span>`).join(""));
}
function renderConnDetail(r){
  $("#ct-detail").hidden = !r; if (!r) return;
  const end = r.ended_at ?? ctNow(), svc = SERVICES[r.dport];
  setText($("#ct-dtitle"), `Connection #${r.id}: ${r.src_label || r.src} → ${r.service || r.dst_label || r.dst}`);
  const how = {name: "from the website name", owner: "from the address owner", port: "from the port number", address: "router address"}[r.service_from] || "";
  const rows = [
    ["Direction", KIND_LABEL[r.kind] || r.kind],
    ["Device", `${r.src_label && r.src_label !== r.src ? r.src_label + " · " : ""}${r.src}${r.sport ? " port " + r.sport : ""}`],
    ["Device MAC", r.src_mac ? r.src_mac + (r.src_vendor ? " · " + r.src_vendor : "") : "—"],
    ["DHCP name", r.src_name || r.dev_name || "—"],
    ["Service", r.service ? `${r.service}${r.category ? " (" + r.category + ")" : ""}${how ? " · " + how : ""}` : "unknown"],
    ["Website name", r.dst_name || "— (no DNS lookup seen through the router)"],
    ["Destination", r.dst],
    ["Owner", r.dst_org || r.dst_special || (r.dst_asn === undefined ? "—" : "not looked up yet")],
    ["Network", r.dst_asn ? `AS${r.dst_asn}` : "—"],
    ["Country", r.dst_cc ? `${r.dst_flag || ""} ${r.dst_cc}` : "—"],
    ["Reverse DNS", r.dst_ptr || "—"],
    ["Destination port", r.proto === "icmp" ? `ICMP type ${r.dport ?? "?"}` : `${r.dport ?? "—"}${svc ? " (" + svc + ")" : ""}`],
    ["Protocol", (r.proto || "").toUpperCase() + (r.state ? " · " + r.state : "")],
    ["WAN adapter", r.wan || (r.kind === "internet" ? "—" : "not routed through a Wi-Fi WAN")],
    ["Public IP used (NAT)", r.nat_ip || "—"],
    ["Started", new Date(r.started_at*1000).toLocaleString()],
    ["Ended", r.ended_at == null ? "still open" : new Date(r.ended_at*1000).toLocaleString() + (r.end_reason ? " · " + r.end_reason : "")],
    ["Duration", fmtDur(end - r.started_at)],
    ["Downloaded", `${fmtBytes(r.bytes_in)} in ${(+r.pkts_in).toLocaleString()} packets`],
    ["Uploaded", `${fmtBytes(r.bytes_out)} in ${(+r.pkts_out).toLocaleString()} packets`],
    ["Current speed", r.ended_at == null ? `↓ ${fmtRate(r.rate_in)} · ↑ ${fmtRate(r.rate_out)}` : "—"],
    ["Last seen", r.last_seen ? new Date(r.last_seen*1000).toLocaleString() : "—"],
    ["Notes", r.flags || "—"],
    ["Kernel id / mark", `${r.ct_id ?? "—"} / ${r.mark}`]];
  setHTML($("#ct-dkv"), rows.map(([k, v]) => `<span class="mut">${k}</span><span class="mono">${esc(v)}</span>`).join(""));
  const key = r.src_mac || "ip:" + r.src, canName = r.kind === "internet" || r.kind === "to-router";
  $("#ct-alias-row").hidden = !canName;
  if (canName && ct.aliasKey !== key) { ct.aliasKey = key; $("#ct-alias").value = r.src_alias || "" }
}
function ctSetFilter(k, v){ ct.f[k] = v; store.set("ctf", ct.f); ct.rows = []; ct.live = []; ct.older = []; ct.limit = 200;
  ct.sel = null; $("#ct-detail").hidden = true; renderConns(); ctSubscribe() }
function ctLoadFilters(){
  const f = ct.f; $("#ct-range").value = f.range || "live"; $("#ct-custom").hidden = f.range !== "custom";
  for (const k of ["q","proto","kind","state","port"]) $("#ct-" + k).value = f[k] || "";
  if (f.from) $("#ct-from").value = toLocalInput(f.from); if (f.to) $("#ct-to").value = toLocalInput(f.to);
}
$("#ct-range").addEventListener("change", e => { const v = e.target.value; $("#ct-custom").hidden = v !== "custom";
  if (v === "custom" && !ct.f.from) { ct.f.from = Date.now()/1000 - 3600; ct.f.to = Date.now()/1000; ctLoadFilters() }
  ctSetFilter("range", v) });
$("#ct-from").addEventListener("change", e => ctSetFilter("from", fromLocalInput(e.target.value)));
$("#ct-to").addEventListener("change", e => ctSetFilter("to", fromLocalInput(e.target.value)));
for (const k of ["src","wan","proto","kind","state"]) $("#ct-" + k).addEventListener("change", e => ctSetFilter(k, e.target.value));
let ctTyping;
for (const k of ["q","port"]) $("#ct-" + k).addEventListener("input", e => { clearTimeout(ctTyping);
  const v = k === "port" ? e.target.value.replace(/\D/g, "").slice(0, 5) : e.target.value;
  ctTyping = setTimeout(() => ctSetFilter(k, v), 350) });
$("#ct-reset").addEventListener("click", () => { ct.f = {range: "live"}; ctLoadFilters(); $("#ct-src").value = $("#ct-wan").value = ""; ctSetFilter("range", "live") });
$("#ct-more").addEventListener("click", ctLoadOlder);
$("#ct-pause").addEventListener("change", ctSubscribe);
$("#ct-csv").addEventListener("click", () => { location.href = "/api/connections.csv?" + ctParams() });
$("#ct-rows").addEventListener("click", e => { const tr = e.target.closest("tr[data-id]"); if (!tr || (window.getSelection() + "")) return;
  ct.sel = +tr.dataset.id; renderConns(); $("#ct-detail").scrollIntoView({behavior: "smooth", block: "nearest"}) });
$("#ct-alias-save").addEventListener("click", async () => {
  try { await post("/api/conntrace/device", {key: ct.aliasKey, name: $("#ct-alias").value});
        toast("Device name saved.") } catch (err) { toast("Error: " + err.message, true) } });
$("#ct-topdst").addEventListener("click", e => { const el = e.target.closest("[data-q]"); if (!el) return;
  $("#ct-q").value = el.dataset.q; ctSetFilter("q", el.dataset.q) });
$("#ct-topdev").addEventListener("click", e => { const el = e.target.closest("[data-src]"); if (!el) return;
  ct.f.src = el.dataset.src; $("#ct-src").value = el.dataset.src; ctSetFilter("src", el.dataset.src) });
$("#ct-dclose").addEventListener("click", () => { ct.sel = null; $("#ct-detail").hidden = true; renderConns() });
$("#ct-save").addEventListener("click", async () => {
  const days = parseInt($("#ct-days").value, 10);
  if (!(days >= 1 && days <= 365)) return toast("Keep between 1 and 365 days", true);
  try { await post("/api/conntrace/settings", {enabled: $("#ct-on").checked, dns_names: $("#ct-names").checked, ip_lookups: $("#ct-lookups").checked, retention_days: days});
        toast("Connection log settings saved.") } catch (err) { toast("Error: " + err.message, true) } });
$("#ct-clear").addEventListener("click", async () => {
  if (!confirm("Delete all finished connections from the history? Open connections stay. This cannot be undone.")) return;
  try { const r = await post("/api/conntrace/clear", {}); toast(`Deleted ${r.deleted.toLocaleString()} connections.`); ct.older = [] }
  catch (err) { toast("Error: " + err.message, true) } });
ctLoadFilters();
setInterval(() => { if (!$("#tab-conns").hidden && ct.rows.some(r => r.ended_at == null)) renderConns() }, 1000);  // durations tick locally
