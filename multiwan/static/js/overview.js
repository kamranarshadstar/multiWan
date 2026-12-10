/* MultiWAN Web UI: Overview: live traffic, router health and rendering the router status. */
"use strict";
/* ---------- live traffic (1 s) ---------- */
function niceMax(bps){const steps = [1,2,5,10,20,50,100,200,500,1000,2000]; const mbit = bps*8/1e6; for (const s of steps) if (mbit <= s) return s*1e6/8; return mbit*1e6/8}
function spark(hist, scale){
  const w = 300, h = 46, n = 60; if (!hist || hist.length < 2) return "";
  const pts = k => hist.map((p, i) => `${(w*(n - hist.length + i)/(n-1)).toFixed(1)},${(h - 2 - (h-4)*Math.min(1, p[k]/scale)).toFixed(1)}`).join(" ");
  return `<polyline points="${pts("rx")}" fill="none" stroke="var(--rx)" stroke-width="1.6"/><polyline points="${pts("tx")}" fill="none" stroke="var(--tx)" stroke-width="1.6" stroke-dasharray="3 2"/>`;
}
function applyLive(d){
  const p = live.prev; live.prev = d;
  if (p) {
    const dt = Math.max(0.2, d.t - p.t);
    for (const [i, c] of Object.entries(d.counters)) {
      const o = p.counters[i]; if (!o) continue;
      const r = {rx: Math.max(0, (c.rx - o.rx)/dt), tx: Math.max(0, (c.tx - o.tx)/dt)};
      live.rates[i] = r; (live.hist[i] = live.hist[i] || []).push(r); if (live.hist[i].length > 60) live.hist[i].shift();
      live.peak[i] = Math.max(live.peak[i] || 0, r.rx, r.tx);
    }
    store.set("peak", live.peak);
  }
  setText($("#t-ct"), d.conntrack_max ? `${d.conntrack}` : "—");
  setText($("#t-lan"), d.lan_clients.length);
  paintSystem(d.system);
  setHTML($("#lan-clients"), d.lan_clients.length ? d.lan_clients.map(c => `<tr><td class="mono">${esc(c.ip)}</td><td class="mono">${esc(c.mac)}</td></tr>`).join("")
    : `<tr><td colspan="2" class="mut">No devices seen on the Ethernet port.</td></tr>`);
  paintLive();
}

/* ---------- router health ---------- */
const lvl = (v, warn, fail) => v == null ? "" : v >= fail ? "fail" : v >= warn ? "warn" : "";
const dur = s => { if (s == null) return "—"; const d = Math.floor(s/86400), h = Math.floor(s%86400/3600), m = Math.floor(s%3600/60);
  return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min` };
function sysRow(label, pct, value, cls){
  const w = pct == null ? 0 : Math.max(0, Math.min(100, pct));
  return `<div class="sysm ${cls || ""}"><span class="mut">${label}</span><div class="bar"><i style="width:${w.toFixed(1)}%"></i></div><span class="v">${value}</span></div>`;
}
function paintSystem(x){
  if (!x) return;
  const m = x.mem || {}, dk = x.disk || {}, pw = x.power || {};
  const memPct = m.total ? 100*m.used/m.total : null, diskPct = dk.total ? 100*(dk.total - dk.free)/dk.total : null;
  const loadPct = x.load && x.load.length ? 100*x.load[0]/(x.cpus || 1) : null;
  let h = sysRow("CPU", x.cpu_pct, x.cpu_pct == null ? "—" : `${x.cpu_pct.toFixed(0)}% of ${x.cpus} cores`, lvl(x.cpu_pct, 70, 90));
  h += sysRow("Memory", memPct, m.total ? `${fmtBytes(m.used)} / ${fmtBytes(m.total)}` : "—", lvl(memPct, 80, 90));
  if (x.temp_c != null) h += sysRow("CPU temperature", x.temp_c, `${x.temp_c.toFixed(0)} °C`, lvl(x.temp_c, 75, 85));
  h += sysRow("Load (1 min)", loadPct, x.load && x.load.length ? x.load.map(v => v.toFixed(2)).join(" · ") : "—", lvl(loadPct, 80, 100));
  h += sysRow("Disk", diskPct, dk.total ? `${fmtBytes(dk.free)} free of ${fmtBytes(dk.total)}` : "—", lvl(diskPct, 90, 97));
  if (m.swap_total) h += sysRow("Swap", 100*m.swap_used/m.swap_total, `${fmtBytes(m.swap_used)} / ${fmtBytes(m.swap_total)}`, lvl(100*m.swap_used/m.swap_total, 50, 80));
  if (pw.battery_pct != null) h += sysRow(pw.ac_online === false ? "Battery (in use!)" : "Battery", pw.battery_pct,
      `${pw.battery_pct}% · ${pw.ac_online === false ? "on battery" : "mains power"}`, pw.ac_online === false ? (pw.battery_pct < 30 ? "fail" : "warn") : "");
  setHTML($("#sys"), h);
  setText($("#sys-sum"), "up " + dur(x.uptime_sec));
  const w = x.warnings || [];
  setHTML($("#sys-warn"), w.length ? `<div class="syswarn">⚠ ${w.map(esc).join(" · ")}</div>` : "");
}
function paintLive(){
  if (!status) return;
  let rx = 0, tx = 0;
  for (const a of status.adapters.filter(a => a.present)) {
    const r = live.rates[a.iface] || {rx:0, tx:0}; rx += r.rx; tx += r.tx;
    const scale = niceMax(Math.max(live.peak[a.iface] || 0, 125000));
    const card = document.getElementById("ad-" + a.iface); if (!card) continue;
    card.querySelector(".rxb").style.width = (100*Math.min(1, r.rx/scale)).toFixed(1) + "%";
    card.querySelector(".txb").style.width = (100*Math.min(1, r.tx/scale)).toFixed(1) + "%";
    setText(card.querySelector(".rxv"), fmtRate(r.rx));
    setText(card.querySelector(".txv"), fmtRate(r.tx));
    setText(card.querySelector(".scale"), "scale " + fmtRate(scale) + (a.link_mbps ? ` · link ${a.link_mbps} Mbit/s` : ""));
    card.querySelector("svg.spark").innerHTML = spark(live.hist[a.iface], scale);
  }
  setText($("#t-rx"), fmtRate(rx)); setText($("#t-tx"), fmtRate(tx));
  const lan = status.lan_iface, lr = live.rates[lan] || {rx:0, tx:0}, ls = niceMax(Math.max(live.peak[lan] || 0, 125000));
  // LAN rx = traffic from LAN devices (upload), LAN tx = traffic to them (download)
  $("#lan-rxb").style.width = (100*Math.min(1, lr.tx/ls)) + "%"; $("#lan-txb").style.width = (100*Math.min(1, lr.rx/ls)) + "%";
  setText($("#lan-rx"), fmtRate(lr.tx)); setText($("#lan-tx"), fmtRate(lr.rx));
}

/* ---------- status (3 s) ---------- */
function sigBars(pct){
  const n = pct >= 90 ? 4 : pct >= 70 ? 3 : pct >= 45 ? 2 : 1;
  return `<svg width="22" height="16" viewBox="0 0 22 16" aria-hidden="true">${[0,1,2,3].map(i =>
    `<rect x="${i*6}" y="${12 - i*4}" width="4" height="${4 + i*4}" rx="1" fill="currentColor" opacity="${i < n ? 1 : .22}"/>`).join("")}</svg>`;
}
const balInfo = iface => (((status || {}).balance || {}).adapters || {})[iface] || {};
function balanceText(iface) {
  const b = (status || {}).balance || {}, x = balInfo(iface);
  if (x.killing) return `<span class="s-warn">killing connections (${x.killing}s)</span>`;
  if (!x.share_pct) return `<span class="mut">${x.enabled === false ? "disabled in Load balancing" : "not receiving new connections"}</span>`;
  const how = b.mode === "weighted" ? ` · ~${x.spare_mbps} of ${x.capacity_mbps} Mbit/s free (using ${x.used_mbps})`
    : b.mode === "manual" ? ` · manual weight ${x.manual_weight}` : " · equal round-robin";
  return `<b>${x.share_pct}%</b> <span class="mut">(${x.weight} of every ${b.slots})${how}</span><div class="mini"><i style="width:${x.share_pct}%"></i></div>`;
}

function cardSkeleton(a){
  return `<div class="card ad" id="ad-${esc(a.iface)}">
    <div class="ad-h"></div>
    <div class="live">
      <div class="meter" title="Download"><span class="lbl" style="color:var(--rx)">↓</span><div class="bar rx"><i class="rxb"></i></div><span class="val rxv">—</span></div>
      <div class="meter" title="Upload"><span class="lbl" style="color:var(--tx)">↑</span><div class="bar tx"><i class="txb"></i></div><span class="val txv">—</span></div>
      <svg class="spark" viewBox="0 0 300 46" preserveAspectRatio="none" aria-label="last 60 seconds"></svg>
      <div class="help scale" style="margin-top:4px"></div>
    </div>
    <div class="kv"></div>
    <div class="acts"></div></div>`;
}
function cardParts(a, totalConns){
  const [q, qp, qc] = sigQuality(a.signal_dbm), share = totalConns ? Math.round(100*a.active_conns/totalConns) : 0;
  const busy = /rotat|drain/.test(a.state), killing = balInfo(a.iface).killing;
  const head = `<div><div class="name mono">${esc(a.iface)}</div><div class="sub">${esc(a.driver)}${a.phy ? " · " + esc(a.phy) : ""} · slot ${a.slot ?? "—"}</div></div>
      <div class="row" style="flex-wrap:nowrap">${a.signal_dbm != null ? `<span class="sigicon" title="signal ${a.signal_dbm} dBm (${q})" style="color:${qc}">${sigBars(qp)}</span>` : ""}<span class="pill ${stateCls(a.state)}">${esc(a.state === "disabled" ? "off" : a.state)}</span>${powerSwitch(a)}</div>`;
  const kv = `
      <span>IPv4 → gateway</span><span class="mono">${esc(a.ipv4 || "—")} → ${esc(a.gateway || "—")}</span>
      <span>MAC</span><span class="mono">${esc(a.mac)}${a.mac && a.perm_mac && a.mac !== a.perm_mac ? ' <span class="mut">(random)</span>' : ""}</span>
      <span>Channel</span><span>${a.channel ?? "—"}${a.freq_mhz ? ` · ${a.freq_mhz} MHz` : ""}${a.link_mbps ? ` · ${a.link_mbps} Mbit/s link` : ""}</span>
      <span>Signal</span><span><b style="color:${qc}">${a.signal_dbm != null ? a.signal_dbm + " dBm" : "—"}</b> <span style="color:${qc}">${q}</span><div class="mini"><i style="width:${qp}%;background:${qc}"></i></div></span>
      <span>New-connection share</span><span>${balanceText(a.iface)}</span>
      <span>Connections</span><span>${a.active_conns} · ${share}% of connections<div class="mini"><i style="width:${share}%"></i></div></span>
      <span>Total traffic</span><span>↓ ${fmtBytes(a.rx_bytes)} · ↑ ${fmtBytes(a.tx_bytes)}</span>
      <span>Table / mark</span><span class="mono">${a.route_table ?? "—"} / ${a.mark ?? "—"}</span>
      <span>MAC rotation</span><span>last ${ago(a.last_rot_at)} · next ${ago(a.next_rot_at)}</span>
      ${a.error_count || a.last_error ? `<span>Last error</span><span class="err">${a.error_count}× · ${esc(a.last_error)}</span>` : ""}`;
  const off = a.state === "disabled";
  const acts = off ? `
      <span class="help">Turned off: not connected and not used for traffic. It stays off after restarts until you switch it on (top right).</span>` : `
      <button data-act="diagnose" data-target="${esc(a.iface)}">Diagnose</button>
      <button data-act="reconnect" data-target="${esc(a.iface)}" data-confirm="Reconnect ${esc(a.iface)}? Its connections drop; others keep working.">Reconnect</button>
      <button data-act="rotate" data-target="${esc(a.iface)}" ${busy ? "disabled" : ""} data-confirm="Give ${esc(a.iface)} a new random MAC now? It drains its connections first.">Rotate MAC</button>
      ${killButton(a, killing)}`;
  return {head, kv, acts};
}
/* on/off switch per adapter; "powerPending" holds the wanted position until the daemon reports it */
const powerPending = {};
function powerSwitch(a){
  const p = powerPending[a.iface], isOn = a.state !== "disabled";
  if (p && (p.on === isOn || Date.now() > p.until)) delete powerPending[a.iface];
  const on = powerPending[a.iface] ? powerPending[a.iface].on : isOn;
  return `<label class="sw" title="${on ? "On: click to turn " + esc(a.iface) + " off" : "Off: click to turn " + esc(a.iface) + " on"}">
    <input type="checkbox" role="switch" aria-label="${esc(a.iface)} on/off" data-power="${esc(a.iface)}" ${on ? "checked" : ""} ${powerPending[a.iface] ? "disabled" : ""}><i></i></label>`;
}
function powerWarning(iface){
  const others = status.adapters.filter(o => o.present && o.iface !== iface && o.state === "active").length;
  return others ? `Its connections end; devices continue through the other ${others === 1 ? "adapter" : others + " adapters"}.`
    : "It is the only working adapter: the LAN has NO internet until an adapter is on again.";
}
document.addEventListener("change", async e => {
  const sw = e.target.closest("input[data-power]"); if (!sw) return;
  const iface = sw.dataset.power, on = sw.checked;
  if (!on && !confirm(`Turn ${iface} off? ${powerWarning(iface)} It stays off after restarts until you switch it on.`)) { sw.checked = true; return }
  powerPending[iface] = {on, until: Date.now() + 20000};
  sw.disabled = true;
  try {
    await post("/api/actions", {action: on ? "adapter_on" : "adapter_off", target: iface});
    toast(`${on ? "Turning on" : "Turning off"} ${iface}`);
    refreshActions(); refreshStatus();
  } catch (err) {
    delete powerPending[iface]; sw.checked = !on; sw.disabled = false;
    toast("Error: " + err.message, true);
  }
});
function killButton(a, killing){
  return `<button class="danger" data-act="kill" data-target="${esc(a.iface)}" ${killing || !/active|degraded|drain/.test(a.state) ? "disabled" : ""}
    data-confirm="Kill all ${a.active_conns} connections on ${esc(a.iface)}? Downloads, calls and streams using it are cut; devices reconnect through the other adapters.">${killing ? `Killing… ${killing}s` : "Kill connections"}</button>`;
}
const checkGroup = k => k.startsWith("pkg") ? "Packages" : k.startsWith("sysctl") ? "Kernel settings" : k.startsWith("conflict") ? "Conflicts" : "Router";
function renderGuard(){
  const g = status.guard || {}, set = g.settings || {enabled: true, remove_packages: true, boss: true};
  if (document.activeElement !== $("#g-on")) $("#g-on").checked = !!set.enabled;
  if (document.activeElement !== $("#g-rm")) $("#g-rm").checked = !!set.remove_packages;
  if (document.activeElement !== $("#g-boss")) $("#g-boss").checked = !!set.boss;
  $("#g-rm").disabled = $("#g-boss").disabled = !set.enabled;
  setHTML($("#g-sum"), [["Masked services", (g.masked || []).join(", ") || "none"],
    ["Uninstalled packages", (g.removed || []).map(p => p.name).join(", ") || "none"]]
    .map(([k, v]) => `<span>${k}</span><span class="mono">${esc(v)}</span>`).join(""));
  const ev = (g.events || []).slice().reverse();
  setHTML($("#g-events"), ev.length ? ev.map(e => `<tr><td class="mono mut">${ts(e.at)}</td><td class="${e.ok ? "" : "err"}">${esc(e.what)}</td></tr>`).join("")
    : '<tr><td colspan="2" class="empty">No conflicts found so far.</td></tr>');
}
async function saveGuard(){
  try { await post("/api/guard/settings", {enabled: $("#g-on").checked, remove_packages: $("#g-rm").checked, boss: $("#g-boss").checked}); toast("Conflict guard settings saved."); refreshStatus() }
  catch (err) { toast("Error: " + err.message, true) }
}
$("#g-on").addEventListener("change", saveGuard); $("#g-rm").addEventListener("change", saveGuard); $("#g-boss").addEventListener("change", saveGuard);
function renderChecks(){
  const only = $("#issues-only").checked, rank = {fail:0, warn:1, info:2, ok:3};
  const rows = status.build_checks.filter(c => !only || c.status === "fail" || c.status === "warn");
  const groups = {}; rows.forEach(c => (groups[checkGroup(c.check_key)] = groups[checkGroup(c.check_key)] || []).push(c));
  const order = ["Router", "Conflicts", "Kernel settings", "Packages"];
  setHTML($("#checks"), rows.length ? order.filter(g => groups[g]).map(g =>
    `<tr class="grp"><td colspan="3">${g}</td></tr>` + groups[g].sort((a, b) => rank[a.status] - rank[b.status] || a.check_key.localeCompare(b.check_key)).map(c =>
      `<tr><td class="mono">${esc(c.check_key.replace(/^(pkg|sysctl|conflict):/, ""))}</td><td><span class="pill s-${esc(c.status)}">${esc(c.status)}</span></td><td>${esc(c.detail)}<div class="help">checked ${ago(c.checked_at)}</div></td></tr>`).join("")).join("")
    : `<tr><td colspan="3" class="empty">No problems found.</td></tr>`);
}
function renderLogs(){
  if ($("#f-pause").checked) return;
  const comps = [...new Set(status.logs.map(l => l.component))].sort(), sel = $("#f-comp");
  if (sel.options.length - 1 !== comps.length) { const v = sel.value; sel.innerHTML = '<option value="">All components</option>' + comps.map(c => `<option>${esc(c)}</option>`).join(""); sel.value = v }
  const t = logFilter.text.toLowerCase();
  const rows = status.logs.filter(l => (!logFilter.level || l.level === logFilter.level) && (!logFilter.comp || l.component === logFilter.comp) && (!t || l.message.toLowerCase().includes(t)));
  setHTML($("#logs"), rows.map(l => `<tr><td class="mono mut">${ts(l.created_at)}</td><td><span class="pill ${l.level === "error" ? "s-fail" : l.level === "warning" ? "s-warn" : "s-info"}">${esc(l.level)}</span></td><td class="mut">${esc(l.component)}</td><td>${esc(l.message)}</td></tr>`).join("")
    || `<tr><td colspan="4" class="empty">No log entries match.</td></tr>`);
}
let formLoaded = false;
function render(){
  const ads = status.adapters.filter(a => a.present), active = ads.filter(a => a.state === "active").length;
  const totalConns = ads.reduce((s, a) => s + (a.active_conns || 0), 0);
  // cards are rebuilt only when adapters come or go; their contents are patched in place
  const sig = ads.map(a => a.iface).join(",");
  if (sig !== render.sig) { render.sig = sig;
    $("#adapters").innerHTML = ads.length ? ads.map(cardSkeleton).join("")
      : '<div class="card empty">No Wi-Fi adapters detected. Plug one in — it is picked up automatically.</div>';
  }
  for (const a of ads) {
    const card = document.getElementById("ad-" + a.iface); if (!card) continue;
    const p = cardParts(a, totalConns);
    setHTML(card.querySelector(".ad-h"), p.head); setHTML(card.querySelector(".kv"), p.kv); setHTML(card.querySelector(".acts"), p.acts);
  }
  renderBalance(ads);
  const fails = status.build_checks.filter(c => c.status === "fail").length, warns = status.build_checks.filter(c => c.status === "warn").length;
  const hb = $("#b-health"); hb.textContent = fails + warns; hb.className = "badge" + (fails ? " fail" : warns ? " warn" : "");
  const hourAgo = Date.now()/1000 - 3600, errs = status.logs.filter(l => l.level === "error" && l.created_at > hourAgo).length;
  const lb = $("#b-logs"); lb.textContent = errs; lb.className = "badge" + (errs ? " fail" : ""); lb.title = "errors in the last hour";
  setText($("#t-wan"), `${active} / ${ads.length}`);
  setHTML($("#t-health"), fails ? `<span class="s-fail">${fails} failing</span>` : warns ? `<span class="s-warn">${warns} warning${warns > 1 ? "s" : ""}</span>` : '<span class="s-ok">all good</span>');
  const ov = $("#overall"), down = active === 0;
  ov.className = "pill " + (down || fails ? "s-fail" : warns || active < ads.length ? "s-warn" : "s-ok");
  ov.textContent = down ? "offline: no active WAN" : fails ? "needs attention" : active < ads.length ? "partly online" : "online";
  $("#lan-name").textContent = status.lan_iface || "";
  setText($("#updated"), "updated " + new Date().toLocaleTimeString());
  renderVersion(); renderChecks(); renderGuard(); renderLogs(); paintLive();
  const w = status.wifi_config; $("#pskhint").textContent = w.psk_set ? "(saved)" : "(not set)";
  if (!formLoaded) { const f = $("#wifi"); f.ssid.value = w.ssid; f.band.value = w.band;
    f.rotation_hours.value = (w.rotation_interval_sec || 0)/3600; f.stagger_min.value = Math.round((w.stagger_sec || 0)/60);
    f.open_network.checked = !w.psk_set && !!w.ssid; formLoaded = true }
}
