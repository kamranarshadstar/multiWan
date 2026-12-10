/* MultiWAN Web UI: LAN & DHCP tab. */
"use strict";
/* ---------- LAN & DHCP ---------- */
let dhcpLoaded = false;
function staticRow(h){
  return `<tr><td><input class="mono" data-f="mac" value="${esc(h.mac || "")}" placeholder="aa:bb:cc:dd:ee:ff"></td>
    <td><input class="mono" data-f="ip" value="${esc(h.ip || "")}" placeholder="192.168.50.20"></td>
    <td><input data-f="name" value="${esc(h.name || "")}" placeholder="e.g. printer"></td>
    <td><button type="button" data-del>Remove</button></td></tr>`;
}
function addStatic(h){ $("#statics").insertAdjacentHTML("beforeend", staticRow(h || {})) }
function syncDnsField(){ $("#dns-custom-wrap").hidden = $("#dhcpform").dns_mode.value !== "custom" }
async function refreshDhcp(){ try { applyDhcp(await api("/api/dhcp")) } catch {} }
function applyDhcp(d){
  const st = d.status || {}, eff = st.effective || {}, ext = st.mode === "external";
  const who = $("#dhcp-who");
  who.className = "pill " + (st.mode === "stopped" ? "s-fail" : ext ? "s-info" : "s-ok");
  who.textContent = ext ? `existing service: ${st.unit || st.server}` : st.mode === "multiwan" ? "MultiWAN" : st.mode ? "not running" : "loading";
  setHTML($("#dhcp-note"), ext
    ? `Addresses on <b class="mono">${esc(st.lan_iface)}</b> are handed out by <b>${esc(st.server)}</b> (pid ${esc(st.pid)}${st.unit ? ", " + esc(st.unit) : ""}), which was set up before MultiWAN. MultiWAN leaves it in charge so there are never two DHCP servers on one network. The values below are read from <span class="mono">${esc(eff.conf_file || "its configuration")}</span>; edit that file to change them.`
    : `MultiWAN's own DHCP server hands out addresses on <b class="mono">${esc(st.lan_iface || "")}</b> (LAN ${esc(st.lan_cidr || "")}).${st.problem ? ` <span class="err">${esc(st.problem)}</span>` : ""}`);
  const statics = (eff.static_leases || []).map(h => `${h.ip || "?"} ← ${h.mac || "?"}${h.name ? " (" + h.name + ")" : ""}`);
  setHTML($("#dhcp-eff"), [["Address pool", (eff.ranges || []).join(", ") || "—"], ["Lease time", eff.lease_time || "—"],
    ["Gateway given", eff.router || "—"], ["DNS given", (eff.dns || []).join(", ") || "—"], ["Fixed addresses", statics.join("; ") || "none"]]
    .map(([k, v]) => `<span>${k}</span><span class="mono">${esc(v)}</span>`).join(""));
  const now = Date.now()/1000, fixedMacs = new Set((d.settings.static_leases || []).map(h => h.mac));
  $("#lease-count").textContent = `${d.leases.length} lease${d.leases.length === 1 ? "" : "s"}`;
  setHTML($("#leases"), d.leases.length ? d.leases.map(l => `<tr><td class="mono">${esc(l.ip)}</td><td class="mono">${esc(l.mac)}</td><td>${esc(l.name || "—")}</td>
      <td>${l.expires ? (l.expires < now ? '<span class="err">expired</span>' : ago(l.expires)) : "never"}</td>
      <td>${ext || fixedMacs.has(l.mac) ? "" : `<button type="button" data-fix='${esc(JSON.stringify({mac:l.mac, ip:l.ip, name:l.name}))}'>Make fixed</button>`}</td></tr>`).join("")
    : '<tr><td colspan="5" class="empty">No devices have an address yet.</td></tr>');
  const take = $("#dhcp-take"), back = st.took_over || [];
  take.hidden = !(ext || back.length);
  setHTML(take, ext
    ? `<button class="primary" type="button" data-lan="lan_takeover">Let MultiWAN run DHCP &amp; DNS</button>
       <span class="help">Stops ${esc(st.unit || st.server)} and the DNS server on ${esc((st.lan_cidr || "").split("/")[0])}, imports their pool, lease time, fixed addresses and current leases, then MultiWAN's dnsmasq does both. Can be undone.</span>`
    : back.length ? `<button type="button" data-lan="lan_giveback">Give back to ${esc(back.join(", "))}</button>
       <span class="help">MultiWAN's dnsmasq answers DNS and hands out addresses. This starts the previous services again instead.</span>` : "");
  $("#dhcp-applies").textContent = ext
    ? "Saved here and used whenever MultiWAN runs the LAN's DHCP server itself (it does not while the existing service above is running)."
    : "Changes apply immediately; devices pick them up when they renew their lease.";
  if (!dhcpLoaded) {
    const f = $("#dhcpform"), s = d.settings; dhcpLoaded = true;
    f.range_start.value = s.range_start || ""; f.range_end.value = s.range_end || ""; f.lease_time.value = s.lease_time || "12h";
    f.dns_mode.value = s.dns_mode || "router"; f.dns_servers.value = (s.dns_servers || []).join(", ");
    $("#statics").innerHTML = ""; (s.static_leases || []).forEach(addStatic); syncDnsField();
  }
}
$("#add-static").addEventListener("click", () => addStatic());
document.addEventListener("click", async e => {
  const b = e.target.closest("button[data-lan]"); if (!b) return;
  const take = b.dataset.lan === "lan_takeover";
  if (!confirm(take ? "Stop the existing DHCP/DNS services and let MultiWAN's dnsmasq do both?"
                    : "Stop MultiWAN's DHCP/DNS and start the previous services again?")) return;
  b.disabled = true;
  try {
    const r = await post("/api/actions", {action: b.dataset.lan});
    toast(take ? "Taking over LAN DHCP and DNS…" : "Giving LAN DHCP and DNS back…");
    for (let i = 0; i < 30; i++) {
      await new Promise(res => setTimeout(res, 1000));
      const a = ((await api("/api/actions")) || []).find(x => x.id === r.id);
      if (a && a.status !== "queued" && a.status !== "running") { toast(a.result || a.status, a.status !== "done" && a.status !== "ok"); break }
    }
  } catch (err) { toast("Error: " + err.message, true) }
  b.disabled = false; dhcpLoaded = false; refreshDhcp();
});
$("#dhcpform").dns_mode.addEventListener("change", syncDnsField);
document.addEventListener("click", e => {
  const del = e.target.closest("button[data-del]"); if (del) del.closest("tr").remove();
  const fix = e.target.closest("button[data-fix]");
  if (fix) { addStatic(JSON.parse(fix.dataset.fix)); toast("Added to fixed addresses below — click Save to keep it."); $("#dhcpform").scrollIntoView({behavior:"smooth"}) }
});
$("#dhcpform").addEventListener("submit", async e => {
  e.preventDefault(); const f = e.target;
  const statics = [...$("#statics").querySelectorAll("tr")].map(tr => Object.fromEntries([...tr.querySelectorAll("input")].map(i => [i.dataset.f, i.value.trim()]))).filter(h => h.mac || h.ip);
  try {
    await post("/api/dhcp", {range_start: f.range_start.value, range_end: f.range_end.value, lease_time: f.lease_time.value,
      dns_mode: f.dns_mode.value, dns_servers: f.dns_servers.value, static_leases: statics});
    $("#dhcp-saved").textContent = "Saved " + new Date().toLocaleTimeString(); toast("DHCP settings saved."); dhcpLoaded = false; refreshDhcp();
  } catch (err) { toast("Error: " + err.message, true) }
});
