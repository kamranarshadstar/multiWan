/* MultiWAN Web UI: Load balancing tab. */
"use strict";
/* ---------- load balancing tab ---------- */
let balLoaded = false;
function balSettings(){ return (status && status.balance_settings && status.balance_settings.mode) ? status.balance_settings
  : {mode: ((status || {}).balance || {}).mode || "weighted", use_load: true, adapters: {}} }
function loadBalForm(){
  const st = balSettings(), f = $("#balform");
  f.querySelectorAll("input[name=mode]").forEach(r => r.checked = r.value === st.mode);
  f.use_load.checked = st.use_load !== false;
  document.querySelectorAll("#baltbl tr[data-iface]").forEach(tr => {
    const c = (st.adapters || {})[tr.dataset.iface] || {};
    tr.querySelector(".b-en").checked = c.enabled !== false; tr.querySelector(".b-w").value = c.weight || 1;
  });
  balModeUI(); setText($("#balnote"), "");
}
function balModeUI(){
  const mode = ($("#balform").querySelector("input[name=mode]:checked") || {}).value;
  $("#balform").use_load.disabled = mode !== "weighted";
  document.querySelectorAll("#baltbl .b-w").forEach(i => i.disabled = mode !== "manual");
}
function renderBalance(ads){
  const tb = $("#baltbl"), sig = ads.map(a => a.iface).join(",");
  if (tb.dataset.sig !== sig) {
    tb.dataset.sig = sig;
    tb.innerHTML = ads.length ? ads.map(a => `<tr data-iface="${esc(a.iface)}">
      <td class="mono">${esc(a.iface)}</td><td class="b-state"></td><td class="b-sig"></td><td class="b-speed"></td><td class="b-share"></td>
      <td><input type="checkbox" class="b-en" aria-label="enabled"></td>
      <td><input type="number" class="b-w" min="1" max="10" step="1" value="1" aria-label="weight"></td>
      <td class="b-kill"></td></tr>`).join("") : '<tr><td colspan="8" class="mut">No Wi-Fi adapters detected.</td></tr>';
    balLoaded = false;
  }
  if (!balLoaded && status) { loadBalForm(); balLoaded = true }
  for (const a of ads) {
    const tr = tb.querySelector(`tr[data-iface="${CSS.escape(a.iface)}"]`); if (!tr) continue;
    const x = balInfo(a.iface), [q, , qc] = sigQuality(a.signal_dbm);
    setHTML(tr.querySelector(".b-state"), `<span class="pill ${stateCls(a.state)}">${esc(a.state === "disabled" ? "off" : a.state)}</span>`);
    setHTML(tr.querySelector(".b-sig"), a.signal_dbm != null ? `<b style="color:${qc}">${a.signal_dbm}</b> <span class="mut">dBm</span>` : "—");
    setHTML(tr.querySelector(".b-speed"), x.capacity_mbps != null ? `${x.capacity_mbps} · ${x.used_mbps} · <b>${x.spare_mbps}</b> <span class="mut">Mbit/s</span>` : "—");
    setHTML(tr.querySelector(".b-share"), x.killing ? `<span class="s-warn">killing (${x.killing}s)</span>`
      : `<b>${x.share_pct || 0}%</b> <span class="mut">${x.weight ? `(${x.weight} of ${status.balance.slots})` : x.enabled === false ? "disabled" : a.state !== "active" ? "not active" : ""}</span><div class="mini"><i style="width:${x.share_pct || 0}%"></i></div>`);
    setHTML(tr.querySelector(".b-kill"), killButton(a, x.killing));
  }
}
$("#balform").addEventListener("change", e => { balModeUI(); setText($("#balnote"), "unsaved changes") });
$("#balreset").addEventListener("click", loadBalForm);
$("#balform").addEventListener("submit", async ev => {
  ev.preventDefault(); const f = ev.target;
  const body = {mode: (f.querySelector("input[name=mode]:checked") || {}).value || "weighted", use_load: f.use_load.checked, adapters: {}};
  document.querySelectorAll("#baltbl tr[data-iface]").forEach(tr => {
    body.adapters[tr.dataset.iface] = {enabled: tr.querySelector(".b-en").checked,
      weight: Math.max(1, Math.min(10, parseInt(tr.querySelector(".b-w").value, 10) || 1))};
  });
  try {
    const r = await post("/api/balance", body);
    status.balance_settings = r.settings; toast("Load balancing saved; applies within 5 seconds"); setText($("#balnote"), "saved");
    setTimeout(refreshStatus, 5500);
  } catch (e) { toast(e.message, true) }
});
