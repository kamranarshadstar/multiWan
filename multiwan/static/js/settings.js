/* MultiWAN Web UI: Settings tab: Wi-Fi network. */
"use strict";
/* ---------- settings ---------- */
$("#showpsk").addEventListener("click", () => {const i = $("#wifi").psk; i.type = i.type === "password" ? "text" : "password"; $("#showpsk").textContent = i.type === "password" ? "Show" : "Hide"});
$("#wifi").addEventListener("submit", async e => {
  e.preventDefault(); const f = e.target;
  if (!confirm("Save and reconnect all Wi-Fi adapters now?")) return;
  try {
    await post("/api/wifi", {ssid: f.ssid.value, psk: f.psk.value, band: f.band.value, open_network: f.open_network.checked,
      rotation_interval_sec: Math.round(+f.rotation_hours.value * 3600), stagger_sec: Math.round(+f.stagger_min.value * 60)});
    f.psk.value = ""; $("#saved").textContent = "Saved " + new Date().toLocaleTimeString(); toast("Saved. Adapters are reconnecting."); refreshStatus();
  } catch (err) { toast("Error: " + err.message, true) }
});
$("#issues-only").addEventListener("change", () => status && renderChecks());
$("#f-level").addEventListener("change", e => {logFilter.level = e.target.value; status && renderLogs()});
$("#f-comp").addEventListener("change", e => {logFilter.comp = e.target.value; status && renderLogs()});
$("#f-text").addEventListener("input", e => {logFilter.text = e.target.value; status && renderLogs()});
