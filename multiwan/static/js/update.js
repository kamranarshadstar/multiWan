/* MultiWAN Web UI: Version and automatic updates (Settings). */
"use strict";
/* ---------- version ---------- */
function renderVersion(){
  const b = status.build || {}; if (!b.version) return;
  const el = $("#ver"), short = "v" + b.version + (b.commit ? " · " + b.commit : "");
  setHTML(el, esc(short + (b.dirty ? " +local changes" : "")) + ((status.update || {}).available ? ' <span class="upd-new">· update available</span>' : ""));
  el.classList.toggle("dev", !!b.dirty);
  el.title = `Version ${b.version}` + (b.commit ? `, commit ${b.commit} on ${b.branch || "?"}` : "") +
             (b.installed_at ? `\nInstalled ${new Date(b.installed_at).toLocaleString()}` : "");
  const when = d => d ? new Date(d).toLocaleString() : "—";
  setHTML($("#about"), `
    <span>Version</span><span><b>v${esc(b.version)}</b></span>
    <span>Git commit</span><span class="mono">${esc(b.commit || "unknown")}${b.dirty ? ' <span class="s-warn">(with uncommitted local changes)</span>' : ""}</span>
    <span>Branch</span><span class="mono">${esc(b.branch || "—")}</span>
    <span>Commit date</span><span>${esc(when(b.commit_date))}</span>
    <span>Installed</span><span>${esc(when(b.installed_at))}</span>`);
  renderUpdate(status.update || {}, b);
  if (renderVersion.seen && renderVersion.seen !== short) { toast(`MultiWAN updated to ${short}; reloading…`); setTimeout(() => location.reload(), 2500) }
  renderVersion.seen = short;
}
const UPD_TEXT = {up_to_date: ["s-ok", "Up to date"], available: ["s-info", "Update available"], installing: ["s-warn", "Installing…"],
  updated: ["s-ok", "Updated"], rolled_back: ["s-fail", "Update failed, rolled back"], rejected: ["s-fail", "Update rejected by checks"],
  blocked: ["s-warn", "Waiting for a newer version"], ahead: ["s-info", "Newer than GitHub"], error: ["s-warn", "Could not check"],
  waiting_tests: ["s-info", "Waiting for its tests"], tests_failed: ["s-fail", "Tests failed: not installing"],
  no_release: ["s-info", "No release yet"]};
const TESTS_TEXT = {passed: ["s-ok", "passed"], failed: ["s-fail", "failed"], running: ["s-info", "running"],
  none: ["s-info", "not started yet"], unknown: ["s-warn", "unknown"], skipped: ["s-warn", "not checked"]};
function renderUpdate(u, b){
  const [cls, label] = UPD_TEXT[u.result] || ["s-info", u.last_check ? u.result : "Not checked yet"];
  const latest = u.latest_version ? `v${esc(u.latest_version)} <span class="mono">(${esc(u.latest_commit)})</span>` : "—";
  setHTML($("#upd"), `
    <span>Updates</span><span><span class="pill ${cls}">${u.checking ? "checking…" : esc(label)}</span></span>
    <span>Latest on GitHub</span><span>${latest}</span>
    <span>Last check</span><span>${u.last_check ? ago(u.last_check) : "—"}${u.repo ? ` · <span class="mono mut">${esc(u.repo.replace(/^https:\/\//, ""))}</span>` : ""}</span>
    ${u.tests ? `<span>Tests on GitHub</span><span><span class="pill ${(TESTS_TEXT[u.tests] || ["s-info"])[0]}">${esc((TESTS_TEXT[u.tests] || [, u.tests])[1])}</span>
      ${u.tests_commit ? `<span class="mono mut">${esc(u.tests_commit)}</span>` : ""} <span class="mut">${esc(u.tests_detail || "")}</span></span>` : ""}
    <span>Details</span><span>${esc(u.message || "the router checks GitHub every hour")}</span>
    ${u.changes && u.changes.length ? `<span>What's new</span><span><ul class="changes">${u.changes.map(c => `<li>${esc(c)}</li>`).join("")}</ul></span>` : ""}`);
  const held = u.result === "tests_failed" || u.result === "waiting_tests";
  $("#upd-install").hidden = !u.available || held;
  $("#upd-force").hidden = !(u.available && held);
  if (!updFormLoaded && status.update_settings) {
    const f = $("#updform"), us = status.update_settings; f.auto.checked = !!us.auto; f.window.value = us.window || "";
    f.require_tests.checked = us.require_tests !== false; f.channel.value = us.channel || "main";
    updFormLoaded = true;
  }
}
let updFormLoaded = false;
$("#updform").addEventListener("submit", async ev => {
  ev.preventDefault(); const f = ev.target;
  if (!f.require_tests.checked && !confirm("Install updates even if their tests failed on GitHub? A broken version could take the router offline until it is rolled back.")) return;
  try { await post("/api/update/settings", {auto: f.auto.checked, window: f.window.value.trim() || "any",
                                           require_tests: f.require_tests.checked, channel: f.channel.value}); toast("Update settings saved") }
  catch (e) { toast(e.message, true) }
});
$("#upd-check").addEventListener("click", async () => {
  try { await post("/api/actions", {action: "update_check"}); toast("Checking GitHub for updates…"); setTimeout(refreshStatus, 6000) }
  catch (e) { toast(e.message, true) }
});
$("#upd-force").addEventListener("click", async () => {
  if (!confirm("Install this version although it has not passed its tests on GitHub? The Wi-Fi uplinks restart (about 30 s). If it does not come back healthy it is rolled back automatically, but a version that runs yet routes badly is not.")) return;
  try { await post("/api/actions", {action: "update_force"}); toast("Installing without the test check; this page reloads when it is done") }
  catch (e) { toast(e.message, true) }
});
$("#upd-install").addEventListener("click", async () => {
  if (!confirm("Install the update now? The Wi-Fi uplinks restart: about 30 seconds without internet. It is rolled back automatically if it fails.")) return;
  try { await post("/api/actions", {action: "update_install"}); toast("Installing the update; this page reloads when it is done") }
  catch (e) { toast(e.message, true) }
});
function applyStatus(d){ status = d; render() }
async function refreshStatus(){
  try { applyStatus(await api("/api/status")) }
  catch (e) { const ov = $("#overall"); ov.className = "pill s-fail"; ov.textContent = "router unreachable" }
}
