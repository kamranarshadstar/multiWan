/* MultiWAN Web UI: Start-up: open the saved tab, subscribe to live data, connect. */
"use strict";
const TABS = ["overview", "balance", "diagnostics", "dhcp", "conns", "health", "logs", "settings"];
const first = (location.hash || "").slice(1) || store.get("tab", "overview");
showTab(TABS.includes(first) ? first : "overview");
// Everything below arrives over the one connection, pushed by the router when it changes.
subscribe("status", "/api/status", 2, applyStatus);
subscribe("live", "/api/live", 1, applyLive);
subscribe("actions", "/api/actions", 2, applyActions);
subscribe("dhcp", "/api/dhcp", 5, applyDhcp);
ctSubscribe();
netBadge(); $("#netstate").hidden = true;
if ("WebSocket" in window) netConnect(); else netFallback();
