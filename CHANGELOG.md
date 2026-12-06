# Changelog

The running version is shown in the Web UI header and under Settings → About this
installation. The version number is in `multiwan/__init__.py` and `pyproject.toml`
(kept equal by a test); `install.sh` also records the exact git commit it installed.

## 0.5.0 (2026-12-06)
- Version shown on the dashboard (header badge, Settings → About, `/api/version`) and
  in the log at start-up; the installer records the git commit, branch and install time.
- Weighted round-robin: new connections are shared by signal strength and spare speed.
- LAN traffic is forwarded through every WAN adapter past ufw and Docker; stealth TTL 64
  and private-range blocking on all WAN adapters; "LAN forwarding" diagnostic.

## 0.4.0
- LAN & DHCP tab; signal strength coloured green → red.
- Web UI redesign: tabs, live load bars and 60 s graph per adapter, diagnostics,
  Reconnect / Rotate MAC / Re-apply actions, automatic self-repair.

## 0.3.0
- Works alongside an existing LAN router (lan-router): uses its DHCP/DNS instead of
  starting a second server; keeps the LAN firewalld zone across reboots; opens the Web UI
  port from the LAN in firewalld and ufw; tolerates Wi-Fi rekeys.

## 0.2.0
- One-command install (`sudo ./install.sh`) that keeps the current Wi-Fi working.
- Ethernet LAN port detected automatically; default 192.168.50.254:8080, an existing
  static address is kept.
- dnsmasq port-53 conflict handling; host DNS via systemd-resolved; `restore-wifi.sh`.

## 0.1.0
- First version: per-connection round-robin over several Wi-Fi WAN adapters, privacy
  filter, staggered MAC rotation, SQLite (WAL), dnsmasq on the LAN, Ethernet-only Web UI.
