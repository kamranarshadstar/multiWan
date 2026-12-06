# Linux Multi-5GHz-WAN Router with LAN & Ethernet Web UI — Handoff Specification

## 1. System Overview
Build an IPv4-only Linux router managed by a Python daemon and an Ethernet-only Web UI backed by SQLite:
- **LAN (`eth0`):** Fixed router IPv4 address (default `192.168.50.254/24`), running `dnsmasq` for LAN DHCP and DNS. Web UI is bound **only** to `eth0`'s IPv4 address.
- **WAN (`wlan0`..`wlanN`):** Multiple physical Wi-Fi client adapters (including mixed manufacturers) connecting to the upstream AP as separate clients.
- **Load Balancing:** Per-connection round-robin (`ct state new` only) via `nftables` `conntrack` marks (`fwmark`) mapped to per-interface routing tables (`100 * index`) and `masquerade` NAT. Existing connections remain pinned to their assigned interface.
- **Privacy & IPv4 Only:** System-wide IPv6 disabled; on `wlan*` WAN interfaces, drop broadcast/multicast and drop IP protocols other than `tcp`, `udp`, and essential `icmp` (PMTUD).
- **Automation & Monitoring:**
  - Auto-detect Linux OS/package manager, install dependencies (`iproute2`, `nftables`, `conntrack`, `iw`, `dnsmasq`, Wi-Fi manager), and log missing/failed packages (including `dnsmasq`) to SQLite and the Web UI.
  - Detect Wi-Fi adapter hotplug add/remove dynamically.
  - Configure SSID, password and band from the Web UI into SQLite and push changes to adapters.
  - Perform staggered daily MAC rotation (one adapter at a time: drain -> link down -> set valid unicast locally administered MAC -> link up -> read new IP/gateway -> update routes/rules/NAT/mark map -> health check -> active).
  - Monitor live Wi-Fi adapter metrics (channel/freq, signal dBm, MAC, IP, gateway, state, active connections, bytes, next rotation) and router build health (OS/pkgs, `dnsmasq`, sysctls, `nftables`, routes, SQLite, logs) in the Web UI.

## 2. Kernel Sysctls
```ini
net.ipv4.ip_forward = 1
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.conf.all.rp_filter = 2
```

## 3. Strict "Do Not" Rules
- Never bridge `wlan*` interfaces with each other or with `eth0`.
- Never balance per-packet; only assign `ct mark` on `ct state new` and copy `ct mark` to `meta mark` on subsequent packets.
- Never rotate MACs on multiple adapters simultaneously; always stagger and drain one adapter at a time.
- Never allow multiple competing network/DHCP managers to fight over the same `wlan*` interface.
- Never hard-code interface names, gateway IPs, or vendor-specific driver assumptions.
- Never bind the Web UI to `0.0.0.0` or expose management access on `wlan*`.
- Never leave SQLite on default journal settings without a busy timeout when accessed by both the daemon and Web UI.

## 4. SQLite Schema & Concurrency Rules
Enable `PRAGMA journal_mode=WAL;`, `PRAGMA synchronous=NORMAL;`, `PRAGMA foreign_keys=ON;` and `PRAGMA busy_timeout=5000;` on every connection.
Use `BEGIN IMMEDIATE` for writes and protect live hardware/network state transitions with a single router state lock.

Tables needed:
- `wifi_config` (id, ssid, psk, band = '5ghz', rotation_interval_sec, stagger_sec, updated_at)
- `adapters` (iface, driver, mac, ipv4, gateway, freq_mhz, signal_dbm, state, mark, route_table, last_rot_at, next_rot_at, error_count, last_error, updated_at)
- `build_checks` (check_key, status, detail, checked_at)
- `logs` (id, level, component, message, created_at)

## 5. Module Layout
- `db.py`: SQLite WAL initialization, schema, write helpers, and log/status queries.
- `bootstrap.py`: OS/package-manager detection, dependency & dnsmasq check/install, sysctl setup, and Web UI error/missing-package reporting.
- `lan_manager.py`: Configure eth0 static IP (192.168.50.254/24) and dnsmasq DHCP/DNS on eth0.
- `wifi_manager.py`: Discover `/sys/class/net/*/wireless`, apply SSID/PSK, set valid unicast locally administered MAC (`(b0 | 0x02) & 0xFE`), poll link/DHCP with per-driver timeouts, and read signal/frequency/stats.
- `net_engine.py`: Manage per-adapter routing tables (`100*i`), `ip rule` (fwmark and source IP), nftables bal (`ct state new numgen inc mod N`), nat (masquerade), and priv (IPv4-only, drop broadcast/multicast, allow tcp/udp/PMTUD icmp on wlan*).
- `daemon.py`: Main lock-guarded loop for hotplug, SSID/password pushes, staggered daily MAC rotation, and health/error recovery.
- `web_ui.py`: Ethernet-only (eth0 IP) web dashboard for Wi-Fi adapter monitoring, router build health, SSID/password configuration, and logs.

## 6. Do / Do Not / Recommended / Not Recommended

| Category | Guidelines |
|---|---|
| **DO** | Route and NAT each Wi-Fi adapter independently so the upstream AP sees separate clients. Balance new connections only (`ct state new` + conntrack marks). Dynamically read the new DHCP IP and gateway after hotplug or MAC rotation and update `ip route`, `ip rule` and nftables atomically. Stagger daily MAC rotations. Bind the Web UI strictly to eth0's IP and keep dnsmasq scoped to eth0. Store config, adapter status, build checks and logs in SQLite (WAL + busy_timeout). |
| **DO NOT** | Bridge `wlan*`. Per-packet balance. Rotate MACs on multiple adapters at once. Let multiple managers fight over a `wlan*`. Hard-code interface names, gateways or vendor drivers. Expose the Web UI on `0.0.0.0` or `wlan*`. |
| **RECOMMENDED** | nftables (`numgen inc mod N` + `ct mark`) and iproute2 policy routing. Non-overlapping LAN subnet (192.168.50.254/24) with dnsmasq (`interface=eth0`, `bind-interfaces`). Keep essential ICMP for PMTUD. `arp_ignore=1`, `arp_announce=2`, `rp_filter=2`. Per-adapter timeouts when polling association. |
| **NOT RECOMMENDED** | Virtual STA sub-interfaces on one radio for the same SSID. Blocking 100% of ICMP. Fixed `sleep()` delays during MAC rotation. SQLite without WAL and a busy timeout. |
