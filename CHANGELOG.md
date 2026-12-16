# Changelog

The running version is shown in the Web UI header and under Settings → About this
installation. The version number is in `multiwan/__init__.py` and `pyproject.toml`
(kept equal by a test); `install.sh` also records the exact git commit it installed.

## 0.17.2 (2026-12-16)
- New network tests against a real simulated network (`tests/test_netlab.py`): a LAN
  client, the router and three uplinks in their own network namespaces, with MultiWAN's
  real nftables rules and routes. They check balancing and weights, that open
  connections stay on their uplink, that an unplugged uplink loses no new connections,
  "kill connections", address translation (the internet never sees the LAN address),
  TTL, and the firewall in both directions. Each check was confirmed to fail when the
  rule it guards is removed. GitHub runs them in a separate job (with root) on every
  push, so updates are only installed when they pass too. No change to the router
  itself.

## 0.17.1 (2026-12-16)
- Test fix found by the new GitHub test runs: one LAN take-over test started the real
  `dnsmasq` program, so it failed on machines without dnsmasq (and, where installed,
  briefly ran a real DNS server). It now uses a stand-in process like the other tests.
  The whole suite was also checked with no system programs on the PATH.

## 0.17.0 (2026-12-16)
- **Checked automatic updates: the router installs only versions that passed their tests
  on GitHub.** Before, every push to `main` was installed within hours, and nothing tested
  it first.
  - **GitHub Actions** (`.github/workflows/tests.yml`) runs pyflakes, a shell syntax check
    and the full test suite on Python 3.8, 3.9, 3.10, 3.11, 3.12 and 3.13 for every push.
  - **The updater asks GitHub** for the commit's results before installing. Passed: it
    installs (inside the update window, as before). Failed: not installed. If the newest
    commit failed, it takes the newest of the commits before it that passed (up to 5
    back). Still running, or no results yet: it waits for the next hourly check instead
    of installing an older version, so the router does not restart twice. GitHub
    unreachable: it waits too, and says so.
  - **"Releases only" channel:** follow only commits tagged like `v1.2.3` instead of every
    tested change on `main`.
  - **"Install anyway"** in Settings installs a version whose tests failed or have not
    finished, once, after a warning. The test check can also be switched off in the
    update settings (with a warning, and logged).
  - Settings → Version & updates shows a **Tests on GitHub** line (passed, failed,
    running) with the commit and which test run failed.
  - The rollback safety net is unchanged: the router still checks a new version itself and
    rolls back if it does not come back healthy.

## 0.16.1 (2026-12-10)
- **Code split into smaller files (no change in behaviour).**
  - `daemon.py` (1,282 lines) is now the entry point (301 lines). The `Router`'s methods
    moved, unchanged, into `router_lifecycle.py` (adapter state machine),
    `router_traffic.py` (balancing), `router_actions.py` (Web UI actions) and
    `router_supervision.py` (self-healing, guard, Web UI supervision), with states and
    timings in `router_adapter.py`. Every function was checked to be byte-for-byte the same
    as before; `multiwan.daemon` still exports the same names.
  - `static/index.html` (1,240 lines) is now markup only (281 lines). Styles are in
    `static/app.css`, and the scripts are in `static/js/`, one file per tab or topic. The
    server joins the scripts into one `/static/app.js`, so the browser still makes one
    request for them.
- **Stricter Web UI security policy:** with no inline script left, the browser now refuses
  to run any JavaScript that is not one of the router's own files.
- Python 3.8 compatibility restored in the connection log (a 3.9-only dict merge).

## 0.16.0 (2026-12-08)
- **The Web UI talks to the router over one long-lived WebSocket per page.** Before, the
  page asked for new data about twice a second and the server closed the connection after
  every answer (HTTP/1.0), so each question was a new TCP connection: about 7,000 an hour
  per open page, all visible in the connection log. Now:
  - **One connection, kept open:** the router pushes live speeds, status, actions, DHCP
    and the connection log over it, and the page sends its requests, filter changes and
    button actions on the same connection. The connection log shows it as one long
    connection with its real data totals.
  - **Only changes are sent.** Nothing is sent when nothing changed; the connection log
    table receives only new or changed rows plus their order, not the whole table again.
  - **Shared work:** one thread on the router computes each kind of update once per
    interval and hands it to every open page, so more open pages do not mean more
    database reads.
  - **Robust:** heartbeats both ways (a silent connection is replaced within about a
    minute), automatic reconnect with backoff after a restart or update (a "reconnecting…"
    badge shows meanwhile), full resynchronisation after reconnecting, a bounded send
    queue per page (a page that stops reading is disconnected, not buffered forever),
    at most 32 pages, 64 KB messages, and the same-origin check as other changes.
  - **Fallback:** if a proxy blocks WebSockets, the page asks every few seconds over one
    reused connection and keeps trying the WebSocket every minute.
- **HTTP/1.1 keep-alive** for everything else (page load, CSV export, API scripts): one
  connection is reused for many requests and closed after 30 s idle.
- Implemented with the standard library only (RFC 6455: handshake, masking, fragments,
  ping/pong, close codes). The `/api/...` HTTP endpoints are unchanged.

## 0.15.0 (2026-12-08)
- **Connections are enriched, so it is clear where the traffic goes.**
  - **Service and category** for each connection (YouTube · Video, WhatsApp · Messaging,
    Netflix, Instagram, Windows Update, Steam, Apple, ad/tracking hosts and more), from
    the website name, else from the owner of the address, else from the port.
  - **Owner of every public address:** organisation, AS number, country (with flag) and
    reverse-DNS name. Looked up in the background through DNS (Team Cymru IP-to-ASN), once
    per address, cached a week in `conntrace.db`. Works even when a device hides its DNS
    lookups. Can be switched off under Recording ("Look up who owns each address").
  - **Website names fixed for CDNs:** a name is now the one the device asked for
    (`www.youtube.com`), not the provider's internal alias it resolved to.
  - **Devices:** maker from the MAC address (IEEE list; the installer adds `ieee-data` /
    `hwdata`), "private MAC" for randomised phone addresses, names remembered across
    DHCP leases, and **Name this device** in the connection details.
  - **"Where the traffic goes"** panel: top services/destinations and top devices by data
    for the current filters; click one to filter the log.
  - Search finds services ("youtube" also matches googlevideo.com), owners, AS numbers
    (`AS15169`), reverse-DNS names, device names and makers. The CSV export has the new
    columns.
  - New API: `GET /api/connections/top`, `POST /api/conntrace/device`.

## 0.14.0 (2026-12-08)
- **Connections tab: live connection tracing, every connection recorded in the database.**
  - **Recording** (`multiwan/conntrace.py`, a background thread in the daemon):
    - Kernel connection events (`conntrack -E`) give the exact start and end of every
      connection, even very short ones.
    - A full table read every 5 s adds byte counters and live speed, and repairs missed
      events.
    - Each connection is stored with:
      - **device:** IP, DHCP name and MAC;
      - **destination:** IP, port and service, and the website name it was looked up
        under (from dnsmasq's own DNS answers);
      - **protocol and TCP state;**
      - **WAN:** the Wi-Fi adapter it was balanced to, and the public IP (NAT) it used;
      - **timing and traffic:** start, end, why it ended, and bytes and packets each way.
    - Finished TCP connections end when they closed, not up to 2 minutes later when the
      kernel forgets them.
  - **Storage:** its own SQLite file (`/var/lib/multiwan/conntrace.db`, WAL, readable by
    root only), so heavy traffic never slows the main database. Kept 7 days by default
    (1-365), at most 2 million connections.
  - **Tab:**
    - **Live mode** refreshes every 2 s.
    - **Time ranges:** 15 min to 7 days, everything, or a custom from/to.
    - **Filters:** search (IP, name, MAC, port), device, WAN adapter, protocol,
      direction (device → internet / → router / router's own / inbound), open/closed and
      port.
    - **Details:** click a row for all its details.
    - **More:** "Load older" pages back, and Export CSV downloads the current filter.
    - **Recording settings:** on/off, website names, how long to keep, and delete
      history.
  - API: `GET /api/connections`, `/api/connections/<id>`, `/api/connections/summary`,
    `/api/connections.csv`; `POST /api/conntrace/settings`, `/api/conntrace/clear`.
- dnsmasq logs its DNS answers (`log-queries`) while website names are switched on; its log
  file is trimmed automatically.

## 0.13.1 (2026-12-07)
- Each adapter card now has an **on/off switch** (top right, next to its state) instead
  of the Turn off / Turn on buttons. Switching off still asks for confirmation. The
  switch shows the new position straight away and stays greyed out until the router
  confirms it. A turned-off adapter shows "off".
- Health tab: "NetworkManager running" is now **ok**, not a warning. MultiWAN tells it to
  leave the LAN port and the Wi-Fi adapters alone, so its running is no problem.

## 0.13.0 (2026-12-07)
- **Turn Wi-Fi adapters off and on from the Web UI** (Overview: each adapter card).
  - **Turn off:** takes the adapter out of load balancing, ends its connections (devices
    continue through the other adapters), disconnects it and sets its link down.
  - **It stays off** after a restart or a replug until you turn it on again. It is
    remembered by its hardware MAC, so it stays off even if its interface is renamed.
  - **New Wi-Fi settings** don't switch it back on.
  - **Reconnect, Rotate MAC and Kill connections** are refused while it is off.
  - If it is the only working adapter, the confirmation warns that the LAN will have no
    internet.
  - **Turn on:** connects it again with a fresh random MAC.

## 0.12.0 (2026-12-07)
- **SSH:** install.sh installs the OpenSSH server, switches it on (also on every boot)
  and prints the `ssh` command at the end. SSH is reachable from the LAN only: MultiWAN's
  firewall drops everything arriving from the Wi-Fi WAN side, and when ufw or firewalld
  is active, port 22 is opened on the LAN port only. `--no-ssh` skips it.

## 0.11.0 (2026-12-07)
- **install.sh prepares a brand-new OS by itself** (new `multiwan/setup_system.py`,
  shown step by step on the terminal):
  - **Package manager:** waits for apt/dpkg when unattended-upgrades is running (common
    at first boot) and finishes an interrupted dpkg run. On Debian installed from a
    disc/USB stick it switches the package source from the disc to the network mirror.
  - **Required programs:** installs iproute2, nftables, conntrack, iw, dnsmasq,
    wpa_supplicant, a DHCP client, git, CA certificates, ping, the Wi-Fi regulatory
    database, rfkill and kmod. Alternative package names are tried per distribution
    (apt, dnf, yum, pacman, zypper, apk).
  - **Wi-Fi firmware** for the adapters that are plugged in (Intel, Realtek,
    Atheros/Qualcomm, MediaTek/Ralink, Broadcom). On Debian the non-free-firmware section
    is switched on when needed. USB adapters are re-plugged in software to load it; PCI
    cards need one reboot.
  - **Conflicting services:** iwd, connman and installed-but-idle DHCP/DNS servers are
    stopped, masked and uninstalled with the conflict guard's safety rules. Servers
    running on the LAN right now are taken over by the daemon, which imports their
    settings first. A DNS resolver serving only this machine is kept.
  - **Wi-Fi radios** that are switched off in software are switched on.
  - **Kernel check:** confirms the kernel supports the nftables features MultiWAN needs.
  - **Current Wi-Fi network:** copied from NetworkManager, iwd, connman, netplan,
    ifupdown or wpa_supplicant, so the adapters connect straight away on servers without
    NetworkManager too.
  - The install stops with a clear message only if something MultiWAN can't run without
    is still missing.
- systemd-networkd (netplan) and ifupdown are now told to leave MultiWAN's interfaces
  alone, as NetworkManager already was: a `00-multiwan-unmanaged.network` file, and the
  interfaces' stanzas commented out in /etc/network/interfaces (with a backup).

## 0.10.0 (2026-12-07)
- **Boss mode** (conflict guard, Health tab), on by default: MultiWAN is the boss of the
  network and only its own child processes may serve the LAN or drive its interfaces.
  - "Its children" means processes in MultiWAN's own systemd services. A program
    pretending to be MultiWAN (for example by using its run directory) is no longer let
    through.
  - Another LAN router (e.g. lan-router) is taken over automatically, with its address
    pool, lease time and fixed addresses imported.
  - Anything else listening on the LAN address, on any port, is stopped and its service
    masked.
  - DHCP clients on the LAN port are stopped.
  - If NetworkManager picks up a MultiWAN interface again, it is told to let go.
  - Core system services (systemd, NetworkManager, SSH, D-Bus) are still never stopped,
    and only the known DNS/DHCP/Wi-Fi-manager packages are ever uninstalled.
  - **Give back** turns boss mode off, so the other router can stay.

## 0.9.0 (2026-12-07)
- **Conflict guard** (Health tab), on by default. Every 20 s it looks for programs fighting
  MultiWAN:
  - anything else on the LAN's DHCP (67) or DNS (53) port while MultiWAN runs the LAN
    services. An existing LAN router you chose to keep is left alone;
  - anything else on the Web UI port;
  - Wi-Fi or DHCP clients on MultiWAN's Wi-Fi adapters, and iwd or connman.

  It stops each one, then stops, disables and **masks** its service so nothing can start it
  again. It then **uninstalls its package**, but only known DNS, DHCP or Wi-Fi-manager
  packages, and only when an apt or pacman dry run shows nothing else would be removed.
  NetworkManager, systemd, SSH, D-Bus, dnsmasq-base, wpa_supplicant and the DHCP clients
  are never touched. Every action is listed on the Health tab. Package removal can be
  turned off separately.
- "Let MultiWAN run DHCP & DNS" now also masks the old services and uninstalls their
  packages. **Give back** reinstalls the packages and unmasks the services first.
- When the guard frees port 53, dnsmasq leaves DHCP-only mode and answers DNS again.

## 0.8.0 (2026-12-07)
- MultiWAN's dnsmasq can now be the LAN's DNS server as well as its DHCP server when another
  setup (e.g. lan-router's dnsmasq + unbound) was serving the LAN. LAN & DHCP tab →
  **Let MultiWAN run DHCP & DNS**:
  - imports the old server's address pool, lease time, fixed addresses and current leases,
    so devices keep their addresses;
  - stops and disables the services that held ports 67 and 53 on the LAN address;
  - then starts dnsmasq for both, answering DNS on the LAN address with caching and
    DNS-rebind protection.
  If stopping fails, the old services are started again. **Give back** undoes it. Services
  that were taken over are stopped again if something restarts them.

## 0.7.3 (2026-12-07)
- Fix: LAN devices could not resolve names when dnsmasq runs DHCP-only (another program
  owns port 53). They were given the upstream Wi-Fi's DNS server, usually a private
  address such as 192.168.1.1, which the firewall blocks for LAN traffic. They now get
  only DNS servers they can reach, otherwise `fallback_dns` (1.1.1.1, 9.9.9.9).
- The LAN & DHCP tab refuses a custom DNS server that is a private address outside the
  LAN, for the same reason.

## 0.7.2 (2026-12-07)
- Fix: the Web UI stopped answering after a while ("Too many open files", empty page).
  Each request left a database connection open; they are now closed when the request
  ends.
- Self-repair: the daemon checks every 30 s that the Web UI actually answers. After 3
  failed checks in a row it restarts it, even if the process is still running, and logs why.

## 0.7.1 (2026-12-07)
- Fix: install.sh exited with status 1 after a successful install (a trailing
  `[ test ] && echo`), so `sudo ./install.sh && git push` never pushed and the automatic
  updater rolled back a good update. It now ends with `exit 0`.
- Updater: decides on rollback by whether the new version is running healthy, not on
  install.sh's exit code alone; a non-zero exit with a healthy result is kept and logged.
- install.sh waits for the internet to come back before finishing (from 54b0b5a).

## 0.7.0 (2026-12-07)
- Load balancing tab: Automatic (signal + free speed, optionally ignoring current load),
  Equal, or Manual weights (1-10 per adapter); enable/disable each adapter for new
  connections (the last enabled one cannot be disabled); live capacity, use, free speed
  and share per adapter.
- "Kill connections" button per adapter (cards and Load balancing tab): its connections
  are answered with TCP resets for 8 s so devices and servers drop them at once, the
  adapter takes no new connections meanwhile, then leftovers are removed from conntrack.
- Text you highlight in the Web UI stays highlighted: the page now only updates parts that
  changed and leaves a selected area alone until the selection is cleared.
- Fix: reloading the page on a newly added tab opened the Overview instead.

## 0.6.0 (2026-12-07)
- Router health card on the Overview: CPU, memory, CPU temperature, load, disk, swap,
  battery / mains power and uptime, with warnings (memory > 90 %, > 85 °C, disk almost
  full, running on battery).
- Automatic updates from GitHub (`multiwan-update.timer`, hourly): forward-only, the new
  version is compiled, imported and tested before install, installed inside a time window
  (default 03:00-05:00), verified, and rolled back automatically if it does not come up
  healthy. Settings → Version & updates: status, what's new, on/off, window, Check now,
  Install update now.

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
