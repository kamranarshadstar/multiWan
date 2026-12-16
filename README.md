# MultiWAN

An IPv4-only Linux router that load-balances LAN traffic, one connection at a time,
across several **Wi-Fi client adapters** (mixed vendors are fine). Each adapter joins the
same upstream access point as a separate client. The LAN is served on **Ethernet
(`eth0`)** by dnsmasq, and a small **Web UI is reachable from the Ethernet LAN only**.

The full design spec is in [`ROUTER_HANDOFF.md`](ROUTER_HANDOFF.md).

```
 [upstream Wi-Fi AP]
   │      │      │
 wlan0  wlan1  wlanN    each: own MAC, own DHCP lease, own routing table (100·slot), own NAT
   └──────┴──┬───┘
   nftables: ct state new → numgen inc mod (sum of weights) → ct mark → fwmark → ip rule → table
             │
           eth0  192.168.50.254/24 · dnsmasq DHCP+DNS · Web UI http://192.168.50.254:8080
```

## Features

- **Per-connection round robin.** Only `ct state new` packets choose a WAN. The choice
  is stored in `ct mark` and copied to `meta mark` for every later packet, so a
  connection stays on its adapter.
- **Policy routing.** Each adapter in slot *n* gets mark and routing table `100·n`, plus an
  `fwmark` rule and a `from <wan-ip>` rule. A `lookup main suppress_prefixlength 0` rule
  keeps LAN and connected routes working. NAT uses one `masquerade` rule per WAN.
- **Privacy filter on `wlan*`.** Drops broadcast and multicast, including each WAN's subnet
  broadcast. Allows only TCP, UDP and essential ICMP (PMTUD, errors, health pings).
  Drops unsolicited inbound traffic, so the router cannot be managed from the WAN side.
  IPv6 is disabled system-wide.
- **Staggered MAC rotation, daily by default.** Only one adapter is offline at a time, in this order:
  drain (taken out of the balancer, waits for its connections up to `drain_timeout_sec`)
  → link down → random *locally administered unicast* MAC → link up → associate → DHCP
  → routes, rules and nftables updated → health check → back in the balancer.
  Rotation is deferred while no other WAN is active.
- **Hotplug.** Adapters are discovered from sysfs. Adding or removing one updates
  routing, NAT and the balancer automatically. Extra virtual interfaces on the same
  radio are ignored.
- **Mixed vendors.** Interface names, gateways and drivers are never hard-coded.
  Association timeouts are set per driver (`driver_assoc_timeouts`). Every wait polls
  state against a deadline; there are no fixed sleeps. If a driver refuses MAC changes,
  the failure is logged and the adapter still connects.
- **Self-healing.** Health checks open TCP connections from each WAN's own source IP.
  After repeated failures an adapter is marked degraded and taken out of the balancer.
  Errors are retried with exponential backoff. A changed DHCP lease is re-synced
  automatically.
- **Bootstrap.** Detects the OS and package manager (apt, dnf, yum, pacman, zypper, apk),
  installs missing dependencies, applies and persists sysctls, and stops the distro's own
  `dnsmasq` service. It also warns about competing Wi-Fi managers and marks the interfaces
  unmanaged in NetworkManager. Missing packages appear in the Web UI.
- **SQLite** with WAL, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000` and
  `BEGIN IMMEDIATE` for writes. The daemon and the Web UI run as separate processes.
- **Diagnostics and repair.** One click runs a step-by-step test per adapter: Wi-Fi
  link, DHCP lease, routes, gateway ping, internet (TCP), DNS and path MTU. Each step shows
  where a connection breaks and how to fix it. Buttons reconnect an adapter, rotate its
  MAC or re-apply all network rules. Every minute, self-repair restores missing nftables
  tables, ip rules, per-WAN routes, IPv4 forwarding and the Web UI firewall opening, and
  logs each fix.
- **LAN & DHCP tab.** Shows which DHCP server hands out addresses on the LAN, its settings and
  current leases. MultiWAN's own DHCP settings can be edited there: address pool, lease time,
  DNS given to devices and fixed addresses (one click turns a lease into a fixed address). If
  another DHCP server was already running on the LAN, MultiWAN leaves it in charge and shows
  its settings read-only.
- **Web UI** (Python standard library only). Tabs for Overview, Diagnostics, LAN & DHCP, Health,
  Logs and Settings. Signal strength is coloured from green (strong) to red (weak). Each adapter card has live download/upload bars and a 60-second graph,
  updated every second. Shows a card per adapter (state, MAC,
  IP/gateway, channel/frequency, signal, mark/table, connections, traffic, last/next
  rotation, errors) with a *Rotate MAC now* button. It also shows the build-health
  checks, the logs (filterable), and the SSID, password, band and rotation settings. The
  password is never sent back to the browser. POST requests are protected against CSRF.

## Requirements

- Linux with nftables support, Python ≥ 3.8 (no pip packages needed at runtime)
- Installed automatically when missing: `iproute2`, `nftables`, `conntrack`, `iw`,
  `dnsmasq`, `wpa_supplicant`, and a DHCP client (`udhcpc` preferred, then `dhclient`,
  then `dhcpcd`)
- An Ethernet port for the LAN and one or more Wi-Fi adapters with separate radios

## Install

```bash
git clone https://github.com/kamranarshadstar/multiWan.git
```

```bash
cd multiWan && sudo ./install.sh
```

That's all. The installer:
- installs the packages while the machine still has internet;
- copies the Wi-Fi you are connected to right now (name, password, band) into the router,
  so its adapters join it straight away and you don't lose internet;
- on a laptop, keeps it running with the lid closed and turns off suspend (`--keep-sleep` skips this);
- enables the service so it starts on every boot;
- prints the Ethernet port and the Web UI address it chose.

To go back to normal laptop Wi-Fi (stops the router and hands the interfaces back to
NetworkManager):

```bash
sudo ./restore-wifi.sh
```

Nothing needs editing. The Ethernet LAN port is **detected automatically** (`"lan_iface": "auto"`):
- It only considers physical wired ports, so Wi-Fi, Docker, bridges, VPNs and other virtual interfaces are ignored.
- It prefers the port with a cable plugged in and remembers its choice, so a reboot keeps the same port.
- If no port exists yet (for example a USB Ethernet adapter), it waits for one.
- If the chosen port is unplugged and another exists, it restarts and switches to it.

The LAN address is chosen automatically too (`"lan_cidr": "auto"`):
- If the port already has a static address you set up, the router keeps it and its subnet.
- Otherwise it uses **192.168.50.254/24**.
- The choice is remembered, so reboots keep the same address.
- An address that came from *another* DHCP server is not reused, because two DHCP servers
  on one network conflict.
- The Web UI is always on port **8080**.

The daemon also writes `/etc/NetworkManager/conf.d/99-multiwan.conf`, so NetworkManager
leaves the router's interfaces alone after a reboot too. Connect a computer to the Ethernet port.
With the default address it gets an address in 192.168.50.100–250. Open **http://192.168.50.254:8080/** and enter the
upstream SSID and password.

Run it in the foreground, for example while debugging:

```bash
sudo PYTHONPATH=/opt/multiwan python3 -m multiwan.daemon --config /etc/multiwan/multiwan.json --log-level DEBUG
```

`--dry-run` records the commands instead of running them, so you can try it without root.
`--no-teardown` leaves routes and firewall rules in place when the daemon exits.

## Configuration (`/etc/multiwan/multiwan.json`)

| Key | Default | Meaning |
|---|---|---|
| `lan_iface` | `auto` | Ethernet LAN port; `auto` detects it, or give a name such as `enp3s0` |
| `lan_cidr` | `auto` | Router LAN address; `auto` keeps an existing static address, else `192.168.50.254/24` |
| `dhcp_range` | derived (`.100`–`.250`) | `"start,end"` override |
| `ui_port` | `8080` | Web UI port (always bound to the LAN IP only) |
| `fallback_dns` | `1.1.1.1, 9.9.9.9` | Upstream DNS used until a WAN lease provides some |
| `exclude_ifaces` | `[]` | Wi-Fi interfaces to leave alone |
| `randomize_mac_on_start` | `true` | Random MAC before the first association |
| `dhcp_client` | `auto` | `udhcpc` / `dhclient` / `dhcpcd` |
| `health_targets` | `1.1.1.1:443, 9.9.9.9:443` | TCP health probe targets |
| `drain_timeout_sec` | `120` | Longest wait for connections to finish before a MAC rotation |
| `driver_assoc_timeouts` | per driver | Association timeout per kernel driver (seconds) |
| `auto_install` | `true` | Install missing packages automatically |

The Web UI stores the SSID, password, band (`5ghz` / `2.4ghz` / `any`), rotation interval
(default 86400 s, 0 disables it) and stagger (default 900 s) in SQLite.

## Layout

| Module | Role |
|---|---|
| `multiwan/db.py` | SQLite schema, WAL setup, write helpers, logs, build checks |
| `multiwan/bootstrap.py` | OS and package-manager detection, installs, sysctls, conflict checks |
| `multiwan/lan_manager.py` | eth0 static IP and supervised dnsmasq bound to eth0 |
| `multiwan/wifi_manager.py` | Discovery, wpa_supplicant, MAC changes, DHCP, `iw` metrics |
| `multiwan/dhcp_hook.sh` | DHCP client hook: sets the address only and writes the lease file; no routes |
| `multiwan/net_engine.py` | nftables ruleset (atomic `nft -f`), routing tables, `ip rule`, conntrack |
| `multiwan/daemon.py` | Entry point: start-up, wiring, the `Router` class (shared state, main tick, shutdown) |
| `multiwan/router_adapter.py` | Adapter states and timings, the `Adapter` record, the WAN health probe |
| `multiwan/router_lifecycle.py` | Per-adapter state machine: hotplug, association, DHCP, health, MAC rotation, on/off |
| `multiwan/router_traffic.py` | Balancer sync, host DNS, traffic metrics, reweighting, killing connections |
| `multiwan/router_actions.py` | Actions queued from the Web UI: diagnostics, reconnect, LAN take-over, updates |
| `multiwan/router_supervision.py` | Persistence, build checks, forwarding, guard, connection log, self-healing, Web UI supervision |
| `multiwan/balancer.py` / `guard.py` / `updater.py` | Load-balancing maths / conflict guard and boss mode / automatic updates |
| `multiwan/conntrace.py` / `enrich.py` | Connection log recorder and database / service, owner and device-maker enrichment |
| `multiwan/setup_system.py` | Installer: prerequisites, firmware, SSH, conflicting packages |
| `multiwan/web_ui.py` | Ethernet-only Web UI server and JSON API |
| `multiwan/websocket.py` / `ws_hub.py` | WebSocket protocol / live updates shared by all open pages |
| `multiwan/static/index.html`, `app.css` | The page's markup and styles |
| `multiwan/static/js/*.js` | The page's scripts by topic (`core`, `net`, `overview`, `balance`, `update`, `diagnostics`, `dhcp`, `settings`, `conns`, `main`). Served joined as `/static/app.js` in the order of `static/js/bundle.txt`; add new files there. |

`Router` is assembled from the four `router_*` mixins: each holds the methods for one topic
and works on the router's shared state (`self.adapters`, `self.db`, ...). The page loads no
inline JavaScript, so the Web UI's security policy forbids it.

## Tests

```bash
python3 -m pytest -q
```

The tests cover the database settings and concurrent writers, the generated nftables
ruleset (checked with `nft -c` when it is available), routing batches, MAC generation, the
DHCP hook, sysfs discovery, and the daemon state machine with simulated radios: bring-up,
staggered rotation with one adapter offline at most, draining, hotplug, timeouts and
backoff, health degradation, lease changes and settings pushes. They also cover the Web
UI's bind guard, CSRF protection and password masking.

### Network tests (real kernel, simulated network)

```bash
sudo python3 -m pytest -v tests/test_netlab.py
```

`tests/test_netlab.py` builds a small network out of Linux network namespaces joined by
virtual cables: a LAN client, the router and three uplinks, each uplink answering as "the
internet" on 203.0.113.80. MultiWAN's own `NetEngine` sets up the router with real
nftables rules and routes, exactly as the daemon does. The tests check that new
connections take turns across the uplinks (and follow the weights), that an open
connection stays on its uplink, that an unplugged uplink loses no new connections, that
"kill connections" resets only that uplink's connections, that the internet sees each
uplink's address and never the LAN address (and a normal TTL), and that nothing from the
uplink side can reach the router or LAN devices, nor LAN devices the uplinks' own
networks. It needs root and touches nothing outside its namespaces; without root the
tests are skipped. GitHub runs them in their own job on every push, so the updater only
installs versions that passed them. Wi-Fi itself is not simulated: the cables are veth.

## Notes and limits

- Hardware-dependent behaviour (real association, DHCP, driver MAC support) can only be
  checked on the router itself. Look at the *Router build health* panel after the first start.
- To change the LAN address later, set `lan_cidr` in the config, delete
  `/var/lib/multiwan/lan_cidr` and run `sudo systemctl restart multiwan`.
- If the upstream Wi-Fi uses the same subnet as the LAN, adapters show an "overlaps LAN"
  error. Pick another `lan_cidr` as described above.
- If another DHCP/DNS setup already serves the LAN port, MultiWAN leaves it in charge. To
  let MultiWAN's dnsmasq do DHCP and DNS instead, use **LAN & DHCP → Let MultiWAN run DHCP & DNS**.
  It imports the old pool, fixed addresses and leases. **Give back** undoes it.
- The **conflict guard** (Health tab) stops, masks and, when it is safe, uninstalls
  programs that fight MultiWAN for the LAN's DHCP/DNS ports, the Web UI port or its Wi-Fi
  adapters. NetworkManager, systemd and SSH are never touched. It can be switched off, or
  limited to masking without uninstalling.
- `install.sh` prepares a fresh OS by itself: it installs what is missing (including
  Wi-Fi firmware), fixes the package sources if needed, removes conflicting services,
  copies the current Wi-Fi network and checks the kernel. Run it again any time;
  it only changes what is missing.
- The OpenSSH server is installed and switched on, so you can log in with
  `ssh <user>@192.168.50.254` from the LAN (not from the Wi-Fi side). Skip it with
  `sudo ./install.sh --no-ssh`.
- The **Connections** tab shows every connection live (device, destination and website
  name, WAN adapter, data, speed, duration) with filters and a time range. Everything is
  recorded in `/var/lib/multiwan/conntrace.db` (7 days by default) and can be exported as CSV.
  Each connection says plainly where it goes: the **service** (YouTube, WhatsApp, Netflix,
  Windows Update...), the **owner** of the address (company, AS number, country, from Team
  Cymru's IP-to-ASN DNS service, cached for a week), its reverse-DNS name, and the device's
  **maker** (IEEE MAC list) or your own name for it. A "Where the traffic goes" panel ranks
  services and devices by data. Untick "Look up who owns each address" to keep those
  lookups off.
- **Boss mode** (on by default): only MultiWAN's own child processes may serve the LAN or
  drive its interfaces. Another LAN router is taken over automatically, anything else
  listening on the LAN address is stopped and NetworkManager is made to let go of
  MultiWAN's interfaces.
- To give the interfaces back to NetworkManager, delete
  `/etc/NetworkManager/conf.d/99-multiwan.conf` and run `nmcli general reload`.
- The Web UI keeps one WebSocket connection open to the router (`/ws` on the same port)
  and receives all live data over it, so an open page shows up as a single connection in
  the connection log. If a proxy blocks WebSockets it falls back to periodic requests.
- The Web UI has no login. It is reachable only from the Ethernet LAN, so anyone on that
  LAN can change the Wi-Fi settings.
- The router's own traffic (such as dnsmasq's upstream DNS queries) uses default routes in
  the main table, ordered by slot (metric `100 + slot`). Only forwarded LAN connections
  are round-robined.
- **Weighted balancing.** New connections are dealt out in rounds of 12. Each active
  adapter's share is proportional to its estimated spare speed: capacity (from signal
  strength, plus the Wi-Fi link rate while the adapter is busy) minus its current traffic.
  Every adapter keeps at least 1 of 12. Shares change only when one moves by 2 or more, at
  most every 20 s, and connections that already exist never move. The Overview card
  shows each adapter's share. To go back to equal round-robin, set
  `"weighted_balancing": false` in `/etc/multiwan/multiwan.json` and restart the service.
- **Version.** The dashboard header shows the running version and git commit (for example
  `v0.5.0 · 1a2b3c4`); Settings → About this installation shows the branch, commit date and
  install time. "+local changes" means it was installed from a checkout with uncommitted
  edits. Changes per version are in `CHANGELOG.md`. To release: bump `__version__` in
  `multiwan/__init__.py` and `version` in `pyproject.toml`, add a CHANGELOG entry, commit,
  then `git tag vX.Y.Z && git push origin main --tags`.
- **Automatic updates.** `multiwan-update.timer` checks GitHub every hour (the repository
  `install.sh` was run from, branch `main`, over anonymous HTTPS; credentials in the git
  remote are never stored). **Only versions that passed their tests on GitHub are
  installed:** GitHub Actions (`.github/workflows/tests.yml`) runs pyflakes and the full test
  suite on Python 3.8-3.13 for every push, and the updater asks GitHub for that commit's
  result (no token needed for a public repository). A commit whose tests failed is skipped
  in favour of the newest one before it that passed; one still being tested is waited for.
  "Follow releases only" installs only commits tagged `v1.2.3` (make one under Releases on
  GitHub). "Install anyway" skips the test check once; it can also be turned off in the
  settings. The chosen commit is downloaded to `/var/lib/multiwan/src`,
  checked again (compiles, imports, test suite if pytest is installed), installed with its own
  `install.sh` during the update window (default 03:00-05:00, because the Wi-Fi uplinks
  restart for ~30 s), then verified: the service must stay up and the Web UI must report
  the new commit. Otherwise the previous version is restored and that commit is not tried
  again. Only forward updates are installed: a build from commits that are not on GitHub
  is left alone. Settings → Version & updates has the status, an on/off switch, the window,
  and "Check now" / "Install update now". Log: `/var/lib/multiwan/update.log` and
  `journalctl -u multiwan-update`. Run by hand: `sudo systemctl start multiwan-update`.
  Anyone who can push to `main` on GitHub can change what runs on the router (as root),
  so protect that account with two-factor authentication.
