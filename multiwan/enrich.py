"""Enrichment for the connection log: make every connection say clearly where it goes.

* **Service** ("YouTube", "WhatsApp", "Windows Update"...) and category, from the website
  name the device looked up, else from the owner of the IP address.
* **Owner** of public IP addresses: AS number, organisation and country, from Team Cymru's
  free IP-to-ASN service (DNS TXT queries; one per address, cached for a week), plus the
  reverse-DNS (PTR) name. This works even for devices that hide their DNS lookups.
* **Special addresses** (private ranges, carrier-grade NAT, link-local...) are explained
  instead of looked up.
* **Device maker** from the MAC address (IEEE OUI list from the ieee-data / hwdata
  package), or "private MAC" for the randomised addresses phones use.
"""

from __future__ import annotations

import ipaddress
import os
import queue
import random
import socket
import struct
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

# ------------------------------------------------------------------ services
# (service, category, domain suffixes). Checked in order: put specific ones first.
SERVICES: List[Tuple[str, str, Tuple[str, ...]]] = [
    ("YouTube", "Video", ("youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "youtube-nocookie.com",
                          "youtubei.googleapis.com", "yt3.ggpht.com", "youtubekids.com")),
    ("Google Ads / tracking", "Ads & tracking", ("doubleclick.net", "googlesyndication.com", "googleadservices.com",
                                                 "google-analytics.com", "googletagmanager.com", "googletagservices.com",
                                                 "app-measurement.com", "admob.com")),
    ("Gmail", "Email", ("gmail.com", "mail.google.com")),
    ("Google Drive", "Cloud storage", ("drive.google.com", "docs.google.com", "googledrive.com")),
    ("Google Play", "App store", ("play.googleapis.com", "play-fe.googleapis.com", "play.google.com",
                                  "android.clients.google.com")),
    ("Google", "Search & web", ("google.com", "googleapis.com", "gstatic.com", "gvt1.com", "gvt2.com", "gvt3.com",
                                "googleusercontent.com", "ggpht.com", "1e100.net", "android.com", "google.co",
                                "withgoogle.com", "googlezip.net", "gmodules.com", "goo.gl")),
    ("WhatsApp", "Messaging", ("whatsapp.net", "whatsapp.com", "wa.me")),
    ("Instagram", "Social", ("instagram.com", "cdninstagram.com", "ig.me")),
    ("Facebook", "Social", ("facebook.com", "fbcdn.net", "facebook.net", "fb.com", "fbsbx.com", "messenger.com",
                            "meta.com", "fb.me")),
    ("TikTok", "Social", ("tiktok.com", "tiktokcdn.com", "tiktokv.com", "tiktokcdn-us.com", "byteoversea.com",
                          "ibytedtos.com", "ibyteimg.com", "muscdn.com", "musical.ly", "tiktokw.us")),
    ("Snapchat", "Social", ("snapchat.com", "sc-cdn.net", "snapkit.com", "snap-dev.net", "sc-static.net")),
    ("X (Twitter)", "Social", ("twitter.com", "x.com", "twimg.com", "t.co", "twttr.com")),
    ("Reddit", "Social", ("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com")),
    ("LinkedIn", "Social", ("linkedin.com", "licdn.com")),
    ("Pinterest", "Social", ("pinterest.com", "pinimg.com")),
    ("Telegram", "Messaging", ("telegram.org", "t.me", "telegram.me", "telesco.pe")),
    ("Signal", "Messaging", ("signal.org", "whispersystems.org", "signal.group")),
    ("Discord", "Messaging", ("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media")),
    ("Zoom", "Video calls", ("zoom.us", "zoom.com", "zoomgov.com")),
    ("Microsoft Teams", "Video calls", ("teams.microsoft.com", "teams.live.com", "skype.com", "lync.com")),
    ("Netflix", "Video", ("netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net", "netflix.net")),
    ("Prime Video", "Video", ("primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "amazonvideo.com")),
    ("Disney+", "Video", ("disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com", "disneystreaming.com")),
    ("Twitch", "Video", ("twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net")),
    ("Spotify", "Music", ("spotify.com", "scdn.co", "spotifycdn.com", "spotify.design", "pscdn.co")),
    ("Apple Music / iTunes", "Music", ("itunes.apple.com", "music.apple.com", "mzstatic.com")),
    ("iCloud", "Cloud storage", ("icloud.com", "icloud-content.com", "apple-cloudkit.com")),
    ("Apple push", "Notifications", ("push.apple.com",)),
    ("Apple", "System", ("apple.com", "apple-dns.net", "aaplimg.com", "cdn-apple.com", "apple.news", "me.com")),
    ("Windows Update", "Updates", ("windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com",
                                  "download.windowsupdate.com", "dl.delivery.mp.microsoft.com")),
    ("Xbox", "Gaming", ("xboxlive.com", "xbox.com", "xboxservices.com")),
    ("Microsoft 365", "Office", ("office.com", "office.net", "office365.com", "outlook.com", "outlook.office.com",
                                "sharepoint.com", "onedrive.com", "onenote.com", "microsoftonline.com")),
    ("Microsoft", "System", ("microsoft.com", "windows.com", "windows.net", "msftconnecttest.com", "msftncsi.com",
                             "live.com", "msn.com", "bing.com", "azureedge.net", "azure.com", "azurefd.net",
                             "msedge.net", "trafficmanager.net", "msauth.net", "msftauth.net", "s-microsoft.com")),
    ("Steam", "Gaming", ("steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com",
                         "steamserver.net", "steamgames.com")),
    ("PlayStation", "Gaming", ("playstation.net", "playstation.com", "sonyentertainmentnetwork.com")),
    ("Epic Games", "Gaming", ("epicgames.com", "epicgames.dev", "unrealengine.com", "fortnite.com")),
    ("Nintendo", "Gaming", ("nintendo.net", "nintendo.com")),
    ("Amazon", "Shopping", ("amazon.com", "amazon.co.uk", "amazon.de", "amazon.ae", "amazon.in", "amazon.ca",
                            "media-amazon.com", "ssl-images-amazon.com", "amazon-adsystem.com", "a2z.com")),
    ("Alexa", "Smart home", ("alexa.amazon.com", "amazonalexa.com", "avs-alexa-na.amazon.com")),
    ("ChatGPT / OpenAI", "AI", ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com")),
    ("Claude / Anthropic", "AI", ("anthropic.com", "claude.ai", "claude.com")),
    ("GitHub", "Developer", ("github.com", "githubusercontent.com", "githubassets.com", "github.io", "ghcr.io")),
    ("Dropbox", "Cloud storage", ("dropbox.com", "dropboxusercontent.com", "dropboxapi.com")),
    ("Wikipedia", "Search & web", ("wikipedia.org", "wikimedia.org", "wikidata.org")),
    ("Samsung", "System", ("samsung.com", "samsungcloud.com", "samsungapps.com", "samsungqbe.com", "samsungosp.com")),
    ("Xiaomi", "System", ("xiaomi.com", "miui.com", "mi.com", "xiaomi.net")),
    ("Huawei", "System", ("huawei.com", "hicloud.com", "dbankcloud.com")),
    ("Ubuntu updates", "Updates", ("ubuntu.com", "canonical.com", "snapcraft.io", "launchpad.net")),
    ("Debian updates", "Updates", ("debian.org",)),
    ("Fedora updates", "Updates", ("fedoraproject.org", "fedoraproject.com")),
    ("Time sync (NTP)", "System", ("pool.ntp.org", "ntp.org", "time.windows.com", "time.apple.com",
                                   "time.google.com", "ntp.ubuntu.com")),
    ("Cloudflare DNS", "DNS", ("one.one.one.one", "cloudflare-dns.com")),
    ("Cloudflare", "CDN", ("cloudflare.com", "cloudflare.net", "cloudflareinsights.com")),
    ("Akamai CDN", "CDN", ("akamaiedge.net", "akamai.net", "akamaihd.net", "akamaized.net", "edgekey.net",
                           "edgesuite.net", "akamaitechnologies.com", "akadns.net")),
    ("Fastly CDN", "CDN", ("fastly.net", "fastlylb.net", "fastly-edge.com")),
    ("Amazon CloudFront", "CDN", ("cloudfront.net",)),
    ("Amazon Web Services", "Cloud", ("amazonaws.com", "awsstatic.com", "aws.amazon.com")),
    ("Ads / tracking", "Ads & tracking", ("adnxs.com", "criteo.com", "criteo.net", "scorecardresearch.com",
                                          "appsflyer.com", "adjust.com", "crashlytics.com", "branch.io",
                                          "taboola.com", "outbrain.com", "rubiconproject.com", "pubmatic.com",
                                          "casalemedia.com", "moatads.com", "hotjar.com", "mixpanel.com",
                                          "segment.io", "amplitude.com", "unityads.unity3d.com", "applovin.com")),
]
# IP owner (AS organisation) keyword -> service, when no website name is known
ORG_SERVICES: List[Tuple[str, str, str]] = [
    ("GOOGLE", "Google", "Search & web"), ("YOUTUBE", "YouTube", "Video"), ("FACEBOOK", "Meta (Facebook)", "Social"),
    ("META PLATFORMS", "Meta (Facebook)", "Social"), ("WHATSAPP", "WhatsApp", "Messaging"),
    ("NETFLIX", "Netflix", "Video"), ("APPLE", "Apple", "System"), ("MICROSOFT", "Microsoft", "System"),
    ("AMAZON", "Amazon", "Cloud"), ("AWS", "Amazon Web Services", "Cloud"), ("CLOUDFLARE", "Cloudflare", "CDN"),
    ("AKAMAI", "Akamai CDN", "CDN"), ("FASTLY", "Fastly CDN", "CDN"), ("TWITTER", "X (Twitter)", "Social"),
    ("BYTEDANCE", "TikTok", "Social"), ("TIKTOK", "TikTok", "Social"), ("VALVE", "Steam", "Gaming"),
    ("SNAP", "Snapchat", "Social"), ("SPOTIFY", "Spotify", "Music"), ("ZOOM", "Zoom", "Video calls"),
    ("TELEGRAM", "Telegram", "Messaging"), ("DISCORD", "Discord", "Messaging"), ("GITHUB", "GitHub", "Developer"),
    ("DIGITALOCEAN", "DigitalOcean", "Cloud"), ("HETZNER", "Hetzner", "Cloud"), ("OVH", "OVH", "Cloud"),
    ("ORACLE", "Oracle Cloud", "Cloud"), ("ALIBABA", "Alibaba Cloud", "Cloud"), ("TENCENT", "Tencent", "Cloud"),
    ("LINODE", "Linode (Akamai)", "Cloud"), ("SAMSUNG", "Samsung", "System"), ("XIAOMI", "Xiaomi", "System"),
    ("HUAWEI", "Huawei", "System"), ("EDGECAST", "Edgio CDN", "CDN"), ("LIMELIGHT", "Edgio CDN", "CDN"),
    ("STACKPATH", "StackPath CDN", "CDN"), ("QUAD9", "Quad9 DNS", "DNS"), ("OPENDNS", "OpenDNS", "DNS"),
]
PORT_SERVICES = {53: ("DNS lookups", "DNS"), 853: ("DNS over TLS", "DNS"), 123: ("Time sync (NTP)", "System"),
                 67: ("DHCP", "System"), 5228: ("Google push", "Notifications"),
                 5223: ("Apple push", "Notifications"), 3478: ("Calls / STUN", "Video calls"),
                 19302: ("Google Meet / STUN", "Video calls"), 51820: ("WireGuard VPN", "VPN"),
                 1194: ("OpenVPN", "VPN"), 500: ("IPsec VPN", "VPN"), 4500: ("IPsec VPN", "VPN"),
                 22: ("SSH", "Remote access"), 3389: ("Remote Desktop", "Remote access"),
                 25: ("Email (SMTP)", "Email"), 587: ("Email (SMTP)", "Email"), 993: ("Email (IMAP)", "Email"),
                 8080: ("MultiWAN Web UI", "Router")}


def _suffix_match(name: str, suffix: str) -> bool:
    return name == suffix or name.endswith("." + suffix)


def service_for(name: str = "", org: str = "", port: Optional[int] = None, ptr: str = "") -> Tuple[str, str, str]:
    """(service, category, how it was found: 'name' | 'owner' | 'port' | '')."""
    for host, how in ((name.lower().rstrip("."), "name"), (ptr.lower().rstrip("."), "name")):
        if not host:
            continue
        for svc, cat, suffixes in SERVICES:
            if any(_suffix_match(host, s) for s in suffixes):
                return svc, cat, how
    up = org.upper()
    if up:
        for key, svc, cat in ORG_SERVICES:
            if key in up:
                return svc, cat, "owner"
    if port in PORT_SERVICES:
        svc, cat = PORT_SERVICES[port]
        return svc, cat, "port"
    return "", "", ""


def services_matching(text: str) -> List[str]:
    """Domain suffixes of the services whose name contains ``text`` (for search)."""
    t = text.strip().lower()
    if len(t) < 3:
        return []
    out: List[str] = []
    for svc, _cat, suffixes in SERVICES:
        if t in svc.lower():
            out += suffixes
    return out[:60]


# ------------------------------------------------------------------ addresses
SPECIAL = [
    (ipaddress.ip_network("10.0.0.0/8"), "private network"), (ipaddress.ip_network("172.16.0.0/12"), "private network"),
    (ipaddress.ip_network("192.168.0.0/16"), "private network"),
    (ipaddress.ip_network("100.64.0.0/10"), "carrier-grade NAT (inside the provider's network)"),
    (ipaddress.ip_network("169.254.0.0/16"), "link-local (no DHCP address)"),
    (ipaddress.ip_network("127.0.0.0/8"), "this machine"), (ipaddress.ip_network("224.0.0.0/4"), "multicast"),
    (ipaddress.ip_network("255.255.255.255/32"), "broadcast"), (ipaddress.ip_network("0.0.0.0/8"), "unspecified"),
    (ipaddress.ip_network("192.0.2.0/24"), "documentation range"), (ipaddress.ip_network("198.18.0.0/15"), "benchmark range"),
]


def special_address(ip: str, lan_net=None, lan_ip: str = "") -> str:
    """A label for addresses that have no owner on the internet; '' for public ones."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if ip == lan_ip:
        return "this router (LAN side)"
    if lan_net is not None and a in lan_net:
        return "device on the LAN"
    for net, label in SPECIAL:
        if a in net:
            return label
    return ""


def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and a.is_global and not a.is_multicast


def flag(cc: str) -> str:
    cc = (cc or "").upper()
    if len(cc) != 2 or not cc.isalpha() or cc in ("EU", "AP", "ZZ"):
        return ""
    return chr(0x1F1E6 + ord(cc[0]) - 65) + chr(0x1F1E6 + ord(cc[1]) - 65)


# ------------------------------------------------------------------ MAC makers
OUI_FILES = ("/usr/share/ieee-data/oui.txt", "/usr/share/hwdata/oui.txt", "/usr/share/misc/oui.txt",
             "/usr/share/wireshark/manuf")
_oui: Optional[Dict[str, str]] = None
_oui_lock = threading.Lock()


def parse_oui(text: str) -> Dict[str, str]:
    """IEEE oui.txt ('AA-BB-CC   (hex)\\t\\tVendor') or Wireshark manuf ('AA:BB:CC\\tShort\\tLong')."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        if "(hex)" in line:
            pre, _, vendor = line.partition("(hex)")
            key = pre.strip().replace("-", "").upper()
            if len(key) == 6:
                out[key] = vendor.strip()
        elif line[:8].count(":") == 2 and "\t" in line and not line.startswith("#"):
            parts = line.rstrip().split("\t")
            key = parts[0].replace(":", "").upper()
            if len(key) == 6:
                out[key] = (parts[2] if len(parts) > 2 and parts[2] else parts[1]).strip()
    return out


def oui_table(files=OUI_FILES) -> Dict[str, str]:
    global _oui
    with _oui_lock:
        if _oui is None:
            _oui = {}
            for f in files:
                try:
                    with open(f, encoding="utf-8", errors="replace") as fh:
                        _oui = parse_oui(fh.read())
                    if _oui:
                        break
                except OSError:
                    continue
        return _oui


def mac_vendor(mac: str, table: Optional[Dict[str, str]] = None) -> str:
    """Maker of a network card, 'private MAC' for randomised addresses, '' if unknown."""
    hexs = mac.replace(":", "").replace("-", "").upper()
    if len(hexs) != 12:
        return ""
    if int(hexs[1], 16) & 2:
        return "private MAC (randomised by the device)"
    vendor = (oui_table() if table is None else table).get(hexs[:6], "")
    for junk in (", Inc.", " Inc.", ", Ltd.", " Co.,Ltd.", " Co., Ltd.", " Corporation", " Corp.", " GmbH", " LLC",
                 " Limited", " Technologies", " Technology"):
        if vendor.endswith(junk):
            vendor = vendor[: -len(junk)]
    return vendor.strip(" ,")


# ------------------------------------------------------------------ minimal DNS client
def build_query(name: str, qtype: int, tid: int) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".") if p)
    return struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", qtype, 1)


def _read_name(data: bytes, off: int) -> Tuple[str, int]:
    labels, jumped, end, hops = [], False, off, 0
    while True:
        if off >= len(data) or hops > 64:
            raise ValueError("bad name")
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            off, jumped, hops = ptr, True, hops + 1
            continue
        labels.append(data[off + 1: off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels), (end if jumped else off)


def parse_response(data: bytes, tid: int, qtype: int) -> Optional[List[str]]:
    """Answers of type ``qtype`` (TXT strings joined, PTR names); [] for no such name; None if bad."""
    if len(data) < 12:
        return None
    rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    if rid != tid or not flags & 0x8000:
        return None
    rcode = flags & 0xF
    if rcode == 3:
        return []
    if rcode != 0:
        return None
    off = 12
    for _ in range(qd):
        _, off = _read_name(data, off)
        off += 4
    out = []
    for _ in range(an):
        _, off = _read_name(data, off)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        if rtype == qtype == 16:
            parts, i = [], 0
            while i < len(rdata):
                ln = rdata[i]
                parts.append(rdata[i + 1:i + 1 + ln].decode("utf-8", "replace"))
                i += 1 + ln
            out.append("".join(parts))
        elif rtype == qtype == 12:
            out.append(_read_name(data, off)[0])
        off += rdlen
    return out


def dns_query(name: str, qtype: int, servers: List[str], timeout: float = 2.0,
              sock_factory=socket.socket) -> Optional[List[str]]:
    for server in servers:
        tid = random.randint(0, 0xFFFF)
        s = sock_factory(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(timeout)
            s.sendto(build_query(name, qtype, tid), (server, 53))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                data, _ = s.recvfrom(4096)
                res = parse_response(data, tid, qtype)
                if res is not None:
                    return res
        except (OSError, ValueError, struct.error):
            continue
        finally:
            s.close()
    return None


def resolvers(path: str = "/etc/resolv.conf", fallback=("1.1.1.1", "9.9.9.9")) -> List[str]:
    out = []
    try:
        with open(path) as fh:
            for line in fh:
                p = line.split()
                if len(p) >= 2 and p[0] == "nameserver" and p[1].count(".") == 3:
                    out.append(p[1])
    except OSError:
        pass
    return out + [f for f in fallback if f not in out]


def clean_org(desc: str) -> str:
    """'GOOGLE - Google LLC, US' -> 'Google LLC'; 'CLOUDFLARENET, US' -> 'CLOUDFLARENET'."""
    d = desc.strip()
    if len(d) > 4 and d[-4:-2] == ", " and d[-2:].isalpha():
        d = d[:-4]
    if " - " in d:
        d = d.split(" - ", 1)[1]
    return d.strip()


def lookup_owner(ip: str, servers: List[str], asn_cache: Dict[int, str], query=dns_query) -> Optional[Dict[str, Any]]:
    """{'asn', 'prefix', 'cc', 'org', 'ptr'} for a public IPv4 address; None if DNS failed."""
    rev = ".".join(reversed(ip.split(".")))
    origin = query(f"{rev}.origin.asn.cymru.com", 16, servers)
    if origin is None:
        return None
    info: Dict[str, Any] = {"asn": None, "prefix": "", "cc": "", "org": "", "ptr": ""}
    if origin:
        f = [x.strip() for x in origin[0].split("|")]
        asn = f[0].split()[0] if f and f[0] else ""
        if asn.isdigit():
            info.update(asn=int(asn), prefix=f[1] if len(f) > 1 else "", cc=f[2] if len(f) > 2 else "")
            if info["asn"] not in asn_cache:
                desc = query(f"AS{asn}.asn.cymru.com", 16, servers)
                if desc:
                    asn_cache[info["asn"]] = clean_org(desc[0].split("|")[-1])
            info["org"] = asn_cache.get(info["asn"], "")
    ptr = query(f"{rev}.in-addr.arpa", 12, servers)
    if ptr:
        info["ptr"] = ptr[0].rstrip(".")
    return info


class Enricher:
    """Background owner/PTR lookups for public destination addresses, cached in the store."""

    FRESH_SEC = 7 * 86400
    RETRY_SEC = 86400

    def __init__(self, store, settings: Callable[[], Dict[str, Any]], log, servers: Optional[List[str]] = None,
                 lookup=lookup_owner, clock: Callable[[], float] = time.time):
        self.store = store
        self.settings = settings
        self.log = log
        self.servers = servers
        self.lookup = lookup
        self.clock = clock
        self.q: "queue.Queue[str]" = queue.Queue(maxsize=20000)
        self.queued: set = set()
        self.asn_cache: Dict[int, str] = {}
        self.fails = 0
        self.stop_ev = threading.Event()
        self.thread: Optional[threading.Thread] = None

    def want(self, ip: str) -> None:
        if ip in self.queued or not is_public(ip):
            return
        try:
            self.q.put_nowait(ip)
            self.queued.add(ip)
        except queue.Full:
            pass

    def start(self) -> None:
        self.thread = threading.Thread(target=self._main, name="conntrace-enrich", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_ev.set()

    def _main(self) -> None:
        while not self.stop_ev.is_set():
            try:
                ip = self.q.get(timeout=1)
            except queue.Empty:
                continue
            try:
                self.process(ip)
            except Exception as exc:
                self.log.warning(f"connection log: looking up {ip} failed: {exc!r}")
            finally:
                self.queued.discard(ip)
            if self.fails >= 10:  # DNS unreachable (no WAN up?): pause, then retry
                self.stop_ev.wait(300)
                self.fails = 0
            else:
                self.stop_ev.wait(0.05)
        self.store.close()

    def process(self, ip: str) -> bool:
        """Look ``ip`` up unless the cache is fresh. True if a lookup ran."""
        if not self.settings().get("ip_lookups", True):
            return False
        now = self.clock()
        have = self.store.ipinfo(ip)
        if have and now - have["updated_at"] < (self.FRESH_SEC if have["ok"] else self.RETRY_SEC):
            return False
        info = self.lookup(ip, self.servers or resolvers(), self.asn_cache)
        if info is None:
            self.fails += 1
            if have and have["ok"]:  # keep what we knew, try again in 10 minutes
                self.store.put_ipinfo(ip, {**have, "updated_at": now - self.FRESH_SEC + 600})
            else:
                self.store.put_ipinfo(ip, {"ok": 0, "updated_at": now - self.RETRY_SEC + 600})
            return True
        self.fails = 0
        self.store.put_ipinfo(ip, {**info, "ok": 1, "updated_at": now})
        return True


def oui_available() -> bool:
    return any(os.path.exists(f) for f in OUI_FILES)
