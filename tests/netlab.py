"""A small simulated network for integration tests: real kernel, real nftables, real routes.

    client ── lan0 ┐                ┌ wlan0 ── upA  (10.201.0.1)  ┐
    192.168.77.10  │    router      ├ wlan1 ── upB  (10.202.0.1)  ├ each holds 203.0.113.80,
                   └ 192.168.77.1   └ wlan2 ── upC  (10.203.0.1)  ┘ "the internet"

Every box is its own network namespace joined by veth pairs, so nothing touches the host's
own network. The router namespace gets MultiWAN's kernel settings and is driven by the real
NetEngine. Each uplink answers on 203.0.113.80 with its own name, so a test can see which
uplink a connection left through and which source address the far side saw.

Needs root, `ip` and `nft`; otherwise `available()` says why and the tests skip.
"""

from __future__ import annotations

import json
import os
import secrets
import select
import shutil
import subprocess
import sys
import time
from typing import Dict, List, Optional

from multiwan.bootstrap import SYSCTLS
from multiwan.net_engine import NetEngine, WanSpec
from multiwan.util import CmdResult, Runner

AGENT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "netlab_agent.py")

LAN_IFACE = "lan0"
LAN_CIDR = "192.168.77.1/24"
CLIENT_IP = "192.168.77.10"
INTERNET = "203.0.113.80"  # TEST-NET-3: public-looking, never routed for real
PORT = 8000  # the far-side service on every uplink
ADMIN_PORT = 8080  # stands in for the Web UI / SSH on the router
CLIENT_PORT = 9000  # a service on the LAN client
UPLINKS = ["upA", "upB", "upC"]
ASK_DEADLINE = 30.0


def uplink_ip(i: int) -> str:
    return f"10.20{i + 1}.0.2"


def uplink_gw(i: int) -> str:
    return f"10.20{i + 1}.0.1"


def wan(i: int, **kw) -> WanSpec:
    return WanSpec(iface=f"wlan{i}", slot=i + 1, ip=uplink_ip(i), prefix=24, gateway=uplink_gw(i),
                   balanced=kw.pop("balanced", True), **kw)


def _sh(args: List[str], input: Optional[str] = None, check: bool = True,
        timeout: float = 30) -> CmdResult:
    proc = subprocess.run(args, input=input, capture_output=True, text=True, timeout=timeout)
    res = CmdResult(proc.returncode, proc.stdout, proc.stderr)
    if check and not res.ok:
        raise RuntimeError(f"{' '.join(args)} failed: {res.err.strip()}")
    return res


def available() -> Optional[str]:
    """None when the lab can run here, else the reason it cannot."""
    if sys.platform != "linux":
        return "Linux only"
    if os.geteuid() != 0:
        return "needs root (network namespaces)"
    for tool in ("ip", "nft"):
        if not shutil.which(tool):
            return f"`{tool}` not installed"
    probe = f"mwtprobe{os.getpid()}"
    try:
        _sh(["ip", "netns", "add", probe])
        _sh(["ip", "netns", "exec", probe, "nft", "list", "tables"])
    except (RuntimeError, OSError) as exc:
        return f"network namespaces unavailable: {exc}"
    finally:
        _sh(["ip", "netns", "del", probe], check=False)
    return None


class NsRunner(Runner):
    """Runner whose commands run inside one network namespace."""

    def __init__(self, ns: str):
        super().__init__(dry_run=False)
        self.ns = ns

    def run(self, args, input=None, timeout=30):
        return super().run(["ip", "netns", "exec", self.ns, *[str(a) for a in args]], input, timeout)


class Log:
    def __init__(self):
        self.lines: List[str] = []

    def _add(self, lvl, msg):
        self.lines.append(f"{lvl}: {msg}")

    def debug(self, m): self._add("debug", m)
    def info(self, m): self._add("info", m)
    def warning(self, m): self._add("warning", m)
    def error(self, m): self._add("error", m)


class Lab:
    def __init__(self):
        tag = secrets.token_hex(3)
        self.ns: Dict[str, str] = {n: f"mwt{tag}-{n}" for n in ["client", "router", *UPLINKS]}
        self.procs: List[subprocess.Popen] = []
        self.client: Optional[subprocess.Popen] = None
        self.log = Log()
        self.engine: Optional[NetEngine] = None

    # -- building ---------------------------------------------------------
    def ex(self, name: str, *args: str, input: Optional[str] = None, check: bool = True) -> CmdResult:
        return _sh(["ip", "netns", "exec", self.ns[name], *args], input=input, check=check)

    def _link(self, a: str, a_if: str, b: str, b_if: str) -> None:
        tmp_a, tmp_b = f"mwt{secrets.token_hex(4)}", f"mwt{secrets.token_hex(4)}"
        _sh(["ip", "link", "add", tmp_a, "type", "veth", "peer", "name", tmp_b])
        _sh(["ip", "link", "set", tmp_a, "netns", self.ns[a]])
        _sh(["ip", "link", "set", tmp_b, "netns", self.ns[b]])
        self.ex(a, "ip", "link", "set", tmp_a, "name", a_if)
        self.ex(b, "ip", "link", "set", tmp_b, "name", b_if)

    def _spawn(self, name: str, *args: str, **kw) -> subprocess.Popen:
        p = subprocess.Popen(["ip", "netns", "exec", self.ns[name], sys.executable, "-u", AGENT, *args],
                             stdin=kw.get("stdin", subprocess.DEVNULL), stdout=subprocess.PIPE,
                             stderr=None, text=True)  # errors show in the test output
        self.procs.append(p)
        return p

    def _serve(self, name: str, label: str, port: int, *udp_addr: str) -> None:
        p = self._spawn(name, "serve", label, str(port), *udp_addr)
        if p.stdout.readline().strip() != "ready":
            raise RuntimeError(f"server in {name} did not start")

    def start(self) -> "Lab":
        for ns in self.ns.values():
            _sh(["ip", "netns", "add", ns])
        for name in self.ns:
            self.ex(name, "ip", "link", "set", "lo", "up")
        self._link("router", LAN_IFACE, "client", "eth0")
        for i, up in enumerate(UPLINKS):
            self._link("router", f"wlan{i}", up, "eth0")
        # router: MultiWAN's kernel settings first, then addresses
        for key, val in SYSCTLS:
            path = "/proc/sys/" + key.replace(".", "/")
            self.ex("router", "sh", "-c", f"[ -e {path} ] && echo {val} > {path} || true")
        self.ex("router", "ip", "addr", "add", LAN_CIDR, "dev", LAN_IFACE)
        self.ex("router", "ip", "link", "set", LAN_IFACE, "up")
        for i, up in enumerate(UPLINKS):
            self.ex("router", "ip", "addr", "add", f"{uplink_ip(i)}/24", "dev", f"wlan{i}")
            self.ex("router", "ip", "link", "set", f"wlan{i}", "up")
            self.ex(up, "ip", "addr", "add", f"{uplink_gw(i)}/24", "dev", "eth0")
            self.ex(up, "ip", "addr", "add", f"{INTERNET}/32", "dev", "lo")
            self.ex(up, "ip", "link", "set", "eth0", "up")
            # deliberately no route back to the LAN: replies only arrive if the router NATs
        self.ex("client", "ip", "addr", "add", f"{CLIENT_IP}/24", "dev", "eth0")
        self.ex("client", "ip", "link", "set", "eth0", "up")
        self.ex("client", "ip", "route", "add", "default", "via", "192.168.77.1")
        # services
        for i, up in enumerate(UPLINKS):
            self._serve(up, up, PORT, INTERNET)
        self._serve("router", "router", ADMIN_PORT)
        self._serve("client", "client", CLIENT_PORT)
        self.client = self._spawn("client", "client", stdin=subprocess.PIPE)
        # MultiWAN's engine, as the daemon drives it
        self.engine = NetEngine(NsRunner(self.ns["router"]), LAN_IFACE, LAN_CIDR, self.log)
        if not self.engine.ensure_base_rules():
            raise RuntimeError("base ip rule not installed: " + "\n".join(self.log.lines))
        return self

    def close(self) -> None:
        for p in self.procs:
            p.kill()
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        for ns in self.ns.values():
            pids = _sh(["ip", "netns", "pids", ns], check=False).out.split()
            for pid in pids:
                try:
                    os.kill(int(pid), 9)
                except (OSError, ValueError):
                    pass
            _sh(["ip", "netns", "del", ns], check=False)

    def __enter__(self) -> "Lab":
        try:
            return self.start()
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exc) -> None:
        self.close()

    # -- driving ----------------------------------------------------------
    def configure(self, wans: List[WanSpec]) -> None:
        """What the daemon does when its set of usable WANs changes."""
        e = self.engine
        for w in wans:
            assert e.sync_wan_routes(w), "\n".join(self.log.lines)
        assert e.apply_ruleset(wans, force=True), "\n".join(self.log.lines)
        self.ex("router", "conntrack", "-F", check=False)

    def ask(self, **cmd):
        """One command to the LAN client; its answer."""
        assert self.client is not None
        self.client.stdin.write(json.dumps(cmd) + "\n")
        self.client.stdin.flush()
        ready, _, _ = select.select([self.client.stdout], [], [], ASK_DEADLINE)
        if not ready:  # a broken network must fail the test, never hang the run
            raise TimeoutError(f"LAN client gave no answer to {cmd} in {ASK_DEADLINE}s")
        res = json.loads(self.client.stdout.readline())
        if "error" in res:
            raise RuntimeError(res["error"])
        return res["ok"]

    def once(self, name: str, **cmd):
        """One command run from another namespace (an uplink or the router)."""
        out = _sh(["ip", "netns", "exec", self.ns[name], sys.executable, "-u", AGENT, "once",
                   json.dumps(cmd)], timeout=ASK_DEADLINE).out
        return json.loads(out)

    def tcp(self, n: int, host: str = INTERNET, port: int = PORT) -> List[str]:
        return self.ask(op="tcp", host=host, port=port, n=n)

    @staticmethod
    def uplink_of(reply: str) -> str:
        return reply.split()[0]

    def wait(self, cond, timeout: float = 5.0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if cond():
                return True
            time.sleep(0.1)
        return cond()
