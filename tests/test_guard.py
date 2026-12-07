"""Conflict guard: what it stops, masks and uninstalls -- and what it must never touch."""

import pytest

import multiwan.guard as g
from multiwan.util import CmdResult
from tests.fakes import FakeRunner, NullLog

UNBOUND = 'UNCONN 0 0 192.168.50.254:53 0.0.0.0:* users:(("unbound",pid=945,fd=3))\n'
UNBOUND_TCP = 'LISTEN 0 0 192.168.50.254:53 0.0.0.0:* users:(("unbound",pid=945,fd=4))\n'
RESOLVED = 'UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=323,fd=13))\n'
NM_DNSMASQ = 'UNCONN 0 0 0.0.0.0:67 0.0.0.0:* users:(("dnsmasq",pid=777,fd=4))\n'


class Machine(FakeRunner):
    """Simulated Debian/Ubuntu box: ss output, dpkg ownership, apt dry runs, systemctl."""

    def __init__(self, ports, owners=None, removal=None, nm=""):
        super().__init__(which={"apt-get", "systemctl", "nmcli"})
        self.nm = nm                # nmcli DEVICE:STATE lines
        self.ports = ports          # "sport = :53" -> ss output (udp and tcp share it here)
        self.owners = owners or {}  # file path -> package
        self.removal = removal or {}  # package -> packages apt would remove
        self.masked, self.removed, self.installed = set(), set(), set()

    def run(self, args, input=None, timeout=30):
        self.history.append(list(args))
        a = list(args)
        if a[:2] == ["nmcli", "-t"]:
            return CmdResult(0, self.nm, "")
        if a[0] == "ss":
            return CmdResult(0, self.ports.get(a[-1], ""), "")
        if a[0] == "systemctl" and a[1] == "show":
            return CmdResult(0, f"/lib/systemd/system/{a[-1]}\n", "")
        if a[0] == "systemctl" and a[1] == "mask":
            self.masked.add(a[-1])
        if a[0] == "systemctl" and a[1] == "unmask":
            self.masked.discard(a[-1])
        if a[0] == "dpkg":
            pkg = self.owners.get(a[-1])
            return CmdResult(0, f"{pkg}: {a[-1]}\n", "") if pkg else CmdResult(1, "", "not found")
        if a[:2] == ["apt-get", "-s"]:
            pk = a[-1]
            return CmdResult(0, "".join(f"Remv {p} [1.0]\n" for p in self.removal.get(pk, [pk])), "")
        if "apt-get" in a and "remove" in a:
            self.removed.add(a[-1])
        if "apt-get" in a and "install" in a:
            self.installed.add(a[-1])
        return CmdResult(0, "", "")


@pytest.fixture
def env(tmp_path, monkeypatch):
    units = {945: "unbound.service", 777: "NetworkManager.service", 501: "session-2.scope",
             502: "ifup@wlan0.service", 800: "multiwan.service", 801: "multiwan-web.service",
             802: "lighttpd.service", 803: "session-2.scope"}
    procs = {}
    killed = []
    monkeypatch.setattr(g, "unit_of", lambda pid: units.get(pid, ""))
    monkeypatch.setattr(g, "_cmdline", lambda pid: procs.get(pid, ("", []))[1])
    monkeypatch.setattr(g, "_proc_name", lambda pid: procs.get(pid, ("", []))[0])
    monkeypatch.setattr(g.os, "kill", lambda pid, sig: killed.append(pid))
    settings = {"enabled": True, "remove_packages": True, "boss": True}

    def make(ports, my_unit="", **kw):
        proc_root = tmp_path / "proc"
        proc_root.mkdir(exist_ok=True)
        for pid in procs:
            (proc_root / str(pid)).mkdir(exist_ok=True)
        m = Machine(ports, **kw)
        guard = g.Guard(m, NullLog(), str(tmp_path / "guard.json"), lambda: settings,
                        proc_root=str(proc_root), pkg_manager="apt", my_unit=my_unit)
        return guard, m
    return make, procs, killed, settings


def test_dns_server_on_lan_is_masked_and_uninstalled(env):
    make, procs, killed, _ = env
    guard, m = make({"sport = :53": UNBOUND + UNBOUND_TCP + RESOLVED},
                    owners={"/lib/systemd/system/unbound.service": "unbound"})
    found = guard.check(True, "192.168.50.254", 8080, [])
    assert {c["name"] for c in found} == {"unbound"}
    assert sum(1 for h in m.history if h[:2] == ["systemctl", "mask"]) == 1  # several sockets, handled once
    assert m.masked == {"unbound.service"} and m.removed == {"unbound"}
    st = guard.state()
    assert st["masked"] == ["unbound.service"] and st["removed"][0]["name"] == "unbound"
    assert ["systemctl", "stop", "unbound.service"] in m.history
    # systemd-resolved on 127.0.0.53 is not a conflict
    assert not any("systemd-resolved" in " ".join(h) for h in m.history)


def test_package_kept_when_removal_would_take_other_packages(env):
    make, *_ = env
    guard, m = make({"sport = :53": UNBOUND}, owners={"/lib/systemd/system/unbound.service": "unbound"},
                    removal={"unbound": ["unbound", "ubuntu-server"]})
    guard.check(True, "192.168.50.254", 8080, [])
    assert m.masked == {"unbound.service"} and not m.removed
    assert any("would also remove ubuntu-server" in e["what"] for e in guard.state()["events"])


def test_package_removal_can_be_switched_off(env):
    make, procs, killed, settings = env
    settings["remove_packages"] = False
    guard, m = make({"sport = :53": UNBOUND}, owners={"/lib/systemd/system/unbound.service": "unbound"})
    guard.check(True, "192.168.50.254", 8080, [])
    assert m.masked == {"unbound.service"} and not m.removed


def test_guard_off_does_nothing(env):
    make, procs, killed, settings = env
    settings["enabled"] = False
    guard, m = make({"sport = :53": UNBOUND})
    assert guard.check(True, "192.168.50.254", 8080, []) == [] and not m.masked


def test_kept_lan_router_is_respected_when_boss_mode_is_off(env):
    make, procs, killed, settings = env
    settings["boss"] = False
    guard, m = make({"sport = :53": UNBOUND})
    assert guard.check(False, "192.168.50.254", 8080, []) == []  # user chose to keep it
    assert not m.masked


def test_protected_service_is_never_touched(env):
    make, procs, killed, _ = env
    guard, m = make({"sport = :67": NM_DNSMASQ}, owners={"/lib/systemd/system/NetworkManager.service": "network-manager"})
    guard.check(True, "192.168.50.254", 8080, [])
    assert not m.masked and not m.removed and not killed
    assert "protected system service" in guard.state()["events"][0]["what"]


def test_foreign_wifi_client_on_our_adapter_is_stopped(env):
    make, procs, killed, _ = env
    procs.update({
        501: ("dhclient", ["dhclient", "-v", "wlan1"]),                                  # started by hand
        502: ("wpa_supplicant", ["wpa_supplicant", "-iwlan0", "-c", "/etc/wpa.conf"]),  # ifupdown
        600: ("udhcpc", ["udhcpc", "-i", "wlan0", "-p", "/run/multiwan/dhcp-wlan0.pid"]),  # ours
        601: ("wpa_supplicant", ["wpa_supplicant", "-u", "-s", "-O", "/run/wpa_supplicant"]),  # NM's, no iface
        602: ("dhclient", ["dhclient", "eth9"]),                                         # not our adapter
    })
    guard, m = make({}, owners={})
    found = guard.check(True, "192.168.50.254", 8080, ["wlan0", "wlan1"])
    assert sorted(c["pid"] for c in found) == [501, 502]
    assert killed == [501]                       # plain process: stopped
    assert m.masked == {"ifup@wlan0.service"}   # service that keeps starting it: masked
    assert not m.removed                         # DHCP/Wi-Fi client packages are protected


def test_restore_reinstalls_and_unmasks(env):
    make, *_ = env
    guard, m = make({"sport = :53": UNBOUND}, owners={"/lib/systemd/system/unbound.service": "unbound"})
    guard.check(True, "192.168.50.254", 8080, [])
    done = guard.restore()
    assert "reinstalled unbound" in done and "unmasked unbound.service" in done
    assert m.installed == {"unbound"} and not m.masked
    st = guard.state()
    assert st["masked"] == [] and st["removed"] == []


def test_protected_packages_are_never_removed(env):
    make, *_ = env
    guard, m = make({})
    st = guard.state()
    for pkg in ("dnsmasq-base", "network-manager", "wpasupplicant", "systemd", "openssh-server"):
        guard.remove_package(st, pkg)
    assert not m.removed
    guard.pm = "pacman"
    guard.remove_package(st, "dnsmasq")  # on Arch the dnsmasq package IS the binary MultiWAN needs
    assert not m.removed


# ------------------------------------------------------------------ boss mode
LAN_SS = {
    "-lnpt": ('LISTEN 0 0 192.168.50.254:8080 0.0.0.0:* users:(("python3",pid=801,fd=5))\n'   # our Web UI
              'LISTEN 0 0 192.168.50.254:80 0.0.0.0:* users:(("lighttpd",pid=802,fd=4))\n'    # foreign, LAN only
              'LISTEN 0 0 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=900,fd=3))\n'),             # wildcard: not LAN-only
    "-lnpu": 'UNCONN 0 0 192.168.50.254:53 0.0.0.0:* users:(("dnsmasq",pid=800,fd=6))\n',      # our dnsmasq
}


def test_boss_mode_only_multiwan_children_may_serve_the_lan(env):
    make, procs, killed, _ = env
    procs.update({800: ("dnsmasq", ["dnsmasq", "--conf-file=/run/multiwan/dnsmasq.conf"]),
                  801: ("python3", ["python3", "-m", "multiwan.web_ui"]),
                  802: ("lighttpd", ["lighttpd", "-D"])})
    guard, m = make(LAN_SS, my_unit="multiwan.service",
                    owners={"/lib/systemd/system/lighttpd.service": "lighttpd"})
    found = guard.check(False, "192.168.50.254", 8080, [], "eth0")  # even with "keep" chosen
    assert {c["name"] for c in found} == {"lighttpd"}
    assert m.masked == {"lighttpd.service"}
    assert not m.removed  # lighttpd is not on the removable list: masked, kept installed


def test_boss_mode_ignores_a_process_pretending_to_be_multiwan(env):
    make, procs, killed, _ = env
    procs.update({803: ("udhcpc", ["udhcpc", "-i", "wlan0", "-p", "/run/multiwan/dhcp-wlan0.pid"]),  # not our cgroup
                  800: ("udhcpc", ["udhcpc", "-i", "wlan1", "-p", "/run/multiwan/dhcp-wlan1.pid"])})  # ours
    guard, m = make({}, my_unit="multiwan.service")
    found = guard.check(True, "192.168.50.254", 8080, ["wlan0", "wlan1"], "eth0")
    assert [c["pid"] for c in found] == [803] and killed == [803]


def test_boss_mode_stops_dhcp_clients_on_the_lan_port(env):
    make, procs, killed, settings = env
    procs.update({803: ("dhclient", ["dhclient", "eth0"]),
                  501: ("wpa_supplicant", ["wpa_supplicant", "-ieth0", "-c", "/etc/8021x.conf"])})  # 802.1X: left alone
    guard, m = make({}, my_unit="multiwan.service")
    assert [c["pid"] for c in guard.check(True, "192.168.50.254", 8080, [], "eth0")] == [803]
    settings["boss"] = False
    guard.next_check = 0
    assert guard.check(True, "192.168.50.254", 8080, [], "eth0") == []


def test_boss_mode_takes_interfaces_back_from_networkmanager(env):
    make, *_ = env
    guard, m = make({}, my_unit="multiwan.service",
                    nm="eth0:connected\nwlan0:unmanaged\nwlan1:disconnected\nwlan9:connected\n")
    guard.check(True, "192.168.50.254", 8080, ["wlan0", "wlan1"], "eth0")
    sets = sorted(h[3] for h in m.history if h[:3] == ["nmcli", "device", "set"])
    assert sets == ["eth0", "wlan1"]  # wlan9 is not MultiWAN's
    assert any("NetworkManager had picked up wlan1" in e["what"] for e in guard.state()["events"])
