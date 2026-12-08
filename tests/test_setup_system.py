"""Installer pre-flight (multiwan.setup_system) and releasing interfaces from networkd/ifupdown."""

import io
import os

import pytest

from multiwan import setup_system as ss
from multiwan.bootstrap import persist_networkd_unmanaged, release_ifupdown
from multiwan.db import Database
from multiwan.util import CmdResult
from tests.fakes import FakeRunner, NullLog

DEBIAN = {"id": "debian", "name": "Debian 12", "codename": "bookworm"}


class Box(FakeRunner):
    """A fake machine: which programs exist, which packages install, what systemctl says."""

    def __init__(self, have=(), installable=(), installed=(), units=None, ss_out=None, iw=""):
        super().__init__(which=set(have))
        self.installable, self.installed = set(installable), set(installed)
        self.units = units or {}
        self.ss_out = ss_out or {}
        self.iw = iw
        self.provides = {"conntrack": "conntrack", "iw": "iw", "udhcpc": "udhcpc", "wpasupplicant": "wpa_supplicant",
                         "git": "git", "iputils-ping": "ping", "rfkill": "rfkill", "kmod": "modprobe"}

    def run(self, args, input=None, timeout=30):
        self.history.append(list(args))
        a = [x for x in args if x not in ss.APT_ENV]
        if a[:1] == ["dpkg-query"]:
            ok = a[-1] in self.installed
            return CmdResult(0 if ok else 1, "install ok installed" if ok else "", "")
        if "apt-get" in a and "install" in a:
            pkgs = a[a.index("--no-install-recommends") + 1:]
            if not set(pkgs) <= self.installable:
                return CmdResult(100, "", "E: Unable to locate package")
            for p in pkgs:
                self.installed.add(p)
                if p in self.provides:
                    self._which.add(self.provides[p])
            return CmdResult(0, "", "")
        if a[:2] == ["systemctl", "show"]:
            u = self.units.get(a[-1], {"LoadState": "not-found"})
            return CmdResult(0, "".join(f"{k}={v}\n" for k, v in u.items()), "")
        if a[:2] == ["systemctl", "mask"]:
            self.units.setdefault(a[-1], {})["UnitFileState"] = "masked"
        if a[0] == "ss":
            return CmdResult(0, self.ss_out.get(a[2], ""), "")
        if a[:2] == ["iw", "dev"]:
            return CmdResult(0, self.iw, "")
        return CmdResult(0, "", "")


def make(tmp_path, box, os_info=DEBIAN, pm="apt"):
    return ss.SystemSetup(box, ss.Report(io.StringIO()), os_info=os_info, pm=pm, root=str(tmp_path))


def put(tmp_path, rel, text=""):
    p = tmp_path / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


BASE = ("ip", "ss", "nft", "dnsmasq", "wpa_supplicant", "udhcpc", "conntrack", "iw", "git", "ping", "rfkill",
        "modprobe", "apt-get")


def test_missing_programs_are_installed_and_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(ss, "NEEDS", [n for n in ss.NEEDS if n.key not in ("ca-certificates", "wireless-regdb", "oui-list")])
    box = Box(have=("ip", "ss", "nft", "dnsmasq", "apt-get"),
              installable={"conntrack", "iw", "wpasupplicant", "udhcpc", "git", "iputils-ping", "rfkill", "kmod"})
    setup = make(tmp_path, box)
    assert setup.ensure_packages() == []
    assert sum("update" in h for h in box.history) == 1      # lists refreshed once, before installing
    assert any("DPkg::Lock::Timeout=600" in h for h in box.history)  # waits for unattended-upgrades
    assert not setup.rep.failed()


def test_alternative_package_is_used_and_missing_critical_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(ss, "NEEDS", [n for n in ss.NEEDS if n.key in ("dhcp-client", "nftables")])
    box = Box(have=("apt-get",), installable={"isc-dhcp-client"})
    box.provides["isc-dhcp-client"] = "dhclient"
    setup = make(tmp_path, box)
    assert setup.ensure_packages() == ["nftables"]  # udhcpc unavailable -> isc-dhcp-client
    assert "isc-dhcp-client" in box.installed and setup.rep.failed()


def test_debian_cdrom_only_sources_are_replaced(tmp_path):
    src = put(tmp_path, "/etc/apt/sources.list", "deb cdrom:[Debian GNU/Linux 12 _Bookworm_]/ bookworm main\n")
    make(tmp_path, Box()).fix_apt_sources()
    text = src.read_text()
    assert "# deb cdrom:" in text and "deb http://deb.debian.org/debian bookworm main non-free-firmware" in text
    assert (tmp_path / "etc/apt/sources.list.multiwan-bak").exists()


def test_cdrom_disabled_but_no_mirror_added_when_one_exists(tmp_path):
    src = put(tmp_path, "/etc/apt/sources.list", "deb cdrom:[x]/ bookworm main\ndeb http://ftp.de.debian.org/debian bookworm main\n")
    make(tmp_path, Box()).fix_apt_sources()
    assert "deb.debian.org" not in src.read_text()


def test_firmware_section_enabled_for_both_source_formats(tmp_path):
    one = put(tmp_path, "/etc/apt/sources.list", "deb http://deb.debian.org/debian bookworm main\n"
                                                 "deb http://example.com/repo stable main\n")
    new = put(tmp_path, "/etc/apt/sources.list.d/debian.sources",
              "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie\nComponents: main\n")
    assert make(tmp_path, Box()).enable_debian_firmware_section()
    assert "bookworm main non-free-firmware" in one.read_text()
    assert "example.com/repo stable main\n" in one.read_text()  # not a Debian mirror: untouched
    assert "Components: main non-free-firmware" in new.read_text()
    assert not make(tmp_path, Box()).enable_debian_firmware_section()  # idempotent


def test_wifi_firmware_installed_for_plugged_in_adapters(tmp_path, monkeypatch):
    pci = tmp_path / "sys/bus/pci/devices/0000:02:00.0"
    put(tmp_path, "/sys/bus/pci/devices/0000:02:00.0/class", "0x028000")
    put(tmp_path, "/sys/bus/pci/devices/0000:02:00.0/vendor", "0x8086")
    put(tmp_path, "/sys/bus/pci/devices/0000:00:02.0/class", "0x030000")  # Intel graphics: not Wi-Fi
    put(tmp_path, "/sys/bus/pci/devices/0000:00:02.0/vendor", "0x8086")
    put(tmp_path, "/sys/bus/usb/devices/1-2/idVendor", "0bda")
    put(tmp_path, "/sys/bus/usb/devices/1-2/authorized", "1")
    plugged = []
    monkeypatch.setattr(ss, "write_file_plain", lambda p, v: plugged.append((os.path.basename(os.path.dirname(p)), v)))
    monkeypatch.setattr(ss.time, "sleep", lambda s: None)
    box = Box(installable={"firmware-iwlwifi", "firmware-realtek"})
    setup = make(tmp_path, box)
    assert set(setup.wifi_vendors()) == {"intel", "realtek"} and setup.wifi_vendors()["intel"] == [str(pci)]
    setup.ensure_firmware()
    assert {"firmware-iwlwifi", "firmware-realtek"} <= box.installed
    assert plugged == [("1-2", "0"), ("1-2", "1")]       # USB stick without a netdev: re-plugged
    assert setup.reboot_needed == ["0000:02:00.0"]       # PCI card: reboot


def test_ubuntu_uses_linux_firmware(tmp_path):
    put(tmp_path, "/sys/bus/usb/devices/1-2/idVendor", "148f")
    box = Box(installed={"linux-firmware"})
    setup = make(tmp_path, box, os_info={"id": "linuxmint", "id_like": "ubuntu debian"})
    setup.ensure_firmware()
    assert ("ok", "mediatek Wi-Fi firmware", "linux-firmware") in setup.rep.rows


class _Guard:
    nm_backend_iwd = False

    def __init__(self): self.units, self.st = [], {"masked": [], "removed": [], "events": []}
    def state(self): return self.st
    def _save(self, st): pass

    def neutralize_unit(self, st, unit, reason):
        self.units.append(unit)
        st["removed"].append({"name": unit.split(".")[0]})
        return True


def test_conflict_sweep_rules(tmp_path):
    loopback = 'UNCONN 0 0 127.0.0.1:53 0.0.0.0:* users:(("unbound",pid=40,fd=3))\n'
    box = Box(have=("systemctl",), ss_out={"-lnpu": loopback}, units={
        "iwd.service": {"LoadState": "loaded", "ActiveState": "active", "UnitFileState": "enabled"},
        "isc-dhcp-server.service": {"LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "enabled"},
        "kea-dhcp4-server.service": {"LoadState": "loaded", "ActiveState": "active", "UnitFileState": "enabled"},
        "unbound.service": {"LoadState": "loaded", "ActiveState": "active", "UnitFileState": "enabled", "MainPID": "40"},
        "bind9.service": {"LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "masked"},
    })
    guard = _Guard()
    make(tmp_path, box).sweep_conflicts(guard)
    # Wi-Fi manager: always; installed-but-idle DHCP server: yes; a DHCP server serving the LAN
    # right now is left for the daemon's take-over (it imports the settings first); a resolver
    # for this machine only and an already masked unit are kept.
    assert guard.units == ["iwd.service", "isc-dhcp-server.service"]


def test_iwd_kept_when_it_is_networkmanagers_backend(tmp_path):
    box = Box(have=("systemctl",), units={"iwd.service": {"LoadState": "loaded", "ActiveState": "active"}})
    guard = _Guard()
    guard.nm_backend_iwd = True
    make(tmp_path, box).sweep_conflicts(guard)
    assert guard.units == []


def test_wifi_credentials_from_every_manager(tmp_path):
    put(tmp_path, "/var/lib/iwd/HomeNet.psk", "[Security]\nPassphrase=iwd-pass-1\n")
    put(tmp_path, "/var/lib/iwd/=4361666520c3a9.psk", "[Security]\nPassphrase=cafe-pass\n")  # "Cafe é"
    put(tmp_path, "/var/lib/connman/wifi_abc_managed_psk/settings", "Name=Office\nPassphrase=connman-pass\n")
    put(tmp_path, "/etc/netplan/50-cloud-init.yaml", 'network:\n  wifis:\n    wlan0:\n      dhcp4: true\n'
                  '      access-points:\n        "Plan Net":\n          password: "netplan-pass"\n')
    put(tmp_path, "/etc/network/interfaces", "iface wlan0 inet dhcp\n    wpa-ssid \"Upstairs\"\n    wpa-psk \"ifup-pass1\"\n")
    put(tmp_path, "/etc/wpa_supplicant/wpa_supplicant.conf",
        'network={\n  ssid="Shed"\n  psk="wpa-pass-12"\n}\nnetwork={\n  ssid="Work"\n  key_mgmt=WPA-EAP\n}\n')
    box = Box(have=("iw",), iw="Interface wlan0\n\tssid Plan Net\n\tchannel 36 (5180 MHz)\n")
    creds = make(tmp_path, box).wifi_credentials()
    got = {(s, p, src) for s, p, src in creds}
    assert {("HomeNet", "iwd-pass-1", "iwd"), ("Cafe é", "cafe-pass", "iwd"), ("Office", "connman-pass", "connman"),
            ("Plan Net", "netplan-pass", "netplan"), ("Upstairs", "ifup-pass1", "ifupdown"),
            ("Shed", "wpa-pass-12", "wpa_supplicant")} == got  # enterprise (EAP) networks skipped
    assert creds[0][0] == "Plan Net"  # the network it is connected to right now comes first

    db = Database(str(tmp_path / "t.db"))
    db.init_schema()
    make(tmp_path, box).import_wifi(db)
    cfg = db.get_wifi_config()
    assert (cfg["ssid"], cfg["psk"], cfg["band"]) == ("Plan Net", "netplan-pass", "5ghz")
    make(tmp_path, box).import_wifi(db)  # never overwrites what is set
    assert db.get_wifi_config()["ssid"] == "Plan Net"


def test_networkd_unmanaged_file(tmp_path):
    net = tmp_path / "systemd" / "network"
    net.mkdir(parents=True)
    r = FakeRunner(which={"networkctl", "systemctl"})
    r.run = lambda args, input=None, timeout=30: (r.history.append(list(args)),
                                                   CmdResult(0, "enabled\n" if "is-enabled" in args else "", ""))[1]
    assert persist_networkd_unmanaged(["wlan0", "enp3s0"], r, NullLog(), str(net))
    text = (net / "00-multiwan-unmanaged.network").read_text()
    assert "Name=enp3s0 wlan0" in text and "Unmanaged=yes" in text
    assert ["networkctl", "reload"] in r.history
    assert not persist_networkd_unmanaged(["wlan0"], r, NullLog(), str(net))  # names only accumulate


def test_networkd_left_alone_when_not_used(tmp_path):
    net = tmp_path / "systemd" / "network"
    net.mkdir(parents=True)
    assert not persist_networkd_unmanaged(["wlan0"], FakeRunner(which={"networkctl", "systemctl"}), NullLog(), str(net))
    assert not (net / "00-multiwan-unmanaged.network").exists()


def test_ifupdown_stanzas_released(tmp_path):
    path = put(tmp_path, "/etc/network/interfaces",
               "source /etc/network/interfaces.d/*\n\nauto lo wlan0\niface lo inet loopback\n\n"
               "allow-hotplug wlan0\niface wlan0 inet dhcp\n    wpa-conf /etc/wpa.conf\n\n"
               "allow-hotplug enp3s0\niface enp3s0 inet dhcp\n\nauto eth9\niface eth9 inet static\n    address 10.0.0.2/24\n")
    assert release_ifupdown(["wlan0", "enp3s0"], NullLog(), str(path)) == ["enp3s0", "wlan0"]
    text = path.read_text()
    assert "\nauto lo\n" in text and "iface lo inet loopback" in text
    assert "# iface wlan0 inet dhcp  # multiwan" in text and "#     wpa-conf /etc/wpa.conf  # multiwan" in text
    assert "# allow-hotplug enp3s0  # multiwan" in text
    assert "\nauto eth9\niface eth9 inet static\n    address 10.0.0.2/24" in text  # other ports untouched
    assert (tmp_path / "etc/network/interfaces.multiwan-bak").exists()
    assert release_ifupdown(["wlan0", "enp3s0"], NullLog(), str(path)) == []  # idempotent


@pytest.mark.parametrize("pm", ["dnf", "pacman", "zypper", "apk", "yum"])
def test_every_need_has_a_package_for_every_manager(pm):
    for n in ss.NEEDS:
        assert n.packages.get(pm), (n.key, pm)


class SshBox(Box):
    def __init__(self, loadstates, **kw):
        super().__init__(**kw)
        self.provides["openssh-server"] = "sshd"
        self.loadstates = loadstates

    def run(self, args, input=None, timeout=30):
        if list(args[:3]) == ["systemctl", "show", "-P"]:
            self.history.append(list(args))
            return CmdResult(0, self.loadstates.get(args[-1], "not-found") + "\n", "")
        return super().run(args, input, timeout)


def test_ssh_installed_and_switched_on(tmp_path):
    put(tmp_path, "/run/systemd/system/.keep")
    box = SshBox({"ssh.service": "masked"}, have=("systemctl",), installable={"openssh-server"})
    setup = make(tmp_path, box)
    setup.ensure_ssh()
    assert "openssh-server" in box.installed
    assert ["systemctl", "unmask", "ssh.service"] in box.history
    assert ["systemctl", "enable", "--now", "ssh.service"] in box.history
    assert setup.rep.rows[-1][0] == "ok"


def test_ssh_unit_named_sshd_elsewhere(tmp_path):
    put(tmp_path, "/run/systemd/system/.keep")
    box = SshBox({"sshd.service": "loaded"}, have=("systemctl", "sshd"))
    make(tmp_path, box, os_info={"id": "fedora"}, pm="dnf").ensure_ssh()
    assert ["systemctl", "enable", "--now", "sshd.service"] in box.history
    assert not any("install" in h for h in box.history)  # already installed
