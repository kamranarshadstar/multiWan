from multiwan.bootstrap import allow_wan_forward
from multiwan.diagnostics import forward_blocks
from multiwan.util import CmdResult

from .fakes import FakeRunner, NullLog


class ScriptRunner(FakeRunner):
    def __init__(self, replies, which=None):
        super().__init__(which)
        self.replies = replies

    def run(self, args, input=None, timeout=30):
        self.history.append(list(args))
        for prefix, res in self.replies:
            if args[:len(prefix)] == prefix:
                return res
        return CmdResult(0, "", "")


LOG = ("[UFW BLOCK] IN=enp0s25 OUT=wlx9c SRC=192.168.50.190 DST=1.2.3.4 DPT=443\n"
       "[UFW BLOCK] IN=enp0s25 OUT=wlo1 SRC=192.168.50.190 DST=1.2.3.4 DPT=443\n"
       "[UFW BLOCK] IN=enp0s25 OUT=wlx9c SRC=192.168.50.190 DST=5.6.7.8 DPT=80\n")


def test_forward_blocks_counts_only_this_adapter():
    r = ScriptRunner([(["journalctl"], CmdResult(0, LOG, ""))])
    assert forward_blocks(r, "enp0s25", "wlx9c") == 2
    assert forward_blocks(r, "enp0s25", "wlo1") == 1
    assert forward_blocks(r, "enp0s25", "wlan9") == 0
    assert forward_blocks(ScriptRunner([(["journalctl"], CmdResult(1, "", "denied"))]), "a", "b") is None


def test_allow_wan_forward_opens_ufw_and_docker():
    r = ScriptRunner([(["ufw", "status"], CmdResult(0, "Status: active\n", "")),
                      (["iptables", "-C"], CmdResult(1, "", "no rule"))], which={"ufw", "iptables"})
    assert allow_wan_forward("enp0s25", "wlx9c", r, NullLog()) == ["ufw", "docker"]
    assert ["ufw", "route", "allow", "in", "on", "enp0s25", "out", "on", "wlx9c", "comment", "multiwan"] in r.history
    inserts = [h for h in r.history if h[:3] == ["iptables", "-I", "DOCKER-USER"]]
    assert len(inserts) == 2


def test_allow_wan_forward_noop_without_firewalls():
    r = ScriptRunner([(["ufw", "status"], CmdResult(0, "Status: inactive\n", "")),
                      (["iptables", "-n"], CmdResult(1, "", "No chain"))], which={"ufw", "iptables"})
    assert allow_wan_forward("enp0s25", "wlx9c", r, NullLog()) == []
