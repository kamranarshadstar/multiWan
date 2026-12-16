import pytest

from multiwan.config import Config
from multiwan.daemon import ACTIVE, DRAINING, Router
from multiwan.db import Database
from tests.fakes import Clock, FakeLan, FakeNet, FakeRunner, FakeWifi, NullLog


@pytest.fixture
def env(tmp_path):
    def make(ifaces=("wlan0", "wlan1"), ssid="Upstream", interval=86400, stagger=900, **kw):
        cfg = Config(db_path=str(tmp_path / "t.db"), run_dir=str(tmp_path / "run"),
                     state_dir=str(tmp_path), drain_timeout_sec=60,
                     lan_cidr="192.168.50.254/24", **kw)
        db = Database(cfg.db_path)
        db.init_schema()
        db.set_wifi_config(ssid, "supersecret", "5ghz", interval, stagger)
        clock = Clock()
        wifi, net, lan = FakeWifi(list(ifaces)), FakeNet(), FakeLan()
        health = {"ok": True}
        r = Router(cfg, db, FakeRunner(), wifi, net, lan, NullLog(), clock=clock,
                   health=lambda a: health["ok"])
        r.web_proc = None
        r.supervise_web_ui = lambda now: None
        return r, db, clock, wifi, net, lan, health
    return make


def run(r, clock, n, step=1.0):
    for _ in range(n):
        r.tick()
        clock.advance(step)


def test_adapters_come_up_and_balance_per_connection(env):
    r, db, clock, wifi, net, lan, _ = env()
    run(r, clock, 6)
    assert {a.state for a in r.adapters.values()} == {ACTIVE}
    assert sorted(net.balanced()) == ["wlan0", "wlan1"]
    # distinct tables/marks 100*slot
    assert sorted(a.table for a in r.adapters.values()) == [100, 200]
    assert net.routes[100][0] in ("wlan0", "wlan1")
    assert lan.dns == ["192.168.1.1"]
    # MAC randomized before first association, valid local unicast
    for a in r.adapters.values():
        b0 = int(a.mac[:2], 16)
        assert b0 & 2 and not b0 & 1 and a.mac != a.perm_mac
    rows = {row["iface"]: row for row in db.list_adapters()}
    assert rows["wlan0"]["state"] == "active" and rows["wlan0"]["ipv4"]


def test_no_ssid_stays_idle(env):
    r, db, clock, wifi, *_ = env(ssid="")
    run(r, clock, 3)
    assert {a.state for a in r.adapters.values()} == {"idle"}
    assert not wifi.sup
    db.set_wifi_config("Net", "password1", "5ghz", 86400, 900)
    run(r, clock, 6)
    assert {a.state for a in r.adapters.values()} == {ACTIVE}


def test_rotation_is_staggered_one_at_a_time(env):
    r, db, clock, wifi, net, _, _ = env(ifaces=("wlan0", "wlan1", "wlan2", "wlan3"),
                                        interval=600, stagger=120)
    run(r, clock, 6)
    assert all(a.state == ACTIVE for a in r.adapters.values())
    first_macs = {i: a.mac for i, a in r.adapters.items()}
    max_concurrent = 0
    offline_max = 0
    for _ in range(3000):
        r.tick()
        rotating = [a for a in r.adapters.values() if a.rotating]
        max_concurrent = max(max_concurrent, len(rotating))
        offline_max = max(offline_max, sum(a.state != ACTIVE for a in r.adapters.values()))
        clock.advance(1)
    assert max_concurrent == 1
    assert offline_max == 1
    assert all(a.mac != first_macs[i] for i, a in r.adapters.items())
    assert all(a.last_rot_at for a in r.adapters.values())
    # MAC changes only happen while link is down (asserted in FakeWifi.set_mac)
    assert any(c[0] == "set_mac" for c in wifi.calls)


def test_drain_waits_for_connections_then_flushes(env):
    r, db, clock, wifi, net, *_ = env(interval=0)
    run(r, clock, 6)
    a = r.adapters["wlan0"]
    net.conns[a.mark] = 5
    db.request_rotation("wlan0")
    run(r, clock, 2)
    assert a.state == DRAINING and a.rotating
    assert "wlan0" not in net.balanced() and "wlan1" in net.balanced()
    run(r, clock, 10)
    assert a.state == DRAINING  # still has connections
    net.conns[a.mark] = 0
    run(r, clock, 8)
    assert a.state == ACTIVE and not a.rotating
    assert a.mark in net.flushed


def test_drain_timeout_forces_rotation(env):
    r, db, clock, wifi, net, *_ = env(interval=0)
    run(r, clock, 6)
    a = r.adapters["wlan1"]
    net.conns[a.mark] = 3
    db.request_rotation("wlan1")
    run(r, clock, 70)
    assert a.state == ACTIVE and a.last_rot_at


def test_hotplug_remove_and_add(env):
    r, db, clock, wifi, net, *_ = env()
    run(r, clock, 6)
    wifi.ifaces.remove("wlan0")
    run(r, clock, 2)
    assert "wlan0" not in r.adapters
    assert net.balanced() == ["wlan1"]
    row = [x for x in db.list_adapters() if x["iface"] == "wlan0"][0]
    assert row["present"] == 0 and row["state"] == "removed"
    wifi.ifaces.append("wlan2")
    wifi.macs["wlan2"] = "00:11:22:33:44:99"
    run(r, clock, 6)
    assert r.adapters["wlan2"].state == ACTIVE
    assert r.adapters["wlan2"].slot == 1  # freed slot reused


def test_association_timeout_backoff_and_recovery(env):
    r, db, clock, wifi, net, *_ = env()
    wifi.never_associate.add("wlan1")
    run(r, clock, 70)  # rtl88xxau timeout is 60s
    a = r.adapters["wlan1"]
    assert a.error_count >= 1 and "association timeout" in a.last_error
    assert net.balanced() == ["wlan0"]
    wifi.never_associate.clear()
    run(r, clock, 200)
    assert a.state == ACTIVE and a.error_count == 0


def test_health_degrade_and_recover(env):
    r, db, clock, wifi, net, lan, health = env(health_interval_sec=10, health_fail_threshold=2)
    run(r, clock, 6)
    health["ok"] = False
    run(r, clock, 30)
    assert all(a.state == "degraded" for a in r.adapters.values())
    assert net.balanced() == []
    health["ok"] = True
    run(r, clock, 15)
    assert all(a.state == ACTIVE for a in r.adapters.values())


def test_lease_change_resyncs_routes(env):
    r, db, clock, wifi, net, *_ = env()
    run(r, clock, 6)
    from multiwan.wifi_manager import Lease
    wifi.leases["wlan0"] = Lease("192.168.1.77", 24, "192.168.1.1", [], 0)
    run(r, clock, 7)
    tbl = r.adapters["wlan0"].table
    assert net.routes[tbl][1] == "192.168.1.77"
    assert r.adapters["wlan0"].mark in net.flushed


def test_wifi_config_push(env):
    r, db, clock, wifi, *_ = env()
    run(r, clock, 6)
    clock.advance(1)
    db.set_wifi_config("NewNet", None, "any", 86400, 900)
    run(r, clock, 8)
    assert wifi.conf["wlan0"] == ("NewNet", "supersecret", "any")
    assert all(a.state == ACTIVE for a in r.adapters.values())


def test_mac_rejected_by_driver_still_connects(env):
    r, db, clock, wifi, *_ = env()
    wifi.reject_mac.add("wlan0")
    run(r, clock, 6)
    a = r.adapters["wlan0"]
    assert a.state == ACTIVE and a.mac == a.perm_mac
    assert "rejected MAC change" in a.last_error
    assert r.adapters["wlan1"].state == ACTIVE


def test_single_adapter_still_rotates(env):
    r, db, clock, wifi, *_ = env(ifaces=("wlan0",), interval=600, stagger=0)
    run(r, clock, 6)
    mac = r.adapters["wlan0"].mac
    run(r, clock, 700)
    assert r.adapters["wlan0"].mac != mac


def test_router_machine_gets_dns_via_resolved(env):
    r, db, clock, wifi, net, lan, _ = env()
    r.r = type(r.r)(which={"resolvectl"})
    run(r, clock, 6)
    cmds = [c for c in r.r.history if c[0] == "resolvectl"]
    assert ["resolvectl", "dns", "wlan0", "192.168.1.1"] in cmds
    assert ["resolvectl", "domain", "wlan1", "~."] in cmds
    n = len(cmds)
    run(r, clock, 3)
    assert len([c for c in r.r.history if c[0] == "resolvectl"]) == n  # idempotent
    wifi.ifaces.remove("wlan0")
    run(r, clock, 2)
    assert "wlan0" not in r._host_dns


def test_short_rekey_is_not_a_disconnect(env):
    r, db, clock, wifi, net, *_ = env()
    run(r, clock, 6)
    a = r.adapters["wlan0"]
    wifi.never_associate.add("wlan0")  # reports SCANNING
    run(r, clock, 12)
    assert a.state == ACTIVE
    wifi.never_associate.clear()
    run(r, clock, 30)
    assert a.state == ACTIVE
    wifi.never_associate.add("wlan0")
    run(r, clock, 30)
    assert a.state != ACTIVE


def test_actions_reconnect_rotate_and_reapply(env):
    r, db, clock, wifi, net, *_ = env(interval=0)
    run(r, clock, 6)
    mac = r.adapters["wlan0"].mac
    db.queue_action("reconnect", "wlan0")
    db.queue_action("reapply", "")
    db.queue_action("rotate", "nope0")
    run(r, clock, 1)
    assert r.adapters["wlan0"].state != ACTIVE
    run(r, clock, 6)
    assert r.adapters["wlan0"].state == ACTIVE and r.adapters["wlan0"].mac == mac  # MAC kept on reconnect
    res = {a["action"]: a for a in db.recent_actions()}
    assert res["reconnect"]["status"] == "done" and res["reapply"]["status"] == "done"
    assert res["rotate"]["status"] == "failed"
    db.queue_action("rotate", "wlan1")
    run(r, clock, 10)
    assert r.adapters["wlan1"].last_rot_at


def test_diagnostics_action_runs_in_background(env, monkeypatch):
    import multiwan.router_actions as d  # where the diagnostics action lives
    monkeypatch.setattr(d, "adapter_diagnostics", lambda info, *a, **k: [{"name": "x", "status": "ok", "detail": "",
                                                                       "ms": 0, "hint": ""}])
    monkeypatch.setattr(d, "system_diagnostics", lambda *a, **k: [{"name": "y", "status": "warn", "detail": "",
                                                                    "ms": 0, "hint": ""}])
    r, db, clock, *_ = env()
    run(r, clock, 6)
    db.queue_action("diagnose", "all")
    run(r, clock, 1)
    r._diag_thread.join(5)
    import json
    act = db.recent_actions()[0]
    rep = json.loads(act["result"])
    assert act["status"] == "done" and rep["status"] == "warn" and len(rep["adapters"]) == 2


def test_self_heal_restores_missing_rules(env):
    r, db, clock, wifi, net, *_ = env()
    run(r, clock, 6)
    net.table_loaded = lambda: False
    applied = len(net.rulesets)
    net.apply_ruleset = lambda wans, force=False: net.rulesets.append(["forced"]) or True
    fixed = r.self_heal()
    assert "nftables table was missing" in fixed and len(net.rulesets) == applied + 1


def test_dhcp_settings_pushed_and_status_published(env):
    r, db, clock, wifi, net, lan, _ = env()
    run(r, clock, 2)
    assert db.get_state("dhcp")["mode"] == "multiwan"
    from multiwan.dhcp import validate_dhcp
    db.set_dhcp_config(validate_dhcp({"lease_time": "1h"}, "192.168.50.254/24"))
    run(r, clock, 1)
    assert lan.dhcp["lease_time"] == "1h"


def test_weighted_balancing_prefers_stronger_signal(env):
    r, db, clock, wifi, net, lan, _ = env()
    sig = {"wlan0": -50, "wlan1": -75}
    wifi.link_info = lambda i: {"connected": i in wifi.sup, "signal_dbm": sig[i]}
    run(r, clock, 12)
    w = {i: a.weight for i, a in r.adapters.items()}
    assert sum(w.values()) == 12 and w["wlan0"] > w["wlan1"] >= 1
    bal = db.get_state("balance")
    assert bal["mode"] == "weighted" and bal["adapters"]["wlan0"]["share_pct"] > 50


def test_equal_balancing_when_disabled(env):
    r, db, clock, wifi, *_ = env(weighted_balancing=False)
    wifi.link_info = lambda i: {"connected": i in wifi.sup, "signal_dbm": -50 if i == "wlan0" else -80}
    run(r, clock, 12)
    assert {a.weight for a in r.adapters.values()} == {6}


def _weights(r):
    return {i: (a.balance_on, a.weight) for i, a in r.adapters.items()}


def test_balance_settings_modes_and_disable(env):
    r, db, clock, wifi, net, *_ = env()
    run(r, clock, 12)
    db.set_state("balance_settings", {"mode": "manual", "use_load": True,
                                      "adapters": {"wlan0": {"enabled": True, "weight": 3},
                                                   "wlan1": {"enabled": True, "weight": 1}}})
    run(r, clock, 6)
    assert _weights(r) == {"wlan0": (True, 9), "wlan1": (True, 3)}
    db.set_state("balance_settings", {"mode": "equal", "use_load": True,
                                      "adapters": {"wlan1": {"enabled": False, "weight": 1}}})
    run(r, clock, 6)
    assert sorted(net.balanced()) == ["wlan0"] and r.adapters["wlan0"].weight == 12
    st = db.get_state("balance")
    assert st["mode"] == "equal" and st["adapters"]["wlan1"]["enabled"] is False
    assert st["adapters"]["wlan1"]["share_pct"] == 0 and st["adapters"]["wlan0"]["share_pct"] == 100


def test_disabling_every_adapter_never_cuts_the_lan_off(env):
    r, db, clock, wifi, net, *_ = env()
    db.set_state("balance_settings", {"mode": "equal", "use_load": True,
                                      "adapters": {"wlan0": {"enabled": False, "weight": 1},
                                                   "wlan1": {"enabled": False, "weight": 1}}})
    run(r, clock, 12)
    assert sorted(net.balanced()) == ["wlan0", "wlan1"]


def test_kill_connections(env):
    r, db, clock, wifi, net, *_ = env()
    run(r, clock, 12)
    a = r.adapters["wlan1"]
    net.conns[a.mark] = 17
    aid = db.queue_action("kill", "wlan1")
    run(r, clock, 1)
    row = [x for x in db.recent_actions(5) if x["id"] == aid][0]
    assert row["status"] == "done" and "17 connection" in row["result"]
    spec = {w.iface: w for w in net.last_specs}
    assert spec["wlan1"].kill_sec > 0 and not spec["wlan1"].balanced  # reset, and no new connections
    assert spec["wlan0"].balanced and spec["wlan0"].kill_sec == 0
    run(r, clock, 15)
    assert a.mark in net.flushed and a.kill_until == 0
    spec = {w.iface: w for w in net.last_specs}
    assert spec["wlan1"].balanced and spec["wlan1"].kill_sec == 0


class _Proc:
    def __init__(self):
        self.terminated = self.killed = False
        self.returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode


def test_hung_web_ui_is_restarted(env, monkeypatch):
    """A Web UI process that is alive but fails every request is restarted after a few
    failed checks in a row; a single failed check is not enough."""
    from multiwan import daemon as dmod
    r, db, clock, *_ = env()
    del r.supervise_web_ui  # use the real one
    started = []

    def popen(*a, **k):
        started.append(_Proc())
        return started[-1]

    monkeypatch.setattr(dmod.subprocess, "Popen", popen)
    probe = {"ok": True}
    r.web_probe = lambda: (probe["ok"], "" if probe["ok"] else "empty reply from server")
    r.supervise_web_ui(clock())
    assert len(started) == 1
    probe["ok"] = False
    for _ in range(dmod.WEB_PROBE_FAILS - 1):
        clock.advance(dmod.WEB_PROBE_SEC)
        r.supervise_web_ui(clock())
    assert not started[0].terminated  # not yet: could be a one-off hiccup
    clock.advance(dmod.WEB_PROBE_SEC)
    r.supervise_web_ui(clock())
    assert started[0].terminated
    clock.advance(10)
    probe["ok"] = True
    r.supervise_web_ui(clock())
    assert len(started) == 2  # a fresh one was started
    logs = " ".join(m for _, m in r.log.lines)
    assert "not answering" in logs


def test_web_ui_probe_recovers_counter(env, monkeypatch):
    from multiwan import daemon as dmod
    r, db, clock, *_ = env()
    del r.supervise_web_ui
    started = []
    monkeypatch.setattr(dmod.subprocess, "Popen", lambda *a, **k: started.append(_Proc()) or started[-1])
    seq = iter([False, True] * 10)
    r.web_probe = lambda: (next(seq), "timeout")
    for _ in range(12):
        r.supervise_web_ui(clock())
        clock.advance(dmod.WEB_PROBE_SEC)
    assert len(started) == 1 and not started[0].terminated  # alternating failures never add up


class _BossLan(FakeLan):
    """A LAN with another router (lan-router) on it."""
    external = True

    def __init__(self):
        super().__init__()
        self.rec, self.calls = {}, []

    def took_over(self): return self.rec
    def imported_settings(self): return {}
    def retry_full_dns(self): pass

    def take_over(self):
        self.calls.append("take_over")
        self.rec, self.external = {"units": ["lan-router-dnsmasq.service"]}, False
        return True, "taken over"

    def give_back(self):
        self.calls.append("give_back")
        self.rec, self.external = {}, True
        return True, "given back"


class _StubGuard:
    def __init__(self): self.args = []
    def check(self, *a): self.args.append(a); return []
    def state(self): return {"masked": [], "removed": [], "events": []}
    def neutralize_unit(self, st, unit, reason): pass
    def _save(self, st): pass
    def suspend(self, s): pass
    def restore(self): return []


def test_boss_mode_takes_the_lan_over_and_give_back_turns_it_off(env):
    r, db, clock, *_ = env()
    r.lan = lan = _BossLan()
    r.guard = guard = _StubGuard()
    r.run_guard()
    assert lan.calls == ["take_over"]
    assert guard.args[-1][0] is True and guard.args[-1][-1] == r.cfg.lan_iface  # owns the LAN ports now
    db.queue_action("lan_giveback", "")
    r.process_actions(clock())
    assert lan.calls == ["take_over", "give_back"]
    assert db.get_state("guard_settings")["boss"] is False
    r._boss_retry = 0
    r.run_guard()
    assert lan.calls == ["take_over", "give_back"]  # the other router stays, as asked


def test_adapter_turned_off_and_on_from_the_web_ui(env):
    from multiwan.daemon import DISABLED
    r, db, clock, wifi, net, lan, _ = env()
    run(r, clock, 6)
    a = r.adapters["wlan0"]
    net.conns[a.mark] = 7
    a.active_conns = 7
    db.queue_action("adapter_off", "wlan0")
    run(r, clock, 2)
    assert a.state == DISABLED and "wlan0" in wifi.down
    assert a.mark in net.flushed and "wlan0" not in net.balanced() and net.balanced() == ["wlan1"]
    assert db.recent_actions()[0]["result"] == "wlan0 is off; its 7 connections were ended"
    run(r, clock, 30)  # nothing brings it back by itself
    assert a.state == DISABLED

    # other actions are refused while it is off
    db.queue_action("reconnect", "wlan0")
    run(r, clock, 1)
    assert "turn it on first" in db.recent_actions()[0]["result"]

    # it stays off after a restart, even if the interface name changes (matched by its MAC)
    perm = a.perm_mac
    r2, db2, clock2, wifi2, *_ = env(ifaces=("wlan5", "wlan1"))
    wifi2.macs["wlan5"] = perm
    run(r2, clock2, 6)
    assert r2.adapters["wlan5"].state == DISABLED and r2.adapters["wlan1"].state == ACTIVE

    db.queue_action("adapter_on", "wlan0")
    run(r, clock, 1)
    assert a.state != DISABLED and db.get_state("adapters_off") == []
    run(r, clock, 6)
    assert a.state == ACTIVE and sorted(net.balanced()) == ["wlan0", "wlan1"]


def test_new_wifi_settings_do_not_turn_an_adapter_back_on(env):
    from multiwan.daemon import DISABLED
    r, db, clock, *_ = env()
    run(r, clock, 6)
    db.queue_action("adapter_off", "wlan1")
    run(r, clock, 1)
    db.set_wifi_config("OtherNet", "password2", "5ghz", 86400, 900)
    run(r, clock, 6)
    assert r.adapters["wlan1"].state == DISABLED and r.adapters["wlan0"].state == ACTIVE


def test_install_anyway_tells_the_updater_to_skip_the_test_check(env, tmp_path, monkeypatch):
    import multiwan.router_actions as ra
    flag = tmp_path / "update_now"
    monkeypatch.setattr(ra, "UPDATE_NOW_FLAG", str(flag))
    r, db, clock, *_ = env()
    r.r.dry_run = False
    started = []
    r.r.which = lambda name: "/bin/" + name
    r.r.run = lambda args, **kw: started.append(args) or type("Res", (), {"ok": True, "out": "", "err": ""})()
    ok, _ = r.start_update(True, force=True)
    assert ok and flag.read_text() == "force" and started[-1][-1] == "multiwan-update.service"
    ok, _ = r.start_update(True)
    assert ok and flag.read_text() != "force"
