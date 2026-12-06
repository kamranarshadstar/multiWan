from multiwan.balancer import (SLOTS, TrafficMeter, capacity_mbps, quantize, signal_mbps,
                               significant_change, spare_mbps)
from multiwan.net_engine import WanSpec, build_ruleset


def test_signal_curve_monotonic():
    vals = [signal_mbps(d) for d in range(-95, -40)]
    assert vals == sorted(vals)
    assert signal_mbps(-40) == 150 and signal_mbps(-95) == 1 and signal_mbps(None) is None


def test_idle_low_link_rate_ignored_busy_link_rate_blended():
    assert capacity_mbps(-55, 6.0, used_mbps=0.1) == signal_mbps(-55)  # idle: 6 Mbit/s is meaningless
    assert capacity_mbps(-55, 40.0, used_mbps=10) == (signal_mbps(-55) + 20) / 2
    assert capacity_mbps(None, 100.0, 0) == 50
    assert capacity_mbps(None, None, 0) == 20


def test_spare_has_floor():
    assert spare_mbps(100, 30) == 70
    assert spare_mbps(100, 99) == 15


def test_quantize_proportional_and_min_one():
    w = quantize({"a": 90, "b": 30})
    assert sum(w.values()) == SLOTS and w["a"] > w["b"] >= 1
    w = quantize({"a": 1000, "b": 0.001})
    assert w["b"] == 1 and w["a"] == SLOTS - 1
    assert quantize({"a": 5, "b": 5}) == {"a": 6, "b": 6}
    assert quantize({}) == {}


def test_hysteresis():
    assert not significant_change({"a": 6, "b": 6}, {"a": 7, "b": 5})
    assert significant_change({"a": 6, "b": 6}, {"a": 8, "b": 4})
    assert significant_change({"a": 12}, {"a": 6, "b": 6})


def test_meter_ewma_and_reset():
    m = TrafficMeter()
    assert m.update("w", 0, 0, 0.0) == 0.0
    assert m.update("w", 1_250_000, 0, 1.0) == 10.0  # 10 Mbit/s
    assert 10 < m.update("w", 1_250_000 + 2_500_000, 0, 2.0) < 20
    before = m.mbps["w"]
    assert m.update("w", 0, 0, 3.0) == before  # counter reset ignored


def test_weighted_numgen_map():
    rs = build_ruleset("eth0", "192.168.50.254/24", [
        WanSpec("wlan0", 1, "10.0.0.5", 24, "10.0.0.1", True, weight=9),
        WanSpec("wlan1", 2, "10.1.0.5", 24, "10.1.0.1", True, weight=3)])
    assert "numgen inc mod 12 map { 0-8 : 100, 9-11 : 200 }" in rs


def test_validate_settings():
    import pytest
    from multiwan.balancer import validate_settings
    ok = validate_settings({"mode": "manual", "use_load": False,
                            "adapters": {"wlan0": {"enabled": True, "weight": 4}, "wlan1": {"enabled": False, "weight": 1}}})
    assert ok["mode"] == "manual" and ok["adapters"]["wlan0"]["weight"] == 4
    for bad in ({"mode": "fastest"}, {"use_load": "yes"},
                {"adapters": {"wlan0": {"enabled": True, "weight": 0}}},
                {"adapters": {"wlan0": {"enabled": True, "weight": 11}}},
                {"adapters": {"bad name!": {"enabled": True, "weight": 1}}}):
        with pytest.raises(ValueError):
            validate_settings(bad)
