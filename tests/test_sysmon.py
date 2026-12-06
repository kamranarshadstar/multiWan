from multiwan.sysmon import SystemSampler, cpu_temperature, health_warnings


def _fake(tmp_path, stat1):
    proc, sysr = tmp_path / "proc", tmp_path / "sys"
    proc.mkdir(); (proc / "stat").write_text(stat1)
    (proc / "meminfo").write_text("MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 50 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
    (proc / "loadavg").write_text("0.50 0.40 0.30 1/100 123\n")
    (proc / "uptime").write_text("3725.5 100.0\n")
    hw = sysr / "class/hwmon/hwmon0"; hw.mkdir(parents=True)
    (hw / "name").write_text("coretemp\n"); (hw / "temp1_input").write_text("47000\n"); (hw / "temp1_label").write_text("Package id 0\n")
    acpi = sysr / "class/hwmon/hwmon1"; acpi.mkdir(parents=True)
    (acpi / "name").write_text("acpitz\n"); (acpi / "temp1_input").write_text("84000\n")
    bat = sysr / "class/power_supply/BAT0"; bat.mkdir(parents=True)
    (bat / "type").write_text("Battery\n"); (bat / "capacity").write_text("40\n"); (bat / "status").write_text("Discharging\n")
    ac = sysr / "class/power_supply/AC"; ac.mkdir(parents=True)
    (ac / "type").write_text("Mains\n"); (ac / "online").write_text("0\n")
    return proc, sysr


def test_sampler(tmp_path):
    proc, sysr = _fake(tmp_path, "cpu  100 0 100 800 0 0 0 0 0 0\n")
    s = SystemSampler(str(proc), str(sysr), str(tmp_path))
    assert s.sample()["cpu_pct"] is None  # needs two samples
    (proc / "stat").write_text("cpu  150 0 150 900 0 0 0 0 0 0\n")  # +100 busy, +200 total
    x = s.sample()
    assert x["cpu_pct"] == 50.0
    assert x["mem"]["used"] == 950 * 1024 and x["load"] == [0.5, 0.4, 0.3] and x["uptime_sec"] == 3725
    assert x["temp_c"] == 47.0  # CPU sensor preferred over the hotter, unreliable acpitz
    assert x["power"] == {"battery_pct": 40, "battery_status": "Discharging", "ac_online": False}
    w = health_warnings(x)
    assert any("memory" in m for m in w) and any("battery" in m for m in w)


def test_cpu_temperature_fallback():
    assert cpu_temperature([{"label": "acpitz", "c": 50.0}]) == 50.0
    assert cpu_temperature([]) is None
