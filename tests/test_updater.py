import json
import subprocess
from datetime import datetime

import pytest

import multiwan.updater as up
from multiwan.db import Database
from multiwan.updater import Updater, in_window, public_https_url, valid_window


def test_public_https_url_drops_credentials():
    assert public_https_url("https://github.com/u/r.git") == "https://github.com/u/r.git"
    assert public_https_url("https://user:ghp_SECRET@github.com/u/r.git") == "https://github.com/u/r.git"
    assert public_https_url("https://ghp_SECRET@github.com/u/r") == "https://github.com/u/r"
    assert public_https_url("git@github.com:u/r.git") == "https://github.com/u/r.git"
    assert public_https_url("ssh://git@github.com/u/r.git") == "https://github.com/u/r.git"
    assert public_https_url("") == "" and public_https_url("/home/x/repo") == ""
    assert public_https_url("http://github.com/u/r") == ""  # plain http is refused


def test_window():
    at = lambda h, m=0: datetime(2026, 12, 7, h, m)
    assert in_window("03:00-05:00", at(3)) and in_window("03:00-05:00", at(4, 59))
    assert not in_window("03:00-05:00", at(5)) and not in_window("03:00-05:00", at(2, 59))
    assert in_window("23:00-01:00", at(23, 30)) and in_window("23:00-01:00", at(0, 30))
    assert not in_window("23:00-01:00", at(12))
    assert in_window("any", at(12)) and in_window("", at(12))
    assert valid_window("03:00-05:00") and valid_window("any")
    assert not valid_window("25:00-01:00") and not valid_window("soon")


def _git(cwd, *a):
    return subprocess.run(["git", "-C", str(cwd), *a], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def world(tmp_path, monkeypatch):
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q", "-b", "main")
    _git(origin, "config", "user.email", "t@t"); _git(origin, "config", "user.name", "t")
    (origin / "multiwan").mkdir()

    def commit(version):
        (origin / "multiwan" / "__init__.py").write_text(f'__version__ = "{version}"\n')
        _git(origin, "add", "-A"); _git(origin, "commit", "-qm", f"release {version}")
        return _git(origin, "rev-parse", "HEAD")

    c1 = commit("1.0.0")
    monkeypatch.setattr(up, "SRC_DIR", str(tmp_path / "src"))
    build = tmp_path / "BUILD.json"
    monkeypatch.setattr(up, "BUILD_FILE", str(build))
    db = Database(str(tmp_path / "t.db")); db.init_schema()

    def installed(c):
        build.write_text(json.dumps({"commit": c[:7], "repo": "https://example.invalid/u/r.git"}))

    installed(c1)
    u = Updater(db, log_path=str(tmp_path / "update.log"))
    real_run = u.run

    def run(args, cwd=None, timeout=300, env=None):  # point https://example.invalid at the local repo
        args = [str(origin) if a == "https://example.invalid/u/r.git" else a for a in args]
        return real_run(args, cwd=cwd, timeout=timeout, env=env)
    u.run = run
    calls = []
    u.verify_candidate = lambda c: (calls.append(("verify", c)) or (True, "ok"))
    u.backup = lambda: calls.append(("backup",))
    u.restore = lambda: calls.append(("restore",))
    return dict(u=u, db=db, commit=commit, installed=installed, c1=c1, calls=calls, origin=origin)


def test_up_to_date(world):
    assert world["u"].check() == "up_to_date"
    assert world["db"].get_state("update")["result"] == "up_to_date"


def test_newer_available_outside_window_waits(world, monkeypatch):
    c2 = world["commit"]("1.1.0")
    world["db"].set_state("update_settings", {"auto": True, "window": "00:00-00:01"})
    monkeypatch.setattr(up, "in_window", lambda w, now=None: False)
    assert world["u"].check() == "available"
    st = world["db"].get_state("update")
    assert st["latest_version"] == "1.1.0" and st["latest_commit"] == c2[:7] and st["changes"]
    assert world["calls"] == []


def test_auto_off_never_installs(world):
    world["commit"]("1.1.0")
    world["db"].set_state("update_settings", {"auto": False, "window": "any"})
    assert world["u"].check() == "available"
    assert world["calls"] == []


def test_local_build_not_on_github_is_never_replaced(world):
    world["installed"]("abcdef1")  # unpushed / unknown commit
    world["commit"]("1.1.0")
    world["db"].set_state("update_settings", {"auto": True, "window": "any"})
    assert world["u"].check() == "ahead"
    assert world["calls"] == []


def test_install_success_and_rollback(world, monkeypatch):
    u, db = world["u"], world["db"]
    c2 = world["commit"]("1.1.0")
    db.set_state("update_settings", {"auto": True, "window": "any"})
    real_run = u.run
    u.run = lambda args, **kw: (0, "installed") if args[:1] == ["sh"] else real_run(args, **kw)
    u.verify_running = lambda c: (True, "fine")
    assert u.check() == "updated"
    assert [c[0] for c in world["calls"]] == ["verify", "backup"]
    assert db.get_state("update")["installed_version"] == "1.1.0"

    world["installed"](c2)
    c3 = world["commit"]("1.2.0")
    u.verify_running = lambda c: (False, "Web UI not answering")
    assert u.check() == "rolled_back"
    assert ("restore",) in world["calls"]
    assert c3[:7] in db.get_state("update_bad_commits")
    assert u.check() == "blocked"  # the same broken commit is not retried
    assert u.check(install_now=True) == "rolled_back"  # unless the user insists


def test_rejected_candidate_is_not_installed(world):
    u, db = world["u"], world["db"]
    world["commit"]("1.1.0")
    db.set_state("update_settings", {"auto": True, "window": "any"})
    u.verify_candidate = lambda c: (False, "tests failed")
    assert u.check() == "rejected"
    assert ("backup",) not in world["calls"]


def test_nonzero_install_exit_but_healthy_is_kept(world):
    """install.sh exiting non-zero after a good install must not roll back a healthy version."""
    u, db = world["u"], world["db"]
    world["commit"]("1.1.0")
    db.set_state("update_settings", {"auto": True, "window": "any"})
    real_run = u.run
    u.run = lambda args, **kw: (1, "done") if args[:1] == ["sh"] else real_run(args, **kw)
    u.verify_running = lambda c: (True, "fine")
    assert u.check() == "updated"
    assert ("restore",) not in world["calls"]
    assert "exit 1" in db.get_state("update")["message"]
