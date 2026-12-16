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
    results = {}  # commit -> GitHub test state; anything not listed has passed
    u.tests = lambda repo, c: (calls.append(("tests", c[:7])) or (results.get(c, "passed"), f"{results.get(c, 'passed')}: tests"))
    u.verify_candidate = lambda c: (calls.append(("verify", c)) or (True, "ok"))
    u.backup = lambda: calls.append(("backup",))
    u.restore = lambda: calls.append(("restore",))
    return dict(u=u, db=db, commit=commit, installed=installed, c1=c1, calls=calls, origin=origin, results=results)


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
    assert [c[0] for c in world["calls"]] == ["tests"]


def test_auto_off_never_installs(world):
    world["commit"]("1.1.0")
    world["db"].set_state("update_settings", {"auto": False, "window": "any"})
    assert world["u"].check() == "available"
    assert [c[0] for c in world["calls"]] == ["tests"]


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
    assert [c[0] for c in world["calls"]] == ["tests", "verify", "backup"]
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


# ------------------------------------------------------------------ tests on GitHub gate
def _install_ok(u, real=None):
    real = u.run
    u.run = lambda args, **kw: (0, "installed") if args[:1] == ["sh"] else real(args, **kw)
    u.verify_running = lambda c: (True, "fine")


def test_failed_tests_are_never_installed_but_can_be_forced(world):
    u, db = world["u"], world["db"]
    c2 = world["commit"]("1.1.0")
    world["results"][c2] = "failed"
    db.set_state("update_settings", {"auto": True, "window": "any"})
    _install_ok(u)
    assert u.check() == "tests_failed"
    assert u.check(install_now=True) == "tests_failed"  # "Install now" still respects the tests
    st = db.get_state("update")
    assert st["tests"] == "failed" and "not installed" in st["message"] and st["available"]
    assert not any(c[0] == "backup" for c in world["calls"])
    assert u.check(install_now=True, force=True) == "updated"  # "Install anyway"
    assert db.get_state("update")["tests"] == "skipped"


def test_running_or_missing_results_wait(world):
    u, db = world["u"], world["db"]
    c2 = world["commit"]("1.1.0")
    db.set_state("update_settings", {"auto": True, "window": "any"})
    for state, word in (("running", "still running"), ("none", "no test results"), ("unknown", "unknown: tests")):
        world["results"][c2] = state
        assert u.check() == "waiting_tests"
        assert word in db.get_state("update")["message"] and db.get_state("update")["tests"] == state
    assert not any(c[0] == "backup" for c in world["calls"])


def test_falls_back_to_newest_passing_commit_past_failed_ones(world):
    u, db = world["u"], world["db"]
    c2 = world["commit"]("1.1.0")
    c3 = world["commit"]("1.2.0")
    c4 = world["commit"]("1.3.0")
    world["results"].update({c4: "failed", c3: "failed", c2: "passed"})
    db.set_state("update_settings", {"auto": True, "window": "any"})
    _install_ok(u)
    assert u.check() == "updated"
    st = db.get_state("update")
    assert st["installed_version"] == "1.1.0" and st["installed_commit"] == c2[:7]
    assert "the newest version that passed" in st["tests_detail"] and c4[:7] in st["tests_detail"]
    assert [c[1] for c in world["calls"] if c[0] == "tests"] == [c4[:7], c3[:7], c2[:7]]


def test_a_commit_still_being_tested_is_waited_for_not_skipped(world):
    u, db = world["u"], world["db"]
    c2 = world["commit"]("1.1.0")
    c3 = world["commit"]("1.2.0")
    world["results"].update({c3: "running", c2: "passed"})
    db.set_state("update_settings", {"auto": True, "window": "any"})
    assert u.check() == "waiting_tests"  # would otherwise restart twice within the hour


def test_test_check_can_be_turned_off(world):
    u, db = world["u"], world["db"]
    c2 = world["commit"]("1.1.0")
    world["results"][c2] = "failed"
    db.set_state("update_settings", {"auto": True, "window": "any", "require_tests": False})
    _install_ok(u)
    assert u.check() == "updated"
    assert not any(c[0] == "tests" for c in world["calls"])


def test_stable_channel_follows_release_tags(world):
    u, db, origin = world["u"], world["db"], world["origin"]
    db.set_state("update_settings", {"auto": True, "window": "any", "channel": "stable"})
    world["commit"]("1.1.0")
    assert u.check() == "no_release"
    _git(origin, "tag", "v1.1.0")
    world["commit"]("1.2.0-dev")  # newer, but not released
    _install_ok(u)
    assert u.check() == "updated"
    assert db.get_state("update")["installed_version"] == "1.1.0"


def test_github_results_are_read_correctly():
    import urllib.error
    run = lambda name, status="completed", conclusion="success": {  # noqa: E731
        "name": name, "status": status, "conclusion": conclusion, "app": {"slug": "github-actions"}}
    repo = "https://github.com/kamranarshadstar/multiWan.git"
    seen = []

    def answer(data):
        return lambda url: seen.append(url) or data
    assert up.test_results(repo, "abc", answer({"check_runs": [run("tests (3.8)"), run("tests (3.13)")]}))[0] == "passed"
    assert seen[0] == "https://api.github.com/repos/kamranarshadstar/multiWan/commits/abc/check-runs?per_page=100"
    st, detail = up.test_results(repo, "abc", answer({"check_runs": [run("tests (3.8)", conclusion="failure"),
                                                                     run("tests (3.13)", "in_progress", None)]}))
    assert st == "failed" and "tests (3.8)" in detail
    assert up.test_results(repo, "abc", answer({"check_runs": [run("a"), run("b", "queued", None)]}))[0] == "running"
    assert up.test_results(repo, "abc", answer({"check_runs": []}))[0] == "none"
    other = {"name": "x", "status": "completed", "conclusion": "failure", "app": {"slug": "some-other-app"}}
    assert up.test_results(repo, "abc", answer({"check_runs": [run("tests"), other]}))[0] == "passed"  # only ours count

    def http(code):
        def f(url):
            raise urllib.error.HTTPError(url, code, "x", {}, None)
        return f
    assert up.test_results(repo, "abc", http(404)) == ("unknown", "GitHub did not show test results (is the repository private?)")
    assert "limit" in up.test_results(repo, "abc", http(403))[1]
    assert up.test_results(repo, "abc", lambda u: (_ for _ in ()).throw(OSError("offline")))[0] == "unknown"
    assert up.test_results("https://gitlab.com/u/r.git", "abc", answer({}))[0] == "unknown"
    assert up.github_repo("https://github.com/u/r") == ("u", "r") and up.github_repo("https://github.com/u/r.git/") == ("u", "r")
