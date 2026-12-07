import json
import os
import re

import multiwan
from multiwan.version import build_info, version_string

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_pyproject_and_package_versions_match():
    text = open(os.path.join(ROOT, "pyproject.toml")).read()
    assert re.search(r'^version = "([^"]+)"', text, re.M).group(1) == multiwan.__version__


def test_changelog_has_current_version():
    assert f"## {multiwan.__version__}" in open(os.path.join(ROOT, "CHANGELOG.md")).read()


def test_build_file_wins(tmp_path):
    f = tmp_path / "BUILD.json"
    f.write_text(json.dumps({"commit": "abc1234", "branch": "main", "dirty": False,
                             "commit_date": "2026-12-06T23:00:00+00:00", "installed_at": "2026-12-07T00:00:00+00:00"}))
    info = build_info(str(f))
    assert info["version"] == multiwan.__version__ and info["commit"] == "abc1234"
    assert version_string(info) == f"v{multiwan.__version__} (abc1234)"
    assert version_string(dict(info, dirty=True)).endswith("+local changes)")


def test_falls_back_to_git_or_unknown(tmp_path):
    info = build_info(str(tmp_path / "missing.json"))
    assert info["version"] == multiwan.__version__
    assert info["commit"] == "" or re.fullmatch(r"[0-9a-f]{4,40}", info["commit"])


def test_install_sh_exits_zero_at_the_end():
    """A trailing `[ test ] && cmd` makes the script exit 1 when the test is false, so
    'sudo ./install.sh && git push' never pushes and the updater rolls back a good install."""
    lines = [l.strip() for l in open(os.path.join(ROOT, "install.sh")) if l.strip() and not l.strip().startswith("#")]
    assert lines[-1] == "exit 0"
