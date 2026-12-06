"""Which build of MultiWAN is running.

The release number lives in ``multiwan/__init__.py`` (``__version__``). ``install.sh`` records
the exact git commit it installed from in ``BUILD.json`` next to this file; when running
straight from a git checkout (development, tests) the commit is read from git instead.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Dict

from . import __version__

PKG_DIR = os.path.dirname(os.path.abspath(__file__))
BUILD_FILE = os.path.join(PKG_DIR, "BUILD.json")


def _git(*args: str) -> str:
    try:
        res = subprocess.run(["git", "-C", os.path.dirname(PKG_DIR), *args],
                             capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return ""
    return res.stdout.strip() if res.returncode == 0 else ""


def public_https_url(url: str) -> str:
    """Normalise a git remote to an anonymous https URL (credentials are dropped, never
    stored). ``git@github.com:u/r.git`` -> ``https://github.com/u/r.git``; '' if unusable."""
    url = (url or "").strip()
    m = re.fullmatch(r"(?:ssh://)?git@([\w.-]+)[:/](.+)", url)
    if m:
        url = f"https://{m.group(1)}/{m.group(2)}"
    m = re.fullmatch(r"https://(?:[^@/]+@)?([\w.-]+(?::\d+)?)/([\w.\-/]+?)/?", url)
    if not m:
        return ""
    path = m.group(2)
    return f"https://{m.group(1)}/{path}"


def build_info(build_file: str = BUILD_FILE) -> Dict[str, object]:
    info: Dict[str, object] = {"version": __version__, "commit": "", "branch": "", "dirty": False,
                               "commit_date": "", "installed_at": "", "repo": ""}
    try:
        with open(build_file, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        info.update({k: data[k] for k in ("commit", "branch", "dirty", "commit_date", "installed_at", "repo") if k in data})
        return info
    except (OSError, ValueError):
        pass
    commit = _git("rev-parse", "--short", "HEAD")
    if commit:
        info.update(commit=commit, branch=_git("rev-parse", "--abbrev-ref", "HEAD"),
                    dirty=bool(_git("status", "--porcelain", "--untracked-files=no")),
                    commit_date=_git("log", "-1", "--format=%cI"),
                    repo=public_https_url(_git("remote", "get-url", "origin")))
    return info


def version_string(info: Dict[str, object]) -> str:
    s = f"v{info['version']}"
    if info.get("commit"):
        s += f" ({info['commit']}{'+local changes' if info.get('dirty') else ''})"
    return s
