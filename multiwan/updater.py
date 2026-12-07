"""Automatic updates from GitHub, with verification and automatic rollback.

Run by ``multiwan-update.timer`` (hourly) as ``python3 -m multiwan.updater``:

1. fetch the branch (``main``) of the repository the router was installed from into its own
   clone, /var/lib/multiwan/src (your working copy is never touched);
2. compare with the installed commit (BUILD.json). Only *forward* updates are installed:
   the installed commit must be an ancestor of GitHub's. A build installed from unpushed
   local commits, or a GitHub branch that went backwards, is never "updated";
3. if newer, and automatic updates are on, and it is inside the update window (default
   03:00-05:00, because restarting MultiWAN drops the Wi-Fi uplinks for ~30 s), or an
   install was requested from the Web UI:
   - check the new code: every module compiles and imports; the test suite passes if
     pytest is installed;
   - back up the installed code and service file;
   - run the new ``install.sh``;
   - verify: the service stays up and the Web UI answers with the new commit within
     ``VERIFY_SEC``. Otherwise restore the backup, restart, and never retry that commit.

Progress and results go to the ``state`` table (key ``update``), shown in the Web UI.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from .db import Database
from .version import BUILD_FILE, build_info, public_https_url  # noqa: F401 (used by install.sh)

STATE_DIR = "/var/lib/multiwan"
SRC_DIR = os.path.join(STATE_DIR, "src")
BACKUP_DIR = os.path.join(STATE_DIR, "rollback")
LOG_FILE = os.path.join(STATE_DIR, "update.log")
NOW_FLAG = os.path.join(STATE_DIR, "update_now")
INSTALL_DIR = "/opt/multiwan"
UNIT_DIR = "/etc/systemd/system"
UNITS = ("multiwan.service", "multiwan-update.service", "multiwan-update.timer")
DB_PATH = os.path.join(STATE_DIR, "multiwan.db")
CONFIG_PATH = "/etc/multiwan/multiwan.json"
VERIFY_SEC = 150
DEFAULT_SETTINGS = {"auto": True, "window": "03:00-05:00", "branch": "main"}

_GIT_ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/true", "LC_ALL": "C"}


# ------------------------------------------------------------------ helpers
def in_window(window: str, now: Optional[datetime] = None) -> bool:
    """'03:00-05:00' (may wrap midnight). Empty or 'any' = always."""
    window = (window or "").strip().lower()
    if window in ("", "any", "always"):
        return True
    m = re.fullmatch(r"(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})", window)
    if not m:
        return False
    a = int(m.group(1)) * 60 + int(m.group(2))
    b = int(m.group(3)) * 60 + int(m.group(4))
    now = now or datetime.now()
    t = now.hour * 60 + now.minute
    return a <= t < b if a <= b else (t >= a or t < b)


def valid_window(window: str) -> bool:
    w = (window or "").strip().lower()
    if w in ("", "any", "always"):
        return True
    m = re.fullmatch(r"(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})", w)
    return bool(m) and int(m.group(1)) < 24 and int(m.group(3)) < 24 and int(m.group(2)) < 60 \
        and int(m.group(4)) < 60


def settings(db: Database) -> Dict[str, object]:
    s = dict(DEFAULT_SETTINGS)
    s.update(db.get_state("update_settings", {}) or {})
    return s


class Updater:
    def __init__(self, db: Database, log_path: str = LOG_FILE) -> None:
        self.db = db
        self.log_path = log_path
        self.status: Dict[str, object] = dict(db.get_state("update", {}) or {})

    # -- bookkeeping -------------------------------------------------------
    def say(self, msg: str) -> None:
        line = f"{datetime.now().isoformat(timespec='seconds')} {msg}"
        print(line, flush=True)
        try:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass

    def publish(self, **kw: object) -> None:
        self.status.update(kw)
        self.db.set_state("update", self.status)

    def event(self, level: str, msg: str) -> None:
        self.say(msg)
        self.db.log(level, "update", msg)

    def run(self, args: List[str], cwd: Optional[str] = None, timeout: int = 300,
            env: Optional[Dict[str, str]] = None) -> Tuple[int, str]:
        e = dict(os.environ, **_GIT_ENV, **(env or {}))
        try:
            p = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=e)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 1, str(exc)
        return p.returncode, (p.stdout + p.stderr).strip()

    def git(self, *args: str, timeout: int = 120) -> Tuple[int, str]:
        return self.run(["git", "-c", "safe.directory=*", "-C", SRC_DIR, *args], timeout=timeout)

    # -- steps ---------------------------------------------------------------
    def fetch(self, repo: str, branch: str) -> Optional[str]:
        """Bring SRC_DIR to the tip of ``branch``; return its full commit id."""
        if not os.path.isdir(os.path.join(SRC_DIR, ".git")):
            shutil.rmtree(SRC_DIR, ignore_errors=True)
            rc, out = self.run(["git", "clone", "--quiet", "--branch", branch, repo, SRC_DIR], timeout=300)
            if rc:
                self.publish(result="error", message=f"could not download from {repo}: {out[-300:]}")
                return None
        else:
            self.git("remote", "set-url", "origin", repo)
            rc, out = self.git("fetch", "--quiet", "--force", "origin",
                               f"+refs/heads/{branch}:refs/remotes/origin/{branch}", timeout=300)
            if rc:
                self.publish(result="error", message=f"could not reach {repo}: {out[-300:]}")
                return None
        rc, out = self.git("rev-parse", f"refs/remotes/origin/{branch}")
        return out.strip() if rc == 0 else None

    def latest_version(self, commit: str) -> str:
        rc, out = self.git("show", f"{commit}:multiwan/__init__.py")
        m = re.search(r'__version__\s*=\s*"([^"]+)"', out) if rc == 0 else None
        return m.group(1) if m else "?"

    def changes(self, old: str, new: str) -> List[str]:
        rc, out = self.git("log", "--format=%h %s", "--max-count=30", f"{old}..{new}")
        return out.splitlines() if rc == 0 and out else []

    def is_forward(self, installed: str, latest: str) -> bool:
        rc, _ = self.git("merge-base", "--is-ancestor", installed, latest)
        return rc == 0

    def verify_candidate(self, commit: str) -> Tuple[bool, str]:
        rc, out = self.git("checkout", "--quiet", "--force", commit)
        if rc:
            return False, f"checkout failed: {out[-300:]}"
        self.git("clean", "-fdxq")
        rc, out = self.run([sys.executable, "-m", "compileall", "-q", "multiwan"], cwd=SRC_DIR)
        if rc:
            return False, f"new code does not compile: {out[-500:]}"
        rc, out = self.run([sys.executable, "-c", "import multiwan.daemon, multiwan.web_ui, multiwan.updater"],
                           cwd=SRC_DIR, env={"PYTHONPATH": SRC_DIR})
        if rc:
            return False, f"new code does not import: {out[-500:]}"
        if not os.path.isfile(os.path.join(SRC_DIR, "install.sh")):
            return False, "install.sh missing in the new version"
        rc, _ = self.run([sys.executable, "-c", "import pytest"])
        if rc == 0 and os.path.isdir(os.path.join(SRC_DIR, "tests")):
            rc, out = self.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests"],
                               cwd=SRC_DIR, timeout=600, env={"PYTHONPATH": SRC_DIR})
            if rc:
                return False, f"tests failed: {out[-500:]}"
            return True, "compiles, imports and tests pass"
        return True, "compiles and imports (pytest not installed, tests skipped)"

    def backup(self) -> None:
        shutil.rmtree(BACKUP_DIR, ignore_errors=True)
        os.makedirs(BACKUP_DIR, mode=0o700)
        shutil.copytree(os.path.join(INSTALL_DIR, "multiwan"), os.path.join(BACKUP_DIR, "multiwan"), symlinks=True)
        for u in UNITS:
            if os.path.exists(os.path.join(UNIT_DIR, u)):
                shutil.copy2(os.path.join(UNIT_DIR, u), os.path.join(BACKUP_DIR, u))

    def restore(self) -> None:
        dst = os.path.join(INSTALL_DIR, "multiwan")
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(os.path.join(BACKUP_DIR, "multiwan"), dst, symlinks=True)
        for u in UNITS:
            if os.path.exists(os.path.join(BACKUP_DIR, u)):
                shutil.copy2(os.path.join(BACKUP_DIR, u), os.path.join(UNIT_DIR, u))
        self.run(["systemctl", "daemon-reload"])
        self.run(["systemctl", "restart", "multiwan.service"], timeout=90)

    def ui_url(self) -> Optional[str]:
        try:
            ip = open(os.path.join(STATE_DIR, "lan_cidr")).read().strip().split("/")[0]
        except OSError:
            return None
        port = 8080
        try:
            port = int(json.load(open(CONFIG_PATH)).get("ui_port", 8080))
        except (OSError, ValueError):
            pass
        return f"http://{ip}:{port}"

    def verify_running(self, commit: str) -> Tuple[bool, str]:
        """New daemon is up, stays up, and its Web UI reports the new commit."""
        deadline = time.time() + VERIFY_SEC
        short = commit[:7]
        seen_ok = 0.0
        last = "service did not start"
        while time.time() < deadline:
            time.sleep(5)
            rc, _ = self.run(["systemctl", "is-active", "--quiet", "multiwan.service"])
            if rc:
                last = "multiwan.service is not running"
                seen_ok = 0.0
                continue
            url = self.ui_url()
            if not url:
                last = "LAN address not known yet"
                continue
            try:
                with urllib.request.urlopen(url + "/api/version", timeout=5) as r:
                    got = json.load(r)
            except Exception as exc:  # not up yet
                last = f"Web UI not answering: {exc}"
                seen_ok = 0.0
                continue
            if not str(got.get("commit", "")).startswith(short):
                last = f"Web UI reports {got.get('commit')}, expected {short}"
                continue
            seen_ok = seen_ok or time.time()
            if time.time() - seen_ok >= 20:  # stayed healthy for 20 s (no crash loop)
                return True, "service running and Web UI answering with the new version"
        return False, last

    # -- main ----------------------------------------------------------------
    def check(self, install_now: bool = False, check_only: bool = False) -> str:
        cfg = settings(self.db)
        info = build_info(BUILD_FILE)
        installed = str(info.get("commit") or "")
        repo = public_https_url(str(info.get("repo") or ""))
        branch = str(cfg.get("branch") or "main")
        self.publish(checking=True, last_check=time.time(), installed_commit=installed,
                     installed_version=info.get("version"), repo=repo, branch=branch)
        try:
            if not repo:
                self.publish(result="error", message="installed without a GitHub address; run install.sh "
                                                     "from a git clone once to enable updates")
                return "error"
            latest = self.fetch(repo, branch)
            if not latest:
                return "error"
            version = self.latest_version(latest)
            self.publish(latest_commit=latest[:7], latest_version=version)
            if not installed:
                self.publish(result="error", message="installed build has no git commit recorded; "
                                                     "run install.sh from a git clone once")
                return "error"
            if latest.startswith(installed):
                self.publish(result="up_to_date", message="up to date", available=False, changes=[])
                return "up_to_date"
            if not self.is_forward(installed, latest):
                self.publish(result="ahead", available=False, changes=[],
                             message=f"installed build {installed} is not on GitHub {branch} "
                                     f"(newer local build, or not pushed yet); not updating")
                return "ahead"
            bad = (self.db.get_state("update_bad_commits", []) or [])
            self.publish(available=True, changes=self.changes(installed, latest))
            if latest[:7] in bad and not install_now:
                self.publish(result="blocked", message=f"{latest[:7]} failed to install before and was "
                                                       f"rolled back; waiting for a newer version")
                return "blocked"
            if check_only:
                self.publish(result="available", message=f"v{version} ({latest[:7]}) is available")
                return "available"
            if not install_now:
                if not cfg.get("auto"):
                    self.publish(result="available", message=f"v{version} ({latest[:7]}) is available; "
                                                             f"automatic updates are off")
                    return "available"
                if not in_window(str(cfg.get("window") or "")):
                    self.publish(result="available", message=f"v{version} ({latest[:7]}) is available; "
                                                             f"will install during {cfg.get('window')}")
                    return "available"
            return self.install(latest, version, installed)
        finally:
            self.publish(checking=False)

    def install(self, latest: str, version: str, installed: str) -> str:
        short = latest[:7]
        self.publish(result="installing", message=f"checking v{version} ({short})", started=time.time())
        ok, why = self.verify_candidate(latest)
        if not ok:
            self._mark_bad(short)
            self.publish(result="rejected", message=f"v{version} ({short}) not installed: {why}")
            self.event("warning", f"update to {short} rejected: {why}")
            return "rejected"
        self.event("info", f"installing update {installed} -> {short} (v{version}); {why}")
        self.publish(message=f"installing v{version} ({short}); Wi-Fi uplinks restart for ~30 s")
        self.backup()
        rc, out = self.run(["sh", os.path.join(SRC_DIR, "install.sh")], cwd=SRC_DIR, timeout=900,
                           env={"MULTIWAN_AUTO_UPDATE": "1"})
        self.say(out[-4000:])
        # What counts is whether the new version is running healthy; install.sh's exit code
        # alone is not enough to throw away a working install (or keep a broken one).
        ok, why = self.verify_running(latest)
        note = "" if rc == 0 else f" (install.sh reported exit {rc}: {out.strip().splitlines()[-1][:120] if out.strip() else ''})"
        if not ok and rc != 0:
            why = f"install.sh failed (exit {rc}) and {why}"
        if ok:
            if rc != 0:
                self.event("warning", f"install.sh for {short} exited {rc}, but the new version is running healthy; keeping it")
            self.publish(result="updated", message=f"updated to v{version} ({short}){note}", available=False,
                         installed_commit=short, installed_version=version, updated_at=time.time(), changes=[])
            self.event("info", f"update to v{version} ({short}) installed and verified: {why}")
            return "updated"
        self.event("error", f"update to {short} failed ({why}); rolling back to {installed}")
        self.restore()
        self._mark_bad(short)
        self.publish(result="rolled_back", message=f"v{version} ({short}) failed ({why}); "
                                                   f"rolled back to {installed}")
        return "rolled_back"

    def _mark_bad(self, short: str) -> None:
        bad = list(self.db.get_state("update_bad_commits", []) or [])
        if short not in bad:
            self.db.set_state("update_bad_commits", (bad + [short])[-20:])


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="multiwan-update", description=__doc__.split("\n\n")[0])
    ap.add_argument("--now", action="store_true", help="install an available update immediately")
    ap.add_argument("--check-only", action="store_true", help="only check, never install")
    args = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("run as root", file=sys.stderr)
        return 1
    os.makedirs(STATE_DIR, exist_ok=True)
    lock = open(os.path.join(STATE_DIR, "update.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("an update is already running")
        return 0
    now = args.now
    if os.path.exists(NOW_FLAG):  # "Install now" pressed in the Web UI
        now = True
        os.unlink(NOW_FLAG)
    db = Database(DB_PATH)
    db.init_schema()
    result = Updater(db).check(install_now=now, check_only=args.check_only)
    print(result)
    return 0 if result not in ("error", "rejected", "rolled_back") else 1


if __name__ == "__main__":
    raise SystemExit(main())
