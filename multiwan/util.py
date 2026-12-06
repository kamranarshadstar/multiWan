"""Command runner and small helpers shared by all modules."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Sequence

log = logging.getLogger("multiwan")


@dataclass
class CmdResult:
    rc: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.rc == 0


class Runner:
    """Executes external commands. In dry-run mode commands are recorded, not executed."""

    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.history: List[List[str]] = []

    def which(self, name: str) -> Optional[str]:
        found = shutil.which(name)
        if found:
            return found
        for d in ("/usr/sbin", "/sbin", "/usr/local/sbin"):
            p = os.path.join(d, name)
            if os.access(p, os.X_OK):
                return p
        return None

    def run(self, args: Sequence[str], input: Optional[str] = None, timeout: float = 30) -> CmdResult:
        args = [str(a) for a in args]
        self.history.append(args)
        if self.dry_run:
            log.debug("dry-run: %s", " ".join(args))
            return CmdResult(0, "", "")
        try:
            proc = subprocess.run(
                args, input=input, capture_output=True, text=True, timeout=timeout, check=False
            )
            return CmdResult(proc.returncode, proc.stdout, proc.stderr)
        except FileNotFoundError:
            return CmdResult(127, "", f"{args[0]}: command not found")
        except subprocess.TimeoutExpired:
            return CmdResult(124, "", f"{args[0]}: timed out after {timeout}s")


def read_file(path: str, default: str = "") -> str:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return default


def write_file(path: str, content: str, mode: int = 0o644) -> None:
    """Atomic write (tmp file + rename)."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.replace(tmp, path)


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def read_pidfile(path: str) -> int:
    try:
        return int(read_file(path, "0").split()[0])
    except (ValueError, IndexError):
        return 0
