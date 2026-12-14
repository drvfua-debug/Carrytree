"""Read a bounded amount of Git state without changing the source checkout."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any


def _git(root: Path, *args: str, timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", ""), "GIT_OPTIONAL_LOCKS": "0"}
    for key in ("HOME", "USERPROFILE", "SYSTEMROOT"):
        if os.environ.get(key):
            env[key] = os.environ[key]
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *args],
        cwd=root,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        shell=False,
    )


def inspect_git(root: Path) -> dict[str, Any]:
    info: dict[str, Any] = {
        "kind": "not_git",
        "head": None,
        "branch": None,
        "tracked_changes": None,
        "untracked_files": None,
    }
    try:
        toplevel = _git(root, "rev-parse", "--show-toplevel")
        if toplevel.returncode:
            return info
        info["kind"] = "git"
        head = _git(root, "rev-parse", "--verify", "HEAD^{commit}")
        if head.returncode == 0:
            info["head"] = head.stdout.strip()
        branch = _git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()
        status = _git(root, "status", "--porcelain=v1", "--untracked-files=all", timeout=30.0)
        if status.returncode == 0:
            tracked = 0
            untracked = 0
            for line in status.stdout.splitlines():
                if line.startswith("??"):
                    untracked += 1
                else:
                    tracked += 1
            info["tracked_changes"] = tracked
            info["untracked_files"] = untracked
        return info
    except (OSError, subprocess.TimeoutExpired):
        info["kind"] = "git_read_failed"
        return info
