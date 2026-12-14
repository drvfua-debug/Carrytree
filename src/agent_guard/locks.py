"""Cross-process lock files. Checkpoint order is workspace lock, then vault lock."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import portalocker

from .errors import ConflictError


@contextmanager
def _lock(path: Path, *, timeout: float) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = portalocker.Lock(str(path), mode="a", timeout=timeout)
    try:
        lock.acquire()
    except portalocker.exceptions.LockException as exc:
        raise ConflictError("Agent Guard operation is already running", code="LOCK_BUSY") from exc
    try:
        yield
    finally:
        lock.release()


@contextmanager
def workspace_lock(data_dir: Path, workspace_id: str, *, timeout: float = 0.0) -> Iterator[None]:
    with _lock(data_dir / "runtime" / "locks" / f"workspace-{workspace_id}.lock", timeout=timeout):
        yield


@contextmanager
def vault_lock(data_dir: Path, *, timeout: float = 0.0) -> Iterator[None]:
    with _lock(data_dir / "runtime" / "locks" / "vault.lock", timeout=timeout):
        yield


@contextmanager
def watcher_instance_lock(data_dir: Path) -> Iterator[None]:
    with _lock(data_dir / "runtime" / "locks" / "watcher.lock", timeout=0.0):
        yield
