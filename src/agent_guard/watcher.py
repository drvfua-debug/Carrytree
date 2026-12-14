"""Independent watcher: event debounce plus periodic fast and content-hash reconcile."""

from __future__ import annotations

import hashlib
import os
import signal
import stat
import threading
import time
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .errors import ConflictError, GuardError, SourceMissing
from .locks import watcher_instance_lock, workspace_lock
from .paths import canonical_json_bytes, collision_key
from .policy import classify_basename
from .service import AgentGuard


class WatchState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.generations: dict[str, int] = {}
        self.pending_since: dict[str, float] = {}
        self.last_event: dict[str, float] = {}
        self.last_attempt: dict[str, float] = {}
        self.signatures: dict[str, str] = {}
        self.scheduled: set[str] = set()

    def changed(self, workspace_id: str) -> None:
        now = time.monotonic()
        with self.lock:
            self.generations[workspace_id] = self.generations.get(workspace_id, 0) + 1
            self.pending_since.setdefault(workspace_id, now)
            self.last_event[workspace_id] = now

    def generation(self, workspace_id: str) -> int:
        with self.lock:
            return self.generations.get(workspace_id, 0)


class _Handler(FileSystemEventHandler):
    def __init__(self, workspace_id: str, state: WatchState) -> None:
        self.workspace_id = workspace_id
        self.state = state

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.event_type in {"opened", "closed_no_write"}:
            return
        self.state.changed(self.workspace_id)


def _fast_signature(root: Path, extra_excludes: tuple[str, ...]) -> str:
    if root.is_symlink() or not root.is_dir():
        raise SourceMissing("workspace source is missing")
    result: list[tuple[str, int, int, int, int, str]] = []
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(
                os.scandir(current), key=lambda entry: collision_key(entry.name), reverse=True
            )
        except OSError as exc:
            raise GuardError(
                "watcher could not read a workspace directory", code="SOURCE_READ_FAILED"
            ) from exc
        for entry in entries:
            path = Path(entry.path)
            relative = path.relative_to(root).as_posix()
            try:
                symlink = entry.is_symlink()
                is_dir = entry.is_dir(follow_symlinks=False) if not symlink else False
                if classify_basename(
                    entry.name, is_directory=is_dir, extra_excludes=extra_excludes
                ).excluded:
                    continue
                if symlink:
                    result.append((relative, -1, 0, 0, 0, "symlink"))
                    continue
                info = entry.stat(follow_symlinks=False)
                if getattr(info, "st_file_attributes", 0) & getattr(
                    stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
                ):
                    result.append((relative, -1, 0, 0, 0, "reparse"))
                    continue
                if is_dir:
                    result.append(
                        (
                            relative + "/",
                            info.st_ino,
                            info.st_mtime_ns,
                            info.st_ctime_ns,
                            info.st_dev,
                            "dir",
                        )
                    )
                    stack.append(path)
                elif stat.S_ISREG(info.st_mode):
                    result.append(
                        (
                            relative,
                            info.st_ino,
                            info.st_size,
                            info.st_mtime_ns,
                            info.st_ctime_ns,
                            "file",
                        )
                    )
            except OSError as exc:
                raise GuardError(
                    "watcher could not inspect a workspace entry", code="SOURCE_READ_FAILED"
                ) from exc
    result.sort(key=lambda item: collision_key(item[0]))
    return hashlib.sha256(canonical_json_bytes(result)).hexdigest()


def run_watcher(guard: AgentGuard) -> None:
    stop = threading.Event()
    observer = Observer(timeout=1.0)
    state = WatchState()
    registered = guard.catalog.workspaces(enabled_only=True)
    scheduled_roots: dict[str, Path] = {}
    watcher_lock = watcher_instance_lock(guard.data_dir)
    try:
        watcher_lock.__enter__()
    except ConflictError:
        raise GuardError(
            "an Agent Guard watcher already holds the instance lock",
            code="WATCHER_ALREADY_RUNNING",
            exit_code=3,
        ) from None

    def schedule_workspaces() -> None:
        for workspace in guard.catalog.workspaces(enabled_only=True):
            workspace_id = workspace["id"]
            raw = workspace.get("canonical_root")
            if not raw:
                continue
            root = Path(raw)
            if root.is_symlink() or not root.is_dir():
                guard.catalog.record_event(
                    "workspace_source_missing",
                    workspace_id=workspace_id,
                    details={"error_code": "SOURCE_MISSING"},
                )
                continue
            if workspace_id in state.scheduled:
                continue
            try:
                observer.schedule(_Handler(workspace_id, state), str(root), recursive=True)
                state.scheduled.add(workspace_id)
                scheduled_roots[workspace_id] = root
                policy = workspace["policy"]
                state.signatures[workspace_id] = _fast_signature(
                    root, tuple(policy.get("extra_excludes", []))
                )
            except OSError:
                guard.catalog.record_event(
                    "watch_schedule_failed",
                    workspace_id=workspace_id,
                    details={"error_code": "WATCH_SCHEDULE_FAILED"},
                )

    def generation_provider(workspace_id: str) -> int:
        return state.generation(workspace_id)

    def stop_handler(_signum: int, _frame: Any) -> None:
        stop.set()

    previous_handlers: dict[int, Any] = {}
    worker_stop = threading.Event()
    worker_thread: threading.Thread | None = None
    stop_file = guard.data_dir / "runtime" / "stop-watcher"
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, stop_handler)

    try:
        schedule_workspaces()
        observer.start()
        guard.catalog.heartbeat(pid=os.getpid(), status="RUNNING")
        for workspace in registered:
            if workspace["canonical_root"] and not guard.catalog.latest_verified(workspace["id"]):
                guard.catalog.add_job(
                    "checkpoint",
                    workspace["id"],
                    {"reason": "watcher initial reconciliation"},
                    limit=guard.config.watch.queue_limit,
                )

        def worker() -> None:
            while not worker_stop.is_set():
                try:
                    processed = guard.process_one_job(generation_provider)
                except Exception:
                    guard.catalog.record_event(
                        "watcher_worker_failed", details={"error_code": "UNEXPECTED_FAILURE"}
                    )
                    processed = False
                if not processed:
                    worker_stop.wait(0.4)

        worker_thread = threading.Thread(target=worker, name="agent-guard-jobs", daemon=True)
        worker_thread.start()
        last_reconcile = time.monotonic()
        last_full = last_reconcile
        last_heartbeat = 0.0
        while not stop.wait(0.5):
            if stop_file.exists():
                stop_file.unlink(missing_ok=True)
                stop.set()
                continue
            current = time.monotonic()
            if current - last_heartbeat >= guard.config.watch.heartbeat_seconds:
                guard.catalog.heartbeat(pid=os.getpid(), status="RUNNING")
                last_heartbeat = current
            schedule_workspaces()
            with state.lock:
                due: list[tuple[str, str]] = []
                for workspace_id, first in list(state.pending_since.items()):
                    last = state.last_event.get(workspace_id, first)
                    if current - last >= guard.config.watch.idle_seconds:
                        due.append((workspace_id, "idle debounce"))
                    elif current - first >= guard.config.watch.max_attempt_interval_seconds:
                        due.append((workspace_id, "maximum change interval"))
                for workspace_id, _reason in due:
                    state.pending_since.pop(workspace_id, None)
                    state.last_event.pop(workspace_id, None)
                    state.last_attempt[workspace_id] = current
            for workspace_id, reason in due:
                try:
                    guard.request_checkpoint(workspace_id, reason=f"watcher: {reason}")
                except GuardError as exc:
                    guard.catalog.record_event(
                        "watch_checkpoint_queue_failed",
                        workspace_id=workspace_id,
                        details={"error_code": exc.code},
                    )

            if current - last_reconcile >= guard.config.watch.reconcile_seconds:
                for workspace in guard.catalog.workspaces(enabled_only=True):
                    workspace_id = workspace["id"]
                    root_value = workspace.get("canonical_root")
                    if not root_value:
                        continue
                    root = Path(root_value)
                    try:
                        signature = _fast_signature(
                            root, tuple(workspace["policy"].get("extra_excludes", []))
                        )
                    except GuardError as exc:
                        guard.catalog.record_event(
                            "reconcile_failed",
                            workspace_id=workspace_id,
                            details={"error_code": exc.code},
                        )
                        continue
                    previous = state.signatures.get(workspace_id)
                    state.signatures[workspace_id] = signature
                    if previous is not None and previous != signature:
                        state.changed(workspace_id)
                last_reconcile = current

            if current - last_full >= guard.config.watch.full_hash_reconcile_seconds:
                for workspace in guard.catalog.workspaces(enabled_only=True):
                    workspace_id = workspace["id"]
                    if not workspace.get("canonical_root"):
                        continue
                    try:
                        with workspace_lock(guard.data_dir, workspace_id, timeout=0.0):
                            preview = guard.inspect_workspace(workspace_id)
                        latest = guard.catalog.latest_verified(workspace_id)
                        revision = guard.catalog.task_state_revision(workspace_id)
                        if (
                            not latest
                            or latest["manifest_sha256"] != preview["manifest_sha256"]
                            or latest["state_revision"] != (revision or None)
                        ):
                            guard.request_checkpoint(
                                workspace_id, reason="watcher full hash reconcile"
                            )
                    except GuardError as exc:
                        if exc.code not in {"LOCK_BUSY", "SOURCE_MISSING"}:
                            guard.catalog.record_event(
                                "full_hash_reconcile_failed",
                                workspace_id=workspace_id,
                                details={"error_code": exc.code},
                            )
                last_full = current
    finally:
        stop.set()
        worker_stop.set()
        if worker_thread is not None:
            worker_thread.join()
        try:
            guard.catalog.heartbeat(pid=os.getpid(), status="STOPPED")
        except Exception:
            pass
        try:
            observer.stop()
            observer.join(timeout=5.0)
        except Exception:
            pass
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)
        watcher_lock.__exit__(None, None, None)
