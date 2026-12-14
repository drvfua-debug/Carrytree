"""SQLite search index. Every transaction is short; restic never runs in one."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .errors import ConflictError, InputError, PrerequisiteError

SCHEMA_VERSION = 1


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class Catalog:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.path = data_dir / "catalog.sqlite"

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        try:
            yield connection
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connect() as db:
            version = int(db.execute("PRAGMA user_version").fetchone()[0])
            if version not in (0, SCHEMA_VERSION):
                raise PrerequisiteError(
                    f"catalog schema version {version} is unsupported",
                    code="CATALOG_SCHEMA_UNSUPPORTED",
                )
            if version == SCHEMA_VERSION:
                return
            try:
                db.executescript(
                    """
                    BEGIN IMMEDIATE;
                    CREATE TABLE IF NOT EXISTS workspaces (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        canonical_root TEXT,
                        kind TEXT NOT NULL CHECK(kind IN ('local','shared-local','remote_bundle','recovered')),
                        policy_json TEXT NOT NULL,
                        enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS checkpoints (
                        id TEXT PRIMARY KEY,
                        workspace_id TEXT NOT NULL,
                        phase TEXT NOT NULL,
                        snapshot_id TEXT,
                        capture_at TEXT,
                        manifest_sha256 TEXT,
                        state_revision INTEGER,
                        needs_review INTEGER NOT NULL DEFAULT 0 CHECK(needs_review IN (0,1)),
                        error_code TEXT,
                        metadata_json TEXT,
                        manifest_json TEXT,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY(workspace_id) REFERENCES workspaces(id)
                    );
                    CREATE INDEX IF NOT EXISTS checkpoints_workspace_time
                        ON checkpoints(workspace_id, capture_at DESC);
                    CREATE TABLE IF NOT EXISTS task_states (
                        workspace_id TEXT NOT NULL,
                        revision INTEGER NOT NULL,
                        state_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY(workspace_id, revision),
                        FOREIGN KEY(workspace_id) REFERENCES workspaces(id)
                    );
                    CREATE TABLE IF NOT EXISTS receipts (
                        id TEXT PRIMARY KEY,
                        checkpoint_id TEXT NOT NULL,
                        receipt_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY(checkpoint_id) REFERENCES checkpoints(id)
                    );
                    CREATE TABLE IF NOT EXISTS jobs (
                        id TEXT PRIMARY KEY,
                        kind TEXT NOT NULL,
                        workspace_id TEXT,
                        status TEXT NOT NULL,
                        request_json TEXT NOT NULL,
                        result_json TEXT,
                        error_code TEXT,
                        started_at TEXT,
                        finished_at TEXT,
                        created_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS jobs_pending ON jobs(status, created_at);
                    CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        workspace_id TEXT,
                        kind TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        safe_details_json TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS bundle_imports (
                        checkpoint_id TEXT PRIMARY KEY,
                        bundle_sha256 TEXT NOT NULL,
                        workspace_id TEXT NOT NULL,
                        imported_at TEXT NOT NULL
                    );
                    PRAGMA user_version=1;
                    COMMIT;
                    """
                )
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def create_workspace(
        self,
        *,
        workspace_id: str,
        name: str,
        canonical_root: str | None,
        kind: str,
        policy: dict[str, Any] | None = None,
        enabled: bool = True,
    ) -> None:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "INSERT INTO workspaces(id,name,canonical_root,kind,policy_json,enabled,created_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (
                        workspace_id,
                        name,
                        canonical_root,
                        kind,
                        json.dumps(policy or {"extra_excludes": []}, sort_keys=True),
                        int(enabled),
                        utc_now(),
                    ),
                )
                db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                db.execute("ROLLBACK")
                raise ConflictError("workspace ID already exists", code="WORKSPACE_EXISTS") from exc
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def workspace(self, workspace_id: str) -> dict[str, Any]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM workspaces WHERE id=?", (workspace_id,)).fetchone()
        if row is None:
            raise InputError("workspace was not found", code="WORKSPACE_NOT_FOUND")
        result = dict(row)
        result["policy"] = json.loads(result.pop("policy_json"))
        result["enabled"] = bool(result["enabled"])
        return result

    def workspaces(self, *, enabled_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM workspaces"
        if enabled_only:
            query += " WHERE enabled=1"
        query += " ORDER BY created_at,id"
        with self.connect() as db:
            rows = db.execute(query).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["policy"] = json.loads(item.pop("policy_json"))
            item["enabled"] = bool(item["enabled"])
            result.append(item)
        return result

    def task_state(self, workspace_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT state_json FROM task_states WHERE workspace_id=? ORDER BY revision DESC LIMIT 1",
                (workspace_id,),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def task_state_revision(self, workspace_id: str) -> int:
        state = self.task_state(workspace_id)
        return int(state["revision"]) if state else 0

    def put_task_state(self, state: dict[str, Any], expected_revision: int) -> dict[str, Any]:
        workspace_id = state["workspace_id"]
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT MAX(revision) FROM task_states WHERE workspace_id=?", (workspace_id,)
                ).fetchone()
                current = int(row[0] or 0)
                if current != expected_revision:
                    raise ConflictError(
                        f"stale TaskState revision; current revision is {current}",
                        code="STALE_REVISION",
                    )
                if int(state["revision"]) != current + 1:
                    raise ConflictError(
                        "TaskState revision must increase by exactly one", code="STALE_REVISION"
                    )
                created = utc_now()
                db.execute(
                    "INSERT INTO task_states(workspace_id,revision,state_json,created_at) VALUES(?,?,?,?)",
                    (
                        workspace_id,
                        state["revision"],
                        json.dumps(state, ensure_ascii=False, sort_keys=True),
                        created,
                    ),
                )
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        return state

    def add_checkpoint(
        self, checkpoint_id: str, workspace_id: str, *, phase: str = "PREPARING"
    ) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO checkpoints(id,workspace_id,phase,updated_at) VALUES(?,?,?,?)",
                (checkpoint_id, workspace_id, phase, utc_now()),
            )

    def update_checkpoint(
        self,
        checkpoint_id: str,
        *,
        phase: str,
        snapshot_id: str | None = None,
        capture_at: str | None = None,
        manifest_sha256: str | None = None,
        state_revision: int | None = None,
        needs_review: bool | None = None,
        error_code: str | None = None,
        metadata: dict[str, Any] | None = None,
        manifest: dict[str, Any] | None = None,
    ) -> None:
        fields = ["phase=?", "updated_at=?"]
        values: list[Any] = [phase, utc_now()]
        for column, value in (
            ("snapshot_id", snapshot_id),
            ("capture_at", capture_at),
            ("manifest_sha256", manifest_sha256),
            ("state_revision", state_revision),
            ("error_code", error_code),
        ):
            if value is not None:
                fields.append(f"{column}=?")
                values.append(value)
        if needs_review is not None:
            fields.append("needs_review=?")
            values.append(int(needs_review))
        if metadata is not None:
            fields.append("metadata_json=?")
            values.append(json.dumps(metadata, ensure_ascii=False, sort_keys=True))
        if manifest is not None:
            fields.append("manifest_json=?")
            values.append(json.dumps(manifest, ensure_ascii=False, sort_keys=True))
        values.append(checkpoint_id)
        with self.connect() as db:
            db.execute(f"UPDATE checkpoints SET {','.join(fields)} WHERE id=?", values)

    def checkpoint(self, checkpoint_id: str) -> dict[str, Any]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM checkpoints WHERE id=?", (checkpoint_id,)).fetchone()
        if row is None:
            raise InputError("checkpoint was not found", code="CHECKPOINT_NOT_FOUND")
        return self._checkpoint_row(row)

    def checkpoints(
        self, workspace_id: str | None = None, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise InputError("checkpoint list limit must be between 1 and 500")
        sql = "SELECT * FROM checkpoints"
        params: tuple[Any, ...] = ()
        if workspace_id is not None:
            sql += " WHERE workspace_id=?"
            params = (workspace_id,)
        sql += " ORDER BY capture_at DESC,updated_at DESC LIMIT ?"
        params += (limit,)
        with self.connect() as db:
            rows = db.execute(sql, params).fetchall()
        return [self._checkpoint_row(row) for row in rows]

    def latest_verified(self, workspace_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM checkpoints WHERE workspace_id=? AND phase='VERIFIED' "
                "ORDER BY capture_at DESC LIMIT 1",
                (workspace_id,),
            ).fetchone()
        return self._checkpoint_row(row) if row else None

    @staticmethod
    def _checkpoint_row(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        for name in ("metadata_json", "manifest_json"):
            key = name.removesuffix("_json")
            result[key] = json.loads(result.pop(name)) if result.get(name) else None
        result["needs_review"] = bool(result["needs_review"])
        return result

    def put_receipt(self, receipt: dict[str, Any]) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO receipts(id,checkpoint_id,receipt_json,created_at) VALUES(?,?,?,?)",
                (
                    receipt["receipt_id"],
                    receipt["checkpoint_id"],
                    json.dumps(receipt, ensure_ascii=False, sort_keys=True),
                    utc_now(),
                ),
            )

    def receipt(self, checkpoint_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT receipt_json FROM receipts WHERE checkpoint_id=? ORDER BY created_at DESC LIMIT 1",
                (checkpoint_id,),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def record_event(
        self, kind: str, *, workspace_id: str | None = None, details: dict[str, Any] | None = None
    ) -> None:
        safe = details or {}
        # Event callers are limited to codes, counts and phase strings; never pass file contents.
        with self.connect() as db:
            db.execute(
                "INSERT INTO events(workspace_id,kind,created_at,safe_details_json) VALUES(?,?,?,?)",
                (workspace_id, kind, utc_now(), json.dumps(safe, sort_keys=True)),
            )

    def add_job(
        self, kind: str, workspace_id: str | None, request: dict[str, Any], *, limit: int
    ) -> str:
        import uuid

        job_id = str(uuid.uuid4())
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                count = db.execute(
                    "SELECT COUNT(*) FROM jobs WHERE status IN ('QUEUED','RUNNING')"
                ).fetchone()[0]
                if int(count) >= limit:
                    raise ConflictError("watcher queue is full", code="QUEUE_FULL")
                db.execute(
                    "INSERT INTO jobs(id,kind,workspace_id,status,request_json,created_at) VALUES(?,?,?,?,?,?)",
                    (job_id, kind, workspace_id, "QUEUED", json.dumps(request), utc_now()),
                )
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        return job_id

    def claim_next_job(self) -> dict[str, Any] | None:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT * FROM jobs WHERE status='QUEUED' ORDER BY created_at,id LIMIT 1"
                ).fetchone()
                if row is None:
                    db.execute("COMMIT")
                    return None
                now = utc_now()
                db.execute(
                    "UPDATE jobs SET status='RUNNING',started_at=? WHERE id=?", (now, row["id"])
                )
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        result = dict(row)
        result["request"] = json.loads(result.pop("request_json"))
        return result

    def finish_job(
        self,
        job_id: str,
        *,
        status: str,
        result: dict[str, Any] | None = None,
        error_code: str | None = None,
    ) -> None:
        if status not in {"SUCCEEDED", "FAILED", "DEGRADED"}:
            raise InputError("invalid job completion status")
        with self.connect() as db:
            db.execute(
                "UPDATE jobs SET status=?,result_json=?,error_code=?,finished_at=? WHERE id=?",
                (
                    status,
                    json.dumps(result, ensure_ascii=False) if result is not None else None,
                    error_code,
                    utc_now(),
                    job_id,
                ),
            )

    def job(self, job_id: str) -> dict[str, Any]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            raise InputError("job was not found", code="JOB_NOT_FOUND")
        result = dict(row)
        for old, new in (("request_json", "request"), ("result_json", "result")):
            result[new] = json.loads(result.pop(old)) if result.get(old) else None
        return result

    def heartbeat(self, *, pid: int, status: str) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO meta(key,value) VALUES('watcher_heartbeat',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps({"pid": pid, "at": utc_now(), "status": status}),),
            )

    def watcher_heartbeat(self) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute("SELECT value FROM meta WHERE key='watcher_heartbeat'").fetchone()
        return json.loads(row[0]) if row else None

    def remember_bundle_import(
        self, checkpoint_id: str, bundle_sha256: str, workspace_id: str
    ) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO bundle_imports(checkpoint_id,bundle_sha256,workspace_id,imported_at) VALUES(?,?,?,?)",
                (checkpoint_id, bundle_sha256, workspace_id, utc_now()),
            )

    def bundle_import(self, checkpoint_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM bundle_imports WHERE checkpoint_id=?", (checkpoint_id,)
            ).fetchone()
        return dict(row) if row else None

    def backup_database(self, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as source:
            target = sqlite3.connect(destination)
            try:
                source.backup(target)
                target.commit()
            finally:
                target.close()
        if os.name != "nt":
            destination.chmod(0o600)

    def add_recovered_checkpoint(
        self, metadata: dict[str, Any], manifest: dict[str, Any], snapshot_id: str
    ) -> None:
        workspace_id = metadata["workspace_id"]
        try:
            self.create_workspace(
                workspace_id=workspace_id,
                name=f"Recovered {workspace_id[:8]}",
                canonical_root=None,
                kind="recovered",
                enabled=False,
            )
        except ConflictError:
            pass
        self.add_checkpoint(metadata["checkpoint_id"], workspace_id, phase="VERIFIED")
        self.update_checkpoint(
            metadata["checkpoint_id"],
            phase="VERIFIED",
            snapshot_id=snapshot_id,
            capture_at=metadata["captured_at"],
            manifest_sha256=metadata["manifest_sha256"],
            state_revision=metadata["task_revision"],
            needs_review=metadata["needs_review"],
            metadata=metadata,
            manifest=manifest,
        )
