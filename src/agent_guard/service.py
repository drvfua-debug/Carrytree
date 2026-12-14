"""Domain service used by CLI, watcher, local UI and MCP adapters."""

from __future__ import annotations

import json
import os
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .capture import CaptureArtifact, CaptureService
from .catalog import Catalog, utc_now
from .config import (
    CONFIG_NAME,
    keyring_store_initial,
    load_config,
    new_config,
    save_config,
)
from .errors import ConflictError, GuardError, InputError, PrerequisiteError
from .locks import vault_lock, watcher_instance_lock, workspace_lock
from .models import AppConfig, CheckpointMetadata, Manifest, Receipt
from .paths import (
    atomic_write,
    canonical_json_bytes,
    ensure_separate,
    is_within,
    overlaps,
    resolve_path,
    validate_new_restore_target,
)
from .restic_adapter import ResticAdapter
from .task_state import agent_state_update
from .verify import verify_payload, verify_workspace


def _private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise InputError("Agent Guard data directories must not be symlinks")
    if os.name != "nt":
        path.chmod(0o700)


def _iso_age_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return max(0.0, (datetime.now(UTC) - stamp).total_seconds())
    except ValueError:
        return None


def initialize_data_dir(
    data_dir: str | Path,
    *,
    password_file: str | Path | None = None,
    restic_executable: str | None = None,
) -> dict[str, Any]:
    candidate = Path(data_dir).expanduser()
    if not candidate.is_absolute():
        raise InputError("data directory must be an absolute path")
    if candidate.exists() and candidate.is_symlink():
        raise InputError("data directory must not be a symlink")
    root = candidate.resolve(strict=False)
    if root in {Path(root.anchor), Path.home().resolve(strict=False)}:
        raise InputError("refusing to initialize a system or home directory as Agent Guard data")
    _private_dir(root)
    config_file = root / CONFIG_NAME
    if config_file.exists():
        config = load_config(root)
        if (
            password_file is not None
            and str(Path(password_file).expanduser().resolve()) != config.password_file
        ):
            raise InputError("an existing vault credential cannot be replaced during init")
        if restic_executable is not None and config.restic_executable != restic_executable:
            config = config.model_copy(update={"restic_executable": restic_executable})
            save_config(root, config)
    else:
        existing = [entry for entry in root.iterdir()]
        if existing:
            raise InputError(
                "data directory is not empty and has no config.json; refusing to overwrite it"
            )
        config = new_config(root, password_file=password_file)
        if restic_executable:
            config = config.model_copy(update={"restic_executable": restic_executable})
        keyring_store_initial(config)
        for name in ("runtime", "staging", "receipts", "restores", "vaults"):
            _private_dir(root / name)
        save_config(root, config)

    for name in ("runtime", "staging", "receipts", "restores", "vaults"):
        _private_dir(root / name)
    catalog = Catalog(root)
    catalog.initialize()
    restic = ResticAdapter(config)
    if restic.repo.exists() and any(restic.repo.iterdir()):
        restic.check(read_data=False)
    else:
        restic.initialize()
    return {
        "data_dir": str(root),
        "restic_version": restic.version(),
        "credential_backend": config.credential_backend,
    }


def doctor(
    data_dir: str | Path | None = None, *, restic_executable: str | None = None
) -> dict[str, Any]:
    import platform
    import sys

    result: dict[str, Any] = {
        "status": "READY_WITH_LIMITATIONS",
        "python": platform.python_version(),
        "os": platform.platform(),
        "native_windows": os.name == "nt",
        "data_dir": str(Path(data_dir).expanduser().resolve(strict=False)) if data_dir else None,
        "restic": None,
        "credential_backend": "not_initialized",
        "notes": [],
    }
    if sys.version_info < (3, 12):  # noqa: UP036 — give direct-source launches a clear prerequisite result
        result["status"] = "BLOCKED"
        result["notes"].append("Python 3.12 or newer is required")
    executable = restic_executable or "restic"
    try:
        from .models import AppConfig

        # Doctor must not need a real data directory to check the binary version.
        dummy = AppConfig(data_dir=str(Path.cwd()), vault_id="doctor", restic_executable=executable)
        adapter = ResticAdapter(dummy)
        result["restic"] = adapter.version()
        adapter.require_tested_version()
    except GuardError as exc:
        result["status"] = "BLOCKED"
        result["notes"].append(exc.code)
    if data_dir is not None and (Path(data_dir).expanduser() / CONFIG_NAME).is_file():
        try:
            config = load_config(Path(data_dir).expanduser())
            result["credential_backend"] = config.credential_backend
            if config.credential_backend == "password_file":
                pw = Path(config.password_file or "")
                if not pw.is_file():
                    result["status"] = "BLOCKED"
                    result["notes"].append("configured password file is missing")
            else:
                from .config import keyring_backend_is_secure

                if not keyring_backend_is_secure():
                    result["status"] = "BLOCKED"
                    result["notes"].append("secure OS keyring is unavailable")
        except GuardError as exc:
            result["status"] = "BLOCKED"
            result["notes"].append(exc.code)
    if os.name != "nt":
        result["notes"].append("Windows native checks were not run on this operating system")
    return result


class AgentGuard:
    def __init__(self, data_dir: str | Path) -> None:
        self.data_dir = resolve_path(data_dir, must_exist=True)
        self.config: AppConfig = load_config(self.data_dir)
        self.catalog = Catalog(self.data_dir)
        self.catalog.initialize()
        self.restic = ResticAdapter(self.config)
        self.capture_service = CaptureService(self.catalog, self.data_dir, self.config)

    @classmethod
    def open(cls, data_dir: str | Path) -> AgentGuard:
        return cls(data_dir)

    def register_workspace(
        self, path: str | Path, name: str, *, kind: str = "local"
    ) -> dict[str, Any]:
        if kind not in {"local", "shared-local"}:
            raise InputError("workspace kind must be local or shared-local")
        if (
            not isinstance(name, str)
            or not name.strip()
            or len(name) > 200
            or any(ord(c) < 32 for c in name)
        ):
            raise InputError("workspace name must be 1–200 printable characters")
        raw = Path(path).expanduser()
        if not raw.is_absolute() or raw.is_symlink() or not raw.is_dir():
            raise InputError("workspace path must be an existing absolute directory, not a symlink")
        root = raw.resolve(strict=True)
        ensure_separate(root, self.data_dir)
        if root == Path(root.anchor) or root == Path.home().resolve(strict=False):
            raise InputError("register a project directory, not a filesystem or home root")
        if self.config.password_file and is_within(self.config.password_file, root):
            raise InputError("configured password file is inside the workspace being registered")
        for existing in self.catalog.workspaces(enabled_only=True):
            existing_root = existing.get("canonical_root")
            if existing_root and overlaps(root, existing_root):
                raise ConflictError(
                    "workspace overlaps another registered source", code="WORKSPACE_OVERLAP"
                )
        workspace_id = str(uuid.uuid4())
        self.catalog.create_workspace(
            workspace_id=workspace_id,
            name=name.strip(),
            canonical_root=str(root),
            kind=kind,
        )
        checkpoint = self.checkpoint(workspace_id, reason="initial workspace registration")
        return {"workspace": self.catalog.workspace(workspace_id), "initial_checkpoint": checkpoint}

    def inspect_workspace(self, workspace_id: str) -> dict[str, Any]:
        workspace = self.catalog.workspace(workspace_id)
        checkpoint_id = str(uuid.uuid4())
        artifact = self.capture_service.capture(workspace, checkpoint_id)
        try:
            return {
                "workspace_id": workspace_id,
                "name": workspace["name"],
                "canonical_root": workspace["canonical_root"],
                "files": len(artifact.manifest.files),
                "total_bytes": artifact.manifest.total_bytes,
                "manifest_sha256": artifact.manifest_sha256,
                "task_revision": artifact.metadata.task_revision,
                "excluded": [item.model_dump(mode="json") for item in artifact.manifest.excluded],
                "max_files": self.config.capture.max_files,
                "max_file_bytes": self.config.capture.max_file_bytes,
                "max_total_bytes": self.config.capture.max_total_bytes,
                "git": artifact.git_state,
            }
        finally:
            artifact.cleanup()

    def checkpoint(
        self,
        workspace_id: str,
        *,
        reason: str = "manual",
        generation: Any = None,
    ) -> dict[str, Any]:
        if not reason or len(reason) > 500:
            raise InputError("checkpoint reason must be 1–500 characters")
        workspace = self.catalog.workspace(workspace_id)
        checkpoint_id = str(uuid.uuid4())
        with workspace_lock(self.data_dir, workspace_id), vault_lock(self.data_dir):
            self.catalog.add_checkpoint(checkpoint_id, workspace_id)
            artifact: CaptureArtifact | None = None
            verify_dir = self.data_dir / "runtime" / "verify" / checkpoint_id
            snapshot_id: str | None = None
            try:
                artifact = self.capture_service.capture(
                    workspace, checkpoint_id, generation=generation
                )
                free = shutil.disk_usage(self.data_dir).free
                required_free = artifact.manifest.total_bytes * 2 + 16 * 1024 * 1024
                if free < required_free:
                    raise GuardError(
                        "insufficient free space for backup and separate verification",
                        code="INSUFFICIENT_SPACE",
                    )
                self.catalog.update_checkpoint(
                    checkpoint_id,
                    phase="CAPTURED",
                    capture_at=artifact.metadata.captured_at,
                    manifest_sha256=artifact.manifest_sha256,
                    state_revision=artifact.metadata.task_revision,
                    needs_review=artifact.metadata.needs_review,
                    metadata=artifact.metadata.model_dump(mode="json"),
                    manifest=artifact.manifest.model_dump(mode="json", exclude_none=True),
                )
                self.catalog.update_checkpoint(checkpoint_id, phase="BACKING_UP")
                summary = self.restic.backup(
                    "payload",
                    artifact.stage_dir,
                    workspace_id=workspace_id,
                    checkpoint_id=checkpoint_id,
                )
                snapshot_id = str(summary["snapshot_id"])
                matches = self.restic.snapshots_for_checkpoint(checkpoint_id)
                if len(matches) != 1 or matches[0].get("id") != snapshot_id:
                    raise GuardError(
                        "restic snapshot tag did not resolve to one exact snapshot",
                        code="SNAPSHOT_TAG_AMBIGUOUS",
                    )
                self.catalog.update_checkpoint(
                    checkpoint_id,
                    phase="COMMITTED",
                    snapshot_id=snapshot_id,
                )
                self.catalog.update_checkpoint(checkpoint_id, phase="VERIFYING")
                _private_dir(verify_dir.parent)
                self.restic.restore(snapshot_id, verify_dir, verify=True)
                verified = verify_payload(verify_dir, expected_checkpoint_id=checkpoint_id)
                if verified["manifest_sha256"] != artifact.manifest_sha256:
                    raise GuardError(
                        "restored manifest checksum differs from captured manifest",
                        code="MANIFEST_HASH_MISMATCH",
                    )
                verified_at = utc_now()
                self.catalog.update_checkpoint(checkpoint_id, phase="VERIFIED")
                metadata = artifact.metadata
                source_disk = Path(str(workspace["canonical_root"])).stat().st_dev
                data_disk = self.data_dir.stat().st_dev
                storage_domain = "same_disk" if source_disk == data_disk else "other_disk"
                receipt = Receipt(
                    schema_version=1,
                    receipt_id=str(uuid.uuid4()),
                    checkpoint_id=checkpoint_id,
                    workspace_id=workspace_id,
                    phase="VERIFIED",
                    coverage=metadata.coverage,
                    source_location=metadata.source_location,
                    storage_domain=storage_domain,
                    snapshot_id=snapshot_id,
                    manifest_sha256=artifact.manifest_sha256,
                    bundle_sha256=None,
                    destination_id="local-vault",
                    captured_at=metadata.captured_at,
                    received_at=verified_at,
                    verified_at=verified_at,
                    needs_review=metadata.needs_review,
                ).model_dump(mode="json")
                self.catalog.put_receipt(receipt)
                atomic_write(
                    self.data_dir / "receipts" / f"{checkpoint_id}.json",
                    (
                        json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
                    ).encode("utf-8"),
                )
                self.catalog.record_event(
                    "checkpoint_verified",
                    workspace_id=workspace_id,
                    details={
                        "checkpoint_id": checkpoint_id,
                        "file_count": verified["file_count"],
                        "reason": reason[:100],
                    },
                )
                return {
                    "checkpoint_id": checkpoint_id,
                    "workspace_id": workspace_id,
                    "snapshot_id": snapshot_id,
                    "manifest_sha256": artifact.manifest_sha256,
                    "phase": "VERIFIED",
                    "file_count": verified["file_count"],
                    "total_bytes": verified["total_bytes"],
                    "needs_review": metadata.needs_review,
                    "reason": reason,
                    "restic_version": self.restic.version(),
                }
            except GuardError as exc:
                phase = (
                    "PARTIAL"
                    if exc.code in {"RESTIC_PARTIAL_READ", "SOURCE_READ_FAILED"}
                    else "FAILED"
                )
                self.catalog.update_checkpoint(
                    checkpoint_id,
                    phase=phase,
                    snapshot_id=snapshot_id,
                    error_code=exc.code,
                )
                self.catalog.record_event(
                    "checkpoint_failed",
                    workspace_id=workspace_id,
                    details={"checkpoint_id": checkpoint_id, "error_code": exc.code},
                )
                raise
            except Exception as exc:
                self.catalog.update_checkpoint(
                    checkpoint_id,
                    phase="FAILED",
                    snapshot_id=snapshot_id,
                    error_code="UNEXPECTED_FAILURE",
                )
                self.catalog.record_event(
                    "checkpoint_failed",
                    workspace_id=workspace_id,
                    details={"checkpoint_id": checkpoint_id, "error_code": "UNEXPECTED_FAILURE"},
                )
                raise GuardError(
                    "checkpoint failed unexpectedly; the previous verified snapshot is retained",
                    code="UNEXPECTED_FAILURE",
                ) from exc
            finally:
                if artifact:
                    artifact.cleanup()
                if verify_dir.exists():
                    shutil.rmtree(verify_dir, ignore_errors=True)

    def _verified_checkpoint(self, checkpoint_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        record = self.catalog.checkpoint(checkpoint_id)
        if record["phase"] != "VERIFIED" or not record.get("snapshot_id"):
            raise GuardError(
                "checkpoint is not a verified restore candidate", code="CHECKPOINT_NOT_VERIFIED"
            )
        if not record.get("metadata") or not record.get("manifest"):
            raise GuardError(
                "catalog metadata is missing; rebuild the index from the vault",
                code="CATALOG_METADATA_MISSING",
            )
        return record, self.catalog.workspace(record["workspace_id"])

    def restore_plan(self, checkpoint_id: str, target: str | Path) -> dict[str, Any]:
        record, workspace = self._verified_checkpoint(checkpoint_id)
        root = workspace.get("canonical_root") or str(self.data_dir)
        destination = validate_new_restore_target(
            target, workspace_root=root, data_dir=self.data_dir
        )
        manifest = Manifest.model_validate(record["manifest"])
        receipt = self.catalog.receipt(checkpoint_id)
        return {
            "checkpoint_id": checkpoint_id,
            "snapshot_id": record["snapshot_id"],
            "phase": record["phase"],
            "to": str(destination),
            "workspace_subdirectory": "workspace",
            "file_count": len(manifest.files),
            "required_bytes": manifest.total_bytes,
            "excluded_count": len(manifest.excluded),
            "needs_review": record["needs_review"],
            "capture_at": record["capture_at"],
            "verified_at": (receipt or {}).get("verified_at"),
            "warning": "restore creates a separate directory and never writes to the registered source",
        }

    def restore_run(self, checkpoint_id: str, target: str | Path) -> dict[str, Any]:
        record, workspace = self._verified_checkpoint(checkpoint_id)
        source_root = workspace.get("canonical_root") or str(self.data_dir)
        destination = validate_new_restore_target(
            target, workspace_root=source_root, data_dir=self.data_dir
        )
        _private_dir(self.data_dir / "runtime" / "restore")
        temp = self.data_dir / "runtime" / "restore" / str(uuid.uuid4())
        partial = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.partial")
        with workspace_lock(self.data_dir, record["workspace_id"]), vault_lock(self.data_dir):
            try:
                self.restic.restore(record["snapshot_id"], temp, verify=True)
                details = verify_payload(temp, expected_checkpoint_id=checkpoint_id)
                source_payload = temp / "payload"
                manifest = Manifest.model_validate(details["manifest"])
                shutil.disk_usage(destination.parent)
                partial.mkdir(mode=0o700)
                out_workspace = partial / "workspace"
                shutil.copytree(source_payload / "workspace", out_workspace, symlinks=False)
                copy_result = verify_workspace(manifest, out_workspace)
                recovery_text = (source_payload / "RECOVERY.md").read_text(encoding="utf-8")
                (partial / "RECOVERY.md").write_text(recovery_text, encoding="utf-8", newline="\n")
                source_receipt = self.catalog.receipt(checkpoint_id) or {}
                metadata = CheckpointMetadata.model_validate(details["metadata"])
                verified_at = utc_now()
                restore_receipt = Receipt(
                    schema_version=1,
                    receipt_id=str(uuid.uuid4()),
                    checkpoint_id=checkpoint_id,
                    workspace_id=record["workspace_id"],
                    phase="VERIFIED",
                    coverage=metadata.coverage,
                    source_location=metadata.source_location,
                    storage_domain="unknown",
                    snapshot_id=record["snapshot_id"],
                    manifest_sha256=details["manifest_sha256"],
                    bundle_sha256=source_receipt.get("bundle_sha256"),
                    destination_id="restore-directory",
                    captured_at=metadata.captured_at,
                    received_at=verified_at,
                    verified_at=verified_at,
                    needs_review=metadata.needs_review,
                ).model_dump(mode="json")
                (partial / "RESTORE_RECEIPT.json").write_text(
                    json.dumps(restore_receipt, ensure_ascii=False, sort_keys=True, indent=2)
                    + "\n",
                    encoding="utf-8",
                )
                if destination.exists():
                    raise ConflictError(
                        "restore target appeared during restore; nothing was overwritten",
                        code="RESTORE_TARGET_EXISTS",
                    )
                os.replace(partial, destination)
                return {
                    "checkpoint_id": checkpoint_id,
                    "to": str(destination),
                    "workspace_path": str(destination / "workspace"),
                    "file_count": copy_result["file_count"],
                    "total_bytes": copy_result["total_bytes"],
                    "manifest_sha256": details["manifest_sha256"],
                    "result": "VERIFIED",
                }
            finally:
                if temp.exists():
                    shutil.rmtree(temp, ignore_errors=True)
                if partial.exists():
                    shutil.rmtree(partial, ignore_errors=True)

    def recovery_artifacts(self, checkpoint_id: str) -> dict[str, Any]:
        record, workspace = self._verified_checkpoint(checkpoint_id)
        temp = self.data_dir / "runtime" / "restore" / str(uuid.uuid4())
        _private_dir(temp.parent)
        with workspace_lock(self.data_dir, record["workspace_id"]), vault_lock(self.data_dir):
            try:
                self.restic.restore(record["snapshot_id"], temp, verify=True)
                details = verify_payload(temp, expected_checkpoint_id=checkpoint_id)
                payload = temp / "payload"
                return {
                    "recovery": (payload / "RECOVERY.md").read_text(encoding="utf-8"),
                    "checkpoint": details["metadata"],
                    "manifest": details["manifest"],
                    "task_state": json.loads(
                        (payload / "task-state.json").read_text(encoding="utf-8")
                    ),
                    "receipt": self.catalog.receipt(checkpoint_id),
                    "workspace_name": workspace["name"],
                }
            finally:
                if temp.exists():
                    shutil.rmtree(temp, ignore_errors=True)

    def write_recovery(self, checkpoint_id: str, output_dir: str | Path) -> dict[str, Any]:
        artifacts = self.recovery_artifacts(checkpoint_id)
        record, workspace = self._verified_checkpoint(checkpoint_id)
        destination = Path(output_dir).expanduser()
        if not destination.is_absolute():
            raise InputError("recovery output directory must be absolute")
        if destination.exists() or destination.is_symlink() or overlaps(destination, self.data_dir):
            raise InputError("recovery output must be a new directory outside Agent Guard data")
        if workspace.get("canonical_root") and overlaps(destination, workspace["canonical_root"]):
            raise InputError("recovery output must be separate from the registered workspace")
        parent = destination.parent.resolve(strict=True)
        target = parent / destination.name
        partial = target.with_name(f".{target.name}.{uuid.uuid4().hex}.partial")
        partial.mkdir(mode=0o700)
        try:
            (partial / "RECOVERY.md").write_text(
                artifacts["recovery"], encoding="utf-8", newline="\n"
            )
            for name, key in (
                ("checkpoint.json", "checkpoint"),
                ("manifest.json", "manifest"),
                ("task-state.json", "task_state"),
            ):
                (partial / name).write_bytes(canonical_json_bytes(artifacts[key]))
            if target.exists():
                raise ConflictError("recovery output appeared while writing", code="OUTPUT_EXISTS")
            os.replace(partial, target)
        finally:
            if partial.exists():
                shutil.rmtree(partial, ignore_errors=True)
        return {"checkpoint_id": checkpoint_id, "out": str(target), "files": 4}

    def record_task_state(
        self,
        workspace_id: str,
        state_data: dict[str, Any],
        expected_revision: int,
        *,
        require_watcher: bool = False,
    ) -> dict[str, Any]:
        if require_watcher and not self.watcher_running()["running"]:
            raise PrerequisiteError(
                "watcher is not running; UI and MCP do not start it automatically",
                code="NOT_RUNNING",
            )
        self.catalog.workspace(workspace_id)
        state = agent_state_update(self.catalog, workspace_id, state_data, expected_revision)
        result: dict[str, Any] = {"task_state": state.model_dump(mode="json")}
        if self.watcher_running()["running"]:
            job_id = self.request_checkpoint(workspace_id, reason="TaskState updated")
            result["job_id"] = job_id
        elif not require_watcher:
            result["checkpoint"] = self.checkpoint(workspace_id, reason="TaskState updated")
        return result

    def request_checkpoint(self, workspace_id: str, *, reason: str) -> str:
        if not self.watcher_running()["running"]:
            raise PrerequisiteError("watcher is not running", code="NOT_RUNNING")
        self.catalog.workspace(workspace_id)
        return self.catalog.add_job(
            "checkpoint",
            workspace_id,
            {"reason": reason[:500]},
            limit=self.config.watch.queue_limit,
        )

    def watcher_running(self) -> dict[str, Any]:
        heartbeat = self.catalog.watcher_heartbeat()
        if not heartbeat:
            return {"running": False, "last_heartbeat": None, "pid": None, "age_seconds": None}
        age = _iso_age_seconds(str(heartbeat.get("at", "")))
        pid = heartbeat.get("pid")
        process_alive = False
        if isinstance(pid, int) and pid > 0:
            try:
                os.kill(pid, 0)
                process_alive = True
            except PermissionError:
                process_alive = True
            except (OSError, ValueError):
                process_alive = False
        running = (
            heartbeat.get("status") == "RUNNING"
            and age is not None
            and age <= self.config.watch.heartbeat_stale_seconds
            and process_alive
        )
        return {
            "running": running,
            "last_heartbeat": heartbeat.get("at"),
            "pid": pid,
            "age_seconds": age,
            "status": heartbeat.get("status"),
        }

    def process_one_job(self, generation_provider: Any = None) -> bool:
        job = self.catalog.claim_next_job()
        if job is None:
            return False
        try:
            if job["kind"] == "checkpoint":
                result = self.checkpoint(
                    str(job["workspace_id"]),
                    reason=str(job["request"].get("reason", "queued")),
                    generation=(lambda: generation_provider(str(job["workspace_id"])))
                    if generation_provider
                    else None,
                )
            else:
                raise GuardError("job kind is not supported", code="JOB_KIND_UNSUPPORTED")
            self.catalog.finish_job(job["id"], status="SUCCEEDED", result=result)
        except GuardError as exc:
            status = "DEGRADED" if exc.exit_code == 4 else "FAILED"
            self.catalog.finish_job(job["id"], status=status, error_code=exc.code)
        except Exception:
            self.catalog.finish_job(job["id"], status="FAILED", error_code="UNEXPECTED_FAILURE")
            self.catalog.record_event(
                "job_failed",
                workspace_id=job.get("workspace_id"),
                details={"job_id": job["id"], "error_code": "UNEXPECTED_FAILURE"},
            )
        return True

    def job(self, job_id: str) -> dict[str, Any]:
        return self.catalog.job(job_id)

    def status(self, workspace_id: str | None = None) -> dict[str, Any]:
        watcher = self.watcher_running()
        all_workspaces = self.catalog.workspaces(enabled_only=False)
        if workspace_id:
            all_workspaces = [self.catalog.workspace(workspace_id)]
        workspace_status = []
        for workspace in all_workspaces:
            latest = self.catalog.latest_verified(workspace["id"])
            capture_at = latest["capture_at"] if latest else None
            workspace_status.append(
                {
                    "workspace_id": workspace["id"],
                    "name": workspace["name"],
                    "kind": workspace["kind"],
                    "canonical_root": workspace["canonical_root"],
                    "enabled": workspace["enabled"],
                    "last_verified_capture_at": capture_at,
                    "unprotected_seconds": _iso_age_seconds(capture_at),
                    "last_checkpoint_phase": latest["phase"] if latest else None,
                    "last_checkpoint_id": latest["id"] if latest else None,
                    "needs_review": latest["needs_review"] if latest else False,
                    "coverage": (latest.get("metadata") or {}).get("coverage")
                    if latest
                    else "none",
                    "storage_domain": (self.catalog.receipt(latest["id"]) or {}).get(
                        "storage_domain"
                    )
                    if latest
                    else None,
                }
            )
        recent = self.catalog.checkpoints(workspace_id, limit=50)
        recent_summaries = [
            {
                key: item.get(key)
                for key in (
                    "id",
                    "workspace_id",
                    "phase",
                    "snapshot_id",
                    "capture_at",
                    "manifest_sha256",
                    "state_revision",
                    "needs_review",
                    "error_code",
                    "updated_at",
                )
            }
            for item in recent
        ]
        return {
            "agent_guard": "Agent Guard",
            "data_dir": str(self.data_dir),
            "vault_path": str(self.restic.repo),
            "watcher": watcher,
            "workspaces": workspace_status,
            "recent_checkpoints": recent_summaries,
        }

    def vault_check(self, *, read_data: bool = False) -> dict[str, Any]:
        with vault_lock(self.data_dir):
            self.restic.check(read_data=read_data)
        return {"result": "PASS", "read_data": read_data, "restic_version": self.restic.version()}

    def rebuild_index(self) -> dict[str, Any]:
        rebuild_root = self.data_dir / "runtime" / "rebuild-index"
        _private_dir(rebuild_root)
        temp_db_dir = rebuild_root / str(uuid.uuid4())
        _private_dir(temp_db_dir)
        new_catalog = Catalog(temp_db_dir)
        new_catalog.initialize()
        restored = 0
        with watcher_instance_lock(self.data_dir), vault_lock(self.data_dir):
            try:
                snapshots = self.restic.all_snapshots()
                candidates: list[tuple[str, str]] = []
                for item in snapshots:
                    tags = item.get("tags") or []
                    checkpoint_id = next(
                        (
                            tag.removeprefix("ag-checkpoint=")
                            for tag in tags
                            if tag.startswith("ag-checkpoint=")
                        ),
                        None,
                    )
                    if checkpoint_id and isinstance(item.get("id"), str):
                        candidates.append((checkpoint_id, item["id"]))
                if not candidates:
                    raise PrerequisiteError(
                        "vault has no Agent Guard checkpoint snapshots to index",
                        code="NO_AGENT_GUARD_SNAPSHOTS",
                    )
                for checkpoint_id, snapshot_id in candidates:
                    target = rebuild_root / f"restore-{uuid.uuid4()}"
                    self.restic.restore(snapshot_id, target, verify=True)
                    try:
                        details = verify_payload(target, expected_checkpoint_id=checkpoint_id)
                        metadata = CheckpointMetadata.model_validate(details["metadata"])
                        new_catalog.add_recovered_checkpoint(
                            metadata.model_dump(mode="json"), details["manifest"], snapshot_id
                        )
                        origin = details.get("origin")
                        state_data = json.loads(
                            (target / "payload" / "task-state.json").read_text(encoding="utf-8")
                        )
                        with new_catalog.connect() as db:
                            db.execute(
                                "INSERT OR IGNORE INTO task_states(workspace_id,revision,state_json,created_at) VALUES(?,?,?,?)",
                                (
                                    metadata.workspace_id,
                                    state_data.get("revision", 0),
                                    json.dumps(state_data),
                                    utc_now(),
                                ),
                            )
                        receipt = Receipt(
                            schema_version=1,
                            receipt_id=str(uuid.uuid4()),
                            checkpoint_id=checkpoint_id,
                            workspace_id=metadata.workspace_id,
                            phase="VERIFIED",
                            coverage=metadata.coverage,
                            source_location=metadata.source_location,
                            storage_domain="unknown",
                            snapshot_id=snapshot_id,
                            manifest_sha256=metadata.manifest_sha256,
                            bundle_sha256=origin.get("bundle_sha256") if origin else None,
                            destination_id="catalog-rebuild",
                            captured_at=metadata.captured_at,
                            received_at=utc_now(),
                            verified_at=utc_now(),
                            needs_review=metadata.needs_review,
                        ).model_dump(mode="json")
                        new_catalog.put_receipt(receipt)
                        if origin:
                            new_catalog.remember_bundle_import(
                                origin["source_checkpoint_id"],
                                origin["bundle_sha256"],
                                metadata.workspace_id,
                            )
                        restored += 1
                    finally:
                        shutil.rmtree(target, ignore_errors=True)

                with new_catalog.connect() as db:
                    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    db.execute("PRAGMA journal_mode=DELETE")
                backup_path = (
                    self.data_dir
                    / f"catalog-backup-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}.sqlite"
                )
                if self.catalog.path.exists():
                    self.catalog.backup_database(backup_path)
                    with self.catalog.connect() as old_db:
                        old_db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                        old_db.execute("PRAGMA journal_mode=DELETE")
                    os.replace(new_catalog.path, self.catalog.path)
                    for suffix in ("-wal", "-shm"):
                        Path(str(self.catalog.path) + suffix).unlink(missing_ok=True)
                else:
                    os.replace(new_catalog.path, self.catalog.path)
                return {
                    "result": "REBUILT",
                    "checkpoints": restored,
                    "backup": str(backup_path) if backup_path.exists() else None,
                }
            finally:
                if temp_db_dir.exists():
                    shutil.rmtree(temp_db_dir, ignore_errors=True)
