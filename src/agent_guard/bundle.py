"""Plain, standalone checkpoint bundles with strict validation and no URL fetch."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import uuid
import zipfile
from pathlib import Path
from typing import Any

from .catalog import utc_now
from .errors import ConflictError, GuardError, InputError, LimitExceeded
from .locks import vault_lock, workspace_lock
from .models import CheckpointMetadata, Manifest, Receipt, TaskState
from .paths import (
    atomic_write,
    canonical_json_bytes,
    collision_key,
    is_within,
    load_json_no_duplicates,
    overlaps,
    safe_relative_path,
)
from .policy import classify_basename
from .service import AgentGuard, _private_dir
from .verify import verify_payload

MAX_BUNDLE_BYTES = 300 * 1024 * 1024
MAX_METADATA_BYTES = 2 * 1024 * 1024
METADATA_NAMES = {"checkpoint.json", "manifest.json", "task-state.json", "RECOVERY.md"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def _safe_source_policy(relative: str) -> None:
    parts = relative.split("/")
    for index, part in enumerate(parts):
        is_directory = index < len(parts) - 1
        exclusion = classify_basename(part, is_directory=is_directory)
        if exclusion.excluded:
            raise InputError(
                "bundle contains a file denied by Agent Guard's default policy",
                code="BUNDLE_POLICY_VIOLATION",
            )


def restore_portable_bundle(
    file_path: str | Path, *, expected_sha256: str, output: str | Path
) -> dict[str, Any]:
    """Restore a verified ZIP without reading any Agent Guard vault or config."""
    source = Path(file_path).expanduser()
    target = Path(output).expanduser()
    if not source.is_absolute() or source.is_symlink() or not source.is_file():
        raise InputError("bundle must be an existing regular local file at an absolute path")
    if not target.is_absolute() or target.name in {"", ".", ".."}:
        raise InputError("restore target must be a new absolute directory path")
    if target.exists() or target.is_symlink():
        raise ConflictError("restore target already exists", code="RESTORE_TARGET_EXISTS")
    if len(expected_sha256) != 64 or any(
        char not in "0123456789abcdef" for char in expected_sha256
    ):
        raise InputError("expected SHA-256 must be 64 lowercase hexadecimal characters")

    try:
        parent = target.parent.resolve(strict=True)
        target = parent / target.name
        with tempfile.TemporaryDirectory(prefix=".agent-guard-recovery-", dir=parent) as temp:
            stage = Path(temp)
            staged_zip = stage / "input.zip"
            bundle_hash = hashlib.sha256()
            size = 0
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0)
            )
            with (
                os.fdopen(os.open(source, flags), "rb") as incoming,
                staged_zip.open("xb") as outgoing,
            ):
                if not stat.S_ISREG(os.fstat(incoming.fileno()).st_mode):
                    raise InputError("bundle source must be a regular file")
                while block := incoming.read(1024 * 1024):
                    size += len(block)
                    if size > MAX_BUNDLE_BYTES:
                        raise LimitExceeded("bundle exceeds the compressed file size limit")
                    bundle_hash.update(block)
                    outgoing.write(block)
            if bundle_hash.hexdigest() != expected_sha256:
                raise InputError(
                    "bundle SHA-256 differs from --expected-sha256", code="BUNDLE_HASH_MISMATCH"
                )

            metadata, manifest, state, recovery, entries = BundleManager._read_and_validate_bundle(
                staged_zip
            )
            _validate_portable_paths([item.path for item in manifest.files])
            payload = stage / "payload"
            workspace = payload / "workspace"
            workspace.mkdir(parents=True, mode=0o700)
            BundleManager._extract_workspace(staged_zip, entries, workspace, manifest)
            BundleManager._write_metadata(payload, metadata, manifest, state, recovery)
            verified = verify_payload(stage, expected_checkpoint_id=metadata.checkpoint_id)
            receipt = {
                "schema_version": 1,
                "status": "VERIFIED",
                "mode": "portable_zip",
                "checkpoint_id": metadata.checkpoint_id,
                "workspace_id": metadata.workspace_id,
                "captured_at": metadata.captured_at,
                "bundle_sha256": expected_sha256,
                "manifest_sha256": verified["manifest_sha256"],
                "restored_files": verified["file_count"],
                "restored_bytes": verified["total_bytes"],
                "excluded_entries": len(manifest.excluded),
                "coverage": metadata.coverage,
                "consistency": metadata.consistency,
                "git_history": "NOT_INCLUDED",
                "vault_import": "NOT_EXECUTED",
            }
            receipt_file = stage / "PORTABLE_RESTORE_RECEIPT.json"
            atomic_write(receipt_file, canonical_json_bytes(receipt))
            try:
                target.mkdir(mode=0o700, exist_ok=False)
            except FileExistsError as exc:
                raise ConflictError(
                    "restore target already exists", code="RESTORE_TARGET_EXISTS"
                ) from exc

            # Move staged children only after exclusive reservation of the target.
            # Publish the receipt last; an interruption is not a verified restore.
            for child in payload.iterdir():
                child.rename(target / child.name)
            receipt_file.rename(target / receipt_file.name)
            return {**receipt, "target": str(target)}
    except zipfile.BadZipFile as exc:
        raise InputError(
            "bundle data is damaged or is not a readable ZIP", code="BUNDLE_INVALID"
        ) from exc
    except OSError as exc:
        raise GuardError(
            "could not complete portable restore; an incomplete target has no verification receipt",
            code="PORTABLE_RESTORE_IO",
        ) from exc


def _validate_portable_paths(paths: list[str]) -> None:
    """Reject aliases and file/directory conflicts, including parent components."""
    seen: dict[str, tuple[str, bool]] = {}
    for path in paths:
        parts = safe_relative_path(path).split("/")
        components: list[str] = []
        for index, part in enumerate(parts):
            components.append(part)
            prefix = "/".join(components)
            current = (prefix, index == len(parts) - 1)
            prior = seen.setdefault(collision_key(prefix), current)
            if prior != current:
                raise InputError(
                    "bundle has a portable path collision", code="BUNDLE_PATH_COLLISION"
                )


class BundleManager:
    def __init__(self, guard: AgentGuard) -> None:
        self.guard = guard

    def export_workspace(self, workspace_id: str, output: str | Path) -> dict[str, Any]:
        checkpoint = self.guard.checkpoint(workspace_id, reason="bundle export")
        checkpoint_id = checkpoint["checkpoint_id"]
        workspace = self.guard.catalog.workspace(workspace_id)
        destination = Path(output).expanduser()
        if not destination.is_absolute():
            raise InputError("bundle output must be an absolute path")
        if destination.exists() or destination.is_symlink():
            raise InputError("bundle output file must be new")
        if overlaps(
            destination.parent.resolve(strict=True) / destination.name, self.guard.data_dir
        ):
            raise InputError("bundle output must be outside Agent Guard data")
        for row in self.guard.catalog.workspaces(enabled_only=True):
            if row.get("canonical_root") and overlaps(
                destination.parent / destination.name, row["canonical_root"]
            ):
                raise InputError("bundle output must be outside every registered workspace")
        parent = destination.parent.resolve(strict=True)
        target = parent / destination.name
        partial = target.with_name(f".{target.name}.{uuid.uuid4().hex}.partial")
        payload = self.guard.data_dir / "runtime" / "restore" / str(uuid.uuid4())
        _private_dir(payload.parent)
        with workspace_lock(self.guard.data_dir, workspace_id), vault_lock(self.guard.data_dir):
            try:
                self.guard.restic.restore(checkpoint["snapshot_id"], payload, verify=True)
                verify_payload(payload, expected_checkpoint_id=checkpoint_id)
                snapshot_payload = payload / "payload"
                with zipfile.ZipFile(
                    partial, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6
                ) as archive:
                    for name in sorted(METADATA_NAMES):
                        archive.write(snapshot_payload / name, name)
                    source_workspace = snapshot_payload / "workspace"
                    for file_path in sorted(
                        source_workspace.rglob("*"),
                        key=lambda p: collision_key(p.relative_to(source_workspace).as_posix()),
                    ):
                        if file_path.is_symlink():
                            raise GuardError(
                                "verified payload unexpectedly contains a symlink",
                                code="BUNDLE_SOURCE_UNSAFE",
                            )
                        if file_path.is_file():
                            relative = safe_relative_path(
                                file_path.relative_to(source_workspace).as_posix()
                            )
                            archive.write(file_path, f"workspace/{relative}")
                archive_hash = sha256_file(partial)
                if partial.stat().st_size > MAX_BUNDLE_BYTES:
                    raise LimitExceeded("exported bundle exceeds the compressed bundle limit")
                os.replace(partial, target)
            finally:
                if payload.exists():
                    shutil.rmtree(payload, ignore_errors=True)
                if partial.exists():
                    partial.unlink(missing_ok=True)
        return {
            "checkpoint_id": checkpoint_id,
            "workspace_id": workspace_id,
            "bundle_path": str(target),
            "bundle_sha256": archive_hash,
            "size_bytes": target.stat().st_size,
            "plaintext": True,
            "external_delivery": "NOT_EXECUTED",
            "workspace_name": workspace["name"],
        }

    def import_bundle(
        self, file_path: str | Path, *, expected_sha256: str, source_label: str
    ) -> dict[str, Any]:
        source = Path(file_path).expanduser()
        if source.is_symlink() or not source.is_file():
            raise InputError("bundle must be an existing regular local file")
        if not source.is_absolute():
            raise InputError("bundle file path must be absolute")
        if source.stat().st_size > MAX_BUNDLE_BYTES:
            raise LimitExceeded("bundle exceeds the compressed file size limit")
        if len(expected_sha256) != 64 or any(
            char not in "0123456789abcdef" for char in expected_sha256
        ):
            raise InputError("expected SHA-256 must be 64 lowercase hexadecimal characters")
        if sha256_file(source) != expected_sha256:
            raise GuardError(
                "bundle SHA-256 differs from --expected-sha256", code="BUNDLE_HASH_MISMATCH"
            )
        label = self._validate_source_label(source_label)
        checkpoint_meta, manifest, task_state, recovery_text, paths = (
            self._read_and_validate_bundle(source)
        )
        source_checkpoint_id = checkpoint_meta.checkpoint_id
        existing_import = self.guard.catalog.bundle_import(source_checkpoint_id)
        if existing_import:
            if existing_import["bundle_sha256"] != expected_sha256:
                raise ConflictError(
                    "checkpoint UUID was already imported with different bundle bytes",
                    code="BUNDLE_CONFLICT",
                )
            return {
                "result": "IDEMPOTENT",
                "checkpoint_id": source_checkpoint_id,
                "workspace_id": existing_import["workspace_id"],
                "bundle_sha256": expected_sha256,
            }

        existing_checkpoint: dict[str, Any] | None = None
        try:
            existing_checkpoint = self.guard.catalog.checkpoint(source_checkpoint_id)
        except InputError:
            pass
        if existing_checkpoint:
            if (existing_checkpoint.get("metadata") or {}).get(
                "source_location"
            ) != "remote_bundle" or existing_checkpoint["phase"] == "VERIFIED":
                raise ConflictError(
                    "checkpoint UUID conflicts with an existing local or verified checkpoint",
                    code="BUNDLE_CONFLICT",
                )
            workspace_id = existing_checkpoint["workspace_id"]
        else:
            workspace_id = str(uuid.uuid4())

        manifest_local = manifest.model_copy(update={"workspace_id": workspace_id})
        manifest_dict = manifest_local.model_dump(mode="json", exclude_none=True)
        manifest_digest = hashlib.sha256(canonical_json_bytes(manifest_dict)).hexdigest()
        task_local = task_state.model_copy(
            update={
                "workspace_id": workspace_id,
                "evidence_level": "imported",
                "tests": [
                    item.model_copy(update={"evidence_level": "imported"})
                    for item in task_state.tests
                ],
            }
        )
        metadata_local = checkpoint_meta.model_copy(
            update={
                "workspace_id": workspace_id,
                "source_location": "remote_bundle",
                "manifest_sha256": manifest_digest,
                "task_revision": task_local.revision,
            }
        )
        stage_dir = (
            self.guard.data_dir / "staging" / workspace_id / f"{source_checkpoint_id}.partial"
        )
        verify_dir = (
            self.guard.data_dir / "runtime" / "verify" / f"{source_checkpoint_id}-{uuid.uuid4()}"
        )
        _private_dir(stage_dir.parent)
        _private_dir(verify_dir.parent)
        payload = stage_dir / "payload"
        with workspace_lock(self.guard.data_dir, workspace_id), vault_lock(self.guard.data_dir):
            try:
                if stage_dir.exists():
                    raise ConflictError(
                        "staging directory already exists; inspect it before retrying",
                        code="STAGING_EXISTS",
                    )
                stage_dir.mkdir(mode=0o700)
                payload.mkdir(mode=0o700)
                workspace_dir = payload / "workspace"
                workspace_dir.mkdir(mode=0o700)
                self._extract_workspace(source, paths, workspace_dir, manifest_local)
                if sha256_file(source) != expected_sha256:
                    raise GuardError(
                        "bundle changed during import", code="BUNDLE_CHANGED_DURING_IMPORT"
                    )
                self._write_metadata(
                    payload,
                    metadata_local,
                    manifest_local,
                    task_local,
                    recovery_text,
                    origin={
                        "schema_version": 1,
                        "source_checkpoint_id": source_checkpoint_id,
                        "source_workspace_id": checkpoint_meta.workspace_id,
                        "bundle_sha256": expected_sha256,
                    },
                )
                self._preflight_disk(manifest_local.total_bytes)

                if not existing_checkpoint:
                    self.guard.catalog.create_workspace(
                        workspace_id=workspace_id,
                        name=f"{label} (imported)",
                        canonical_root=None,
                        kind="remote_bundle",
                        enabled=False,
                    )
                    with self.guard.catalog.connect() as db:
                        db.execute(
                            "INSERT OR IGNORE INTO task_states(workspace_id,revision,state_json,created_at) VALUES(?,?,?,?)",
                            (
                                workspace_id,
                                task_local.revision,
                                json.dumps(task_local.model_dump(mode="json"), ensure_ascii=False),
                                utc_now(),
                            ),
                        )
                    self.guard.catalog.add_checkpoint(source_checkpoint_id, workspace_id)
                self.guard.catalog.update_checkpoint(
                    source_checkpoint_id,
                    phase="CAPTURED",
                    capture_at=metadata_local.captured_at,
                    manifest_sha256=manifest_digest,
                    state_revision=task_local.revision,
                    needs_review=metadata_local.needs_review,
                    error_code="",
                    metadata=metadata_local.model_dump(mode="json"),
                    manifest=manifest_dict,
                )
                snapshots = self.guard.restic.snapshots_for_checkpoint(source_checkpoint_id)
                if len(snapshots) > 1:
                    raise ConflictError(
                        "multiple snapshots have this checkpoint tag; automatic recovery is ambiguous",
                        code="SNAPSHOT_TAG_AMBIGUOUS",
                    )
                if snapshots:
                    snapshot_id = str(snapshots[0]["id"])
                else:
                    self.guard.catalog.update_checkpoint(source_checkpoint_id, phase="BACKING_UP")
                    summary = self.guard.restic.backup(
                        "payload",
                        stage_dir,
                        workspace_id=workspace_id,
                        checkpoint_id=source_checkpoint_id,
                    )
                    snapshot_id = str(summary["snapshot_id"])
                self.guard.catalog.update_checkpoint(
                    source_checkpoint_id, phase="COMMITTED", snapshot_id=snapshot_id
                )
                self.guard.catalog.update_checkpoint(source_checkpoint_id, phase="VERIFYING")
                self.guard.restic.restore(snapshot_id, verify_dir, verify=True)
                details = verify_payload(verify_dir, expected_checkpoint_id=source_checkpoint_id)
                if details["manifest_sha256"] != manifest_digest:
                    raise GuardError(
                        "imported snapshot differs from its rewritten manifest",
                        code="MANIFEST_HASH_MISMATCH",
                    )
                verified_at = utc_now()
                self.guard.catalog.update_checkpoint(source_checkpoint_id, phase="VERIFIED")
                receipt = Receipt(
                    schema_version=1,
                    receipt_id=str(uuid.uuid4()),
                    checkpoint_id=source_checkpoint_id,
                    workspace_id=workspace_id,
                    phase="VERIFIED",
                    coverage="selected_workspace",
                    source_location="remote_bundle",
                    storage_domain="unknown",
                    snapshot_id=snapshot_id,
                    manifest_sha256=manifest_digest,
                    bundle_sha256=expected_sha256,
                    destination_id="local-vault",
                    captured_at=metadata_local.captured_at,
                    received_at=verified_at,
                    verified_at=verified_at,
                    needs_review=metadata_local.needs_review,
                ).model_dump(mode="json")
                self.guard.catalog.put_receipt(receipt)
                atomic_write(
                    self.guard.data_dir / "receipts" / f"{source_checkpoint_id}.json",
                    (
                        json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
                    ).encode("utf-8"),
                )
                self.guard.catalog.remember_bundle_import(
                    source_checkpoint_id, expected_sha256, workspace_id
                )
                return {
                    "result": "IMPORTED_AND_VERIFIED",
                    "checkpoint_id": source_checkpoint_id,
                    "workspace_id": workspace_id,
                    "snapshot_id": snapshot_id,
                    "bundle_sha256": expected_sha256,
                    "manifest_sha256": manifest_digest,
                    "file_count": len(manifest_local.files),
                    "received_at": verified_at,
                    "recovery_reference_preserved_as_untrusted_data": bool(recovery_text),
                }
            except GuardError as exc:
                if existing_checkpoint or stage_dir.exists():
                    try:
                        self.guard.catalog.update_checkpoint(
                            source_checkpoint_id, phase="FAILED", error_code=exc.code
                        )
                    except Exception:
                        pass
                raise
            finally:
                if verify_dir.exists():
                    shutil.rmtree(verify_dir, ignore_errors=True)
                if stage_dir.exists():
                    shutil.rmtree(stage_dir, ignore_errors=True)

    @staticmethod
    def _validate_source_label(label: str) -> str:
        if (
            not isinstance(label, str)
            or not label.strip()
            or len(label) > 200
            or any(ord(c) < 32 for c in label)
        ):
            raise InputError("source label must be 1–200 printable characters")
        return label.strip()

    @classmethod
    def _read_and_validate_bundle(
        cls, path: Path
    ) -> tuple[CheckpointMetadata, Manifest, TaskState, str, dict[str, zipfile.ZipInfo]]:
        try:
            archive = zipfile.ZipFile(path, "r")
        except (OSError, zipfile.BadZipFile) as exc:
            raise InputError("bundle is not a readable ZIP file", code="BUNDLE_INVALID") from exc
        with archive:
            infos = archive.infolist()
            if not infos or len(infos) > 20_005:
                raise LimitExceeded("bundle has an invalid entry count")
            paths: dict[str, zipfile.ZipInfo] = {}
            keys: set[str] = set()
            total_uncompressed = 0
            total_compressed = 0
            for info in infos:
                name = info.filename
                if info.is_dir() or info.flag_bits & 0x1:
                    raise InputError(
                        "bundle directories and encrypted ZIP entries are not accepted",
                        code="BUNDLE_INVALID",
                    )
                if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                    raise InputError(
                        "bundle uses an unsupported compression method", code="BUNDLE_INVALID"
                    )
                mode = (info.external_attr >> 16) & 0o170000
                if mode not in {0, stat.S_IFREG}:
                    raise InputError(
                        "bundle contains a symlink or non-regular entry", code="BUNDLE_INVALID"
                    )
                key = collision_key(name)
                if name in paths or key in keys:
                    raise InputError(
                        "bundle contains duplicate or case-colliding entries",
                        code="BUNDLE_DUPLICATE_ENTRY",
                    )
                paths[name] = info
                keys.add(key)
                total_uncompressed += info.file_size
                total_compressed += info.compress_size
                if info.file_size < 0 or info.compress_size < 0:
                    raise InputError("bundle has invalid entry sizes", code="BUNDLE_INVALID")
                if info.file_size > 33_554_432 and name.startswith("workspace/"):
                    raise LimitExceeded("bundle contains a file above the per-file limit")
                if name in METADATA_NAMES and info.file_size > MAX_METADATA_BYTES:
                    raise LimitExceeded("bundle metadata file exceeds the supported size")
            if (
                total_uncompressed > 268_435_456 + 4 * MAX_METADATA_BYTES
                or total_compressed > MAX_BUNDLE_BYTES
            ):
                raise LimitExceeded("bundle expands beyond the safety limit")
            if not METADATA_NAMES.issubset(paths):
                raise InputError("bundle is missing required metadata", code="BUNDLE_INVALID")
            try:
                checkpoint_raw = load_json_no_duplicates(
                    cls._read_limited(archive, paths["checkpoint.json"], MAX_METADATA_BYTES)
                )
                manifest_raw = load_json_no_duplicates(
                    cls._read_limited(archive, paths["manifest.json"], MAX_METADATA_BYTES)
                )
                task_raw = load_json_no_duplicates(
                    cls._read_limited(archive, paths["task-state.json"], MAX_METADATA_BYTES)
                )
                checkpoint_meta = CheckpointMetadata.model_validate(checkpoint_raw)
                manifest = Manifest.model_validate(manifest_raw)
                task_state = TaskState.model_validate(task_raw)
                recovery = cls._read_limited(
                    archive, paths["RECOVERY.md"], MAX_METADATA_BYTES
                ).decode("utf-8")
            except Exception as exc:
                raise InputError(
                    "bundle metadata is invalid or uses an unsupported schema",
                    code="BUNDLE_METADATA_INVALID",
                ) from exc
            if (
                checkpoint_meta.coverage != "selected_workspace"
                or checkpoint_meta.source_location not in {"local", "shared_local", "remote_bundle"}
            ):
                raise InputError(
                    "bundle does not contain a selected workspace checkpoint",
                    code="BUNDLE_METADATA_INVALID",
                )
            if (
                checkpoint_meta.workspace_id != manifest.workspace_id
                or checkpoint_meta.workspace_id != task_state.workspace_id
            ):
                raise InputError(
                    "bundle workspace IDs do not match", code="BUNDLE_METADATA_INVALID"
                )
            if task_state.revision != (
                checkpoint_meta.task_revision if checkpoint_meta.task_revision is not None else 0
            ):
                raise InputError(
                    "bundle TaskState revision does not match checkpoint metadata",
                    code="BUNDLE_METADATA_INVALID",
                )
            digest = hashlib.sha256(
                canonical_json_bytes(manifest.model_dump(mode="json", exclude_none=True))
            ).hexdigest()
            if digest != checkpoint_meta.manifest_sha256:
                raise InputError(
                    "bundle manifest checksum does not match checkpoint metadata",
                    code="BUNDLE_MANIFEST_HASH_MISMATCH",
                )
            expected = {
                f"workspace/{safe_relative_path(item.path)}": item for item in manifest.files
            }
            if set(paths) != METADATA_NAMES | set(expected):
                raise InputError(
                    "bundle entries do not exactly match the manifest",
                    code="BUNDLE_FILE_SET_MISMATCH",
                )
            for relative in expected:
                _safe_source_policy(relative.removeprefix("workspace/"))
                info = paths[relative]
                item = expected[relative]
                if info.file_size != item.size:
                    raise InputError(
                        "bundle file size does not match the manifest", code="BUNDLE_SIZE_MISMATCH"
                    )
                digest_file, size = cls._hash_entry(archive, info)
                if size != item.size or digest_file != item.sha256:
                    raise InputError(
                        "bundle file SHA-256 does not match the manifest",
                        code="BUNDLE_HASH_MISMATCH",
                    )
            return checkpoint_meta, manifest, task_state, recovery, paths

    @staticmethod
    def _read_limited(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
        if info.file_size > limit:
            raise LimitExceeded("bundle metadata exceeds the read limit")
        with archive.open(info, "r") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise LimitExceeded("bundle metadata exceeds the read limit")
        return data

    @staticmethod
    def _hash_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> tuple[str, int]:
        digest = hashlib.sha256()
        size = 0
        with archive.open(info, "r") as stream:
            while block := stream.read(1024 * 1024):
                digest.update(block)
                size += len(block)
        return digest.hexdigest(), size

    @staticmethod
    def _extract_workspace(
        source: Path,
        entries: dict[str, zipfile.ZipInfo],
        workspace_dir: Path,
        manifest: Manifest,
    ) -> None:
        expected = {f"workspace/{item.path}": item for item in manifest.files}
        with zipfile.ZipFile(source, "r") as archive:
            for name, info in entries.items():
                if not name.startswith("workspace/"):
                    continue
                relative = safe_relative_path(name.removeprefix("workspace/"))
                destination = workspace_dir.joinpath(*relative.split("/"))
                if not is_within(destination, workspace_dir):
                    raise InputError(
                        "bundle path escaped its extraction root", code="BUNDLE_UNSAFE_PATH"
                    )
                destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                digest = hashlib.sha256()
                size = 0
                with archive.open(info, "r") as incoming, destination.open("xb") as outgoing:
                    while block := incoming.read(1024 * 1024):
                        outgoing.write(block)
                        digest.update(block)
                        size += len(block)
                    outgoing.flush()
                    os.fsync(outgoing.fileno())
                expected_item = expected.get(name)
                if (
                    not expected_item
                    or size != info.file_size
                    or size != expected_item.size
                    or digest.hexdigest() != expected_item.sha256
                ):
                    raise InputError(
                        "extracted bundle file differs from the manifest",
                        code="BUNDLE_HASH_MISMATCH",
                    )
                if os.name != "nt":
                    destination.chmod(0o600)

    @staticmethod
    def _write_metadata(
        payload: Path,
        checkpoint: CheckpointMetadata,
        manifest: Manifest,
        task_state: TaskState,
        recovery_text: str,
        *,
        origin: dict[str, Any] | None = None,
    ) -> None:
        values = {
            "checkpoint.json": checkpoint.model_dump(mode="json"),
            "manifest.json": manifest.model_dump(mode="json", exclude_none=True),
            "task-state.json": task_state.model_dump(mode="json"),
        }
        for name, value in values.items():
            path = payload / name
            path.write_bytes(canonical_json_bytes(value))
            if os.name != "nt":
                path.chmod(0o600)
        if origin is not None:
            path = payload / "origin.json"
            path.write_bytes(canonical_json_bytes(origin))
            if os.name != "nt":
                path.chmod(0o600)
        recovery = payload / "RECOVERY.md"
        recovery.write_text(recovery_text, encoding="utf-8", newline="\n")
        if os.name != "nt":
            recovery.chmod(0o600)

    def _preflight_disk(self, total_bytes: int) -> None:
        free = shutil.disk_usage(self.guard.data_dir).free
        if free < total_bytes * 2 + 16 * 1024 * 1024:
            raise GuardError(
                "insufficient free space for imported backup and verification",
                code="INSUFFICIENT_SPACE",
            )
