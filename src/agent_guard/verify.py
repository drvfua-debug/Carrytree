"""Read-back checks over restored payloads and exact manifest membership."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Any

from .errors import GuardError, UnsafePath
from .models import CheckpointMetadata, Manifest
from .paths import canonical_json_bytes, collision_key, load_json_no_duplicates, safe_relative_path


def _hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def verify_payload(
    restored_root: Path, *, expected_checkpoint_id: str | None = None
) -> dict[str, Any]:
    payload = restored_root / "payload"
    if not payload.is_dir() or payload.is_symlink():
        raise GuardError("restored snapshot is missing payload/", code="RESTORE_PAYLOAD_MISSING")
    expected_top = {
        "workspace",
        "manifest.json",
        "checkpoint.json",
        "task-state.json",
        "RECOVERY.md",
    }
    actual_top = {entry.name for entry in payload.iterdir()}
    if actual_top not in (expected_top, expected_top | {"origin.json"}):
        raise GuardError(
            "restored payload has unexpected or missing entries",
            code="RESTORE_PAYLOAD_SHAPE_INVALID",
        )
    for name in actual_top:
        path = payload / name
        if (
            path.is_symlink()
            or (name == "workspace" and not path.is_dir())
            or (name != "workspace" and not path.is_file())
        ):
            raise GuardError(
                "restored payload contains an unsafe metadata entry",
                code="RESTORE_PAYLOAD_SHAPE_INVALID",
            )
    for name in actual_top:
        path = payload / name
        if (
            path.is_symlink()
            or (name == "workspace" and not path.is_dir())
            or (name != "workspace" and not path.is_file())
        ):
            raise GuardError(
                "restored payload contains an unsafe metadata entry",
                code="RESTORE_PAYLOAD_SHAPE_INVALID",
            )
    try:
        metadata_raw = load_json_no_duplicates((payload / "checkpoint.json").read_bytes())
        manifest_raw = load_json_no_duplicates((payload / "manifest.json").read_bytes())
        metadata = CheckpointMetadata.model_validate(metadata_raw)
        manifest = Manifest.model_validate(manifest_raw)
    except Exception as exc:
        raise GuardError(
            "restored metadata does not match schema version 1", code="RESTORE_METADATA_INVALID"
        ) from exc
    if expected_checkpoint_id and metadata.checkpoint_id != expected_checkpoint_id:
        raise GuardError(
            "restored checkpoint ID does not match the request", code="RESTORE_ID_MISMATCH"
        )
    if manifest.workspace_id != metadata.workspace_id:
        raise GuardError("checkpoint and manifest workspace IDs differ", code="RESTORE_ID_MISMATCH")
    manifest_digest = hashlib.sha256(
        canonical_json_bytes(manifest.model_dump(mode="json", exclude_none=True))
    ).hexdigest()
    if manifest_digest != metadata.manifest_sha256:
        raise GuardError(
            "manifest checksum does not match checkpoint metadata", code="MANIFEST_HASH_MISMATCH"
        )

    workspace_root = payload / "workspace"
    file_result = verify_workspace(manifest, workspace_root)
    recovery = payload / "RECOVERY.md"
    if recovery.is_symlink() or not recovery.is_file():
        raise GuardError("RECOVERY.md is missing or unsafe", code="RESTORE_RECOVERY_MISSING")
    origin = None
    if "origin.json" in actual_top:
        try:
            origin = load_json_no_duplicates((payload / "origin.json").read_bytes())
            if (
                not isinstance(origin, dict)
                or set(origin)
                != {
                    "schema_version",
                    "source_checkpoint_id",
                    "source_workspace_id",
                    "bundle_sha256",
                }
                or origin.get("schema_version") != 1
                or not isinstance(origin.get("source_checkpoint_id"), str)
                or not isinstance(origin.get("source_workspace_id"), str)
                or not isinstance(origin.get("bundle_sha256"), str)
                or len(origin["bundle_sha256"]) != 64
                or any(c not in "0123456789abcdef" for c in origin["bundle_sha256"])
            ):
                raise ValueError("origin schema mismatch")
            from uuid import UUID

            UUID(origin["source_checkpoint_id"])
            UUID(origin["source_workspace_id"])
        except Exception as exc:
            raise GuardError(
                "import origin metadata is invalid", code="RESTORE_ORIGIN_INVALID"
            ) from exc
    return {
        "checkpoint_id": metadata.checkpoint_id,
        "workspace_id": metadata.workspace_id,
        "manifest": manifest.model_dump(mode="json", exclude_none=True),
        "metadata": metadata.model_dump(mode="json"),
        "manifest_sha256": manifest_digest,
        "file_count": file_result["file_count"],
        "total_bytes": file_result["total_bytes"],
        "origin": origin,
    }


def verify_workspace(manifest: Manifest, workspace_root: Path) -> dict[str, int]:
    if not workspace_root.is_dir() or workspace_root.is_symlink():
        raise GuardError(
            "restored workspace is missing or unsafe", code="RESTORE_WORKSPACE_MISSING"
        )
    expected: dict[str, tuple[int, str]] = {}
    expected_keys: set[str] = set()
    for item in manifest.files:
        safe = safe_relative_path(item.path)
        key = collision_key(safe)
        if key in expected_keys:
            raise UnsafePath("manifest contains case-colliding file paths")
        expected_keys.add(key)
        expected[safe] = (item.size, item.sha256)

    actual: dict[str, Path] = {}
    stack = [workspace_root]
    while stack:
        directory = stack.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError as exc:
            raise GuardError(
                "could not inspect restored workspace", code="RESTORE_READ_FAILED"
            ) from exc
        for entry in entries:
            path = Path(entry.path)
            rel = path.relative_to(workspace_root).as_posix()
            safe_relative_path(rel)
            if entry.is_symlink():
                raise GuardError(
                    "restored workspace contains a symlink", code="RESTORE_UNEXPECTED_ENTRY"
                )
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                stack.append(path)
            elif stat.S_ISREG(info.st_mode):
                key = collision_key(rel)
                if key in actual:
                    raise UnsafePath("restored workspace has case-colliding paths")
                actual[key] = path
            else:
                raise GuardError(
                    "restored workspace contains an unsupported file type",
                    code="RESTORE_UNEXPECTED_ENTRY",
                )

    expected_index = {collision_key(path): path for path in expected}
    if set(actual) != set(expected_index):
        raise GuardError(
            "restored files do not exactly match manifest membership",
            code="RESTORE_FILE_SET_MISMATCH",
        )
    total_bytes = 0
    for key, actual_path in actual.items():
        relative = expected_index[key]
        size_expected, hash_expected = expected[relative]
        digest, size = _hash_file(actual_path)
        if size != size_expected or digest != hash_expected:
            raise GuardError(
                "restored file size or SHA-256 differs from manifest", code="RESTORE_HASH_MISMATCH"
            )
        total_bytes += size
    if total_bytes != manifest.total_bytes:
        raise GuardError(
            "restored total byte count differs from manifest", code="RESTORE_SIZE_MISMATCH"
        )
    return {"file_count": len(expected), "total_bytes": total_bytes}
