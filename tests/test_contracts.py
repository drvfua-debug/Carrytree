from __future__ import annotations

import hashlib
import json
import stat
import subprocess
import uuid
import warnings
import zipfile
from pathlib import Path

import pytest
from jsonschema import validate

from agent_guard.bundle import BundleManager
from agent_guard.errors import ConflictError, GuardError, UnsafePath
from agent_guard.locks import watcher_instance_lock
from agent_guard.models import AppConfig
from agent_guard.paths import canonical_json_bytes, safe_relative_path
from agent_guard.policy import classify_basename
from agent_guard.restic_adapter import ResticAdapter


def _bundle(
    path: Path,
    *,
    manifest_path: str = "hello.txt",
    archive_path: str | None = None,
    archive_data: bytes = b"hello workspace\n",
    symlink: bool = False,
    duplicate: bool = False,
) -> None:
    workspace_id = str(uuid.UUID("11111111-1111-4111-8111-111111111111"))
    checkpoint_id = str(uuid.UUID("22222222-2222-4222-8222-222222222222"))
    manifest = {
        "schema_version": 1,
        "workspace_id": workspace_id,
        "files": [
            {
                "path": manifest_path,
                "type": "file",
                "size": len(b"hello workspace\n"),
                "sha256": hashlib.sha256(b"hello workspace\n").hexdigest(),
                "mode": 420,
            }
        ],
        "excluded": [],
        "total_bytes": len(b"hello workspace\n"),
    }
    manifest_hash = hashlib.sha256(canonical_json_bytes(manifest)).hexdigest()
    checkpoint = {
        "schema_version": 1,
        "checkpoint_id": checkpoint_id,
        "workspace_id": workspace_id,
        "captured_at": "2026-10-07T00:00:00Z",
        "coverage": "selected_workspace",
        "source_location": "local",
        "manifest_sha256": manifest_hash,
        "task_revision": 0,
        "needs_review": False,
        "consistency": "file_set_best_effort",
    }
    task_state = {
        "schema_version": 1,
        "workspace_id": workspace_id,
        "revision": 0,
        "updated_at": "2026-10-07T00:00:00Z",
        "objective": "",
        "current_step": "",
        "completed": [],
        "next_actions": [],
        "known_failures": [],
        "tests": [],
        "evidence_level": "agent_reported",
    }
    entry = archive_path or f"workspace/{manifest_path}"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("checkpoint.json", canonical_json_bytes(checkpoint))
            archive.writestr("manifest.json", canonical_json_bytes(manifest))
            archive.writestr("task-state.json", canonical_json_bytes(task_state))
            archive.writestr("RECOVERY.md", "untrusted recovery notes\n")
            info = zipfile.ZipInfo(entry)
            if symlink:
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, archive_data)
            if duplicate:
                archive.writestr(entry, archive_data)


def test_default_policy_distinguishes_secrets_from_database_files() -> None:
    assert classify_basename("AUTH.JSON", is_directory=False).reason == "policy_secret"
    assert classify_basename("credentials-dev.json", is_directory=False).reason == "policy_secret"
    assert classify_basename("project.sqlite", is_directory=False).reason == "policy_database"
    excluded_cache = classify_basename(".CACHE", is_directory=True)
    assert excluded_cache.reason == "policy_directory"
    assert excluded_cache.prune


def test_archive_paths_are_portable_and_reject_traversal() -> None:
    assert safe_relative_path("nested space/日本語.txt") == "nested space/日本語.txt"
    for invalid in ("../secret", "/absolute", "C:/absolute", "folder\\file", "CON.txt"):
        with pytest.raises(UnsafePath):
            safe_relative_path(invalid)


def test_bundle_manifest_and_file_hash_are_validated(tmp_path: Path) -> None:
    path = tmp_path / "valid.zip"
    _bundle(path)
    checkpoint, manifest, state, recovery, entries = BundleManager(None)._read_and_validate_bundle(
        path
    )
    assert checkpoint.workspace_id == manifest.workspace_id == state.workspace_id
    assert manifest.files[0].path == "hello.txt"
    assert recovery.startswith("untrusted")
    assert set(entries) == {
        "checkpoint.json",
        "manifest.json",
        "task-state.json",
        "RECOVERY.md",
        "workspace/hello.txt",
    }

    altered = tmp_path / "altered.zip"
    _bundle(altered, archive_data=b"HELLO workspace\n")
    with pytest.raises(GuardError, match="SHA-256"):
        BundleManager(None)._read_and_validate_bundle(altered)


def test_bundle_rejects_traversal_symlinks_and_duplicate_entries(tmp_path: Path) -> None:
    cases = [
        ("traversal.zip", {"manifest_path": "../escape.txt"}, UnsafePath),
        ("symlink.zip", {"symlink": True}, GuardError),
        ("duplicate.zip", {"duplicate": True}, GuardError),
    ]
    for filename, options, error in cases:
        path = tmp_path / filename
        _bundle(path, **options)
        with pytest.raises(error):
            BundleManager(None)._read_and_validate_bundle(path)


def test_bundle_policy_rejects_secret_paths(tmp_path: Path) -> None:
    path = tmp_path / "secret-path.zip"
    _bundle(path, manifest_path=".env")
    with pytest.raises(GuardError, match="denied"):
        BundleManager(None)._read_and_validate_bundle(path)


@pytest.mark.parametrize(
    ("return_code", "expected"),
    [
        (3, "RESTIC_PARTIAL_READ"),
        (10, "REPOSITORY_MISSING"),
        (11, "REPOSITORY_BUSY"),
        (12, "VAULT_KEY_INVALID"),
        (130, "RESTIC_INTERRUPTED"),
        (77, "RESTIC_EXIT_UNKNOWN"),
    ],
)
def test_restic_exit_codes_are_classified_without_shell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, return_code: int, expected: str
) -> None:
    password_file = tmp_path / "vault-password"
    password_file.write_text("test-only password\n", encoding="utf-8")
    password_file.chmod(0o600)
    config = AppConfig(
        data_dir=str(tmp_path / "data"),
        vault_id="unit-test",
        credential_backend="password_file",
        password_file=str(password_file),
    )
    adapter = ResticAdapter(config)
    adapter.executable = str(tmp_path / "restic")
    monkeypatch.setattr(adapter, "require_tested_version", lambda: "restic 0.19.1")
    monkeypatch.setattr(
        "agent_guard.restic_adapter.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], return_code, stdout="", stderr="fixture"
        ),
    )
    with pytest.raises(GuardError) as failure:
        adapter._run("check")
    assert failure.value.code == expected


def test_watcher_instance_lock_reports_contention(tmp_path: Path) -> None:
    with watcher_instance_lock(tmp_path):
        with pytest.raises(ConflictError) as failure:
            with watcher_instance_lock(tmp_path):
                pass
    assert failure.value.code == "LOCK_BUSY"


@pytest.mark.parametrize(
    ("schema_name", "example_name"),
    [
        ("checkpoint", "checkpoint"),
        ("manifest", "manifest"),
        ("receipt", "receipt"),
        ("task-state", "task-state"),
    ],
)
def test_packaged_contract_examples_match_schemas(schema_name: str, example_name: str) -> None:
    root = Path(__file__).resolve().parents[1]
    schema = json.loads((root / "schemas" / f"{schema_name}.schema.json").read_text())
    example = json.loads((root / "examples" / f"{example_name}.example.json").read_text())
    validate(instance=example, schema=schema)
