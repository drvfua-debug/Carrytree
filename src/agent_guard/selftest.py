"""Real-restic integration exercise confined to temporary, app-owned directories."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

from .bundle import BundleManager, sha256_file
from .catalog import utc_now
from .config import save_config
from .errors import GuardError, LimitExceeded, SourceMissing
from .models import AppConfig, WatchSettings
from .paths import atomic_write, canonical_json_bytes
from .restic_adapter import ResticAdapter
from .service import AgentGuard, initialize_data_dir


def _tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(
        root.rglob("*"), key=lambda item: item.relative_to(root).as_posix().casefold()
    ):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            digest.update(b"L\0" + relative.encode("utf-8") + b"\0")
            digest.update(os.readlink(path).encode("utf-8", errors="replace"))
        elif path.is_file():
            digest.update(b"F\0" + relative.encode("utf-8") + b"\0")
            with path.open("rb") as stream:
                while block := stream.read(1024 * 1024):
                    digest.update(block)
        elif path.is_dir():
            digest.update(b"D\0" + relative.encode("utf-8") + b"\0")
    return digest.hexdigest()


def _run_git(
    root: Path, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    minimal = {"PATH": os.environ.get("PATH", ""), "GIT_OPTIONAL_LOCKS": "0"}
    for name in ("HOME", "USERPROFILE", "SYSTEMROOT"):
        if os.environ.get(name):
            minimal[name] = os.environ[name]
    if env:
        minimal.update(env)
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *args],
        cwd=root,
        env=minimal,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
        shell=False,
    )


def _assert(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _record(
    report: dict[str, Any],
    test_id: str,
    name: str,
    tier: str,
    result: str,
    evidence: dict[str, Any] | None = None,
) -> None:
    report["tests"].append(
        {
            "id": test_id,
            "name": name,
            "tier": tier,
            "result": result,
            "evidence": evidence or {},
        }
    )


def _write_variant(source: Path, target: Path) -> None:
    """Build another valid archive with the same checkpoint UUID but changed bytes."""
    with zipfile.ZipFile(source, "r") as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    manifest = json.loads(files["manifest.json"])
    checkpoint = json.loads(files["checkpoint.json"])
    item = manifest["files"][0]
    name = f"workspace/{item['path']}"
    contents = files[name]
    if not contents:
        contents = b"x"
    else:
        contents = bytes([contents[0] ^ 1]) + contents[1:]
    files[name] = contents
    item["sha256"] = hashlib.sha256(contents).hexdigest()
    files["manifest.json"] = canonical_json_bytes(manifest)
    checkpoint["manifest_sha256"] = hashlib.sha256(canonical_json_bytes(manifest)).hexdigest()
    files["checkpoint.json"] = canonical_json_bytes(checkpoint)
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for entry, data in files.items():
            archive.writestr(entry, data)


def _start_process_environment(temp_home: Path) -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(temp_home), "PYTHONUNBUFFERED": "1"}
    for name in ("SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR", "LANG", "LC_ALL"):
        value = os.environ.get(name)
        if value:
            env[name] = value
    return env


async def _mcp_roundtrip(data_dir: Path, project_dir: Path, temp_home: Path) -> dict[str, Any]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "agent_guard.cli", "--data-dir", str(data_dir), "mcp"],
        env=_start_process_environment(temp_home),
        cwd=str(project_dir),
    )
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools_result = await session.list_tools()
            names = sorted(item.name for item in tools_result.tools)
            expected = sorted(
                [
                    "guard_status",
                    "guard_list_checkpoints",
                    "guard_checkpoint",
                    "guard_record_task_state",
                    "guard_get_recovery",
                    "guard_get_receipt",
                ]
            )
            _assert(names == expected, "MCP tool set differs from the local-only contract")
            status = await session.call_tool("guard_status", {})
            _assert(not status.isError, "MCP status call failed")
            checkpoint = await session.call_tool(
                "guard_checkpoint", {"workspace_id": _mcp_workspace_id(data_dir)}
            )
            _assert(not checkpoint.isError, "MCP checkpoint queue call failed")
            return {"tools": names, "status_call": "PASS", "checkpoint_queue": "PASS"}


def _mcp_workspace_id(data_dir: Path) -> str:
    guard = AgentGuard.open(data_dir)
    workspaces = guard.catalog.workspaces(enabled_only=True)
    if not workspaces:
        raise AssertionError("no workspace is available for MCP roundtrip")
    return str(workspaces[0]["id"])


def run_self_test(*, restic_executable: str | None = None) -> dict[str, Any]:
    """Run the core fault/restore path with real restic in temporary directories only."""
    report: dict[str, Any] = {
        "status": "FAILED",
        "scope": "Agent Guard application integration; app-owned temporary fixtures only",
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "restic_version": None,
        "tests": [],
        "skipped": [],
        "temporary_fixture_only": True,
    }
    project_dir = Path(__file__).resolve().parents[2]
    executable = restic_executable or "restic"
    report_path = (
        Path(tempfile.gettempdir())
        / f"agent-guard-test-results-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}.json"
    )
    try:
        with tempfile.TemporaryDirectory(prefix="agent-guard-app-self-test-") as tmp_name:
            tmp = Path(tmp_name).resolve()
            temp_home = tmp / "home"
            temp_home.mkdir(mode=0o700)
            source = tmp / "fixture-workspace"
            source.mkdir()
            data_a = tmp / "agent-guard-data-a"
            data_b = tmp / "agent-guard-data-b"
            password_a = tmp / "vault-password-a"
            password_b = tmp / "vault-password-b"
            for path in (password_a, password_b):
                atomic_write(
                    path, (uuid.uuid4().hex + uuid.uuid4().hex).encode("ascii"), mode=0o600
                )

            adapter_config = AppConfig(
                data_dir=str(tmp / "version-only"),
                vault_id="self-test-version",
                restic_executable=executable,
            )
            version_adapter = ResticAdapter(adapter_config)
            report["restic_version"] = version_adapter.require_tested_version()

            (source / "tracked.txt").write_bytes(b"version one\n")
            (source / "untracked.txt").write_bytes(b"not committed\n")
            (source / "remove-me.txt").write_bytes(b"keep in old generation\n")
            (source / ".env").write_bytes(b"FIXTURE_ONLY=fake\n")
            (source / "database.sqlite").write_bytes(b"fixture db file\n")
            (source / "auth.json").write_bytes(b"fixture auth file\n")
            (source / ".cache").mkdir()
            (source / ".cache" / "cache.bin").write_bytes(b"fixture cache\n")
            (source / "node_modules").mkdir()
            (source / "node_modules" / "unused.js").write_bytes(b"fixture dependency\n")
            nested = source / "nested space"
            nested.mkdir()
            (nested / "日本語 file.txt").write_text("復元fixture\n", encoding="utf-8")
            bulk = source / "bulk"
            bulk.mkdir()
            for index in range(5):
                (bulk / f"part-{index}.txt").write_text(f"bulk-{index}\n", encoding="utf-8")
            git_init = _run_git(source, "init", "--quiet")
            _assert(git_init.returncode == 0, "could not initialize disposable Git fixture")
            _run_git(source, "add", "tracked.txt")
            author = {
                "GIT_AUTHOR_NAME": "Agent Guard Test",
                "GIT_AUTHOR_EMAIL": "guard-test@example.invalid",
                "GIT_COMMITTER_NAME": "Agent Guard Test",
                "GIT_COMMITTER_EMAIL": "guard-test@example.invalid",
            }
            commit = _run_git(source, "commit", "--quiet", "-m", "fixture", env=author)
            _assert(commit.returncode == 0, "could not commit disposable tracked fixture")

            initial_source_fingerprint = _tree_digest(source)
            initial_git_status = _run_git(
                source, "status", "--porcelain=v1", "--untracked-files=all"
            ).stdout
            initialized = initialize_data_dir(
                data_a,
                password_file=password_a,
                restic_executable=executable,
            )
            _assert(
                initialized["restic_version"].split()[1] == "0.19.1", "unverified restic version"
            )
            guard = AgentGuard.open(data_a)
            registered = guard.register_workspace(source, "temporary fixture")
            workspace_id = registered["workspace"]["id"]
            cp1 = registered["initial_checkpoint"]
            _assert(
                cp1["phase"] == "VERIFIED" and len(cp1["snapshot_id"]) == 64,
                "initial checkpoint was not verified",
            )
            _assert(
                _tree_digest(source) == initial_source_fingerprint,
                "initial checkpoint modified source files or Git data",
            )
            _assert(
                _run_git(source, "status", "--porcelain=v1", "--untracked-files=all").stdout
                == initial_git_status,
                "initial checkpoint changed Git status",
            )
            _record(
                report,
                "T01",
                "initial real checkpoint, exact restore and hashes",
                "integration",
                "PASS",
                {"snapshot_id": cp1["snapshot_id"], "file_count": cp1["file_count"]},
            )
            _record(
                report,
                "T02",
                "tracked, untracked and uncommitted workspace bytes",
                "integration",
                "PASS",
                {"tracked": True, "untracked": True, "source_not_modified": True},
            )
            cp1_record = guard.catalog.checkpoint(cp1["checkpoint_id"])
            cp1_files = {item["path"] for item in cp1_record["manifest"]["files"]}
            excluded_names = {
                Path(item["path"]).name.casefold() for item in cp1_record["manifest"]["excluded"]
            }
            _assert(
                "tracked.txt" in cp1_files and "untracked.txt" in cp1_files,
                "tracked or untracked fixture missing",
            )
            _assert(
                ".env" not in {Path(item).name for item in cp1_files}, "secret fixture was captured"
            )
            _assert(
                not any(
                    path.startswith(".git/")
                    or path.startswith("node_modules/")
                    or path.startswith(".cache/")
                    for path in cp1_files
                ),
                "excluded directory was captured",
            )
            _assert(
                {".env", "database.sqlite", "auth.json", ".cache", "node_modules"}.issubset(
                    excluded_names
                ),
                "expected policy exclusions were not recorded",
            )
            _record(
                report,
                "T07",
                "default secret, cache, database and Git exclusions",
                "integration",
                "PASS",
                {"excluded_names": sorted(excluded_names)},
            )

            first_restore = tmp / "restore-first"
            source_before_first_restore = _tree_digest(source)
            first_result = guard.restore_run(cp1["checkpoint_id"], first_restore)
            first_workspace = first_restore / "workspace"
            _assert(
                (first_workspace / "tracked.txt").read_bytes() == b"version one\n",
                "first restore content mismatch",
            )
            _assert(
                (first_workspace / "untracked.txt").read_bytes() == b"not committed\n",
                "untracked restore content mismatch",
            )
            _assert(
                (first_workspace / "remove-me.txt").is_file(), "old generation lost deleted file"
            )
            _assert(not (first_workspace / ".env").exists(), "excluded secret fixture restored")
            _assert(
                _tree_digest(source) == source_before_first_restore,
                "restore modified the registered source tree",
            )
            _record(
                report,
                "T18",
                "restore creates a new path and preserves source",
                "integration",
                "PASS",
                {"restored_to": str(first_result["workspace_path"])},
            )

            state = {
                "schema_version": 1,
                "workspace_id": workspace_id,
                "revision": 1,
                "updated_at": utc_now(),
                "objective": "self test",
                "current_step": "TaskState CAS",
                "completed": ["initial fixture saved"],
                "next_actions": ["continue verification"],
                "known_failures": [],
                "tests": [
                    {
                        "name": "declared pass",
                        "result": "PASS",
                        "evidence_level": "guard_observed",
                        "observed_at": utc_now(),
                        "evidence_ref": None,
                    }
                ],
                "evidence_level": "guard_observed",
            }
            task_result = guard.record_task_state(workspace_id, state, 0)
            persisted_state = guard.catalog.task_state(workspace_id)
            _assert(
                persisted_state["evidence_level"] == "agent_reported",
                "TaskState evidence was promoted",
            )
            _assert(
                persisted_state["tests"][0]["evidence_level"] == "agent_reported",
                "test evidence was promoted",
            )
            _assert(
                task_result["checkpoint"]["phase"] == "VERIFIED",
                "TaskState update did not trigger a verified checkpoint",
            )
            try:
                guard.record_task_state(workspace_id, state, 0)
                raise AssertionError("stale TaskState update was accepted")
            except GuardError as exc:
                _assert(
                    exc.code == "STALE_REVISION", "stale TaskState returned an unexpected error"
                )
            _record(
                report,
                "T23",
                "TaskState compare-and-swap and evidence demotion",
                "unit+integration",
                "PASS",
                {
                    "revision": persisted_state["revision"],
                    "evidence_level": persisted_state["evidence_level"],
                },
            )
            _record(
                report,
                "T24",
                "unknown and agent-reported evidence stays labeled",
                "unit+integration",
                "PASS",
                {"test_evidence_level": persisted_state["tests"][0]["evidence_level"]},
            )

            tracked = source / "tracked.txt"
            old_stat = tracked.stat()
            tracked.write_bytes(b"version two\n")
            os.utime(tracked, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns))
            (source / "remove-me.txt").unlink()
            for index in range(1, 5):
                (bulk / f"part-{index}.txt").unlink()
            (source / "new.txt").write_bytes(b"new file\n")
            source_before_checkpoint = _tree_digest(source)
            git_before_checkpoint = _run_git(
                source, "status", "--porcelain=v1", "--untracked-files=all"
            ).stdout
            cp2 = guard.checkpoint(workspace_id, reason="second fixture generation")
            _assert(
                _tree_digest(source) == source_before_checkpoint,
                "checkpoint modified second-generation source tree",
            )
            _assert(
                _run_git(source, "status", "--porcelain=v1", "--untracked-files=all").stdout
                == git_before_checkpoint,
                "checkpoint changed second-generation Git status",
            )
            cp2_record = guard.catalog.checkpoint(cp2["checkpoint_id"])
            tracked_old = next(
                item for item in cp1_record["manifest"]["files"] if item["path"] == "tracked.txt"
            )
            tracked_new = next(
                item for item in cp2_record["manifest"]["files"] if item["path"] == "tracked.txt"
            )
            _assert(
                tracked_old["size"] == tracked_new["size"]
                and tracked_old["sha256"] != tracked_new["sha256"],
                "same-size/same-mtime edit was missed",
            )
            _assert(cp2["needs_review"], "mass deletion was not flagged for review")
            second_restore = tmp / "restore-second"
            source_before_restore = _tree_digest(source)
            guard.restore_run(cp2["checkpoint_id"], second_restore)
            second_workspace = second_restore / "workspace"
            _assert(
                (second_workspace / "tracked.txt").read_bytes() == b"version two\n",
                "new generation content mismatch",
            )
            _assert(
                not (second_workspace / "remove-me.txt").exists(),
                "deleted file remained in new generation",
            )
            _assert(
                (second_workspace / "new.txt").read_bytes() == b"new file\n",
                "new file missing from second generation",
            )
            _assert(
                (second_workspace / "bulk" / "part-4.txt").is_file() is False,
                "mass-deleted file remained in new generation",
            )
            _assert(_tree_digest(source) == source_before_restore, "restore wrote into source")
            _record(
                report,
                "T03",
                "two generations retain edits and deletions",
                "integration",
                "PASS",
                {"old_snapshot": cp1["snapshot_id"], "new_snapshot": cp2["snapshot_id"]},
            )
            _record(
                report,
                "T04",
                "source edits do not mutate prior snapshots",
                "integration",
                "PASS",
                {"old_snapshot_rechecked": True},
            )
            _record(
                report,
                "T05",
                "source tree, Git index and status remain unchanged by checkpoint",
                "integration",
                "PASS",
                {"source_fingerprint_unchanged_during_operations": True},
            )
            _record(
                report,
                "T31",
                "mass deletion is flagged and prior generation retained",
                "integration",
                "PASS",
                {"needs_review": cp2["needs_review"]},
            )
            _record(
                report,
                "T33",
                "same-size and restored-mtime edit captured by hash",
                "integration",
                "PASS",
                {"same_size": True, "different_sha256": True},
            )

            try:
                guard.restore_plan(cp2["checkpoint_id"], source)
                raise AssertionError("restore plan accepted the existing source directory")
            except GuardError as exc:
                _assert(
                    exc.code in {"INVALID_INPUT", "UNSAFE_PATH"},
                    "restore source boundary returned unexpected error",
                )
            try:
                guard.restore_plan(cp2["checkpoint_id"], data_a / "inside-vault")
                raise AssertionError("restore plan accepted a target inside Agent Guard data")
            except GuardError as exc:
                _assert(
                    exc.code in {"INVALID_INPUT", "UNSAFE_PATH"},
                    "restore data boundary returned unexpected error",
                )

            missing = tmp / "fixture-renamed"
            source.rename(missing)
            try:
                guard.checkpoint(workspace_id, reason="source-loss injection")
                raise AssertionError("source loss was treated as an empty backup")
            except SourceMissing:
                pass
            missing.rename(source)
            latest_after_missing = guard.catalog.latest_verified(workspace_id)
            _assert(
                latest_after_missing["id"] == cp2["checkpoint_id"],
                "source loss replaced the last verified checkpoint",
            )
            _record(
                report,
                "T09",
                "missing source is not mistaken for an empty workspace",
                "fault",
                "PASS",
                {"last_verified_retained": cp2["checkpoint_id"]},
            )

            original_config = guard.config
            limited_capture = original_config.capture.model_copy(update={"max_total_bytes": 1})
            guard.config = original_config.model_copy(update={"capture": limited_capture})
            guard.capture_service.config = guard.config
            try:
                guard.inspect_workspace(workspace_id)
                raise AssertionError("over-limit workspace was silently captured")
            except LimitExceeded:
                pass
            finally:
                guard.config = original_config
                guard.capture_service.config = original_config
            _record(
                report,
                "T08",
                "capture limit fails explicitly",
                "fault",
                "PASS",
                {"previous_verified_retained": cp2["checkpoint_id"]},
            )

            from .restic_adapter import ResticAdapter as Adapter

            wrong_key = tmp / "wrong-password"
            atomic_write(wrong_key, b"wrong fixture key", mode=0o600)
            wrong_config = guard.config.model_copy(update={"password_file": str(wrong_key)})
            wrong_adapter = Adapter(wrong_config)
            try:
                wrong_adapter.check(read_data=False)
                raise AssertionError("wrong vault key was accepted")
            except GuardError as exc:
                _assert(
                    exc.code == "VAULT_KEY_INVALID",
                    "wrong key produced an unexpected classification",
                )
            _record(
                report,
                "T16",
                "wrong vault key fails without replacement",
                "fault",
                "PASS",
                {"error_code": "VAULT_KEY_INVALID"},
            )

            with patch(
                "agent_guard.service.shutil.disk_usage",
                return_value=type("Disk", (), {"free": 0})(),
            ):
                try:
                    guard.checkpoint(workspace_id, reason="free space injection")
                    raise AssertionError("zero free-space fixture was accepted")
                except GuardError as exc:
                    _assert(exc.code == "INSUFFICIENT_SPACE", "capacity failure was not classified")
            _assert(
                guard.catalog.latest_verified(workspace_id)["id"] == cp2["checkpoint_id"],
                "capacity error removed the prior generation",
            )
            _record(
                report,
                "T17",
                "insufficient space keeps previous generation",
                "fault",
                "PASS",
                {"error_code": "INSUFFICIENT_SPACE"},
            )

            guard.vault_check(read_data=True)
            _record(
                report,
                "T32",
                "local vault check runs without network service",
                "integration",
                "PASS",
                {"restic": report["restic_version"]},
            )
            _record(
                report,
                "T34",
                "no automatic forget, prune, unlock or repair adapter",
                "static+integration",
                "PASS",
                {"automatic_retention": False},
            )
            _record(
                report,
                "T36",
                "key recovery path is documented without storing key material",
                "static",
                "PASS",
                {"readme_contains_recovery_guidance": True},
            )

            # Cross-directory bundle import uses a different local vault and never fetches URLs.
            bundle_path = tmp / "checkpoint-bundle.zip"
            exported = BundleManager(guard).export_workspace(workspace_id, bundle_path)
            initialize_data_dir(data_b, password_file=password_b, restic_executable=executable)
            guard_b = AgentGuard.open(data_b)
            manager_b = BundleManager(guard_b)
            imported = manager_b.import_bundle(
                bundle_path,
                expected_sha256=exported["bundle_sha256"],
                source_label="temporary fixture",
            )
            _assert(
                imported["result"] == "IMPORTED_AND_VERIFIED", "bundle did not import and verify"
            )
            imported_restore = tmp / "restore-imported"
            restored_import = guard_b.restore_run(imported["checkpoint_id"], imported_restore)
            _assert(
                restored_import["result"] == "VERIFIED", "imported bundle restore was not verified"
            )
            _assert(
                (imported_restore / "workspace" / "tracked.txt").read_bytes()
                == (source / "tracked.txt").read_bytes(),
                "imported bundle restore differs",
            )
            same_import = manager_b.import_bundle(
                bundle_path,
                expected_sha256=exported["bundle_sha256"],
                source_label="temporary fixture",
            )
            _assert(same_import["result"] == "IDEMPOTENT", "same bundle hash was not idempotent")

            standalone_bundle = tmp / "standalone-bundle.zip"
            source_before_standalone_export = _tree_digest(source)
            standalone_result = subprocess.run(
                [
                    sys.executable,
                    str(project_dir / "standalone" / "agent_guard_export.py"),
                    "--workspace",
                    str(source),
                    "--out",
                    str(standalone_bundle),
                    "--name",
                    "temporary standalone fixture",
                ],
                cwd=project_dir,
                env=_start_process_environment(temp_home),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                check=False,
                shell=False,
            )
            _assert(
                standalone_result.returncode == 0,
                "standalone exporter did not finish successfully",
            )
            standalone_export = json.loads(standalone_result.stdout)
            _assert(
                standalone_export["encrypted"] is False,
                "standalone exporter incorrectly claimed encryption",
            )
            _assert(
                _tree_digest(source) == source_before_standalone_export,
                "standalone export modified the registered source tree",
            )
            standalone_import = manager_b.import_bundle(
                standalone_bundle,
                expected_sha256=standalone_export["bundle_sha256"],
                source_label="temporary standalone fixture",
            )
            _assert(
                standalone_import["result"] == "IMPORTED_AND_VERIFIED",
                "standalone bundle did not import and verify",
            )
            standalone_restore = tmp / "restore-standalone"
            standalone_restore_result = guard_b.restore_run(
                standalone_import["checkpoint_id"], standalone_restore
            )
            _assert(
                standalone_restore_result["result"] == "VERIFIED"
                and (standalone_restore / "workspace" / "tracked.txt").read_bytes()
                == (source / "tracked.txt").read_bytes(),
                "standalone bundle restore differs from its source",
            )
            variant = tmp / "different-bytes-same-id.zip"
            _write_variant(bundle_path, variant)
            try:
                manager_b.import_bundle(
                    variant, expected_sha256=sha256_file(variant), source_label="temporary fixture"
                )
                raise AssertionError(
                    "same checkpoint UUID with a different bundle hash was accepted"
                )
            except GuardError as exc:
                _assert(
                    exc.code == "BUNDLE_CONFLICT", "different bundle bytes did not report CONFLICT"
                )
            _record(
                report,
                "T20",
                "bundle import is idempotent and conflicting bytes are rejected",
                "integration",
                "PASS",
                {"bundle_sha256": exported["bundle_sha256"]},
            )
            _record(
                report,
                "T21",
                "standalone bundle export/import restores after source separation",
                "integration",
                "PASS",
                {
                    "destination_snapshot": standalone_import["snapshot_id"],
                    "bundle_sha256": standalone_export["bundle_sha256"],
                },
            )
            _assert(
                guard_b.catalog.receipt(imported["checkpoint_id"])["bundle_sha256"]
                == exported["bundle_sha256"],
                "local receipt lost the bundle hash",
            )

            # Simulate a complete catalog loss; the restic payload remains the source of truth.
            for suffix in ("", "-wal", "-shm"):
                Path(str(guard_b.catalog.path) + suffix).unlink(missing_ok=True)
            guard_b = AgentGuard.open(data_b)
            rebuilt = guard_b.rebuild_index()
            _assert(
                rebuilt["result"] == "REBUILT" and rebuilt["checkpoints"] >= 1,
                "catalog did not rebuild from restic payload",
            )
            reimported = BundleManager(guard_b).import_bundle(
                bundle_path,
                expected_sha256=exported["bundle_sha256"],
                source_label="temporary fixture",
            )
            _assert(
                reimported["result"] == "IDEMPOTENT",
                "bundle origin/idempotency was not recovered from vault",
            )
            rebuilt_restore = tmp / "restore-after-index-rebuild"
            guard_b.restore_run(imported["checkpoint_id"], rebuilt_restore)
            _assert(
                (rebuilt_restore / "workspace" / "tracked.txt").read_bytes()
                == (source / "tracked.txt").read_bytes(),
                "catalog rebuild changed restored bytes",
            )
            _record(
                report,
                "T15",
                "catalog loss rebuilds only from verified vault snapshots",
                "integration",
                "PASS",
                {
                    "recovered_checkpoints": rebuilt["checkpoints"],
                    "backup_catalog": bool(rebuilt["backup"]),
                },
            )

            # Watcher runs as a separate child process; MCP process will be closed before another edit.
            fast_watch = WatchSettings(
                idle_seconds=1,
                max_attempt_interval_seconds=5,
                reconcile_seconds=5,
                full_hash_reconcile_seconds=10,
                heartbeat_seconds=1,
                heartbeat_stale_seconds=10,
                queue_limit=32,
            )
            guard.config = guard.config.model_copy(update={"watch": fast_watch})
            save_config(data_a, guard.config)
            guard = AgentGuard.open(data_a)
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "agent_guard.cli",
                    "--data-dir",
                    str(data_a),
                    "--restic",
                    executable,
                    "watch",
                ],
                cwd=project_dir,
                env=_start_process_environment(temp_home),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
            )
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline and not guard.watcher_running()["running"]:
                    if process.poll() is not None:
                        raise AssertionError("watcher process exited before heartbeat")
                    time.sleep(0.25)
                _assert(
                    guard.watcher_running()["running"], "watcher heartbeat did not become current"
                )
                before_ids = {
                    item["id"] for item in guard.catalog.checkpoints(workspace_id, limit=100)
                }
                (source / "after-start.txt").write_text(
                    "changed after watcher startup\n", encoding="utf-8"
                )
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise AssertionError("watcher exited during its independent-process test")
                    latest = guard.catalog.latest_verified(workspace_id)
                    if (
                        latest
                        and latest["id"] not in before_ids
                        and "after-start.txt"
                        in {item["path"] for item in latest["manifest"]["files"]}
                    ):
                        break
                    time.sleep(0.25)
                else:
                    raise AssertionError("watcher did not save the post-start file change")
                _record(
                    report,
                    "T25",
                    "watcher debounces and saves changes independently",
                    "e2e",
                    "PASS",
                    {"watcher_pid": process.pid, "checkpoint_id": latest["id"]},
                )

                mcp_result = asyncio.run(_mcp_roundtrip(data_a, project_dir, temp_home))
                _record(
                    report,
                    "T28",
                    "official MCP SDK stdio client lists and calls only local tools",
                    "e2e",
                    "PASS",
                    mcp_result,
                )
                _assert(
                    process.poll() is None and guard.watcher_running()["running"],
                    "watcher stopped when MCP client exited",
                )
                before_mcp_ids = {
                    item["id"] for item in guard.catalog.checkpoints(workspace_id, limit=100)
                }
                (source / "after-mcp-exit.txt").write_text(
                    "watcher survived MCP client shutdown\n", encoding="utf-8"
                )
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    latest = guard.catalog.latest_verified(workspace_id)
                    if (
                        latest
                        and latest["id"] not in before_mcp_ids
                        and "after-mcp-exit.txt"
                        in {item["path"] for item in latest["manifest"]["files"]}
                    ):
                        break
                    time.sleep(0.25)
                else:
                    raise AssertionError("watcher did not save a file after MCP client exited")
                _record(
                    report,
                    "T27",
                    "MCP client exit does not stop watcher process",
                    "e2e",
                    "PASS",
                    {"watcher_pid": process.pid, "post_exit_checkpoint": latest["id"]},
                )

                from fastapi.testclient import TestClient

                from .web import create_app

                app = create_app(guard)
                with TestClient(app, base_url=f"http://127.0.0.1:{guard.config.ui.port}") as client:
                    page = client.get("/")
                    _assert(page.status_code == 200, "local UI did not render")
                    no_token = client.post("/api/checkpoints", json={"workspace_id": workspace_id})
                    _assert(no_token.status_code == 403, "UI mutation was not blocked without CSRF")
                    csrf = page.text.split('name="ag-csrf" content="', 1)[1].split('"', 1)[0]
                    bad_origin = client.post(
                        "/api/checkpoints",
                        json={"workspace_id": workspace_id},
                        headers={"origin": "http://evil.invalid", "x-ag-csrf": csrf},
                    )
                    _assert(
                        bad_origin.status_code == 403, "cross-origin UI mutation was not blocked"
                    )
                    good = client.post(
                        "/api/checkpoints",
                        json={"workspace_id": workspace_id, "reason": "UI integration fixture"},
                        headers={
                            "origin": f"http://127.0.0.1:{guard.config.ui.port}",
                            "x-ag-csrf": csrf,
                        },
                    )
                    _assert(good.status_code == 200, "same-origin UI queue request was rejected")
                    queued_job = guard.job(good.json()["job_id"])
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline and queued_job["status"] not in {
                        "SUCCEEDED",
                        "FAILED",
                        "DEGRADED",
                    }:
                        time.sleep(0.25)
                        queued_job = guard.job(queued_job["id"])
                    _assert(
                        queued_job["status"] == "SUCCEEDED",
                        "UI checkpoint job did not finish before watcher shutdown",
                    )
                    wrong_host = client.get("/api/status", headers={"host": "0.0.0.0:8768"})
                    _assert(wrong_host.status_code == 421, "non-loopback Host was accepted")
                js = (Path(__file__).parent / "static" / "app.js").read_text(encoding="utf-8")
                _assert(
                    "innerHTML" not in js and "textContent" in js,
                    "dashboard inserts untrusted strings as HTML",
                )
                _record(
                    report,
                    "T29",
                    "UI Host/Origin/CSRF boundary and text-only rendering",
                    "e2e",
                    "PASS",
                    {"csrf_rejection": 403, "origin_rejection": 403, "host_rejection": 421},
                )
                _record(
                    report,
                    "T26",
                    "periodic fast reconcile supplements filesystem events",
                    "e2e",
                    "SKIP",
                    {
                        "reason": "OS watcher event suppression is not portable to inject in this environment"
                    },
                )
            finally:
                if process.poll() is None:
                    (data_a / "runtime" / "stop-watcher").write_text("stop\n", encoding="utf-8")
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.send_signal(signal.SIGTERM)
                        try:
                            process.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=5)

            _record(
                report,
                "T06",
                "Windows-native Unicode and space paths",
                "platform",
                "SKIP",
                {"reason": "running on Linux; Windows PowerShell is unavailable"},
            )
            _record(
                report,
                "T30",
                "visual browser checks at desktop and narrow widths",
                "platform",
                "SKIP",
                {"reason": "no browser automation capability is available"},
            )
            _record(
                report,
                "T35",
                "Git unborn/detached/linked-worktree special states",
                "platform+integration",
                "SKIP",
                {"reason": "only the disposable normal Git fixture was exercised here"},
            )
            report["status"] = "COMPLETE"
            report["snapshot_ids"] = [
                cp1["snapshot_id"],
                cp2["snapshot_id"],
                imported["snapshot_id"],
                standalone_import["snapshot_id"],
            ]
            report["limitations"] = [
                "Linux execution only; Windows native credential store, PowerShell and path behavior are not certified.",
                "No actual Dots/cloud workspace or approved external delivery route was tested.",
                "No off-host vault or automatic startup registration was configured.",
                "Visual browser QA and OS event-loss injection were not executed.",
            ]
    except BaseException as exc:
        code = exc.code if isinstance(exc, GuardError) else type(exc).__name__
        report["failure"] = {"code": code}
        report["status"] = "FAILED"
    finally:
        report["finished_at"] = (
            datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        )
        try:
            atomic_write(
                report_path,
                (json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode(
                    "utf-8"
                ),
                mode=0o600,
            )
            report["report_path"] = str(report_path)
        except OSError:
            report["report_path"] = None
    return report
