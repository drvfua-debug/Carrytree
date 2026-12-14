"""Stable best-effort file capture into immutable, private staging directories."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .catalog import Catalog, utc_now
from .errors import GuardError, LimitExceeded, SourceMissing, UnsafePath
from .gitstate import inspect_git
from .models import CheckpointMetadata, ExcludedFile, Manifest, ManifestFile, TaskState
from .paths import (
    canonical_json_bytes,
    collision_key,
    ensure_separate,
    is_within,
    safe_relative_path,
)
from .policy import classify_basename


@dataclass
class CaptureArtifact:
    checkpoint_id: str
    stage_dir: Path
    payload_dir: Path
    metadata: CheckpointMetadata
    manifest: Manifest
    task_state: TaskState
    git_state: dict[str, object]
    manifest_sha256: str

    def cleanup(self) -> None:
        # This path is generated under the Agent Guard-owned staging root.
        if self.stage_dir.name == f"{self.checkpoint_id}.partial" and self.stage_dir.exists():
            shutil.rmtree(self.stage_dir)


class _ChangedDuringCapture(Exception):
    pass


def unknown_task_state(workspace_id: str) -> TaskState:
    return TaskState(
        schema_version=1,
        workspace_id=workspace_id,
        revision=0,
        updated_at=utc_now(),
        objective="",
        current_step="",
        completed=[],
        next_actions=[],
        known_failures=[],
        tests=[],
        evidence_level="agent_reported",
    )


def _is_reparse_or_placeholder(info: os.stat_result) -> str | None:
    attrs = getattr(info, "st_file_attributes", 0)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    offline = getattr(stat, "FILE_ATTRIBUTE_OFFLINE", 0x1000)
    if attrs & reparse:
        return "reparse_point_not_followed"
    if attrs & offline:
        return "online_only_placeholder"
    return None


def _stat_signature(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _safe_recovery(
    *,
    workspace: dict[str, object],
    metadata: CheckpointMetadata,
    manifest: Manifest,
    task_state: TaskState,
    git_state: dict[str, object],
) -> str:
    def q(value: object) -> str:
        return json.dumps(value, ensure_ascii=False)

    excluded = len(manifest.excluded)
    git_kind = str(git_state.get("kind", "unknown"))
    git_head = git_state.get("head")
    git_branch = git_state.get("branch")
    task_fact = "記録済み" if metadata.task_revision else "未記録（unknown）"
    lines = [
        "# RECOVERY — Agent Guard",
        "",
        "> これは保存済みデータから決定論的に生成した引継ぎ資料です。過去のテスト結果は現在のコードの検証を意味しません。",
        "",
        "## 確認された事実",
        f"- Checkpoint: `{metadata.checkpoint_id}`",
        f"- Capture UTC: `{metadata.captured_at}`",
        f"- Workspace ID: `{metadata.workspace_id}`",
        f"- Coverage: `{metadata.coverage}`（選択された regular file 集合）",
        f"- Files: {len(manifest.files)} / {manifest.total_bytes} bytes; excluded entries: {excluded}",
        f"- Manifest SHA-256: `{metadata.manifest_sha256}`",
        f"- Git read result: {git_kind}; HEAD: {q(git_head)}; branch: {q(git_branch)}",
        f"- TaskState: {task_fact}; revision: {metadata.task_revision if metadata.task_revision is not None else 'unknown'}",
        "- Capture consistency: file-set best effort; this is not an application-transaction snapshot.",
        "",
        "## Agent の申告",
        "- TaskState の内容は登録者が記録した作業状況です。未記録の目的や工程は推測していません。",
        "",
        "## 未確認",
        "- 元 workspace への適用、Git index / 履歴、開いたアプリの RAM は復元していません。",
        "- Dots / cloud workspace からの外部搬出や受領は、この checkpoint では確認していません。",
        "- source の空ディレクトリ、ACL、所有者、ADS は復元対象の保証外です。",
        "",
        "## 次の推奨確認",
        "1. `agent-guard restore plan` で対象 checkpoint と別の新規復元先を確認する。",
        "2. 復元されたファイルの内容と、この作業で必要なテストを現在の環境で確認する。",
        "3. Agent の申告と実測結果を分けて TaskState を更新する。",
        "",
        f"Workspace name (untrusted label): {q(workspace.get('name', 'unknown'))}",
    ]
    return "\n".join(lines) + "\n"


class CaptureService:
    def __init__(self, catalog: Catalog, data_dir: Path, config: object) -> None:
        self.catalog = catalog
        self.data_dir = data_dir
        self.config = config

    def capture(
        self,
        workspace: dict[str, object],
        checkpoint_id: str,
        *,
        generation: Callable[[], int] | None = None,
    ) -> CaptureArtifact:
        canonical_root = workspace.get("canonical_root")
        if not canonical_root:
            raise SourceMissing("workspace has no local source path", code="SOURCE_UNAVAILABLE")
        source = Path(str(canonical_root))
        if source.is_symlink() or not source.is_dir():
            raise SourceMissing("workspace source is missing or is not a directory")
        source = source.resolve(strict=True)
        ensure_separate(source, self.data_dir)

        capture_cfg = self.config.capture
        extra_excludes = tuple(str(x) for x in workspace["policy"].get("extra_excludes", []))
        state_json = self.catalog.task_state(str(workspace["id"]))
        task_state = (
            TaskState.model_validate(state_json)
            if state_json
            else unknown_task_state(str(workspace["id"]))
        )
        task_revision = int(state_json["revision"]) if state_json else None
        git_state = inspect_git(source)
        stage_dir = self.data_dir / "staging" / str(workspace["id"]) / f"{checkpoint_id}.partial"
        try:
            stage_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
            if os.name != "nt":
                stage_dir.chmod(0o700)
            payload_dir = stage_dir / "payload"
            workspace_stage = payload_dir / "workspace"
            payload_dir.mkdir(mode=0o700)
            workspace_stage.mkdir(mode=0o700)
        except OSError as exc:
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise GuardError(
                "could not create a private staging directory", code="STAGING_CREATE_FAILED"
            ) from exc

        last_changed = False
        for attempt in range(capture_cfg.max_retries):
            if attempt:
                shutil.rmtree(payload_dir, ignore_errors=True)
                payload_dir.mkdir(mode=0o700)
                workspace_stage = payload_dir / "workspace"
                workspace_stage.mkdir(mode=0o700)
            generation_before = generation() if generation else 0
            try:
                manifest = self._copy_tree(
                    source, workspace_stage, str(workspace["id"]), extra_excludes
                )
            except _ChangedDuringCapture:
                last_changed = True
                continue
            except BaseException:
                shutil.rmtree(stage_dir, ignore_errors=True)
                raise
            generation_after = generation() if generation else generation_before
            if generation_after != generation_before:
                last_changed = True
                continue
            captured_at = utc_now()
            previous = self.catalog.latest_verified(str(workspace["id"]))
            needs_review = self._mass_deletion(manifest, previous)
            manifest_dict = manifest.model_dump(mode="json", exclude_none=True)
            manifest_digest = hashlib.sha256(canonical_json_bytes(manifest_dict)).hexdigest()
            metadata = CheckpointMetadata(
                schema_version=1,
                checkpoint_id=checkpoint_id,
                workspace_id=str(workspace["id"]),
                captured_at=captured_at,
                coverage="selected_workspace",
                source_location="shared_local" if workspace["kind"] == "shared-local" else "local",
                manifest_sha256=manifest_digest,
                task_revision=task_revision,
                needs_review=needs_review,
                consistency="file_set_best_effort",
            )
            try:
                self._write_payload(
                    payload_dir=payload_dir,
                    workspace=workspace,
                    metadata=metadata,
                    manifest=manifest,
                    task_state=task_state,
                    git_state=git_state,
                )
            except BaseException:
                shutil.rmtree(stage_dir, ignore_errors=True)
                raise
            return CaptureArtifact(
                checkpoint_id=checkpoint_id,
                stage_dir=stage_dir,
                payload_dir=payload_dir,
                metadata=metadata,
                manifest=manifest,
                task_state=task_state,
                git_state=git_state,
                manifest_sha256=manifest_digest,
            )
        shutil.rmtree(stage_dir, ignore_errors=True)
        code = "SOURCE_UNSTABLE" if last_changed else "CAPTURE_FAILED"
        raise GuardError(
            "workspace changed during capture; no verified checkpoint was created",
            code=code,
        )

    def _copy_tree(
        self,
        source: Path,
        destination: Path,
        workspace_id: str,
        extra_excludes: tuple[str, ...],
    ) -> Manifest:
        files: list[ManifestFile] = []
        excluded: list[ExcludedFile] = []
        seen: set[str] = set()
        total_bytes = 0
        directory_stats: list[tuple[Path, tuple[int, int, int, int, int]]] = []
        cfg = self.config.capture

        def add_excluded(relative: str, reason: str) -> None:
            if len(excluded) >= cfg.max_files:
                raise LimitExceeded(
                    "too many excluded entries to describe safely", code="LIMIT_EXCEEDED"
                )
            excluded.append(ExcludedFile(path=relative, reason=reason))

        def walk(directory: Path, out_dir: Path) -> None:
            nonlocal total_bytes
            if not directory.exists() or directory.is_symlink():
                raise _ChangedDuringCapture
            try:
                directory_info = directory.stat(follow_symlinks=False)
                if _is_reparse_or_placeholder(directory_info):
                    raise GuardError(
                        "workspace contains a reparse point or placeholder",
                        code="UNSUPPORTED_REPARSE_POINT",
                    )
                directory_stats.append((directory, _stat_signature(directory_info)))
                entries = sorted(os.scandir(directory), key=lambda e: collision_key(e.name))
            except _ChangedDuringCapture:
                raise
            except OSError as exc:
                raise GuardError(
                    "could not read a workspace directory", code="SOURCE_READ_FAILED"
                ) from exc

            for entry in entries:
                path = Path(entry.path)
                try:
                    relative = path.relative_to(source).as_posix()
                    safe_relative_path(relative)
                    symlink = entry.is_symlink()
                    is_directory = entry.is_dir(follow_symlinks=False) if not symlink else False
                    policy = classify_basename(
                        entry.name,
                        is_directory=is_directory,
                        extra_excludes=extra_excludes,
                    )
                    if policy.excluded:
                        add_excluded(relative, policy.reason or "policy")
                        continue
                    if symlink:
                        add_excluded(relative, "symlink_not_followed")
                        continue
                    info = entry.stat(follow_symlinks=False)
                    special_reason = _is_reparse_or_placeholder(info)
                    if special_reason:
                        add_excluded(relative, special_reason)
                        continue
                    if is_directory:
                        child = out_dir / entry.name
                        child.mkdir(mode=0o700)
                        walk(path, child)
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        add_excluded(relative, "unsupported_file_type")
                        continue
                    if info.st_nlink > 1:
                        raise GuardError(
                            "hard-linked files are not captured because their external target cannot be bounded",
                            code="HARDLINK_UNSUPPORTED",
                        )
                    if info.st_size > cfg.max_file_bytes:
                        raise LimitExceeded("a workspace file exceeds the per-file size limit")
                    if len(files) >= cfg.max_files:
                        raise LimitExceeded("workspace exceeds the file-count limit")
                    total_bytes += info.st_size
                    if total_bytes > cfg.max_total_bytes:
                        raise LimitExceeded("workspace exceeds the total capture size limit")
                    key = collision_key(relative)
                    if key in seen:
                        raise UnsafePath("workspace has paths that collide on Windows")
                    seen.add(key)
                    out_path = out_dir / entry.name
                    digest, copied_size, file_mode = self._copy_stable(path, out_path, info, source)
                    if copied_size != info.st_size:
                        raise _ChangedDuringCapture
                    files.append(
                        ManifestFile(
                            path=relative,
                            type="file",
                            size=copied_size,
                            sha256=digest,
                            mode=file_mode,
                        )
                    )
                except _ChangedDuringCapture:
                    raise
                except (UnsafePath, LimitExceeded, GuardError):
                    raise
                except OSError as exc:
                    raise GuardError(
                        "could not read a workspace file", code="SOURCE_READ_FAILED"
                    ) from exc

        walk(source, destination)
        for directory, before in directory_stats:
            try:
                after = directory.stat(follow_symlinks=False)
            except OSError as exc:
                raise _ChangedDuringCapture from exc
            if _stat_signature(after) != before:
                raise _ChangedDuringCapture
        files.sort(key=lambda item: collision_key(item.path))
        excluded.sort(key=lambda item: collision_key(item.path))
        return Manifest(
            schema_version=1,
            workspace_id=workspace_id,
            files=files,
            excluded=excluded,
            total_bytes=total_bytes,
        )

    @staticmethod
    def _copy_stable(
        source: Path, destination: Path, before: os.stat_result, root: Path
    ) -> tuple[str, int, int | None]:
        resolved = source.resolve(strict=True)
        if not is_within(resolved, root):
            raise GuardError(
                "workspace path changed outside its registered root", code="SOURCE_BOUNDARY_CHANGED"
            )
        flags = os.O_RDONLY
        flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(source, flags)
        digest = hashlib.sha256()
        copied = 0
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or _stat_signature(opened) != _stat_signature(
                before
            ):
                raise _ChangedDuringCapture
            mode = stat.S_IMODE(opened.st_mode) & 0o777 if os.name != "nt" else None
            destination.parent.mkdir(parents=True, exist_ok=True)
            with os.fdopen(fd, "rb", closefd=False) as incoming, destination.open("xb") as outgoing:
                while block := incoming.read(1024 * 1024):
                    outgoing.write(block)
                    digest.update(block)
                    copied += len(block)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            after = os.fstat(fd)
            if _stat_signature(after) != _stat_signature(opened):
                raise _ChangedDuringCapture
            if os.name != "nt":
                destination.chmod(0o600)
            return digest.hexdigest(), copied, mode
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        finally:
            os.close(fd)

    @staticmethod
    def _mass_deletion(manifest: Manifest, previous: dict[str, object] | None) -> bool:
        if not previous or not previous.get("manifest"):
            return False
        old_files = previous["manifest"].get("files", [])
        old_count = len(old_files)
        if old_count == 0:
            return False
        new_count = len(manifest.files)
        return new_count <= old_count * 0.7

    @staticmethod
    def _write_payload(
        *,
        payload_dir: Path,
        workspace: dict[str, object],
        metadata: CheckpointMetadata,
        manifest: Manifest,
        task_state: TaskState,
        git_state: dict[str, object],
    ) -> None:
        files = {
            "checkpoint.json": metadata.model_dump(mode="json"),
            "manifest.json": manifest.model_dump(mode="json", exclude_none=True),
            "task-state.json": task_state.model_dump(mode="json"),
        }
        for name, value in files.items():
            target = payload_dir / name
            with target.open("xb") as stream:
                stream.write(canonical_json_bytes(value))
                stream.flush()
                os.fsync(stream.fileno())
            if os.name != "nt":
                target.chmod(0o600)
        recovery = _safe_recovery(
            workspace=workspace,
            metadata=metadata,
            manifest=manifest,
            task_state=task_state,
            git_state=git_state,
        )
        recovery_path = payload_dir / "RECOVERY.md"
        recovery_path.write_text(recovery, encoding="utf-8", newline="\n")
        if os.name != "nt":
            recovery_path.chmod(0o600)
