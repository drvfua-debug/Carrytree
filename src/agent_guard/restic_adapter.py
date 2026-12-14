"""Small argv-only adapter around the official restic executable."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .credentials import restic_environment
from .errors import GuardError, PrerequisiteError
from .models import AppConfig

_SNAPSHOT_ID = re.compile(r"^[0-9a-f]{64}$")
TESTED_RESTIC_VERSION = "0.19.1"


class ResticAdapter:
    def __init__(self, config: AppConfig, *, timeout_seconds: int = 180) -> None:
        self.config = config
        self.timeout_seconds = timeout_seconds
        self.data_dir = Path(config.data_dir)
        self.repo = (self.data_dir / config.vault_relative_path).resolve(strict=False)
        self.executable = shutil.which(config.restic_executable)
        self._version_cache: str | None = None
        if self.executable is None and Path(config.restic_executable).is_file():
            self.executable = str(Path(config.restic_executable).resolve())

    def require_executable(self) -> str:
        if not self.executable:
            raise PrerequisiteError(
                "restic was not found; install the verified official restic binary and set restic_executable",
                code="RESTIC_NOT_FOUND",
            )
        return self.executable

    def require_tested_version(self) -> str:
        version = self.version()
        fields = version.split()
        if len(fields) < 2 or fields[0] != "restic" or fields[1] != TESTED_RESTIC_VERSION:
            raise PrerequisiteError(
                f"Agent Guard is validated with restic {TESTED_RESTIC_VERSION}; found an untested version",
                code="RESTIC_VERSION_UNTESTED",
            )
        return version

    def _base(self, *, json_output: bool = False) -> list[str]:
        args = [self.require_executable(), "--repo", str(self.repo)]
        if json_output:
            args.append("--json")
        return args

    def _run(
        self,
        *args: str,
        cwd: Path | None = None,
        json_output: bool = False,
        timeout_seconds: int | None = None,
    ) -> subprocess.CompletedProcess[str]:
        self.require_tested_version()
        env = restic_environment(self.config)
        command = self._base(json_output=json_output) + list(args)
        try:
            result = subprocess.run(
                command,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds or self.timeout_seconds,
                check=False,
                shell=False,
            )
        except FileNotFoundError as exc:
            raise PrerequisiteError(
                "restic executable could not be started", code="RESTIC_NOT_FOUND"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise GuardError(
                "restic exceeded its time limit; the operation was not marked successful",
                code="RESTIC_TIMEOUT",
            ) from exc
        except OSError as exc:
            raise GuardError("restic could not be started", code="RESTIC_START_FAILED") from exc
        if result.returncode != 0:
            mapping = {
                3: ("RESTIC_PARTIAL_READ", "restic reported partial file read failures"),
                10: ("REPOSITORY_MISSING", "restic repository does not exist"),
                11: ("REPOSITORY_BUSY", "restic repository is locked by another operation"),
                12: ("VAULT_KEY_INVALID", "restic rejected the vault key"),
                130: ("RESTIC_INTERRUPTED", "restic operation was interrupted"),
            }
            code, message = mapping.get(
                result.returncode,
                (
                    "RESTIC_EXIT_UNKNOWN",
                    f"restic exited with unclassified status {result.returncode}",
                ),
            )
            raise GuardError(message, code=code)
        return result

    def version(self) -> str:
        if self._version_cache is not None:
            return self._version_cache
        result = subprocess.run(
            [self.require_executable(), "version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
            shell=False,
        )
        if result.returncode:
            raise PrerequisiteError(
                "restic version could not be read", code="RESTIC_VERSION_FAILED"
            )
        self._version_cache = result.stdout.strip()
        return self._version_cache

    def initialize(self) -> None:
        if self.repo.exists() and any(self.repo.iterdir()):
            raise GuardError(
                "refusing to initialize a non-empty directory as a new vault",
                code="VAULT_NOT_EMPTY",
            )
        self._run("init", json_output=True)
        config_file = self.repo / "config"
        if config_file.is_symlink() or not config_file.is_file():
            raise GuardError("restic init returned no confirmation", code="RESTIC_INIT_UNCONFIRMED")

    def backup(
        self, payload_name: str, stage_dir: Path, *, workspace_id: str, checkpoint_id: str
    ) -> dict[str, Any]:
        result = self._run(
            "backup",
            "--force",
            "--host",
            "agent-guard",
            "--tag",
            f"ag-workspace={workspace_id}",
            "--tag",
            f"ag-checkpoint={checkpoint_id}",
            payload_name,
            cwd=stage_dir,
            json_output=True,
        )
        records: list[dict[str, Any]] = []
        for line in result.stdout.splitlines():
            if line.strip():
                try:
                    value = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise GuardError(
                        "restic returned malformed backup JSON", code="RESTIC_JSON_INVALID"
                    ) from exc
                if isinstance(value, dict):
                    records.append(value)
        summaries = [item for item in records if item.get("message_type") == "summary"]
        if len(summaries) != 1:
            raise GuardError(
                "restic backup did not return exactly one summary", code="RESTIC_SUMMARY_MISSING"
            )
        summary = summaries[0]
        snapshot_id = summary.get("snapshot_id")
        if not isinstance(snapshot_id, str) or not _SNAPSHOT_ID.fullmatch(snapshot_id):
            raise GuardError(
                "restic backup did not return a full snapshot ID", code="RESTIC_SNAPSHOT_ID_INVALID"
            )
        if any(item.get("message_type") == "error" for item in records):
            raise GuardError("restic reported a backup error", code="RESTIC_BACKUP_ERROR")
        return summary

    def restore(self, snapshot_id: str, target: Path, *, verify: bool = True) -> None:
        if not _SNAPSHOT_ID.fullmatch(snapshot_id):
            raise GuardError("restore requires a full snapshot ID", code="SNAPSHOT_ID_INVALID")
        target.mkdir(mode=0o700, parents=True, exist_ok=False)
        args = ["restore", snapshot_id, "--target", str(target)]
        if verify:
            args.append("--verify")
        self._run(*args, json_output=True)

    def snapshots_for_checkpoint(self, checkpoint_id: str) -> list[dict[str, Any]]:
        result = self._run("snapshots", "--tag", f"ag-checkpoint={checkpoint_id}", json_output=True)
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise GuardError(
                "restic snapshot listing was malformed", code="RESTIC_JSON_INVALID"
            ) from exc
        if not isinstance(payload, list):
            raise GuardError(
                "restic snapshot listing has an unexpected shape", code="RESTIC_JSON_INVALID"
            )
        valid = []
        for item in payload:
            if not isinstance(item, dict) or not _SNAPSHOT_ID.fullmatch(str(item.get("id", ""))):
                raise GuardError(
                    "restic returned an invalid snapshot identifier",
                    code="RESTIC_SNAPSHOT_ID_INVALID",
                )
            if f"ag-checkpoint={checkpoint_id}" in (item.get("tags") or []):
                valid.append(item)
        return valid

    def all_snapshots(self) -> list[dict[str, Any]]:
        result = self._run("snapshots", json_output=True)
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise GuardError(
                "restic snapshot listing was malformed", code="RESTIC_JSON_INVALID"
            ) from exc
        if not isinstance(payload, list):
            raise GuardError(
                "restic snapshot listing has an unexpected shape", code="RESTIC_JSON_INVALID"
            )
        return payload

    def check(self, *, read_data: bool) -> None:
        args = ["check"]
        if read_data:
            args.append("--read-data")
        self._run(*args, timeout_seconds=max(self.timeout_seconds, 600))
