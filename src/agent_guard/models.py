"""Strict, versioned data contracts shared by the CLI, UI, MCP and bundles."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, validate_assignment=True)


EvidenceLevel = Literal["agent_reported", "guard_observed", "imported"]
TaskResult = Literal["PASS", "FAIL", "SKIP", "UNKNOWN"]


class TestEvidence(StrictModel):
    name: str = Field(max_length=1000)
    result: TaskResult
    evidence_level: EvidenceLevel
    observed_at: str
    evidence_ref: str | None = Field(default=None, max_length=2000)

    @field_validator("observed_at")
    @classmethod
    def evidence_time_has_zone(cls, value: str) -> str:
        _validate_utc_time(value)
        return value


class TaskState(StrictModel):
    schema_version: Literal[1]
    workspace_id: str
    revision: int = Field(ge=0)
    updated_at: str
    objective: str = Field(max_length=4000)
    current_step: str = Field(max_length=2000)
    completed: list[str] = Field(max_length=100)
    next_actions: list[str] = Field(max_length=30)
    known_failures: list[str] = Field(max_length=50)
    tests: list[TestEvidence] = Field(max_length=100)
    evidence_level: EvidenceLevel

    @field_validator("workspace_id")
    @classmethod
    def workspace_id_is_uuid(cls, value: str) -> str:
        return _validate_uuid(value)

    @field_validator("updated_at")
    @classmethod
    def state_time_has_zone(cls, value: str) -> str:
        _validate_utc_time(value)
        return value


class ManifestFile(StrictModel):
    path: str = Field(min_length=1, max_length=4096)
    type: Literal["file"]
    size: int = Field(ge=0, le=33_554_432)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    mode: int | None = Field(default=None, ge=0, le=4095)


class ExcludedFile(StrictModel):
    path: str
    reason: str


class Manifest(StrictModel):
    schema_version: Literal[1]
    workspace_id: str
    files: list[ManifestFile] = Field(max_length=20_000)
    excluded: list[ExcludedFile] = Field(max_length=20_000)
    total_bytes: int = Field(ge=0, le=268_435_456)

    @model_validator(mode="after")
    def check_manifest(self) -> Manifest:
        paths = [item.path.casefold() for item in self.files]
        if len(paths) != len(set(paths)):
            raise ValueError("manifest contains duplicate or case-colliding paths")
        if sum(item.size for item in self.files) != self.total_bytes:
            raise ValueError("manifest total_bytes does not match the file list")
        if len(self.files) > 20_000 or any(item.size > 33_554_432 for item in self.files):
            raise ValueError("manifest exceeds the supported capture limits")
        return self

    @field_validator("workspace_id")
    @classmethod
    def workspace_id_is_uuid(cls, value: str) -> str:
        return _validate_uuid(value)


class CheckpointMetadata(StrictModel):
    schema_version: Literal[1]
    checkpoint_id: str
    workspace_id: str
    captured_at: str
    coverage: Literal["selected_workspace", "state_only", "none"]
    source_location: Literal["local", "shared_local", "remote_bundle"]
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    task_revision: int | None = Field(ge=0)
    needs_review: bool
    consistency: Literal["file_set_best_effort"]

    @field_validator("checkpoint_id", "workspace_id")
    @classmethod
    def ids_are_uuid(cls, value: str) -> str:
        return _validate_uuid(value)

    @field_validator("captured_at")
    @classmethod
    def capture_time_has_zone(cls, value: str) -> str:
        _validate_utc_time(value)
        return value


class Receipt(StrictModel):
    schema_version: Literal[1]
    receipt_id: str
    checkpoint_id: str
    workspace_id: str
    phase: Literal["COMMITTED", "VERIFIED"]
    coverage: Literal["selected_workspace", "state_only", "none"]
    source_location: Literal["local", "shared_local", "remote_bundle"]
    storage_domain: Literal["same_disk", "other_disk", "off_host", "unknown"]
    snapshot_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    bundle_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    destination_id: str = Field(min_length=1, max_length=200)
    captured_at: str
    received_at: str
    verified_at: str | None
    needs_review: bool

    @model_validator(mode="after")
    def verified_has_time(self) -> Receipt:
        if self.phase == "VERIFIED" and self.verified_at is None:
            raise ValueError("VERIFIED receipts require verified_at")
        return self

    @field_validator("receipt_id", "checkpoint_id", "workspace_id")
    @classmethod
    def ids_are_uuid(cls, value: str) -> str:
        return _validate_uuid(value)

    @field_validator("captured_at", "received_at", "verified_at")
    @classmethod
    def receipt_times_have_zone(cls, value: str | None) -> str | None:
        if value is not None:
            _validate_utc_time(value)
        return value


class CaptureSettings(StrictModel):
    max_total_bytes: int = Field(default=268_435_456, ge=1, le=268_435_456)
    max_file_bytes: int = Field(default=33_554_432, ge=1, le=33_554_432)
    max_files: int = Field(default=20_000, ge=1, le=20_000)
    max_retries: int = Field(default=3, ge=1, le=3)
    follow_symlinks: Literal[False] = False
    restore_verify_every_checkpoint: Literal[True] = True
    restic_force_read: Literal[True] = True
    mass_deletion_warning_fraction: float = Field(default=0.3, ge=0.0, le=1.0)


class WatchSettings(StrictModel):
    idle_seconds: int = Field(default=30, ge=1)
    max_attempt_interval_seconds: int = Field(default=120, ge=5)
    reconcile_seconds: int = Field(default=60, ge=5)
    full_hash_reconcile_seconds: int = Field(default=300, ge=10)
    heartbeat_seconds: int = Field(default=5, ge=1)
    heartbeat_stale_seconds: int = Field(default=30, ge=5)
    queue_limit: int = Field(default=32, ge=1, le=1000)


class UiSettings(StrictModel):
    host: Literal["127.0.0.1"] = "127.0.0.1"
    port: int = Field(default=8768, ge=1024, le=65535)
    external_bind_allowed: Literal[False] = False


class McpSettings(StrictModel):
    transport: Literal["stdio"] = "stdio"
    expose_restore: Literal[False] = False
    expose_shell: Literal[False] = False


class RetentionSettings(StrictModel):
    automatic_forget: Literal[False] = False
    automatic_prune: Literal[False] = False


class AutostartSettings(StrictModel):
    enabled: bool = False


class AppConfig(StrictModel):
    schema_version: Literal[1] = 1
    data_dir: str
    vault_relative_path: str = "vaults/default"
    credential_backend: Literal["os_keyring_required", "password_file"] = "os_keyring_required"
    password_file: str | None = None
    vault_id: str
    restic_executable: str = "restic"
    watch: WatchSettings = Field(default_factory=WatchSettings)
    capture: CaptureSettings = Field(default_factory=CaptureSettings)
    ui: UiSettings = Field(default_factory=UiSettings)
    mcp: McpSettings = Field(default_factory=McpSettings)
    remote: dict[str, Literal[False]] = Field(default_factory=lambda: {"enabled": False})
    retention: RetentionSettings = Field(default_factory=RetentionSettings)
    autostart: AutostartSettings = Field(default_factory=AutostartSettings)

    @field_validator("data_dir", "vault_relative_path")
    @classmethod
    def reject_placeholders(cls, value: str) -> str:
        if not value or "ABSOLUTE/PATH" in value or "<" in value or ">" in value:
            raise ValueError("path must be an explicit, non-placeholder value")
        return value

    @field_validator("password_file")
    @classmethod
    def password_path_must_be_absolute(cls, value: str | None) -> str | None:
        if value is not None and not value:
            raise ValueError("password_file must be an absolute path")
        return value

    @model_validator(mode="after")
    def credential_configuration_is_consistent(self) -> AppConfig:
        if self.credential_backend == "password_file" and not self.password_file:
            raise ValueError("password_file backend requires a password_file path")
        if self.credential_backend == "os_keyring_required" and self.password_file is not None:
            raise ValueError("os_keyring_required cannot include a password file")
        return self


def _validate_uuid(value: str) -> str:
    try:
        UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ValueError("value must be a UUID string") from exc
    return value


def _validate_utc_time(value: str) -> None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("value must be an RFC3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
