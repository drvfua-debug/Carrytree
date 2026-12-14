"""Configuration loading, path checks and safe local initialization."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from .errors import InputError, PrerequisiteError
from .models import AppConfig
from .paths import atomic_write, is_within, resolve_path

CONFIG_NAME = "config.json"


def config_path(data_dir: Path) -> Path:
    return data_dir / CONFIG_NAME


def load_config(data_dir: str | Path) -> AppConfig:
    root = resolve_path(data_dir, must_exist=True)
    path = config_path(root)
    if not path.is_file() or path.is_symlink():
        raise PrerequisiteError(
            "Agent Guard is not initialized in this data directory", code="NOT_INITIALIZED"
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        config = AppConfig.model_validate(raw)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise InputError("config.json is invalid; it was not changed") from exc
    configured_root = resolve_path(config.data_dir)
    if os.path.normcase(str(configured_root)) != os.path.normcase(str(root)):
        raise InputError("config.json belongs to a different data directory")
    vault_relative = Path(config.vault_relative_path)
    if vault_relative.is_absolute() or ".." in vault_relative.parts:
        raise InputError("vault_relative_path must remain inside the data directory")
    if config.password_file:
        pw_path = Path(config.password_file)
        if not pw_path.is_absolute():
            raise InputError("password_file must be an absolute path")
    vault = (root / vault_relative).resolve(strict=False)
    if not is_within(vault, root):
        raise InputError("vault path resolves outside the data directory")
    return config


def save_config(root: Path, config: AppConfig) -> None:
    payload = json.dumps(
        config.model_dump(mode="json"), ensure_ascii=False, sort_keys=True, indent=2
    )
    atomic_write(config_path(root), (payload + "\n").encode("utf-8"), mode=0o600)


def validate_password_file(path: str | Path, *, forbidden_roots: tuple[Path, ...] = ()) -> Path:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        raise InputError("password file path must be absolute")
    if candidate.is_symlink() or not candidate.is_file():
        raise InputError("password file must be an existing regular file, not a symlink")
    real = candidate.resolve(strict=True)
    if os.name == "nt":
        raise PrerequisiteError(
            "password-file ACLs are not verified on Windows; use the secure Windows credential store",
            code="UNVERIFIED_PASSWORD_FILE_ACL",
        )
    mode = real.stat().st_mode & 0o777
    if mode & 0o077:
        raise InputError(
            "password file permissions must exclude group and other access (chmod 600)"
        )
    for root in forbidden_roots:
        if is_within(real, root):
            raise InputError(
                "password file must be outside Agent Guard data and watched workspaces"
            )
    if not real.read_bytes().strip():
        raise InputError("password file is empty")
    return real


def keyring_backend_is_secure() -> bool:
    try:
        import keyring

        backend = keyring.get_keyring()
        module = backend.__class__.__module__.lower()
        priority = backend.priority
        if callable(priority):
            priority = priority()
        if not priority or float(priority) <= 0:
            return False
        if any(part in module for part in ("fail", "plaintext", "keyrings.alt")):
            return False
        return any(
            part in module for part in ("windows", "macos", "secretservice", "kwallet", "keychain")
        )
    except Exception:
        return False


def new_config(root: Path, *, password_file: str | Path | None = None) -> AppConfig:
    root = root.resolve(strict=False)
    if password_file is not None:
        password_path = validate_password_file(password_file, forbidden_roots=(root,))
        backend = "password_file"
        stored_path = str(password_path)
    else:
        if not keyring_backend_is_secure():
            raise PrerequisiteError(
                "no secure OS keyring is available; on a headless system provide a 0600 password file",
                code="SECURE_CREDENTIAL_BACKEND_UNAVAILABLE",
            )
        backend = "os_keyring_required"
        stored_path = None
    return AppConfig(
        schema_version=1,
        data_dir=str(root),
        vault_relative_path="vaults/default",
        credential_backend=backend,
        password_file=stored_path,
        vault_id=secrets.token_hex(16),
    )


def keyring_store_initial(config: AppConfig) -> None:
    if config.credential_backend != "os_keyring_required":
        return
    try:
        import keyring

        keyring.set_password("AgentGuard", config.vault_id, secrets.token_urlsafe(48))
    except Exception as exc:
        raise PrerequisiteError("could not store the new vault key in the OS keyring") from exc
