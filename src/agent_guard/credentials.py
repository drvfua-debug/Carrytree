"""Create a minimal restic child environment without logging credential values."""

from __future__ import annotations

import os

from .config import keyring_backend_is_secure, validate_password_file
from .errors import PrerequisiteError
from .models import AppConfig


def restic_environment(config: AppConfig) -> dict[str, str]:
    env: dict[str, str] = {"PATH": os.environ.get("PATH", "")}
    for name in ("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR", "SYSTEMROOT"):
        value = os.environ.get(name)
        if value:
            env[name] = value
    cache_dir = os.path.join(config.data_dir, "runtime", "restic-cache")
    os.makedirs(cache_dir, mode=0o700, exist_ok=True)
    env["RESTIC_CACHE_DIR"] = cache_dir

    if config.credential_backend == "password_file":
        if not config.password_file:
            raise PrerequisiteError("password file is not configured")
        password_path = validate_password_file(
            config.password_file,
            forbidden_roots=(),
        )
        env["RESTIC_PASSWORD_FILE"] = str(password_path)
        return env

    if not keyring_backend_is_secure():
        raise PrerequisiteError("the configured secure OS keyring is not available")
    try:
        import keyring

        password = keyring.get_password("AgentGuard", config.vault_id)
    except Exception as exc:
        raise PrerequisiteError("could not read the vault key from the OS keyring") from exc
    if not password:
        raise PrerequisiteError(
            "vault key is missing from the OS keyring; no replacement key was created"
        )
    env["RESTIC_PASSWORD"] = password
    return env
