"""A small, case-insensitive basename policy shared by capture and bundle code."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass

DENY_DIRECTORIES = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".next",
        "dist",
        "build",
        ".cache",
        ".ssh",
        ".aws",
        ".azure",
    }
)

DENY_FILES = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    ".npmrc",
    ".pypirc",
    "credentials*.json",
    "auth.json",
    "*.sqlite",
    "*.sqlite3",
    "*.db",
    "*.db-wal",
    "*.db-shm",
)

SECRET_FILES = frozenset(
    {
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
        "*.p12",
        "*.pfx",
        "id_rsa*",
        "id_ed25519*",
        ".npmrc",
        ".pypirc",
        "credentials*.json",
        "auth.json",
    }
)


@dataclass(frozen=True)
class Exclusion:
    excluded: bool
    reason: str | None = None
    prune: bool = False


def classify_basename(
    name: str, *, is_directory: bool, extra_excludes: tuple[str, ...] = ()
) -> Exclusion:
    basename = name.casefold()
    if is_directory and basename in DENY_DIRECTORIES:
        return Exclusion(True, "policy_directory", True)
    if basename in DENY_DIRECTORIES:
        return Exclusion(True, "policy_directory", is_directory)
    for pattern in DENY_FILES:
        if fnmatch.fnmatchcase(basename, pattern.casefold()):
            reason = "policy_secret" if pattern in SECRET_FILES else "policy_database"
            return Exclusion(True, reason, is_directory)
    for pattern in extra_excludes:
        if fnmatch.fnmatchcase(basename, pattern.casefold()):
            return Exclusion(True, "user_policy", is_directory)
    return Exclusion(False)
