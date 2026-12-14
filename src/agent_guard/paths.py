"""Path-boundary checks shared by source capture, restore, config and bundles."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import unicodedata
from pathlib import Path, PureWindowsPath
from typing import Any

from .errors import InputError, UnsafePath


def default_data_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            raise InputError("LOCALAPPDATA is not available; provide --data-dir")
        return Path(base) / "AgentGuard"
    if sys_platform() == "darwin":
        return Path.home() / "Library" / "Application Support" / "AgentGuard"
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "agent-guard"


def sys_platform() -> str:
    import sys

    return sys.platform


def resolve_path(path: str | Path, *, must_exist: bool = False) -> Path:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        raise InputError("path must be absolute")
    if must_exist and not candidate.exists():
        raise InputError("path does not exist")
    try:
        resolved = candidate.resolve(strict=must_exist)
    except OSError as exc:
        raise InputError("path could not be resolved") from exc
    return resolved


def canonical_key(path: str | Path) -> str:
    return os.path.normcase(str(Path(path).resolve(strict=False)))


def is_within(path: str | Path, root: str | Path) -> bool:
    child = canonical_key(path)
    parent = canonical_key(root)
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:
        return False


def overlaps(left: str | Path, right: str | Path) -> bool:
    return is_within(left, right) or is_within(right, left)


def ensure_separate(source: str | Path, data_dir: str | Path) -> None:
    if overlaps(source, data_dir):
        raise InputError("workspace and Agent Guard data directory must not overlap")


def validate_new_restore_target(
    target: str | Path, *, workspace_root: str | Path, data_dir: str | Path
) -> Path:
    raw = Path(target).expanduser()
    if not raw.is_absolute():
        raise InputError("restore target must be an absolute path")
    if raw.exists() or raw.is_symlink():
        raise InputError("restore target must not already exist")
    parent = raw.parent.resolve(strict=True)
    resolved = parent / raw.name
    if resolved.name in {"", ".", ".."}:
        raise UnsafePath("restore target is not a valid directory path")
    if overlaps(resolved, workspace_root) or overlaps(resolved, data_dir):
        raise UnsafePath("restore target must be separate from the source and data directories")
    return resolved


_WINDOWS_INVALID = set('<>:"|?*')
_WINDOWS_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$", re.IGNORECASE)


def safe_relative_path(value: str) -> str:
    if not value or len(value) > 4096 or "\x00" in value or "\\" in value:
        raise UnsafePath("archive path is empty, too long, or uses an unsafe separator")
    if (
        value.startswith("/")
        or PureWindowsPath(value).is_absolute()
        or PureWindowsPath(value).drive
    ):
        raise UnsafePath("archive path must be relative")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise UnsafePath("archive path contains an unsafe component")
    for part in parts:
        if part[-1:] in {".", " "} or any(
            char in _WINDOWS_INVALID or ord(char) < 32 for char in part
        ):
            raise UnsafePath("archive path contains a Windows-incompatible component")
        if _WINDOWS_RESERVED.match(part):
            raise UnsafePath("archive path uses a reserved Windows name")
    return value


def collision_key(value: str) -> str:
    return unicodedata.normalize("NFKC", value).casefold()


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def load_json_no_duplicates(data: bytes) -> Any:
    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_pairs)


def atomic_write(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp = Path(name)
    try:
        if os.name != "nt":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        if os.name != "nt":
            os.chmod(path, mode)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        finally:
            raise


def mode_of(path: Path) -> int | None:
    if os.name == "nt":
        return None
    return stat.S_IMODE(path.stat(follow_symlinks=False).st_mode) & 0o777
