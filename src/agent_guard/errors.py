"""Safe, user-facing errors and process exit classifications."""

from __future__ import annotations


class GuardError(Exception):
    """An expected failure that can be reported without exposing secret data."""

    exit_code = 5
    code = "OPERATION_FAILED"

    def __init__(
        self, message: str, *, code: str | None = None, exit_code: int | None = None
    ) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code
        if exit_code is not None:
            self.exit_code = exit_code


class InputError(GuardError):
    exit_code = 2
    code = "INVALID_INPUT"


class PrerequisiteError(GuardError):
    exit_code = 3
    code = "PREREQUISITE_MISSING"


class DegradedError(GuardError):
    exit_code = 4
    code = "DEGRADED"


class ConflictError(GuardError):
    exit_code = 4
    code = "CONFLICT"


class LimitExceeded(GuardError):
    code = "LIMIT_EXCEEDED"


class SourceMissing(GuardError):
    code = "SOURCE_MISSING"


class UnsafePath(InputError):
    code = "UNSAFE_PATH"
