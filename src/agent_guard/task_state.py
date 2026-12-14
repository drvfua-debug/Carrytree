"""Compare-and-swap TaskState updates with evidence labels that cannot be promoted by input."""

from __future__ import annotations

from typing import Any

from .catalog import Catalog, utc_now
from .errors import ConflictError, InputError
from .models import TaskState


def agent_state_update(
    catalog: Catalog,
    workspace_id: str,
    incoming: dict[str, Any],
    expected_revision: int,
) -> TaskState:
    if expected_revision < 0:
        raise InputError("expected revision must be zero or greater")
    try:
        state = TaskState.model_validate(incoming)
    except Exception as exc:
        raise InputError("TaskState does not match schema version 1") from exc
    if state.workspace_id != workspace_id:
        raise InputError("TaskState workspace_id does not match the selected workspace")
    current_revision = catalog.task_state_revision(workspace_id)
    if current_revision != expected_revision:
        raise ConflictError(
            f"stale TaskState revision; current revision is {current_revision}",
            code="STALE_REVISION",
        )
    if state.revision != expected_revision + 1:
        raise InputError("TaskState revision must be expected_revision + 1")
    # User supplied assertions remain assertions; they are never upgraded to observed evidence.
    safe = state.model_copy(
        update={
            "updated_at": utc_now(),
            "evidence_level": "agent_reported",
            "tests": [
                item.model_copy(update={"evidence_level": "agent_reported"}) for item in state.tests
            ],
        }
    )
    catalog.put_task_state(safe.model_dump(mode="json"), expected_revision)
    return safe
