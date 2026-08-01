"""Task creation, lookup, and explicit optimistic lifecycle transitions."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol
from uuid import uuid4

from .contracts import (
    InvalidTaskTransitionError,
    OptimisticConflictError,
    TaskRecord,
    TaskStatus,
    ValidationError,
)
from .events import (
    MAX_ACTOR_BYTES,
    MAX_TRACE_ID_BYTES,
    canonicalize_event_payload,
    utc_timestamp,
    validate_event_text,
    validate_uuid,
)


MAX_WORKSPACE_ROOT_BYTES = 4096
MAX_TITLE_BYTES = 512
MAX_OBJECTIVE_BYTES = 16 * 1024

TASK_CREATED_EVENT = "task.created"
TASK_STATUS_CHANGED_EVENT = "task.status_changed"

TASK_TRANSITIONS: dict[TaskStatus, frozenset[TaskStatus]] = {
    TaskStatus.CREATED: frozenset({TaskStatus.ACTIVE, TaskStatus.CANCELLED}),
    TaskStatus.ACTIVE: frozenset(
        {TaskStatus.BLOCKED, TaskStatus.COMPLETED, TaskStatus.FAILED}
    ),
    TaskStatus.BLOCKED: frozenset({TaskStatus.ACTIVE, TaskStatus.FAILED}),
    TaskStatus.COMPLETED: frozenset(),
    TaskStatus.FAILED: frozenset(),
    TaskStatus.CANCELLED: frozenset(),
}


class _TaskRepository(Protocol):
    def create_task(
        self,
        task: TaskRecord,
        *,
        event_id: str,
        event_type: str,
        actor: str,
        trace_id: str,
        payload_json: str,
    ) -> TaskRecord: ...

    def get_task(self, task_id: str) -> TaskRecord: ...

    def transition_task(
        self,
        task_id: str,
        *,
        source_status: TaskStatus,
        target_status: TaskStatus,
        expected_version: int,
        updated_at: str,
        event_id: str,
        event_type: str,
        actor: str,
        trace_id: str,
        payload_json: str,
    ) -> TaskRecord: ...


def _validate_task_text(
    value: object,
    field: str,
    maximum_bytes: int,
) -> str:
    if not isinstance(value, str):
        raise ValidationError(field, "must be text")
    if not value.strip():
        raise ValidationError(field, "must not be empty")
    if "\x00" in value:
        raise ValidationError(field, "must not contain NUL characters")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(field, "must be valid UTF-8 text") from exc
    if len(encoded) > maximum_bytes:
        raise ValidationError(field, f"must be at most {maximum_bytes} UTF-8 bytes")
    return value


def normalize_workspace_root(value: object) -> str:
    """Return a normalized absolute path without requiring it to exist."""

    if not isinstance(value, (str, os.PathLike)):
        raise ValidationError("workspace_root", "must be a filesystem path")
    raw_value = os.fspath(value)
    if not isinstance(raw_value, str):
        raise ValidationError("workspace_root", "must be a text filesystem path")
    if not raw_value.strip():
        raise ValidationError("workspace_root", "must not be empty")
    if "\x00" in raw_value:
        raise ValidationError(
            "workspace_root", "must not contain NUL characters"
        )
    try:
        normalized = str(Path(raw_value).resolve(strict=False))
        encoded = normalized.encode("utf-8")
    except (OSError, RuntimeError, UnicodeEncodeError) as exc:
        raise ValidationError(
            "workspace_root", "could not be normalized as UTF-8 text"
        ) from exc
    if len(encoded) > MAX_WORKSPACE_ROOT_BYTES:
        raise ValidationError(
            "workspace_root",
            f"must be at most {MAX_WORKSPACE_ROOT_BYTES} UTF-8 bytes after normalization",
        )
    return normalized


def _coerce_task_status(value: object) -> TaskStatus:
    if isinstance(value, TaskStatus):
        return value
    if isinstance(value, str):
        try:
            return TaskStatus(value)
        except ValueError as exc:
            raise ValidationError("target_status", "must be a known task status") from exc
    raise ValidationError("target_status", "must be a TaskStatus")


class TaskStore:
    """Validated task lifecycle API backed by a contract-oriented repository."""

    def __init__(self, repository: _TaskRepository) -> None:
        self._repository = repository

    def create_task(
        self,
        workspace_root: str | os.PathLike[str],
        title: str,
        objective: str,
        *,
        actor: str,
        trace_id: str,
        parent_task_id: str | None = None,
    ) -> TaskRecord:
        normalized_root = normalize_workspace_root(workspace_root)
        title = _validate_task_text(title, "title", MAX_TITLE_BYTES)
        objective = _validate_task_text(
            objective, "objective", MAX_OBJECTIVE_BYTES
        )
        actor = validate_event_text(actor, "actor", MAX_ACTOR_BYTES)
        trace_id = validate_event_text(trace_id, "trace_id", MAX_TRACE_ID_BYTES)
        if parent_task_id is not None:
            parent_task_id = validate_uuid(parent_task_id, "parent_task_id")

        task_id = str(uuid4())
        timestamp = utc_timestamp()
        task = TaskRecord(
            task_id=task_id,
            workspace_root=normalized_root,
            title=title,
            objective=objective,
            parent_task_id=parent_task_id,
            status=TaskStatus.CREATED,
            version=0,
            created_at=timestamp,
            updated_at=timestamp,
        )
        payload_json = canonicalize_event_payload(
            {"status": TaskStatus.CREATED.value, "version": 0}
        )
        return self._repository.create_task(
            task,
            event_id=str(uuid4()),
            event_type=TASK_CREATED_EVENT,
            actor=actor,
            trace_id=trace_id,
            payload_json=payload_json,
        )

    def get_task(self, task_id: str) -> TaskRecord:
        return self._repository.get_task(validate_uuid(task_id, "task_id"))

    def transition_task(
        self,
        task_id: str,
        target_status: TaskStatus,
        *,
        expected_version: int,
        actor: str,
        trace_id: str,
    ) -> TaskRecord:
        task_id = validate_uuid(task_id, "task_id")
        target_status = _coerce_task_status(target_status)
        if (
            isinstance(expected_version, bool)
            or not isinstance(expected_version, int)
            or expected_version < 0
        ):
            raise ValidationError(
                "expected_version", "must be a nonnegative integer"
            )
        actor = validate_event_text(actor, "actor", MAX_ACTOR_BYTES)
        trace_id = validate_event_text(trace_id, "trace_id", MAX_TRACE_ID_BYTES)

        current = self._repository.get_task(task_id)
        if current.version != expected_version:
            raise OptimisticConflictError(
                task_id, expected_version, current.version
            )
        if target_status not in TASK_TRANSITIONS[current.status]:
            raise InvalidTaskTransitionError(
                task_id, current.status, target_status
            )

        new_version = current.version + 1
        payload_json = canonicalize_event_payload(
            {
                "from_status": current.status.value,
                "to_status": target_status.value,
                "version": new_version,
            }
        )
        return self._repository.transition_task(
            task_id,
            source_status=current.status,
            target_status=target_status,
            expected_version=expected_version,
            updated_at=utc_timestamp(),
            event_id=str(uuid4()),
            event_type=TASK_STATUS_CHANGED_EVENT,
            actor=actor,
            trace_id=trace_id,
            payload_json=payload_json,
        )
