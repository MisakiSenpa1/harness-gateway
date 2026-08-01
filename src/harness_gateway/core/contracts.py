"""Stable public contracts for the V1 persistent core slice."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import TypeAlias, cast


JsonScalar: TypeAlias = None | bool | int | float | str
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

EVENT_SCHEMA_VERSION = 1


class TaskStatus(str, Enum):
    """Explicit lifecycle states persisted for a task."""

    CREATED = "created"
    ACTIVE = "active"
    BLOCKED = "blocked"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_TASK_STATUSES = frozenset(
    {TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED}
)


@dataclass(frozen=True, slots=True)
class TaskRecord:
    """Immutable persisted view of one task."""

    task_id: str
    workspace_root: str
    title: str
    objective: str
    parent_task_id: str | None
    status: TaskStatus
    version: int
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class HarnessEvent:
    """Immutable append-only event with a canonical JSON payload."""

    event_id: str
    sequence: int
    task_id: str
    event_type: str
    actor: str
    trace_id: str
    parent_event_id: str | None
    payload_json: str
    occurred_at: str
    schema_version: int

    @property
    def payload(self) -> JsonObject:
        """Return a new decoded payload object without exposing mutable state."""

        return cast(JsonObject, json.loads(self.payload_json))


@dataclass(frozen=True, slots=True)
class HealthReport:
    """Deterministic offline storage health result."""

    application_version: str
    database_schema_version: int
    database_reachable: bool
    journal_mode: str

    def to_dict(self) -> dict[str, bool | int | str]:
        """Return the stable JSON-ready health representation."""

        return {
            "application_version": self.application_version,
            "database_reachable": self.database_reachable,
            "database_schema_version": self.database_schema_version,
            "journal_mode": self.journal_mode,
        }


class HarnessGatewayError(Exception):
    """Base class for expected domain and storage failures."""


class ValidationError(HarnessGatewayError, ValueError):
    """A caller supplied a value outside a documented contract."""

    def __init__(self, field: str, reason: str) -> None:
        self.field = field
        self.reason = reason
        super().__init__(f"invalid {field}: {reason}")


class TaskNotFoundError(HarnessGatewayError, LookupError):
    """No task exists for the requested stable task ID."""

    def __init__(self, task_id: str) -> None:
        self.task_id = task_id
        super().__init__(f"task not found: {task_id}")


class InvalidParentTaskError(HarnessGatewayError):
    """A task creation request references a parent that does not exist."""

    def __init__(self, parent_task_id: str) -> None:
        self.parent_task_id = parent_task_id
        super().__init__(f"parent task not found: {parent_task_id}")


class InvalidTaskTransitionError(HarnessGatewayError):
    """The requested lifecycle edge is absent from the transition table."""

    def __init__(
        self,
        task_id: str,
        current_status: TaskStatus,
        requested_status: TaskStatus,
    ) -> None:
        self.task_id = task_id
        self.current_status = current_status
        self.requested_status = requested_status
        super().__init__(
            "invalid task transition "
            f"for {task_id}: {current_status.value} -> {requested_status.value}"
        )


class OptimisticConflictError(HarnessGatewayError):
    """The persisted task version differs from the caller's expected version."""

    def __init__(
        self,
        task_id: str,
        expected_version: int,
        actual_version: int,
    ) -> None:
        self.task_id = task_id
        self.expected_version = expected_version
        self.actual_version = actual_version
        super().__init__(
            "optimistic version conflict "
            f"for {task_id}: expected {expected_version}, actual {actual_version}"
        )


class InvalidParentEventError(HarnessGatewayError):
    """An event append references an event UUID that does not exist."""

    def __init__(self, parent_event_id: str) -> None:
        self.parent_event_id = parent_event_id
        super().__init__(f"parent event not found: {parent_event_id}")


class StorageError(HarnessGatewayError):
    """SQLite storage could not complete an operation."""


class StorageClosedError(StorageError):
    """An operation was attempted without an initialized connection."""


class MigrationError(StorageError):
    """Migration discovery or application failed."""


class MigrationChecksumError(MigrationError):
    """An applied migration is missing or differs from its recorded checksum."""

    def __init__(self, version: int, name: str, reason: str) -> None:
        self.version = version
        self.name = name
        self.reason = reason
        super().__init__(f"migration {version} ({name}) {reason}")
