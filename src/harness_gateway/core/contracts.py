"""Stable public contracts for the accepted V1 and candidate V2.0 slices."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import PurePosixPath
from typing import TypeAlias, cast
from uuid import UUID


JsonScalar: TypeAlias = None | bool | int | float | str
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

EVENT_SCHEMA_VERSION = 1
CONTEXT_PACKET_SCHEMA_VERSION = 1

MAX_CONTEXT_ITEMS = 256
MAX_CONTEXT_ITEM_BYTES = 64 * 1024
MAX_CONTEXT_PACKET_BYTES = 256 * 1024
MAX_CONTEXT_EVENT_CANDIDATES = 1000
MAX_CONTEXT_OMISSIONS = 4
MAX_CONTEXT_SOURCE_ID_BYTES = 512
MAX_CONTEXT_LOCATOR_BYTES = 4096

_LOWERCASE_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class TaskStatus(str, Enum):
    """Explicit lifecycle states persisted for a task."""

    CREATED = "created"
    ACTIVE = "active"
    BLOCKED = "blocked"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ContextSourceKind(str, Enum):
    """Finite provenance source kinds reserved by the accepted V2 plan."""

    TASK = "task"
    EVENT = "event"
    MEMORY = "memory"
    SKILL = "skill"


class ContextContentType(str, Enum):
    """Content encodings allowed by the V2.0 context packet schema."""

    CANONICAL_JSON = "application/json"


class ContextOmissionReason(str, Enum):
    """Deterministic reasons why event items are absent from a packet."""

    ITEM_LIMIT = "item_limit"
    BYTE_LIMIT = "byte_limit"
    CANDIDATE_LIMIT = "candidate_limit"


class ContextSnapshotFailure(str, Enum):
    """Finite corruption and consistency failures for a context read."""

    MALFORMED_TASK = "malformed_task"
    MALFORMED_EVENT = "malformed_event"
    INCONSISTENT_TOTAL = "inconsistent_total"
    INCONSISTENT_WATERMARK = "inconsistent_watermark"
    INCONSISTENT_EVENT_ROWS = "inconsistent_event_rows"
    INCONSISTENT_EVENT_ORDER = "inconsistent_event_order"
    INCONSISTENT_TASK_REFERENCE = "inconsistent_task_reference"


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


class ContextError(HarnessGatewayError):
    """Base class for deterministic context assembly failures."""


class ContextItemTooLargeError(ContextError):
    """One validated source cannot fit the per-item UTF-8 content limit."""

    def __init__(
        self,
        source_kind: ContextSourceKind,
        source_id: str,
        actual_bytes: int,
        maximum_bytes: int,
    ) -> None:
        self.source_kind = source_kind
        self.source_id = source_id
        self.actual_bytes = actual_bytes
        self.maximum_bytes = maximum_bytes
        super().__init__(
            "context item exceeds UTF-8 limit "
            f"for {source_kind.value}:{source_id}: "
            f"{actual_bytes} > {maximum_bytes}"
        )


class ContextPacketTooLargeError(ContextError):
    """Mandatory packet content and metadata cannot fit the packet limit."""

    def __init__(self, actual_bytes: int, maximum_bytes: int) -> None:
        self.actual_bytes = actual_bytes
        self.maximum_bytes = maximum_bytes
        super().__init__(
            "context packet exceeds UTF-8 limit: "
            f"{actual_bytes} > {maximum_bytes}"
        )


class ContextSnapshotError(ContextError):
    """A storage snapshot is malformed or internally inconsistent."""

    def __init__(
        self,
        task_id: str,
        reason: ContextSnapshotFailure,
    ) -> None:
        self.task_id = task_id
        self.reason = reason
        super().__init__(f"invalid context snapshot for {task_id}: {reason.value}")


def _validate_context_text(
    value: object,
    field: str,
    maximum_bytes: int,
    *,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise ValidationError(field, "must be text")
    if not allow_empty and not value.strip():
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


def _validate_context_uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(field, "must be a UUID string")
    if "\x00" in value:
        raise ValidationError(field, "must not contain NUL characters")
    try:
        canonical = str(UUID(value))
    except (ValueError, AttributeError) as exc:
        raise ValidationError(field, "must be a valid UUID") from exc
    if value != canonical:
        raise ValidationError(field, "must use canonical UUID text")
    return canonical


def _validate_context_integer(
    value: object,
    field: str,
    *,
    minimum: int,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        qualifier = "positive" if minimum == 1 else "nonnegative"
        raise ValidationError(field, f"must be a {qualifier} integer")
    return value


def _validate_context_sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or _LOWERCASE_SHA256_PATTERN.fullmatch(value) is None:
        raise ValidationError(field, "must be 64 lowercase hexadecimal characters")
    return value


def _validate_context_source_id(
    source_kind: ContextSourceKind,
    value: object,
    field: str,
) -> str:
    if source_kind in {
        ContextSourceKind.TASK,
        ContextSourceKind.EVENT,
    }:
        return _validate_context_uuid(value, field)
    return _validate_context_text(value, field, MAX_CONTEXT_SOURCE_ID_BYTES)


def _validate_context_locator(
    source_kind: ContextSourceKind,
    value: object,
) -> str | None:
    if value is None:
        return None
    if source_kind in {ContextSourceKind.TASK, ContextSourceKind.EVENT}:
        raise ValidationError(
            "source_locator", "must be None for task and event sources"
        )
    locator = _validate_context_text(
        value,
        "source_locator",
        MAX_CONTEXT_LOCATOR_BYTES,
    )
    if "\\" in locator or (len(locator) >= 2 and locator[1] == ":"):
        raise ValidationError(
            "source_locator", "must use normalized source-relative POSIX text"
        )
    path = PurePosixPath(locator)
    if (
        path.is_absolute()
        or ".." in path.parts
        or path.as_posix() in {"", "."}
        or path.as_posix() != locator
    ):
        raise ValidationError(
            "source_locator", "must use normalized source-relative POSIX text"
        )
    return locator


def canonicalize_context_json(value: object) -> str:
    """Serialize one V2 context value as deterministic canonical UTF-8 JSON."""

    try:
        serialized = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        serialized.encode("utf-8")
        return serialized
    except (RecursionError, TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValidationError(
            "context_json", "must be serializable canonical UTF-8 JSON"
        ) from exc


def _reject_nonfinite_json(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


@dataclass(frozen=True, slots=True)
class ContextProvenance:
    """Immutable identity and digest for one context source item."""

    source_kind: ContextSourceKind
    source_id: str
    source_version: int
    source_locator: str | None
    content_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.source_kind, ContextSourceKind):
            raise ValidationError("source_kind", "must be a ContextSourceKind")
        _validate_context_source_id(
            self.source_kind,
            self.source_id,
            "source_id",
        )
        minimum = 1 if self.source_kind is ContextSourceKind.EVENT else 0
        _validate_context_integer(
            self.source_version,
            "source_version",
            minimum=minimum,
        )
        _validate_context_locator(self.source_kind, self.source_locator)
        _validate_context_sha256(self.content_sha256, "content_sha256")


@dataclass(frozen=True, slots=True)
class ContextItem:
    """One immutable, bounded canonical-JSON context item."""

    provenance: ContextProvenance
    content_type: ContextContentType
    content: str

    def __post_init__(self) -> None:
        if not isinstance(self.provenance, ContextProvenance):
            raise ValidationError("provenance", "must be ContextProvenance")
        if self.content_type is not ContextContentType.CANONICAL_JSON:
            raise ValidationError(
                "content_type", "must be the canonical JSON content type"
            )
        if not isinstance(self.content, str):
            raise ValidationError("content", "must be text")
        if "\x00" in self.content:
            raise ValidationError("content", "must not contain NUL characters")
        try:
            encoded = self.content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValidationError("content", "must be valid UTF-8 text") from exc
        if len(encoded) > MAX_CONTEXT_ITEM_BYTES:
            raise ContextItemTooLargeError(
                self.provenance.source_kind,
                self.provenance.source_id,
                len(encoded),
                MAX_CONTEXT_ITEM_BYTES,
            )
        try:
            decoded = json.loads(
                self.content,
                parse_constant=_reject_nonfinite_json,
            )
        except (RecursionError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValidationError("content", "must be valid canonical JSON") from exc
        if canonicalize_context_json(decoded) != self.content:
            raise ValidationError("content", "must use canonical JSON text")
        digest = hashlib.sha256(encoded).hexdigest()
        if digest != self.provenance.content_sha256:
            raise ValidationError(
                "content_sha256", "must match the exact UTF-8 item content"
            )

    @property
    def content_value(self) -> JsonValue:
        """Return a fresh decoded value without mutating the stored content."""

        return cast(
            JsonValue,
            json.loads(self.content, parse_constant=_reject_nonfinite_json),
        )


@dataclass(frozen=True, slots=True)
class ContextOmission:
    """Exact deterministic metadata for one omitted source range."""

    source_kind: ContextSourceKind
    reason: ContextOmissionReason
    omitted_item_count: int
    first_omitted_source_id: str
    first_omitted_source_version: int

    def __post_init__(self) -> None:
        if not isinstance(self.source_kind, ContextSourceKind):
            raise ValidationError("source_kind", "must be a ContextSourceKind")
        if not isinstance(self.reason, ContextOmissionReason):
            raise ValidationError("reason", "must be a ContextOmissionReason")
        _validate_context_integer(
            self.omitted_item_count,
            "omitted_item_count",
            minimum=1,
        )
        _validate_context_source_id(
            self.source_kind,
            self.first_omitted_source_id,
            "first_omitted_source_id",
        )
        minimum = 1 if self.source_kind is ContextSourceKind.EVENT else 0
        _validate_context_integer(
            self.first_omitted_source_version,
            "first_omitted_source_version",
            minimum=minimum,
        )


@dataclass(frozen=True, slots=True)
class ContextSnapshot:
    """Immutable storage-facing task/event snapshot for one context build."""

    task: TaskRecord
    event_watermark: int
    total_event_count: int
    events: tuple[HarnessEvent, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.task, TaskRecord):
            raise ValidationError("task", "must be a TaskRecord")
        _validate_context_integer(
            self.event_watermark,
            "event_watermark",
            minimum=0,
        )
        _validate_context_integer(
            self.total_event_count,
            "total_event_count",
            minimum=0,
        )
        if not isinstance(self.events, tuple) or not all(
            isinstance(event, HarnessEvent) for event in self.events
        ):
            raise ValidationError("events", "must be a tuple of HarnessEvent values")
        if len(self.events) > MAX_CONTEXT_EVENT_CANDIDATES + 1:
            raise ValidationError(
                "events",
                f"must contain at most {MAX_CONTEXT_EVENT_CANDIDATES + 1} values",
            )


_OMISSION_REASON_ORDER = {
    ContextOmissionReason.ITEM_LIMIT: 0,
    ContextOmissionReason.BYTE_LIMIT: 1,
    ContextOmissionReason.CANDIDATE_LIMIT: 2,
}

_TASK_CONTEXT_CONTENT_KEYS = frozenset(
    {
        "created_at",
        "objective",
        "parent_task_id",
        "status",
        "task_id",
        "title",
        "updated_at",
        "version",
        "workspace_root",
    }
)

_EVENT_CONTEXT_CONTENT_KEYS = frozenset(
    {
        "actor",
        "event_id",
        "event_type",
        "occurred_at",
        "parent_event_id",
        "payload",
        "schema_version",
        "sequence",
        "task_id",
        "trace_id",
    }
)


def _validate_context_item_object(
    item: ContextItem,
    field: str,
    expected_keys: frozenset[str],
) -> dict[str, JsonValue]:
    content = item.content_value
    if not isinstance(content, dict):
        raise ValidationError(field, "must be a canonical JSON object")
    if frozenset(content) != expected_keys:
        raise ValidationError(field, "must contain exactly the documented fields")
    return content


def _context_provenance_value(provenance: ContextProvenance) -> dict[str, object]:
    return {
        "content_sha256": provenance.content_sha256,
        "source_id": provenance.source_id,
        "source_kind": provenance.source_kind.value,
        "source_locator": provenance.source_locator,
        "source_version": provenance.source_version,
    }


def _context_item_value(item: ContextItem) -> dict[str, object]:
    return {
        "content": item.content,
        "content_type": item.content_type.value,
        "provenance": _context_provenance_value(item.provenance),
    }


def _context_omission_value(omission: ContextOmission) -> dict[str, object]:
    return {
        "first_omitted_source_id": omission.first_omitted_source_id,
        "first_omitted_source_version": omission.first_omitted_source_version,
        "omitted_item_count": omission.omitted_item_count,
        "reason": omission.reason.value,
        "source_kind": omission.source_kind.value,
    }


def _context_packet_value(
    *,
    packet_schema_version: int,
    task_id: str,
    task_version: int,
    event_watermark: int,
    items: tuple[ContextItem, ...],
    omissions: tuple[ContextOmission, ...],
    packet_sha256: str | None,
) -> dict[str, object]:
    value: dict[str, object] = {
        "event_watermark": event_watermark,
        "items": [_context_item_value(item) for item in items],
        "omissions": [_context_omission_value(item) for item in omissions],
        "packet_schema_version": packet_schema_version,
        "task_id": task_id,
        "task_version": task_version,
    }
    if packet_sha256 is not None:
        value["packet_sha256"] = packet_sha256
    return value


def _validate_context_packet_components(
    packet_schema_version: object,
    task_id: object,
    task_version: object,
    event_watermark: object,
    items: object,
    omissions: object,
) -> None:
    if (
        isinstance(packet_schema_version, bool)
        or not isinstance(packet_schema_version, int)
        or packet_schema_version != CONTEXT_PACKET_SCHEMA_VERSION
    ):
        raise ValidationError(
            "packet_schema_version",
            f"must equal {CONTEXT_PACKET_SCHEMA_VERSION}",
        )
    canonical_task_id = _validate_context_uuid(task_id, "task_id")
    validated_task_version = _validate_context_integer(
        task_version,
        "task_version",
        minimum=0,
    )
    validated_watermark = _validate_context_integer(
        event_watermark,
        "event_watermark",
        minimum=0,
    )
    if not isinstance(items, tuple):
        raise ValidationError("items", "must be an immutable tuple")
    if not 1 <= len(items) <= MAX_CONTEXT_ITEMS:
        raise ValidationError(
            "items", f"must contain between 1 and {MAX_CONTEXT_ITEMS} items"
        )
    if not all(isinstance(item, ContextItem) for item in items):
        raise ValidationError("items", "must contain only ContextItem values")
    first = items[0]
    if (
        first.provenance.source_kind is not ContextSourceKind.TASK
        or first.provenance.source_id != canonical_task_id
        or first.provenance.source_version != validated_task_version
    ):
        raise ValidationError(
            "items", "first item must match the packet task identity and version"
        )
    task_content = _validate_context_item_object(
        first,
        "items[0].content",
        _TASK_CONTEXT_CONTENT_KEYS,
    )
    if (
        task_content["task_id"] != canonical_task_id
        or task_content["task_id"] != first.provenance.source_id
    ):
        raise ValidationError(
            "items[0].content.task_id",
            "must match the packet and task provenance identity",
        )
    content_task_version = _validate_context_integer(
        task_content["version"],
        "items[0].content.version",
        minimum=0,
    )
    if (
        content_task_version != validated_task_version
        or content_task_version != first.provenance.source_version
    ):
        raise ValidationError(
            "items[0].content.version",
            "must match the packet and task provenance version",
        )
    previous_event_sequence = 0
    included_event_source_ids: set[str] = set()
    for index, item in enumerate(items[1:], start=1):
        provenance = item.provenance
        if provenance.source_kind is not ContextSourceKind.EVENT:
            raise ValidationError(
                "items", "V2.0 permits only event items after the task item"
            )
        if provenance.source_id in included_event_source_ids:
            raise ValidationError(
                "items", "event provenance source IDs must be unique"
            )
        included_event_source_ids.add(provenance.source_id)
        if provenance.source_version <= previous_event_sequence:
            raise ValidationError("items", "event items must use ascending sequences")
        if provenance.source_version > validated_watermark:
            raise ValidationError(
                "items", "event item sequence must not exceed the event watermark"
            )
        event_content = _validate_context_item_object(
            item,
            f"items[{index}].content",
            _EVENT_CONTEXT_CONTENT_KEYS,
        )
        if event_content["event_id"] != provenance.source_id:
            raise ValidationError(
                f"items[{index}].content.event_id",
                "must match the event provenance identity",
            )
        content_event_sequence = _validate_context_integer(
            event_content["sequence"],
            f"items[{index}].content.sequence",
            minimum=1,
        )
        if content_event_sequence != provenance.source_version:
            raise ValidationError(
                f"items[{index}].content.sequence",
                "must match the event provenance sequence",
            )
        if event_content["task_id"] != canonical_task_id:
            raise ValidationError(
                f"items[{index}].content.task_id",
                "must match the packet task identity",
            )
        previous_event_sequence = provenance.source_version
    if not isinstance(omissions, tuple):
        raise ValidationError("omissions", "must be an immutable tuple")
    if len(omissions) > MAX_CONTEXT_OMISSIONS:
        raise ValidationError(
            "omissions", f"must contain at most {MAX_CONTEXT_OMISSIONS} values"
        )
    if not all(isinstance(item, ContextOmission) for item in omissions):
        raise ValidationError(
            "omissions", "must contain only ContextOmission values"
        )
    omission_source_ids: set[str] = set()
    for omission in omissions:
        if omission.source_kind is not ContextSourceKind.EVENT:
            raise ValidationError(
                "omissions", "V2.0 permits only event omission metadata"
            )
        if omission.first_omitted_source_version > validated_watermark:
            raise ValidationError(
                "omissions",
                "first omitted event sequence must not exceed the event watermark",
            )
        last_required_sequence = (
            omission.first_omitted_source_version
            + omission.omitted_item_count
            - 1
        )
        if last_required_sequence > validated_watermark:
            raise ValidationError(
                "omissions",
                "omitted event count cannot fit through the event watermark",
            )
        if omission.first_omitted_source_id in included_event_source_ids:
            raise ValidationError(
                "omissions",
                "first omitted event identity must not match an included event",
            )
        if omission.first_omitted_source_id in omission_source_ids:
            raise ValidationError(
                "omissions", "first omitted event identities must be unique"
            )
        omission_source_ids.add(omission.first_omitted_source_id)
    expected_order = tuple(
        sorted(
            omissions,
            key=lambda omission: (
                omission.first_omitted_source_version,
                _OMISSION_REASON_ORDER[omission.reason],
            ),
        )
    )
    if omissions != expected_order:
        raise ValidationError(
            "omissions", "must use deterministic source-version and reason order"
        )
    reasons = [omission.reason for omission in omissions]
    if len(reasons) != len(set(reasons)):
        raise ValidationError("omissions", "must not repeat an omission reason")
    if (
        ContextOmissionReason.ITEM_LIMIT in reasons
        and ContextOmissionReason.BYTE_LIMIT in reasons
    ):
        raise ValidationError(
            "omissions", "item_limit and byte_limit must not overlap"
        )
    included_event_count = len(items) - 1
    last_included_sequence = previous_event_sequence
    if not omissions:
        if validated_watermark != last_included_sequence:
            raise ValidationError(
                "event_watermark",
                "must equal the final included event sequence when nothing is omitted",
            )
        return

    if omissions[0].first_omitted_source_version <= last_included_sequence:
        raise ValidationError(
            "omissions",
            "first omitted event sequence must follow all included events",
        )

    final_omission = omissions[-1]
    if (
        final_omission.omitted_item_count == 1
        and final_omission.first_omitted_source_version != validated_watermark
    ):
        raise ValidationError(
            "omissions",
            "a single final omitted event must equal the event watermark",
        )

    candidate_omissions = tuple(
        omission
        for omission in omissions
        if omission.reason is ContextOmissionReason.CANDIDATE_LIMIT
    )
    if not candidate_omissions:
        return

    examined_range_omissions = tuple(
        omission
        for omission in omissions
        if omission.reason
        in {
            ContextOmissionReason.ITEM_LIMIT,
            ContextOmissionReason.BYTE_LIMIT,
        }
    )
    if len(examined_range_omissions) != 1:
        raise ValidationError(
            "omissions",
            "candidate_limit requires exactly one item_limit or byte_limit omission",
        )
    examined_range = examined_range_omissions[0]
    candidate_range = candidate_omissions[0]
    if omissions.index(examined_range) >= omissions.index(candidate_range):
        raise ValidationError(
            "omissions", "the examined-range omission must precede candidate_limit"
        )
    if (
        candidate_range.first_omitted_source_version
        <= examined_range.first_omitted_source_version
    ):
        raise ValidationError(
            "omissions",
            "candidate_limit must begin after the examined-range omission",
        )
    minimum_candidate_sequence = (
        examined_range.first_omitted_source_version
        + examined_range.omitted_item_count
    )
    if candidate_range.first_omitted_source_version < minimum_candidate_sequence:
        raise ValidationError(
            "omissions",
            "candidate_limit begins before the examined range can be represented",
        )
    expected_examined_omission_count = (
        MAX_CONTEXT_EVENT_CANDIDATES - included_event_count
    )
    if examined_range.omitted_item_count != expected_examined_omission_count:
        raise ValidationError(
            "omissions",
            "examined-range omission count must cover all non-included candidates",
        )


@dataclass(frozen=True, slots=True)
class ContextPacket:
    """Immutable V2.0 packet with canonical JSON and an integrity digest."""

    packet_schema_version: int
    task_id: str
    task_version: int
    event_watermark: int
    items: tuple[ContextItem, ...]
    omissions: tuple[ContextOmission, ...]
    packet_sha256: str

    def __post_init__(self) -> None:
        _validate_context_packet_components(
            self.packet_schema_version,
            self.task_id,
            self.task_version,
            self.event_watermark,
            self.items,
            self.omissions,
        )
        _validate_context_sha256(self.packet_sha256, "packet_sha256")
        unsigned_json = canonicalize_context_json(
            _context_packet_value(
                packet_schema_version=self.packet_schema_version,
                task_id=self.task_id,
                task_version=self.task_version,
                event_watermark=self.event_watermark,
                items=self.items,
                omissions=self.omissions,
                packet_sha256=None,
            )
        )
        expected_digest = hashlib.sha256(unsigned_json.encode("utf-8")).hexdigest()
        if self.packet_sha256 != expected_digest:
            raise ValidationError(
                "packet_sha256", "must match the canonical packet representation"
            )
        final_size = len(self.canonical_json.encode("utf-8"))
        if final_size > MAX_CONTEXT_PACKET_BYTES:
            raise ContextPacketTooLargeError(
                final_size,
                MAX_CONTEXT_PACKET_BYTES,
            )

    @classmethod
    def create(
        cls,
        *,
        task_id: str,
        task_version: int,
        event_watermark: int,
        items: tuple[ContextItem, ...],
        omissions: tuple[ContextOmission, ...],
    ) -> ContextPacket:
        """Validate components and calculate the canonical packet digest."""

        _validate_context_packet_components(
            CONTEXT_PACKET_SCHEMA_VERSION,
            task_id,
            task_version,
            event_watermark,
            items,
            omissions,
        )
        unsigned_json = canonicalize_context_json(
            _context_packet_value(
                packet_schema_version=CONTEXT_PACKET_SCHEMA_VERSION,
                task_id=task_id,
                task_version=task_version,
                event_watermark=event_watermark,
                items=items,
                omissions=omissions,
                packet_sha256=None,
            )
        )
        digest = hashlib.sha256(unsigned_json.encode("utf-8")).hexdigest()
        return cls(
            packet_schema_version=CONTEXT_PACKET_SCHEMA_VERSION,
            task_id=task_id,
            task_version=task_version,
            event_watermark=event_watermark,
            items=items,
            omissions=omissions,
            packet_sha256=digest,
        )

    @property
    def canonical_json(self) -> str:
        """Return the complete canonical UTF-8 JSON text including its digest."""

        return canonicalize_context_json(
            _context_packet_value(
                packet_schema_version=self.packet_schema_version,
                task_id=self.task_id,
                task_version=self.task_version,
                event_watermark=self.event_watermark,
                items=self.items,
                omissions=self.omissions,
                packet_sha256=self.packet_sha256,
            )
        )
