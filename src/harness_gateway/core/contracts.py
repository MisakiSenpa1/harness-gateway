"""Stable public contracts for accepted V1/V2.0 and candidate V2.1."""

from __future__ import annotations

import hashlib
import json
import os
import re
import unicodedata
from dataclasses import InitVar, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import TypeAlias, cast
from uuid import UUID


JsonScalar: TypeAlias = None | bool | int | float | str
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

EVENT_SCHEMA_VERSION = 1
CONTEXT_PACKET_SCHEMA_VERSION = 1
MEMORY_CONTEXT_PACKET_SCHEMA_VERSION = 2
SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS = (1, 2)
LATEST_CONTEXT_PACKET_SCHEMA_VERSION = 2

INITIAL_MEMORY_REVISION_VERSION = 1

MAX_MEMORY_TITLE_BYTES = 512
MAX_MEMORY_BODY_BYTES = 32 * 1024
MAX_MEMORY_TAGS = 32
MAX_MEMORY_TAG_BYTES = 128
MAX_MEMORY_TAGS_BYTES = 4_127
MAX_MEMORY_ACTOR_BYTES = 256
MAX_MEMORY_TRACE_ID_BYTES = 256
MAX_MEMORY_SOURCE_LABEL_BYTES = 128
MAX_MEMORY_PROJECT_ROOT_BYTES = 4_096
MAX_MEMORY_QUERY_BYTES = 1_024
MAX_MEMORY_SEARCH_RESULTS = 100
MAX_MEMORY_SEARCH_CANDIDATES = 1_000
MAX_MEMORY_CANONICAL_CONTENT_BYTES = 49_152
MAX_MEMORY_CONTEXT_REVISION_BYTES = 65_536
MAX_MEMORY_SEARCH_TOKEN_BYTES = 262_144
MAX_MEMORY_SEARCH_TOKENS = 32_768
MAX_MEMORY_AUDIT_PAYLOAD_BYTES = 4_096
MAX_EXACT_MEMORY_SELECTIONS = 100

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


class MemoryScope(str, Enum):
    """Finite visibility scopes for a durable memory identity."""

    PROJECT = "project"
    TASK = "task"


class MemoryValidationCode(str, Enum):
    """Finite public codes for caller-controlled memory validation failures."""

    INVALID_UUID = "invalid_uuid"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_SCOPE = "invalid_scope"
    INVALID_TITLE = "invalid_title"
    INVALID_BODY = "invalid_body"
    INVALID_TAG = "invalid_tag"
    INVALID_SOURCE_LABEL = "invalid_source_label"
    INVALID_QUERY = "invalid_query"
    INVALID_LIMIT = "invalid_limit"
    CANONICAL_CONTENT_TOO_LARGE = "canonical_content_too_large"
    CONTEXT_REVISION_TOO_LARGE = "context_revision_too_large"
    SEARCH_TOKENS_TOO_LARGE = "search_tokens_too_large"
    CLOCK_REGRESSION = "clock_regression"


class MemoryScopeFailure(str, Enum):
    """Finite invalid memory-scope combinations."""

    INVALID_SCOPE = "invalid_scope"


class MemoryAccessFailure(str, Enum):
    """Finite scope-attribution failures that reveal no memory text or root."""

    OPERATION_TASK_MISSING = "operation_task_missing"
    TASK_PROJECT_MISMATCH = "task_project_mismatch"
    OPERATION_TASK_MISMATCH = "operation_task_mismatch"
    ORIGIN_EVENT_MISMATCH = "origin_event_mismatch"


class MemoryCapabilityFailure(str, Enum):
    """Finite unavailable memory capabilities."""

    FTS5_UNAVAILABLE = "fts5_unavailable"


class MemorySearchStateFailure(str, Enum):
    """Finite fail-closed search projection/index states."""

    FTS_STATE_MISSING = "fts_state_missing"
    FTS_STATE_INCONSISTENT = "fts_state_inconsistent"
    FTS_INTEGRITY_FAILED = "fts_integrity_failed"
    FTS_CORRUPT = "fts_corrupt"


class MemoryCorruptionFailure(str, Enum):
    """Finite malformed or digest-inconsistent persisted memory states."""

    CORRUPT_REVISION = "corrupt_revision"
    DIGEST_MISMATCH = "digest_mismatch"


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


class MemoryServiceError(HarnessGatewayError):
    """Base class for finite, bounded V2.1 memory failures."""


class MemoryValidationError(MemoryServiceError, ValueError):
    """A memory contract value violates a frozen validation rule."""

    def __init__(
        self,
        code: MemoryValidationCode | str,
        field: str,
        limit: int | None = None,
    ) -> None:
        try:
            self.code = MemoryValidationCode(code)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported memory validation code") from exc
        if (
            not isinstance(field, str)
            or re.fullmatch(r"[a-z][a-z0-9_.\[\]_]{0,63}", field) is None
        ):
            raise ValueError("memory validation field must be a bounded identifier")
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 0
        ):
            raise ValueError("memory validation limit must be nonnegative")
        self.field = field
        self.limit = limit
        suffix = "" if limit is None else f" (limit {limit})"
        super().__init__(f"invalid memory {field}: {self.code.value}{suffix}")


class MemorySizeLimitError(MemoryServiceError, ValueError):
    """A derived canonical representation exceeds its frozen byte bound."""

    _ALLOWED_CODES = frozenset(
        {
            MemoryValidationCode.CANONICAL_CONTENT_TOO_LARGE,
            MemoryValidationCode.CONTEXT_REVISION_TOO_LARGE,
            MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
        }
    )

    def __init__(
        self,
        code: MemoryValidationCode | str,
        actual: int,
        limit: int,
    ) -> None:
        try:
            normalized_code = MemoryValidationCode(code)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported memory size-limit code") from exc
        if normalized_code not in self._ALLOWED_CODES:
            raise ValueError("validation code is not a memory size-limit code")
        if (
            isinstance(actual, bool)
            or not isinstance(actual, int)
            or actual < 0
            or isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit < 0
        ):
            raise ValueError("memory size values must be nonnegative integers")
        self.code = normalized_code
        self.actual = actual
        self.limit = limit
        super().__init__(f"memory {normalized_code.value}: {actual} > {limit}")


class MemoryScopeError(MemoryServiceError):
    """A project/task scope combination is invalid."""

    def __init__(self, reason: MemoryScopeFailure | str) -> None:
        try:
            self.reason = MemoryScopeFailure(reason)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported memory scope failure") from exc
        super().__init__(f"memory scope failure: {self.reason.value}")


class MemoryAccessError(MemoryServiceError):
    """A memory operation does not satisfy exact task/project attribution."""

    def __init__(self, reason: MemoryAccessFailure | str) -> None:
        try:
            self.reason = MemoryAccessFailure(reason)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported memory access failure") from exc
        super().__init__(f"memory access failure: {self.reason.value}")


class MemoryNotFoundError(MemoryServiceError, LookupError):
    """No scope-authorized memory identity exists for a canonical ID."""

    def __init__(self, memory_id: str) -> None:
        self.memory_id = _validate_memory_uuid(memory_id, "memory_id")
        super().__init__(f"memory not found: {self.memory_id}")


class MemoryRevisionNotFoundError(MemoryServiceError, LookupError):
    """No exact immutable revision exists for a scope-authorized memory."""

    def __init__(self, memory_id: str, version: int) -> None:
        self.memory_id = _validate_memory_uuid(memory_id, "memory_id")
        self.version = _validate_memory_integer(version, "version", minimum=1)
        super().__init__(
            f"memory revision not found: {self.memory_id}@{self.version}"
        )


class MemoryOptimisticConflictError(MemoryServiceError):
    """The current memory pointer differs from the expected version."""

    def __init__(
        self,
        memory_id: str,
        expected_version: int,
        actual_version: int,
    ) -> None:
        self.memory_id = _validate_memory_uuid(memory_id, "memory_id")
        self.expected_version = _validate_memory_integer(
            expected_version,
            "expected_version",
            minimum=1,
        )
        self.actual_version = _validate_memory_integer(
            actual_version,
            "actual_version",
            minimum=1,
        )
        super().__init__(
            "memory optimistic version conflict "
            f"for {self.memory_id}: expected {self.expected_version}, "
            f"actual {self.actual_version}"
        )


class MemoryNoChangeError(MemoryServiceError):
    """An update supplied content identical to the current revision."""

    def __init__(self, memory_id: str, version: int) -> None:
        self.memory_id = _validate_memory_uuid(memory_id, "memory_id")
        self.version = _validate_memory_integer(version, "version", minimum=1)
        super().__init__(f"memory content unchanged: {self.memory_id}@{self.version}")


class MemoryCapabilityError(MemoryServiceError):
    """A mandatory runtime memory capability is unavailable."""

    def __init__(self, reason: MemoryCapabilityFailure | str) -> None:
        try:
            self.reason = MemoryCapabilityFailure(reason)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported memory capability failure") from exc
        super().__init__(f"memory capability failure: {self.reason.value}")


class MemorySearchCandidateLimitError(MemoryServiceError):
    """Eligible lexical candidates exceed the frozen all-or-nothing ceiling."""

    def __init__(self, limit: int = MAX_MEMORY_SEARCH_CANDIDATES) -> None:
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit != MAX_MEMORY_SEARCH_CANDIDATES
        ):
            raise ValueError(
                f"memory search candidate limit must equal "
                f"{MAX_MEMORY_SEARCH_CANDIDATES}"
            )
        self.limit = limit
        super().__init__(f"memory search candidate limit exceeded: {limit}")


class MemorySearchStateError(MemoryServiceError):
    """The current external-content FTS projection is not trustworthy."""

    def __init__(self, reason: MemorySearchStateFailure | str) -> None:
        try:
            self.reason = MemorySearchStateFailure(reason)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported memory search-state failure") from exc
        super().__init__(f"memory search state failure: {self.reason.value}")


class MemoryCorruptionError(MemoryServiceError):
    """A revision row or canonical digest is malformed or inconsistent."""

    def __init__(self, reason: MemoryCorruptionFailure | str) -> None:
        try:
            self.reason = MemoryCorruptionFailure(reason)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported memory corruption failure") from exc
        super().__init__(f"memory corruption: {self.reason.value}")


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
        ContextSourceKind.MEMORY,
    }:
        return _validate_context_uuid(value, field)
    return _validate_context_text(value, field, MAX_CONTEXT_SOURCE_ID_BYTES)


def _validate_context_locator(
    source_kind: ContextSourceKind,
    value: object,
) -> str | None:
    if value is None:
        return None
    if source_kind in {
        ContextSourceKind.TASK,
        ContextSourceKind.EVENT,
        ContextSourceKind.MEMORY,
    }:
        raise ValidationError(
            "source_locator", "must be None for task, event, and memory sources"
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

    invalid_json = False
    try:
        serialized = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        serialized.encode("utf-8")
    except Exception:
        serialized = ""
        invalid_json = True
    if invalid_json:
        raise ValidationError(
            "context_json", "must be serializable canonical UTF-8 JSON"
        )
    return serialized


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
        minimum = (
            1
            if self.source_kind
            in {ContextSourceKind.EVENT, ContextSourceKind.MEMORY}
            else 0
        )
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
        if type(self.content) is not str:
            raise ValidationError("content", "must be text")
        if "\x00" in self.content:
            raise ValidationError("content", "must not contain NUL characters")
        try:
            encoded = self.content.encode("utf-8")
        except UnicodeEncodeError:
            encoded = None
        if encoded is None:
            raise ValidationError("content", "must be valid UTF-8 text")
        if len(encoded) > MAX_CONTEXT_ITEM_BYTES:
            raise ContextItemTooLargeError(
                self.provenance.source_kind,
                self.provenance.source_id,
                len(encoded),
                MAX_CONTEXT_ITEM_BYTES,
            )
        invalid_json = False
        try:
            decoded = json.loads(
                self.content,
                parse_constant=_reject_nonfinite_json,
            )
        except (RecursionError, TypeError, ValueError, json.JSONDecodeError):
            decoded = None
            invalid_json = True
        if invalid_json:
            raise ValidationError("content", "must be valid canonical JSON")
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
    first_omitted_position: int | None = None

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
        minimum = (
            1
            if self.source_kind
            in {ContextSourceKind.EVENT, ContextSourceKind.MEMORY}
            else 0
        )
        _validate_context_integer(
            self.first_omitted_source_version,
            "first_omitted_source_version",
            minimum=minimum,
        )
        if self.first_omitted_position is not None:
            _validate_context_integer(
                self.first_omitted_position,
                "first_omitted_position",
                minimum=0,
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


def _context_omission_value(
    omission: ContextOmission,
    packet_schema_version: int,
) -> dict[str, object]:
    value: dict[str, object] = {
        "first_omitted_source_id": omission.first_omitted_source_id,
        "first_omitted_source_version": omission.first_omitted_source_version,
        "omitted_item_count": omission.omitted_item_count,
        "reason": omission.reason.value,
        "source_kind": omission.source_kind.value,
    }
    if packet_schema_version == MEMORY_CONTEXT_PACKET_SCHEMA_VERSION:
        value["first_omitted_position"] = omission.first_omitted_position
    return value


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
        "omissions": [
            _context_omission_value(item, packet_schema_version)
            for item in omissions
        ],
        "packet_schema_version": packet_schema_version,
        "task_id": task_id,
        "task_version": task_version,
    }
    if packet_sha256 is not None:
        value["packet_sha256"] = packet_sha256
    return value


def _validate_context_packet_components_schema1(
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
    if any(omission.first_omitted_position is not None for omission in omissions):
        raise ValidationError(
            "omissions",
            "schema 1 omissions must not include source positions",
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
        or packet_schema_version not in SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS
    ):
        raise ValidationError(
            "packet_schema_version",
            "must be one of the supported context packet schema versions",
        )
    if packet_schema_version == CONTEXT_PACKET_SCHEMA_VERSION:
        _validate_context_packet_components_schema1(
            packet_schema_version,
            task_id,
            task_version,
            event_watermark,
            items,
            omissions,
        )
        return
    _validate_context_packet_components_schema2(
        task_id,
        task_version,
        event_watermark,
        items,
        omissions,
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

    @classmethod
    def create_memory_context(
        cls,
        *,
        task_id: str,
        task_version: int,
        event_watermark: int,
        items: tuple[ContextItem, ...],
        omissions: tuple[ContextOmission, ...],
    ) -> ContextPacket:
        """Validate and create an explicit schema-2 memory-aware packet."""

        _validate_context_packet_components(
            MEMORY_CONTEXT_PACKET_SCHEMA_VERSION,
            task_id,
            task_version,
            event_watermark,
            items,
            omissions,
        )
        unsigned_json = canonicalize_context_json(
            _context_packet_value(
                packet_schema_version=MEMORY_CONTEXT_PACKET_SCHEMA_VERSION,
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
            packet_schema_version=MEMORY_CONTEXT_PACKET_SCHEMA_VERSION,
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


_FIXED_UTC_TIMESTAMP_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$"
)

_MEMORY_CJK_RANGES = (
    (0x3400, 0x4DBF),
    (0x4E00, 0x9FFF),
    (0xF900, 0xFAFF),
    (0x20000, 0x2A6DF),
    (0x2A700, 0x2B73F),
    (0x2B740, 0x2B81F),
    (0x2B820, 0x2CEAF),
    (0x2CEB0, 0x2EBEF),
    (0x2EBF0, 0x2EE5F),
    (0x2F800, 0x2FA1F),
    (0x30000, 0x3134F),
    (0x31350, 0x323AF),
    (0x3040, 0x309F),
    (0x30A0, 0x30FF),
    (0x31F0, 0x31FF),
    (0x1AFF0, 0x1AFFF),
    (0x1B100, 0x1B12F),
    (0x1B130, 0x1B16F),
    (0xFF66, 0xFF9D),
    (0x1100, 0x11FF),
    (0x3130, 0x318F),
    (0xA960, 0xA97F),
    (0xAC00, 0xD7A3),
    (0xD7B0, 0xD7FF),
)


def _memory_utf8_size(
    value: object,
    *,
    field: str,
    code: MemoryValidationCode,
) -> tuple[str, int]:
    if not isinstance(value, str):
        raise MemoryValidationError(code, field)
    if "\x00" in value:
        raise MemoryValidationError(code, field)
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise MemoryValidationError(code, field)
    encoded = value.encode("utf-8")
    return value, len(encoded)


def _validate_memory_text(
    value: object,
    *,
    field: str,
    code: MemoryValidationCode,
    maximum_bytes: int,
) -> str:
    text, byte_count = _memory_utf8_size(value, field=field, code=code)
    if not text.strip() or byte_count > maximum_bytes:
        raise MemoryValidationError(code, field, maximum_bytes)
    return text


def _validate_memory_operation_text(
    value: object,
    field: str,
    maximum_bytes: int,
) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValidationError(field, "must be nonempty NUL-free text")
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise ValidationError(field, "must be valid UTF-8 text")
    if len(value.encode("utf-8")) > maximum_bytes:
        raise ValidationError(
            field,
            f"must be at most {maximum_bytes} UTF-8 bytes",
        )
    return value


def _validate_memory_uuid(value: object, field: str) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise MemoryValidationError(MemoryValidationCode.INVALID_UUID, field)
    canonical: str | None = None
    try:
        canonical = str(UUID(value))
    except (ValueError, AttributeError):
        pass
    if canonical is None:
        raise MemoryValidationError(MemoryValidationCode.INVALID_UUID, field)
    if value != canonical:
        raise MemoryValidationError(MemoryValidationCode.INVALID_UUID, field)
    return canonical


def _validate_memory_integer(
    value: object,
    field: str,
    *,
    minimum: int,
    maximum: int | None = None,
) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < minimum
        or (maximum is not None and value > maximum)
    ):
        raise MemoryValidationError(
            MemoryValidationCode.INVALID_LIMIT,
            field,
            maximum,
        )
    return value


def _validate_memory_sha256(value: object) -> str:
    if (
        not isinstance(value, str)
        or _LOWERCASE_SHA256_PATTERN.fullmatch(value) is None
    ):
        raise MemoryCorruptionError(MemoryCorruptionFailure.DIGEST_MISMATCH)
    return value


def _validate_memory_timestamp(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or _FIXED_UTC_TIMESTAMP_PATTERN.fullmatch(value) is None
    ):
        raise MemoryValidationError(
            MemoryValidationCode.INVALID_TIMESTAMP,
            field,
        )
    parsed: datetime | None = None
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        pass
    if parsed is None:
        raise MemoryValidationError(MemoryValidationCode.INVALID_TIMESTAMP, field)
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise MemoryValidationError(
            MemoryValidationCode.INVALID_TIMESTAMP,
            field,
        )
    canonical = parsed.isoformat(timespec="microseconds").replace("+00:00", "Z")
    if canonical != value:
        raise MemoryValidationError(
            MemoryValidationCode.INVALID_TIMESTAMP,
            field,
        )
    return value


def normalize_memory_project_root(value: object) -> str:
    """Return the accepted normalized absolute project-root representation."""

    if not isinstance(value, (str, os.PathLike)):
        raise ValidationError("project_root", "must be a filesystem path")
    raw_value: object = None
    try:
        raw_value = os.fspath(value)
    except (OSError, TypeError, ValueError):
        pass
    if not isinstance(raw_value, str):
        raise ValidationError("project_root", "must be a text filesystem path")
    if not raw_value.strip():
        raise ValidationError("project_root", "must not be empty")
    if "\x00" in raw_value:
        raise ValidationError("project_root", "must not contain NUL characters")
    normalized: str | None = None
    byte_count: int | None = None
    try:
        candidate = str(Path(raw_value).resolve(strict=False))
        if not any(0xD800 <= ord(character) <= 0xDFFF for character in candidate):
            normalized = candidate
            byte_count = len(candidate.encode("utf-8"))
    except (OSError, RuntimeError, UnicodeEncodeError):
        pass
    if normalized is None or byte_count is None:
        raise ValidationError(
            "project_root",
            "could not be normalized as UTF-8 text",
        )
    if byte_count > MAX_MEMORY_PROJECT_ROOT_BYTES:
        raise ValidationError(
            "project_root",
            f"must be at most {MAX_MEMORY_PROJECT_ROOT_BYTES} UTF-8 bytes "
            "after normalization",
        )
    return normalized


def _require_normalized_memory_project_root(value: object) -> str:
    if not isinstance(value, str):
        raise ValidationError("project_root", "must be normalized absolute text")
    normalized = normalize_memory_project_root(value)
    if normalized != value:
        raise ValidationError("project_root", "must be normalized absolute text")
    return value


def _collapse_memory_whitespace(value: str) -> str:
    collapsed: list[str] = []
    pending_space = False
    for character in value:
        if character.isspace():
            pending_space = bool(collapsed)
            continue
        if pending_space:
            collapsed.append(" ")
            pending_space = False
        collapsed.append(character)
    return "".join(collapsed)


def _normalize_memory_unicode(value: str) -> str:
    return _collapse_memory_whitespace(
        unicodedata.normalize("NFKC", value).casefold()
    )


def normalize_memory_tags(value: object) -> tuple[str, ...]:
    """Return deduplicated tags in canonical unsigned UTF-8 byte order."""

    if not isinstance(value, (tuple, list)) or len(value) > MAX_MEMORY_TAGS:
        raise MemoryValidationError(
            MemoryValidationCode.INVALID_TAG,
            "tags",
            MAX_MEMORY_TAGS,
        )
    normalized: set[str] = set()
    for index, raw_tag in enumerate(value):
        field = f"tags[{index}]"
        tag, _ = _memory_utf8_size(
            raw_tag,
            field=field,
            code=MemoryValidationCode.INVALID_TAG,
        )
        canonical = _normalize_memory_unicode(tag)
        try:
            byte_count = len(canonical.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise MemoryValidationError(
                MemoryValidationCode.INVALID_TAG,
                field,
            ) from exc
        if not canonical or byte_count > MAX_MEMORY_TAG_BYTES:
            raise MemoryValidationError(
                MemoryValidationCode.INVALID_TAG,
                field,
                MAX_MEMORY_TAG_BYTES,
            )
        normalized.add(canonical)
    ordered = tuple(sorted(normalized, key=lambda tag: tag.encode("utf-8")))
    aggregate_bytes = len(" ".join(ordered).encode("utf-8"))
    if aggregate_bytes > MAX_MEMORY_TAGS_BYTES:
        raise MemoryValidationError(
            MemoryValidationCode.INVALID_TAG,
            "tags",
            MAX_MEMORY_TAGS_BYTES,
        )
    return ordered


def _require_canonical_memory_tags(value: object) -> tuple[str, ...]:
    if not isinstance(value, tuple):
        raise MemoryValidationError(MemoryValidationCode.INVALID_TAG, "tags")
    canonical = normalize_memory_tags(value)
    if canonical != value:
        raise MemoryValidationError(MemoryValidationCode.INVALID_TAG, "tags")
    return canonical


def _is_memory_cjk(character: str) -> bool:
    code_point = ord(character)
    return any(start <= code_point <= end for start, end in _MEMORY_CJK_RANGES)


def _memory_general_tokens(values: tuple[str, ...]) -> tuple[str, ...]:
    tokens: list[str] = []
    seen: set[str] = set()
    for value in values:
        current: list[str] = []

        def emit() -> None:
            if not current:
                return
            token = "".join(current)
            current.clear()
            if token not in seen:
                seen.add(token)
                tokens.append(token)

        for character in value:
            if _is_memory_cjk(character):
                emit()
                continue
            category = unicodedata.category(character)
            if category[0] in {"L", "N"}:
                current.append(character)
            elif category[0] == "M" and current:
                current.append(character)
            else:
                emit()
        emit()
    return tuple(tokens)


def _memory_cjk_tokens(values: tuple[str, ...]) -> tuple[str, ...]:
    tokens: list[str] = []
    seen: set[str] = set()

    def emit_run(run: list[str]) -> None:
        for index, character in enumerate(run):
            candidates = [character]
            if index + 1 < len(run):
                candidates.append(character + run[index + 1])
            for token in candidates:
                if token not in seen:
                    seen.add(token)
                    tokens.append(token)

    for value in values:
        run: list[str] = []
        for character in value:
            if _is_memory_cjk(character):
                run.append(character)
            else:
                if run:
                    emit_run(run)
                    run.clear()
        if run:
            emit_run(run)
    return tuple(tokens)


def _bounded_memory_token_values(values: tuple[str, ...]) -> tuple[str, ...]:
    if len(values) > MAX_MEMORY_SEARCH_TOKENS:
        raise MemorySizeLimitError(
            MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
            len(values),
            MAX_MEMORY_SEARCH_TOKENS,
        )
    normalized: list[str] = []
    total_input_bytes = 0
    for index, value in enumerate(values):
        text, byte_count = _memory_utf8_size(
            value,
            field=f"values[{index}]",
            code=MemoryValidationCode.INVALID_QUERY,
        )
        total_input_bytes += byte_count
        if total_input_bytes > MAX_MEMORY_SEARCH_TOKEN_BYTES:
            raise MemorySizeLimitError(
                MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
                total_input_bytes,
                MAX_MEMORY_SEARCH_TOKEN_BYTES,
            )
        normalized.append(_normalize_memory_unicode(text))
    return tuple(normalized)


def _require_bounded_memory_tokens(tokens: tuple[str, ...]) -> tuple[str, ...]:
    if len(tokens) > MAX_MEMORY_SEARCH_TOKENS:
        raise MemorySizeLimitError(
            MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
            len(tokens),
            MAX_MEMORY_SEARCH_TOKENS,
        )
    token_bytes = len(" ".join(tokens).encode("utf-8"))
    if token_bytes > MAX_MEMORY_SEARCH_TOKEN_BYTES:
        raise MemorySizeLimitError(
            MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
            token_bytes,
            MAX_MEMORY_SEARCH_TOKEN_BYTES,
        )
    return tokens


def tokenize_memory_general(*values: str) -> tuple[str, ...]:
    """Emit first-occurrence general letter/number tokens across field values."""

    normalized = _bounded_memory_token_values(values)
    return _require_bounded_memory_tokens(_memory_general_tokens(normalized))


def tokenize_memory_cjk(*values: str) -> tuple[str, ...]:
    """Emit frozen CJK unigrams/bigrams with first-occurrence deduplication."""

    normalized = _bounded_memory_token_values(values)
    return _require_bounded_memory_tokens(_memory_cjk_tokens(normalized))


def normalize_memory_query(value: object) -> str:
    """Return one bounded NFKC/casefold/whitespace-normalized lexical query."""

    query, original_bytes = _memory_utf8_size(
        value,
        field="query",
        code=MemoryValidationCode.INVALID_QUERY,
    )
    if original_bytes > MAX_MEMORY_QUERY_BYTES:
        raise MemoryValidationError(
            MemoryValidationCode.INVALID_QUERY,
            "query",
            MAX_MEMORY_QUERY_BYTES,
        )
    normalized = _normalize_memory_unicode(query)
    try:
        normalized_bytes = len(normalized.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise MemoryValidationError(
            MemoryValidationCode.INVALID_QUERY,
            "query",
        ) from exc
    if not normalized or normalized_bytes > MAX_MEMORY_QUERY_BYTES:
        raise MemoryValidationError(
            MemoryValidationCode.INVALID_QUERY,
            "query",
            MAX_MEMORY_QUERY_BYTES,
        )
    general = _memory_general_tokens((normalized,))
    cjk = _memory_cjk_tokens((normalized,))
    if not general and not cjk:
        raise MemoryValidationError(MemoryValidationCode.INVALID_QUERY, "query")
    token_count = len(general) + len(cjk)
    token_bytes = len(" ".join((*general, *cjk)).encode("utf-8"))
    if token_count > MAX_MEMORY_SEARCH_TOKENS:
        raise MemorySizeLimitError(
            MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
            token_count,
            MAX_MEMORY_SEARCH_TOKENS,
        )
    if token_bytes > MAX_MEMORY_SEARCH_TOKEN_BYTES:
        raise MemorySizeLimitError(
            MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
            token_bytes,
            MAX_MEMORY_SEARCH_TOKEN_BYTES,
        )
    return normalized


def canonicalize_memory_content(
    title: object,
    body: object,
    tags: object,
) -> str:
    """Serialize exact mutable memory content through the frozen JSON profile."""

    validated_title = _validate_memory_text(
        title,
        field="title",
        code=MemoryValidationCode.INVALID_TITLE,
        maximum_bytes=MAX_MEMORY_TITLE_BYTES,
    )
    validated_body = _validate_memory_text(
        body,
        field="body",
        code=MemoryValidationCode.INVALID_BODY,
        maximum_bytes=MAX_MEMORY_BODY_BYTES,
    )
    normalized_tags = normalize_memory_tags(tags)
    try:
        canonical = json.dumps(
            {
                "body": validated_body,
                "tags": list(normalized_tags),
                "title": validated_title,
            },
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        byte_count = len(canonical.encode("utf-8"))
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise MemoryValidationError(
            MemoryValidationCode.CANONICAL_CONTENT_TOO_LARGE,
            "content",
            MAX_MEMORY_CANONICAL_CONTENT_BYTES,
        ) from exc
    if byte_count > MAX_MEMORY_CANONICAL_CONTENT_BYTES:
        raise MemorySizeLimitError(
            MemoryValidationCode.CANONICAL_CONTENT_TOO_LARGE,
            byte_count,
            MAX_MEMORY_CANONICAL_CONTENT_BYTES,
        )
    return canonical


def memory_content_sha256(title: object, body: object, tags: object) -> str:
    """Return the lowercase SHA-256 of canonical mutable memory content."""

    canonical = canonicalize_memory_content(title, body, tags)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def memory_revision_sha256(
    memory_id: object,
    version: object,
    content_sha256: object,
) -> str:
    """Bind one memory UUID, positive version, and exact content digest."""

    canonical_memory_id = _validate_memory_uuid(memory_id, "memory_id")
    validated_version = _validate_memory_integer(version, "version", minimum=1)
    validated_content_sha256 = _validate_memory_sha256(content_sha256)
    canonical = json.dumps(
        {
            "content_sha256": validated_content_sha256,
            "memory_id": canonical_memory_id,
            "version": validated_version,
        },
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_memory_scope_tuple(value: object) -> tuple[MemoryScope, ...]:
    if not isinstance(value, tuple) or not value:
        raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
    if not all(isinstance(scope, MemoryScope) for scope in value):
        raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
    canonical = tuple(
        scope
        for scope in (MemoryScope.TASK, MemoryScope.PROJECT)
        if scope in value
    )
    if value != canonical:
        raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
    return canonical


def _validate_scope_identity(
    scope: object,
    scope_task_id: object,
) -> tuple[MemoryScope, str | None]:
    if not isinstance(scope, MemoryScope):
        raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
    if scope is MemoryScope.PROJECT:
        if scope_task_id is not None:
            raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
        return scope, None
    if scope_task_id is None:
        raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
    return scope, _validate_memory_uuid(scope_task_id, "scope_task_id")


def _validate_search_scope_fields(
    enabled_scopes: object,
    task_scope_id: object,
    operation_task_id: str | None,
) -> tuple[tuple[MemoryScope, ...], str | None]:
    scopes = _validate_memory_scope_tuple(enabled_scopes)
    if MemoryScope.TASK in scopes:
        canonical_task_scope_id = _validate_memory_uuid(
            task_scope_id,
            "task_scope_id",
        )
        if (
            operation_task_id is not None
            and canonical_task_scope_id != operation_task_id
        ):
            raise MemoryAccessError(MemoryAccessFailure.OPERATION_TASK_MISMATCH)
        return scopes, canonical_task_scope_id
    if task_scope_id is not None:
        raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
    return scopes, None


@dataclass(frozen=True, slots=True)
class MemoryOperationContext:
    """Explicit task, root, actor, and trace attribution for every operation."""

    operation_task_id: str
    project_root: str
    actor: str
    trace_id: str

    def __post_init__(self) -> None:
        _validate_memory_uuid(self.operation_task_id, "operation_task_id")
        object.__setattr__(
            self,
            "project_root",
            normalize_memory_project_root(self.project_root),
        )
        _validate_memory_operation_text(
            self.actor,
            "actor",
            MAX_MEMORY_ACTOR_BYTES,
        )
        _validate_memory_operation_text(
            self.trace_id,
            "trace_id",
            MAX_MEMORY_TRACE_ID_BYTES,
        )


@dataclass(frozen=True, slots=True)
class MemoryProvenance:
    """Immutable creator identity and explicit origin for one memory."""

    origin_task_id: str
    origin_event_id: str | None
    actor: str
    source_label: str
    created_at: str

    def __post_init__(self) -> None:
        _validate_memory_uuid(self.origin_task_id, "origin_task_id")
        if self.origin_event_id is not None:
            _validate_memory_uuid(self.origin_event_id, "origin_event_id")
        _validate_memory_operation_text(
            self.actor,
            "actor",
            MAX_MEMORY_ACTOR_BYTES,
        )
        _validate_memory_text(
            self.source_label,
            field="source_label",
            code=MemoryValidationCode.INVALID_SOURCE_LABEL,
            maximum_bytes=MAX_MEMORY_SOURCE_LABEL_BYTES,
        )
        _validate_memory_timestamp(self.created_at, "created_at")


@dataclass(frozen=True, slots=True)
class MemoryRevision:
    """One exact append-only memory content revision."""

    memory_id: str
    version: int
    title: str
    body: str
    tags: tuple[str, ...]
    content_sha256: str
    revision_sha256: str
    revision_created_at: str

    def __post_init__(self) -> None:
        _validate_memory_uuid(self.memory_id, "memory_id")
        _validate_memory_integer(self.version, "version", minimum=1)
        _require_canonical_memory_tags(self.tags)
        expected_content = memory_content_sha256(self.title, self.body, self.tags)
        _validate_memory_sha256(self.content_sha256)
        if self.content_sha256 != expected_content:
            raise MemoryCorruptionError(MemoryCorruptionFailure.DIGEST_MISMATCH)
        expected_revision = memory_revision_sha256(
            self.memory_id,
            self.version,
            self.content_sha256,
        )
        _validate_memory_sha256(self.revision_sha256)
        if self.revision_sha256 != expected_revision:
            raise MemoryCorruptionError(MemoryCorruptionFailure.DIGEST_MISMATCH)
        _validate_memory_timestamp(
            self.revision_created_at,
            "revision_created_at",
        )


class _MemoryRecordTimestampSlot:
    __slots__ = ("_memory_updated_at",)


@dataclass(frozen=True, slots=True, eq=False)
class MemoryRecord(_MemoryRecordTimestampSlot):
    """Immutable joined identity plus the exact current revision."""

    memory_id: str
    project_root: str
    scope: MemoryScope
    scope_task_id: str | None
    provenance: MemoryProvenance
    current_version: int
    current_title: str
    current_body: str
    current_tags: tuple[str, ...]
    current_content_sha256: str
    current_revision_sha256: str
    _updated_at: InitVar[str]

    def __post_init__(self, _updated_at: str) -> None:
        _validate_memory_uuid(self.memory_id, "memory_id")
        _require_normalized_memory_project_root(self.project_root)
        _, scope_task_id = _validate_scope_identity(self.scope, self.scope_task_id)
        if not isinstance(self.provenance, MemoryProvenance):
            raise ValidationError("provenance", "must be MemoryProvenance")
        if (
            self.scope is MemoryScope.TASK
            and scope_task_id != self.provenance.origin_task_id
        ):
            raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
        _validate_memory_integer(self.current_version, "current_version", minimum=1)
        _require_canonical_memory_tags(self.current_tags)
        expected_content = memory_content_sha256(
            self.current_title,
            self.current_body,
            self.current_tags,
        )
        _validate_memory_sha256(self.current_content_sha256)
        if self.current_content_sha256 != expected_content:
            raise MemoryCorruptionError(MemoryCorruptionFailure.DIGEST_MISMATCH)
        expected_revision = memory_revision_sha256(
            self.memory_id,
            self.current_version,
            self.current_content_sha256,
        )
        _validate_memory_sha256(self.current_revision_sha256)
        if self.current_revision_sha256 != expected_revision:
            raise MemoryCorruptionError(MemoryCorruptionFailure.DIGEST_MISMATCH)
        validated_updated_at = _validate_memory_timestamp(
            _updated_at,
            "updated_at",
        )
        if validated_updated_at < self.provenance.created_at:
            raise MemoryValidationError(
                MemoryValidationCode.CLOCK_REGRESSION,
                "updated_at",
            )
        object.__setattr__(self, "_memory_updated_at", validated_updated_at)

    def _comparison_key(self) -> tuple[object, ...]:
        return (
            self.memory_id,
            self.project_root,
            self.scope,
            self.scope_task_id,
            self.provenance,
            self.current_version,
            self.current_title,
            self.current_body,
            self.current_tags,
            self.current_content_sha256,
            self.current_revision_sha256,
            self.updated_at,
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MemoryRecord):
            return NotImplemented
        return self._comparison_key() == other._comparison_key()

    def __hash__(self) -> int:
        return hash(self._comparison_key())

    @property
    def created_at(self) -> str:
        """Return the single canonical creation timestamp from provenance."""

        return self.provenance.created_at

    @property
    def updated_at(self) -> str:
        """Return the exact current revision timestamp."""

        return self._memory_updated_at


@dataclass(frozen=True, slots=True)
class CreateMemoryRequest:
    """Complete explicit input for creating revision one."""

    operation: MemoryOperationContext
    scope: MemoryScope
    scope_task_id: str | None
    origin_event_id: str | None
    source_label: str
    title: str
    body: str
    tags: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.operation, MemoryOperationContext):
            raise ValidationError("operation", "must be MemoryOperationContext")
        _, scope_task_id = _validate_scope_identity(self.scope, self.scope_task_id)
        if (
            self.scope is MemoryScope.TASK
            and scope_task_id != self.operation.operation_task_id
        ):
            raise MemoryAccessError(MemoryAccessFailure.OPERATION_TASK_MISMATCH)
        if self.origin_event_id is not None:
            _validate_memory_uuid(self.origin_event_id, "origin_event_id")
        _validate_memory_text(
            self.source_label,
            field="source_label",
            code=MemoryValidationCode.INVALID_SOURCE_LABEL,
            maximum_bytes=MAX_MEMORY_SOURCE_LABEL_BYTES,
        )
        normalized_tags = normalize_memory_tags(self.tags)
        object.__setattr__(self, "tags", normalized_tags)
        canonicalize_memory_content(self.title, self.body, normalized_tags)


@dataclass(frozen=True, slots=True)
class MemoryLookupRequest:
    """Scope-attributed lookup of the current memory revision."""

    operation: MemoryOperationContext
    memory_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.operation, MemoryOperationContext):
            raise ValidationError("operation", "must be MemoryOperationContext")
        _validate_memory_uuid(self.memory_id, "memory_id")


@dataclass(frozen=True, slots=True)
class MemoryRevisionLookupRequest:
    """Scope-attributed lookup of one exact immutable revision."""

    operation: MemoryOperationContext
    memory_id: str
    version: int

    def __post_init__(self) -> None:
        if not isinstance(self.operation, MemoryOperationContext):
            raise ValidationError("operation", "must be MemoryOperationContext")
        _validate_memory_uuid(self.memory_id, "memory_id")
        _validate_memory_integer(self.version, "version", minimum=1)


@dataclass(frozen=True, slots=True)
class UpdateMemoryRequest:
    """Complete optimistic replacement of mutable memory content."""

    operation: MemoryOperationContext
    memory_id: str
    expected_version: int
    title: str
    body: str
    tags: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.operation, MemoryOperationContext):
            raise ValidationError("operation", "must be MemoryOperationContext")
        _validate_memory_uuid(self.memory_id, "memory_id")
        _validate_memory_integer(
            self.expected_version,
            "expected_version",
            minimum=1,
        )
        normalized_tags = normalize_memory_tags(self.tags)
        object.__setattr__(self, "tags", normalized_tags)
        canonicalize_memory_content(self.title, self.body, normalized_tags)


@dataclass(frozen=True, slots=True)
class MemorySearchRequest:
    """Explicit bounded lexical selection with exact scopes and required tags."""

    operation: MemoryOperationContext
    query: str
    enabled_scopes: tuple[MemoryScope, ...]
    task_scope_id: str | None
    required_tags: tuple[str, ...]
    result_limit: int

    def __post_init__(self) -> None:
        if not isinstance(self.operation, MemoryOperationContext):
            raise ValidationError("operation", "must be MemoryOperationContext")
        object.__setattr__(self, "query", normalize_memory_query(self.query))
        scopes, task_scope_id = _validate_search_scope_fields(
            self.enabled_scopes,
            self.task_scope_id,
            self.operation.operation_task_id,
        )
        object.__setattr__(self, "enabled_scopes", scopes)
        object.__setattr__(self, "task_scope_id", task_scope_id)
        object.__setattr__(
            self,
            "required_tags",
            normalize_memory_tags(self.required_tags),
        )
        _validate_memory_integer(
            self.result_limit,
            "result_limit",
            minimum=1,
            maximum=MAX_MEMORY_SEARCH_RESULTS,
        )


@dataclass(frozen=True, slots=True)
class MemorySearchHit:
    """Body-free current-revision metadata returned by lexical search."""

    memory_id: str
    scope: MemoryScope
    scope_task_id: str | None
    provenance: MemoryProvenance
    current_version: int
    title: str
    tags: tuple[str, ...]
    content_sha256: str
    revision_sha256: str
    updated_at: str

    def __post_init__(self) -> None:
        _validate_memory_uuid(self.memory_id, "memory_id")
        _, scope_task_id = _validate_scope_identity(self.scope, self.scope_task_id)
        if not isinstance(self.provenance, MemoryProvenance):
            raise ValidationError("provenance", "must be MemoryProvenance")
        if (
            self.scope is MemoryScope.TASK
            and scope_task_id != self.provenance.origin_task_id
        ):
            raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
        _validate_memory_integer(self.current_version, "current_version", minimum=1)
        _validate_memory_text(
            self.title,
            field="title",
            code=MemoryValidationCode.INVALID_TITLE,
            maximum_bytes=MAX_MEMORY_TITLE_BYTES,
        )
        _require_canonical_memory_tags(self.tags)
        _validate_memory_sha256(self.content_sha256)
        expected_revision = memory_revision_sha256(
            self.memory_id,
            self.current_version,
            self.content_sha256,
        )
        _validate_memory_sha256(self.revision_sha256)
        if self.revision_sha256 != expected_revision:
            raise MemoryCorruptionError(MemoryCorruptionFailure.DIGEST_MISMATCH)
        _validate_memory_timestamp(self.updated_at, "updated_at")
        if self.updated_at < self.provenance.created_at:
            raise MemoryValidationError(
                MemoryValidationCode.CLOCK_REGRESSION,
                "updated_at",
            )


@dataclass(frozen=True, slots=True)
class MemorySearchResult:
    """Exact candidate count and immutable stable-order lexical hits."""

    normalized_query: str
    enabled_scopes: tuple[MemoryScope, ...]
    candidate_count: int
    hits: tuple[MemorySearchHit, ...]

    def __post_init__(self) -> None:
        normalized_query = normalize_memory_query(self.normalized_query)
        if normalized_query != self.normalized_query:
            raise MemoryValidationError(
                MemoryValidationCode.INVALID_QUERY,
                "normalized_query",
            )
        scopes = _validate_memory_scope_tuple(self.enabled_scopes)
        _validate_memory_integer(
            self.candidate_count,
            "candidate_count",
            minimum=0,
            maximum=MAX_MEMORY_SEARCH_CANDIDATES,
        )
        if not isinstance(self.hits, tuple) or not all(
            isinstance(hit, MemorySearchHit) for hit in self.hits
        ):
            raise ValidationError(
                "hits",
                "must be an immutable tuple of MemorySearchHit values",
            )
        if (
            len(self.hits) > MAX_MEMORY_SEARCH_RESULTS
            or len(self.hits) > self.candidate_count
            or (self.candidate_count > 0 and not self.hits)
        ):
            raise MemoryValidationError(
                MemoryValidationCode.INVALID_LIMIT,
                "hits",
                MAX_MEMORY_SEARCH_RESULTS,
            )
        previous: MemorySearchHit | None = None
        seen_ids: set[str] = set()
        scope_rank = {MemoryScope.TASK: 0, MemoryScope.PROJECT: 1}
        for hit in self.hits:
            if hit.scope not in scopes or hit.memory_id in seen_ids:
                raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
            seen_ids.add(hit.memory_id)
            if previous is not None:
                previous_rank = scope_rank[previous.scope]
                current_rank = scope_rank[hit.scope]
                if current_rank < previous_rank:
                    raise ValidationError("hits", "must use deterministic scope order")
                if current_rank == previous_rank:
                    if hit.updated_at > previous.updated_at:
                        raise ValidationError(
                            "hits",
                            "must use descending revision timestamps",
                        )
                    if (
                        hit.updated_at == previous.updated_at
                        and hit.memory_id <= previous.memory_id
                    ):
                        raise ValidationError(
                            "hits",
                            "must use ascending memory IDs for timestamp ties",
                        )
            previous = hit


@dataclass(frozen=True, slots=True)
class MemoryRevisionReference:
    """Exact immutable revision identity and expected revision digest."""

    memory_id: str
    version: int
    revision_sha256: str

    def __post_init__(self) -> None:
        _validate_memory_uuid(self.memory_id, "memory_id")
        _validate_memory_integer(self.version, "version", minimum=1)
        _validate_memory_sha256(self.revision_sha256)


@dataclass(frozen=True, slots=True)
class ExactMemorySelection:
    """Explicit bounded set of exact historical/current revision references."""

    references: tuple[MemoryRevisionReference, ...]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.references, tuple)
            or not 1 <= len(self.references) <= MAX_EXACT_MEMORY_SELECTIONS
            or not all(
                isinstance(reference, MemoryRevisionReference)
                for reference in self.references
            )
        ):
            raise MemoryValidationError(
                MemoryValidationCode.INVALID_LIMIT,
                "references",
                MAX_EXACT_MEMORY_SELECTIONS,
            )
        identities = {
            (reference.memory_id, reference.version)
            for reference in self.references
        }
        memory_ids = {reference.memory_id for reference in self.references}
        if (
            len(identities) != len(self.references)
            or len(memory_ids) != len(self.references)
        ):
            raise MemoryValidationError(
                MemoryValidationCode.INVALID_LIMIT,
                "references",
                MAX_EXACT_MEMORY_SELECTIONS,
            )


@dataclass(frozen=True, slots=True)
class LexicalMemorySelection:
    """Explicit bounded current-revision lexical selection."""

    query: str
    enabled_scopes: tuple[MemoryScope, ...]
    task_scope_id: str | None
    required_tags: tuple[str, ...]
    result_limit: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "query", normalize_memory_query(self.query))
        scopes, task_scope_id = _validate_search_scope_fields(
            self.enabled_scopes,
            self.task_scope_id,
            None,
        )
        object.__setattr__(self, "enabled_scopes", scopes)
        object.__setattr__(self, "task_scope_id", task_scope_id)
        object.__setattr__(
            self,
            "required_tags",
            normalize_memory_tags(self.required_tags),
        )
        _validate_memory_integer(
            self.result_limit,
            "result_limit",
            minimum=1,
            maximum=MAX_MEMORY_SEARCH_RESULTS,
        )


MemorySelection: TypeAlias = ExactMemorySelection | LexicalMemorySelection


@dataclass(frozen=True, slots=True)
class MemoryContextBuildRequest:
    """Explicit operation attribution plus exactly one tagged memory selection."""

    operation: MemoryOperationContext
    selection: MemorySelection

    def __post_init__(self) -> None:
        if not isinstance(self.operation, MemoryOperationContext):
            raise ValidationError("operation", "must be MemoryOperationContext")
        if not isinstance(
            self.selection,
            (ExactMemorySelection, LexicalMemorySelection),
        ):
            raise ValidationError(
                "selection",
                "must be ExactMemorySelection or LexicalMemorySelection",
            )
        if (
            isinstance(self.selection, LexicalMemorySelection)
            and MemoryScope.TASK in self.selection.enabled_scopes
            and self.selection.task_scope_id != self.operation.operation_task_id
        ):
            raise MemoryAccessError(MemoryAccessFailure.OPERATION_TASK_MISMATCH)


_MEMORY_CONTEXT_CONTENT_KEYS = frozenset(
    {
        "body",
        "content_sha256",
        "memory_id",
        "project_root",
        "provenance",
        "revision_created_at",
        "revision_sha256",
        "scope",
        "scope_task_id",
        "tags",
        "title",
        "version",
    }
)

_MEMORY_CONTEXT_PROVENANCE_KEYS = frozenset(
    {
        "actor",
        "created_at",
        "origin_event_id",
        "origin_task_id",
        "source_label",
    }
)


def _memory_context_revision_value(
    value: MemoryContextRevision,
) -> dict[str, object]:
    revision = value.revision
    provenance = value.provenance
    return {
        "body": revision.body,
        "content_sha256": revision.content_sha256,
        "memory_id": revision.memory_id,
        "project_root": value.project_root,
        "provenance": {
            "actor": provenance.actor,
            "created_at": provenance.created_at,
            "origin_event_id": provenance.origin_event_id,
            "origin_task_id": provenance.origin_task_id,
            "source_label": provenance.source_label,
        },
        "revision_created_at": revision.revision_created_at,
        "revision_sha256": revision.revision_sha256,
        "scope": value.scope.value,
        "scope_task_id": value.scope_task_id,
        "tags": list(revision.tags),
        "title": revision.title,
        "version": revision.version,
    }


@dataclass(frozen=True, slots=True)
class MemoryContextRevision:
    """One complete, scope-bearing immutable revision selected for context."""

    project_root: str
    scope: MemoryScope
    scope_task_id: str | None
    provenance: MemoryProvenance
    revision: MemoryRevision

    def __post_init__(self) -> None:
        _require_normalized_memory_project_root(self.project_root)
        _, scope_task_id = _validate_scope_identity(self.scope, self.scope_task_id)
        if not isinstance(self.provenance, MemoryProvenance):
            raise ValidationError("provenance", "must be MemoryProvenance")
        if not isinstance(self.revision, MemoryRevision):
            raise ValidationError("revision", "must be MemoryRevision")
        if (
            self.scope is MemoryScope.TASK
            and scope_task_id != self.provenance.origin_task_id
        ):
            raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
        if self.revision.revision_created_at < self.provenance.created_at:
            raise MemoryValidationError(
                MemoryValidationCode.CLOCK_REGRESSION,
                "revision_created_at",
            )
        byte_count = len(self.canonical_json.encode("utf-8"))
        if byte_count > MAX_MEMORY_CONTEXT_REVISION_BYTES:
            raise MemorySizeLimitError(
                MemoryValidationCode.CONTEXT_REVISION_TOO_LARGE,
                byte_count,
                MAX_MEMORY_CONTEXT_REVISION_BYTES,
            )

    @property
    def memory_id(self) -> str:
        """Return the immutable memory identity."""

        return self.revision.memory_id

    @property
    def version(self) -> int:
        """Return the exact immutable revision version."""

        return self.revision.version

    @property
    def canonical_json(self) -> str:
        """Return the complete canonical schema-2 memory item content."""

        return canonicalize_context_json(_memory_context_revision_value(self))


def _validate_memory_context_order(
    selected_revisions: tuple[MemoryContextRevision, ...],
) -> None:
    scope_rank = {MemoryScope.TASK: 0, MemoryScope.PROJECT: 1}
    previous: MemoryContextRevision | None = None
    for revision in selected_revisions:
        if previous is not None:
            previous_rank = scope_rank[previous.scope]
            current_rank = scope_rank[revision.scope]
            if current_rank < previous_rank:
                raise ValidationError(
                    "selected_revisions",
                    "must place task-scoped revisions before project revisions",
                )
            if current_rank == previous_rank:
                previous_timestamp = previous.revision.revision_created_at
                current_timestamp = revision.revision.revision_created_at
                if current_timestamp > previous_timestamp:
                    raise ValidationError(
                        "selected_revisions",
                        "must use descending revision timestamps",
                    )
                if (
                    current_timestamp == previous_timestamp
                    and revision.memory_id <= previous.memory_id
                ):
                    raise ValidationError(
                        "selected_revisions",
                        "must use ascending memory IDs for timestamp ties",
                    )
        previous = revision


@dataclass(frozen=True, slots=True)
class MemoryContextSnapshot:
    """One immutable task/event/memory snapshot captured by the repository."""

    operation: MemoryOperationContext
    selection: MemorySelection
    context: ContextSnapshot
    selected_revisions: tuple[MemoryContextRevision, ...]
    lexical_candidate_count: int | None

    def __post_init__(self) -> None:
        if not isinstance(self.operation, MemoryOperationContext):
            raise ValidationError("operation", "must be MemoryOperationContext")
        if not isinstance(
            self.selection,
            (ExactMemorySelection, LexicalMemorySelection),
        ):
            raise ValidationError(
                "selection",
                "must be ExactMemorySelection or LexicalMemorySelection",
            )
        if not isinstance(self.context, ContextSnapshot):
            raise ValidationError("context", "must be ContextSnapshot")
        if (
            self.context.task.task_id != self.operation.operation_task_id
            or self.context.task.workspace_root != self.operation.project_root
        ):
            raise MemoryAccessError(MemoryAccessFailure.TASK_PROJECT_MISMATCH)
        if (
            not isinstance(self.selected_revisions, tuple)
            or len(self.selected_revisions) > MAX_MEMORY_SEARCH_RESULTS
            or not all(
                isinstance(revision, MemoryContextRevision)
                for revision in self.selected_revisions
            )
        ):
            raise MemoryValidationError(
                MemoryValidationCode.INVALID_LIMIT,
                "selected_revisions",
                MAX_MEMORY_SEARCH_RESULTS,
            )

        seen_memory_ids: set[str] = set()
        for revision in self.selected_revisions:
            if revision.memory_id in seen_memory_ids:
                raise ValidationError(
                    "selected_revisions",
                    "must not repeat a memory identity",
                )
            seen_memory_ids.add(revision.memory_id)
            if revision.project_root != self.operation.project_root:
                raise MemoryAccessError(MemoryAccessFailure.TASK_PROJECT_MISMATCH)
            if (
                revision.scope is MemoryScope.TASK
                and revision.scope_task_id != self.operation.operation_task_id
            ):
                raise MemoryAccessError(
                    MemoryAccessFailure.OPERATION_TASK_MISMATCH
                )
        _validate_memory_context_order(self.selected_revisions)

        if isinstance(self.selection, ExactMemorySelection):
            if self.lexical_candidate_count is not None:
                raise ValidationError(
                    "lexical_candidate_count",
                    "must be None for exact selection",
                )
            references = {
                (reference.memory_id, reference.version): reference.revision_sha256
                for reference in self.selection.references
            }
            selected = {
                (revision.memory_id, revision.version):
                revision.revision.revision_sha256
                for revision in self.selected_revisions
            }
            if selected != references:
                raise MemoryCorruptionError(
                    MemoryCorruptionFailure.DIGEST_MISMATCH
                )
            return

        if (
            MemoryScope.TASK in self.selection.enabled_scopes
            and self.selection.task_scope_id != self.operation.operation_task_id
        ):
            raise MemoryAccessError(MemoryAccessFailure.OPERATION_TASK_MISMATCH)
        candidate_count = _validate_memory_integer(
            self.lexical_candidate_count,
            "lexical_candidate_count",
            minimum=0,
            maximum=MAX_MEMORY_SEARCH_CANDIDATES,
        )
        expected_selected_count = min(
            candidate_count,
            self.selection.result_limit,
        )
        if len(self.selected_revisions) != expected_selected_count:
            raise ValidationError(
                "selected_revisions",
                "must exactly match the bounded lexical selection",
            )
        required_tags = frozenset(self.selection.required_tags)
        for revision in self.selected_revisions:
            if revision.scope not in self.selection.enabled_scopes:
                raise MemoryScopeError(MemoryScopeFailure.INVALID_SCOPE)
            if (
                revision.scope is MemoryScope.TASK
                and revision.scope_task_id != self.selection.task_scope_id
            ):
                raise MemoryAccessError(
                    MemoryAccessFailure.OPERATION_TASK_MISMATCH
                )
            if not required_tags.issubset(revision.revision.tags):
                raise MemoryCorruptionError(
                    MemoryCorruptionFailure.CORRUPT_REVISION
                )


def _memory_context_revision_from_item(
    item: ContextItem,
    *,
    field: str,
) -> MemoryContextRevision:
    content = _validate_context_item_object(
        item,
        field,
        _MEMORY_CONTEXT_CONTENT_KEYS,
    )
    provenance_value = content["provenance"]
    if (
        not isinstance(provenance_value, dict)
        or frozenset(provenance_value) != _MEMORY_CONTEXT_PROVENANCE_KEYS
    ):
        raise ValidationError(
            f"{field}.provenance",
            "must contain exactly the documented fields",
        )
    try:
        scope = MemoryScope(content["scope"])
    except (TypeError, ValueError):
        raise ValidationError(
            f"{field}.scope", "must be a MemoryScope"
        ) from None
    tags_value = content["tags"]
    if not isinstance(tags_value, list):
        raise ValidationError(f"{field}.tags", "must be a canonical JSON array")
    provenance = MemoryProvenance(
        origin_task_id=provenance_value["origin_task_id"],
        origin_event_id=provenance_value["origin_event_id"],
        actor=provenance_value["actor"],
        source_label=provenance_value["source_label"],
        created_at=provenance_value["created_at"],
    )
    revision = MemoryRevision(
        memory_id=content["memory_id"],
        version=content["version"],
        title=content["title"],
        body=content["body"],
        tags=tuple(tags_value),
        content_sha256=content["content_sha256"],
        revision_sha256=content["revision_sha256"],
        revision_created_at=content["revision_created_at"],
    )
    context_revision = MemoryContextRevision(
        project_root=content["project_root"],
        scope=scope,
        scope_task_id=content["scope_task_id"],
        provenance=provenance,
        revision=revision,
    )
    if context_revision.canonical_json != item.content:
        raise ValidationError(field, "must use the complete canonical memory shape")
    if (
        item.provenance.source_id != revision.memory_id
        or item.provenance.source_version != revision.version
    ):
        raise ValidationError(
            field,
            "must match the outer memory provenance identity and version",
        )
    return context_revision


def _validate_context_packet_components_schema2(
    task_id: object,
    task_version: object,
    event_watermark: object,
    items: object,
    omissions: object,
) -> None:
    if not isinstance(items, tuple):
        raise ValidationError("items", "must be an immutable tuple")
    if not 1 <= len(items) <= MAX_CONTEXT_ITEMS:
        raise ValidationError(
            "items", f"must contain between 1 and {MAX_CONTEXT_ITEMS} items"
        )
    if not all(isinstance(item, ContextItem) for item in items):
        raise ValidationError("items", "must contain only ContextItem values")
    if not isinstance(omissions, tuple):
        raise ValidationError("omissions", "must be an immutable tuple")
    if len(omissions) > MAX_CONTEXT_OMISSIONS or not all(
        isinstance(omission, ContextOmission) for omission in omissions
    ):
        raise ValidationError(
            "omissions",
            f"must contain at most {MAX_CONTEXT_OMISSIONS} ContextOmission values",
        )
    if any(
        omission.first_omitted_position is None for omission in omissions
    ):
        raise ValidationError(
            "omissions", "schema 2 omissions must include source positions"
        )

    event_items: list[ContextItem] = []
    memory_items: list[ContextItem] = []
    reached_memory = False
    for item in items[1:]:
        source_kind = item.provenance.source_kind
        if source_kind is ContextSourceKind.EVENT and not reached_memory:
            event_items.append(item)
            continue
        if source_kind is ContextSourceKind.MEMORY:
            reached_memory = True
            memory_items.append(item)
            continue
        raise ValidationError(
            "items",
            "schema 2 order is task, events, then memory revisions",
        )
    if len(memory_items) > MAX_MEMORY_SEARCH_RESULTS:
        raise ValidationError(
            "items", "memory items exceed the explicit selection bound"
        )

    event_omissions: list[ContextOmission] = []
    memory_omissions: list[ContextOmission] = []
    reached_memory_omission = False
    for omission in omissions:
        if (
            omission.source_kind is ContextSourceKind.EVENT
            and not reached_memory_omission
        ):
            event_omissions.append(omission)
            continue
        if omission.source_kind is ContextSourceKind.MEMORY:
            reached_memory_omission = True
            memory_omissions.append(omission)
            continue
        raise ValidationError(
            "omissions",
            "event omissions must precede the optional memory omission",
        )
    if len(memory_omissions) > 1:
        raise ValidationError("omissions", "must contain at most one memory omission")

    schema1_event_omissions = tuple(
        ContextOmission(
            source_kind=omission.source_kind,
            reason=omission.reason,
            omitted_item_count=omission.omitted_item_count,
            first_omitted_source_id=omission.first_omitted_source_id,
            first_omitted_source_version=omission.first_omitted_source_version,
        )
        for omission in event_omissions
    )
    _validate_context_packet_components_schema1(
        CONTEXT_PACKET_SCHEMA_VERSION,
        task_id,
        task_version,
        event_watermark,
        (items[0], *event_items),
        schema1_event_omissions,
    )

    task_content = _validate_context_item_object(
        items[0],
        "items[0].content",
        _TASK_CONTEXT_CONTENT_KEYS,
    )
    task_root = task_content["workspace_root"]
    canonical_task_id = _validate_context_uuid(task_id, "task_id")
    context_revisions: list[MemoryContextRevision] = []
    seen_memory_ids: set[str] = set()
    for index, item in enumerate(memory_items, start=1 + len(event_items)):
        revision = _memory_context_revision_from_item(
            item,
            field=f"items[{index}].content",
        )
        if revision.memory_id in seen_memory_ids:
            raise ValidationError("items", "must not repeat a memory identity")
        seen_memory_ids.add(revision.memory_id)
        if revision.project_root != task_root:
            raise MemoryAccessError(MemoryAccessFailure.TASK_PROJECT_MISMATCH)
        if (
            revision.scope is MemoryScope.TASK
            and revision.scope_task_id != canonical_task_id
        ):
            raise MemoryAccessError(MemoryAccessFailure.OPERATION_TASK_MISMATCH)
        context_revisions.append(revision)
    _validate_memory_context_order(tuple(context_revisions))

    included_event_count = len(event_items)
    for omission in event_omissions:
        expected_position = (
            MAX_CONTEXT_EVENT_CANDIDATES
            if omission.reason is ContextOmissionReason.CANDIDATE_LIMIT
            else included_event_count
        )
        if omission.first_omitted_position != expected_position:
            raise ValidationError(
                "omissions", "event omission position does not match its range"
            )
        if (
            omission.reason is ContextOmissionReason.ITEM_LIMIT
            and included_event_count != MAX_CONTEXT_ITEMS - 1
        ):
            raise ValidationError(
                "omissions",
                "event item_limit requires the maximum event prefix",
            )
        if (
            omission.reason is ContextOmissionReason.BYTE_LIMIT
            and included_event_count >= MAX_CONTEXT_ITEMS - 1
        ):
            raise ValidationError(
                "omissions",
                "event byte_limit requires byte-driven event backoff",
            )

    if not memory_omissions:
        return
    memory_omission = memory_omissions[0]
    included_memory_count = len(memory_items)
    if memory_omission.reason is ContextOmissionReason.CANDIDATE_LIMIT:
        raise ValidationError(
            "omissions", "memory omission cannot use candidate_limit"
        )
    if memory_omission.first_omitted_position != included_memory_count:
        raise ValidationError(
            "omissions", "memory omission position must equal included memory count"
        )
    if memory_omission.first_omitted_source_id in seen_memory_ids:
        raise ValidationError(
            "omissions", "first omitted memory must not already be included"
        )
    selected_memory_count = (
        included_memory_count + memory_omission.omitted_item_count
    )
    if selected_memory_count > MAX_MEMORY_SEARCH_RESULTS:
        raise ValidationError(
            "omissions", "memory omission exceeds the explicit selection bound"
        )
    if (
        memory_omission.reason is ContextOmissionReason.ITEM_LIMIT
        and len(items) != MAX_CONTEXT_ITEMS
    ):
        raise ValidationError(
            "omissions", "memory item_limit requires all packet item slots"
        )
    if (
        memory_omission.reason is ContextOmissionReason.BYTE_LIMIT
        and len(items) >= MAX_CONTEXT_ITEMS
    ):
        raise ValidationError(
            "omissions", "memory byte_limit requires an available item slot"
        )


_CONTEXT_PACKET_KEYS = frozenset(
    {
        "event_watermark",
        "items",
        "omissions",
        "packet_schema_version",
        "packet_sha256",
        "task_id",
        "task_version",
    }
)
_CONTEXT_ITEM_KEYS = frozenset({"content", "content_type", "provenance"})
_CONTEXT_PROVENANCE_KEYS = frozenset(
    {
        "content_sha256",
        "source_id",
        "source_kind",
        "source_locator",
        "source_version",
    }
)
_CONTEXT_OMISSION_KEYS_SCHEMA1 = frozenset(
    {
        "first_omitted_source_id",
        "first_omitted_source_version",
        "omitted_item_count",
        "reason",
        "source_kind",
    }
)
_CONTEXT_OMISSION_KEYS_SCHEMA2 = frozenset(
    {*_CONTEXT_OMISSION_KEYS_SCHEMA1, "first_omitted_position"}
)


def _parse_context_enum(enum_type: type[Enum], value: object, field: str) -> Enum:
    try:
        return enum_type(value)
    except (TypeError, ValueError):
        raise ValidationError(
            field, "must use a supported wire value"
        ) from None


def parse_context_packet(canonical_json: str) -> ContextPacket:
    """Parse canonical packet JSON and route complete validation by version."""

    if type(canonical_json) is not str or "\x00" in canonical_json:
        raise ValidationError("canonical_json", "must be canonical UTF-8 text")
    try:
        encoded = canonical_json.encode("utf-8")
    except UnicodeEncodeError:
        encoded = None
    if encoded is None:
        raise ValidationError(
            "canonical_json", "must be canonical UTF-8 text"
        )
    if len(encoded) > MAX_CONTEXT_PACKET_BYTES:
        raise ContextPacketTooLargeError(len(encoded), MAX_CONTEXT_PACKET_BYTES)
    invalid_json = False
    try:
        value = json.loads(canonical_json, parse_constant=_reject_nonfinite_json)
    except (RecursionError, TypeError, ValueError, json.JSONDecodeError):
        value = None
        invalid_json = True
    if invalid_json:
        raise ValidationError(
            "canonical_json", "must be canonical JSON"
        )
    if canonicalize_context_json(value) != canonical_json:
        raise ValidationError("canonical_json", "must use canonical JSON text")
    if not isinstance(value, dict) or frozenset(value) != _CONTEXT_PACKET_KEYS:
        raise ValidationError(
            "canonical_json", "must contain exactly the packet fields"
        )
    version = value["packet_schema_version"]
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version not in SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS
    ):
        raise ValidationError(
            "packet_schema_version",
            "must be one of the supported context packet schema versions",
        )

    item_values = value["items"]
    if not isinstance(item_values, list):
        raise ValidationError("items", "must be a JSON array")
    items: list[ContextItem] = []
    for index, item_value in enumerate(item_values):
        if (
            not isinstance(item_value, dict)
            or frozenset(item_value) != _CONTEXT_ITEM_KEYS
        ):
            raise ValidationError(
                f"items[{index}]", "must contain exactly the item fields"
            )
        provenance_value = item_value["provenance"]
        if (
            not isinstance(provenance_value, dict)
            or frozenset(provenance_value) != _CONTEXT_PROVENANCE_KEYS
        ):
            raise ValidationError(
                f"items[{index}].provenance",
                "must contain exactly the provenance fields",
            )
        source_kind = cast(
            ContextSourceKind,
            _parse_context_enum(
                ContextSourceKind,
                provenance_value["source_kind"],
                f"items[{index}].provenance.source_kind",
            ),
        )
        content_type = cast(
            ContextContentType,
            _parse_context_enum(
                ContextContentType,
                item_value["content_type"],
                f"items[{index}].content_type",
            ),
        )
        items.append(
            ContextItem(
                provenance=ContextProvenance(
                    source_kind=source_kind,
                    source_id=provenance_value["source_id"],
                    source_version=provenance_value["source_version"],
                    source_locator=provenance_value["source_locator"],
                    content_sha256=provenance_value["content_sha256"],
                ),
                content_type=content_type,
                content=item_value["content"],
            )
        )

    omission_values = value["omissions"]
    if not isinstance(omission_values, list):
        raise ValidationError("omissions", "must be a JSON array")
    expected_omission_keys = (
        _CONTEXT_OMISSION_KEYS_SCHEMA1
        if version == CONTEXT_PACKET_SCHEMA_VERSION
        else _CONTEXT_OMISSION_KEYS_SCHEMA2
    )
    omissions: list[ContextOmission] = []
    for index, omission_value in enumerate(omission_values):
        if (
            not isinstance(omission_value, dict)
            or frozenset(omission_value) != expected_omission_keys
        ):
            raise ValidationError(
                f"omissions[{index}]",
                "must contain exactly the versioned omission fields",
            )
        source_kind = cast(
            ContextSourceKind,
            _parse_context_enum(
                ContextSourceKind,
                omission_value["source_kind"],
                f"omissions[{index}].source_kind",
            ),
        )
        reason = cast(
            ContextOmissionReason,
            _parse_context_enum(
                ContextOmissionReason,
                omission_value["reason"],
                f"omissions[{index}].reason",
            ),
        )
        omissions.append(
            ContextOmission(
                source_kind=source_kind,
                reason=reason,
                omitted_item_count=omission_value["omitted_item_count"],
                first_omitted_source_id=omission_value[
                    "first_omitted_source_id"
                ],
                first_omitted_source_version=omission_value[
                    "first_omitted_source_version"
                ],
                first_omitted_position=(
                    None
                    if version == CONTEXT_PACKET_SCHEMA_VERSION
                    else omission_value["first_omitted_position"]
                ),
            )
        )
    return ContextPacket(
        packet_schema_version=version,
        task_id=value["task_id"],
        task_version=value["task_version"],
        event_watermark=value["event_watermark"],
        items=tuple(items),
        omissions=tuple(omissions),
        packet_sha256=value["packet_sha256"],
    )
