"""Stable public contracts for accepted V1/V2.0 and candidate V2.1."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import keyword
import math
import os
import re
import unicodedata
from dataclasses import InitVar, dataclass, field
from decimal import Decimal, DecimalException
from datetime import datetime, timedelta, timezone
from enum import Enum
from functools import wraps
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable, Mapping, Protocol, TypeAlias, cast
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID


JsonScalar: TypeAlias = None | bool | int | float | str
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

EVENT_SCHEMA_VERSION = 1
CONTEXT_PACKET_SCHEMA_VERSION = 1
MEMORY_CONTEXT_PACKET_SCHEMA_VERSION = 2
SKILL_CONTEXT_PACKET_SCHEMA_VERSION = 3
SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS = (1, 2, 3)
LATEST_CONTEXT_PACKET_SCHEMA_VERSION = 3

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

SKILL_METADATA_SCHEMA_VERSION = 1
MAX_SKILL_CONFIGURED_ROOTS = 32
MAX_SKILL_DIRECTORIES = 1_024
MAX_SKILL_DIRECTORY_ENTRIES = 4_096
MAX_SKILL_FILES = 256
MAX_SKILL_DISCOVERY_DEPTH = 8
MAX_SKILL_SOURCE_BYTES = 65_536
MAX_SKILL_FRONT_MATTER_BYTES = 8_192
MAX_SKILL_ROOT_ID_BYTES = 128
MAX_SKILL_NAME_BYTES = 128
MAX_SKILL_VERSION_BYTES = 64
MAX_SKILL_DESCRIPTION_BYTES = 2_048
MAX_SKILL_PERMISSION_DECLARATIONS = 32
MAX_SKILL_PERMISSION_BYTES = 128
MAX_SKILL_SOURCE_RELATIVE_PATH_BYTES = 4_096
MAX_EXACT_SKILL_SELECTIONS = 256
MAX_SKILL_REGISTRY_ENTRIES = 256
MAX_SKILL_AUDIT_PAYLOAD_BYTES = 2_048
MAX_SKILL_ERROR_MESSAGE_BYTES = 2_048
MAX_SKILL_DIAGNOSTIC_LOCATOR_BYTES = 512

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


class SkillScope(str, Enum):
    """Finite visibility scopes for inert skill snapshots."""

    REPOSITORY = "repository"
    ADMINISTRATOR = "administrator"


class SkillPermission(str, Enum):
    """Canonical declaration allowlist; values grant no authority."""

    WORKSPACE_READ = "workspace.read"
    WORKSPACE_WRITE = "workspace.write"
    COMMAND_EXECUTE = "command.execute"
    GIT_READ = "git.read"
    GIT_WRITE = "git.write"
    NETWORK_ACCESS = "network.access"


class SkillFailureCode(str, Enum):
    """Finite public failure codes for V2.2 registry operations."""

    INVALID_CONTRACT = "invalid_contract"
    ROOT_NOT_CONFIGURED = "root_not_configured"
    INVALID_ROOT_CONFIGURATION = "invalid_root_configuration"
    ROOT_ID_REUSED = "root_id_reused"
    INVALID_SCOPE = "invalid_scope"
    INVALID_EXACT_SELECTION = "invalid_exact_selection"
    ROOT_LIMIT_EXCEEDED = "root_limit_exceeded"
    DIRECTORY_LIMIT_EXCEEDED = "directory_limit_exceeded"
    ENTRY_LIMIT_EXCEEDED = "entry_limit_exceeded"
    FILE_LIMIT_EXCEEDED = "file_limit_exceeded"
    DISCOVERY_DEPTH_EXCEEDED = "discovery_depth_exceeded"
    SOURCE_TOO_LARGE = "source_too_large"
    ROOT_MISSING = "root_missing"
    ROOT_UNREADABLE = "root_unreadable"
    SOURCE_MISSING = "source_missing"
    SOURCE_UNREADABLE = "source_unreadable"
    INVALID_UTF8 = "invalid_utf8"
    PATH_ESCAPE = "path_escape"
    LINK_OR_REPARSE_REJECTED = "link_or_reparse_rejected"
    MOUNT_BOUNDARY_REJECTED = "mount_boundary_rejected"
    DUPLICATE_PHYSICAL_SOURCE = "duplicate_physical_source"
    PATH_ALIAS_COLLISION = "path_alias_collision"
    ROOT_CHANGED = "root_changed"
    DIRECTORY_CHANGED_DURING_SCAN = "directory_changed_during_scan"
    SOURCE_CHANGED_DURING_READ = "source_changed_during_read"
    UNSUPPORTED_FILESYSTEM_SECURITY = "unsupported_filesystem_security"
    INVALID_METADATA_DELIMITER = "invalid_metadata_delimiter"
    DUPLICATE_METADATA_KEY = "duplicate_metadata_key"
    UNKNOWN_METADATA_KEY = "unknown_metadata_key"
    UNSUPPORTED_METADATA_STRUCTURE = "unsupported_metadata_structure"
    INVALID_METADATA_VALUE = "invalid_metadata_value"
    INVALID_NAME = "invalid_name"
    INVALID_VERSION = "invalid_version"
    INVALID_PERMISSION = "invalid_permission"
    DUPLICATE_PERMISSION = "duplicate_permission"
    DUPLICATE_IDENTITY = "duplicate_identity"
    SAME_VERSION_DIFFERENT_CONTENT = "same_version_different_content"
    SNAPSHOT_DIGEST_MISMATCH = "snapshot_digest_mismatch"
    BUILD_DIGEST_MISMATCH = "build_digest_mismatch"
    BUILD_NOT_FOUND = "build_not_found"
    SNAPSHOT_NOT_FOUND = "snapshot_not_found"
    EXACT_VERSION_NOT_FOUND = "exact_version_not_found"
    SCOPE_ACCESS_DENIED = "scope_access_denied"
    SNAPSHOT_CORRUPTION = "snapshot_corruption"
    OBSERVATION_CORRUPTION = "observation_corruption"
    BUILD_CORRUPTION = "build_corruption"
    AUDIT_CORRUPTION = "audit_corruption"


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


class SkillRegistryError(HarnessGatewayError):
    """A bounded finite-domain V2.2 registry failure."""

    def __init__(self, code: SkillFailureCode | str, message: str) -> None:
        try:
            self.code = SkillFailureCode(code)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported skill failure code") from exc
        if not isinstance(message, str) or not message:
            raise ValueError("skill failure message must be nonempty text")
        if "\x00" in message:
            raise ValueError("skill failure message must not contain NUL")
        try:
            encoded = message.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("skill failure message must be valid UTF-8") from exc
        if len(encoded) > MAX_SKILL_ERROR_MESSAGE_BYTES:
            raise ValueError("skill failure message exceeds its UTF-8 limit")
        self.message = message
        super().__init__(f"{self.code.value}: {message}")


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
    if packet_schema_version in {
        MEMORY_CONTEXT_PACKET_SCHEMA_VERSION,
        SKILL_CONTEXT_PACKET_SCHEMA_VERSION,
    }:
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
    if packet_schema_version == MEMORY_CONTEXT_PACKET_SCHEMA_VERSION:
        _validate_context_packet_components_schema2(
            task_id,
            task_version,
            event_watermark,
            items,
            omissions,
        )
        return
    _validate_context_packet_components_schema3(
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

    @classmethod
    def create_skill_context(
        cls,
        *,
        task_id: str,
        task_version: int,
        event_watermark: int,
        items: tuple[ContextItem, ...],
        omissions: tuple[ContextOmission, ...],
    ) -> ContextPacket:
        """Validate and create an explicit schema-3 skill-aware packet."""

        _validate_context_packet_components(
            SKILL_CONTEXT_PACKET_SCHEMA_VERSION,
            task_id,
            task_version,
            event_watermark,
            items,
            omissions,
        )
        unsigned_json = canonicalize_context_json(
            _context_packet_value(
                packet_schema_version=SKILL_CONTEXT_PACKET_SCHEMA_VERSION,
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
            packet_schema_version=SKILL_CONTEXT_PACKET_SCHEMA_VERSION,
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


# V2.3 recovery contracts intentionally live in the same stable waist as the
# accepted V1/V2 contracts.  They are independent from ContextPacket schema
# numbering: recovery manifests describe an already-built packet and never
# introduce a packet schema 4.
RECOVERY_MANIFEST_SCHEMA_VERSION = 1
SUPPORTED_RECOVERY_MANIFEST_SCHEMA_VERSIONS = (1,)
MAX_RECOVERY_REFERENCES = MAX_CONTEXT_ITEMS
MAX_RECOVERY_OMISSIONS = MAX_CONTEXT_OMISSIONS
MAX_RECOVERY_EVENT_PREFIX = MAX_CONTEXT_EVENT_CANDIDATES + 1
MAX_RECOVERY_TASK_SNAPSHOT_BYTES = 65_536
MAX_RECOVERY_PAGE_SIZE = 100
MAX_RECOVERY_TASK_CANDIDATES = 1_000
MAX_RECOVERY_ERROR_MESSAGE_BYTES = 2_048
MAX_RECOVERY_UUID_BYTES = 36
MAX_RECOVERY_SHA256_BYTES = 64
MAX_RECOVERY_TIMESTAMP_BYTES = 27
MAX_RECOVERY_PROJECT_ROOT_BYTES = 4_096


class RecoveryFailureCode(str, Enum):
    """Finite fail-closed outcomes for exact recovery operations."""

    INVALID_CONTRACT = "invalid_contract"
    UNSUPPORTED_MANIFEST_VERSION = "unsupported_manifest_version"
    OPERATION_TASK_NOT_FOUND = "operation_task_not_found"
    TASK_NOT_RECOVERABLE = "task_not_recoverable"
    MANIFEST_NOT_FOUND = "manifest_not_found"
    CURSOR_ANCHOR_NOT_FOUND = "cursor_anchor_not_found"
    CURSOR_SCOPE_MISMATCH = "cursor_scope_mismatch"
    CURSOR_ANCHOR_MISMATCH = "cursor_anchor_mismatch"
    SNAPSHOT_DRIFT = "snapshot_drift"
    WORKSPACE_BOUNDARY_MISMATCH = "workspace_boundary_mismatch"
    REFERENCE_NOT_FOUND = "reference_not_found"
    REFERENCE_VERSION_MISMATCH = "reference_version_mismatch"
    REFERENCE_DIGEST_MISMATCH = "reference_digest_mismatch"
    OMISSION_ANCHOR_MISSING = "omission_anchor_missing"
    OMISSION_ANCHOR_MISMATCH = "omission_anchor_mismatch"
    EVENT_HORIZON_MISMATCH = "event_horizon_mismatch"
    TASK_SNAPSHOT_CORRUPTION = "task_snapshot_corruption"
    MANIFEST_CORRUPTION = "manifest_corruption"
    AUDIT_CORRUPTION = "audit_corruption"
    PACKET_DIGEST_MISMATCH = "packet_digest_mismatch"
    IDENTITY_COLLISION = "identity_collision"


class RecoveryError(HarnessGatewayError):
    """Bounded public recovery failure with no arbitrary metadata."""

    def __init__(self, code: RecoveryFailureCode | str, message: str) -> None:
        try:
            self.code = RecoveryFailureCode(code)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported recovery failure code") from exc
        if not isinstance(message, str) or not message or "\x00" in message:
            raise ValueError("recovery failure message must be nonempty text")
        try:
            encoded = message.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("recovery failure message must be valid UTF-8") from exc
        if len(encoded) > MAX_RECOVERY_ERROR_MESSAGE_BYTES:
            raise ValueError("recovery failure message exceeds its UTF-8 limit")
        self.message = message
        super().__init__(f"{self.code.value}: {message}")


def _recovery_uuid(value: object, field: str) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise ValidationError(field, "must be a canonical UUID")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ValidationError(field, "must be a canonical UUID") from exc
    canonical = str(parsed)
    if value != canonical:
        raise ValidationError(field, "must be a canonical UUID")
    return canonical


def _recovery_sha256(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or _LOWERCASE_SHA256_PATTERN.fullmatch(value) is None
    ):
        raise ValidationError(field, "must be 64 lowercase hexadecimal characters")
    return value


def _recovery_timestamp(value: object, field: str) -> str:
    # Reuse the accepted fixed-microsecond UTC validator used by Memory and
    # Skill persistence.  Recovery-owned timestamps have exactly 27 bytes.
    return _validate_memory_timestamp(value, field)


def _recovery_integer(
    value: object,
    field: str,
    *,
    minimum: int = 0,
    maximum: int | None = None,
) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < minimum
        or (maximum is not None and value > maximum)
    ):
        raise ValidationError(field, "must be a bounded integer")
    return value


def _recovery_source_identity(
    source_kind: ContextSourceKind,
    source_id: object,
    field: str,
) -> str:
    if not isinstance(source_kind, ContextSourceKind):
        raise ValidationError("source_kind", "must be a ContextSourceKind")
    if source_kind in {ContextSourceKind.TASK, ContextSourceKind.EVENT, ContextSourceKind.MEMORY}:
        return _recovery_uuid(source_id, field)
    return _recovery_sha256(source_id, field)


@dataclass(frozen=True, slots=True)
class RecoveryOperationContext:
    """Explicit task/project attribution for capture and recovery reads."""

    operation_task_id: str
    project_root: str
    actor: str
    trace_id: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "operation_task_id",
            _recovery_uuid(self.operation_task_id, "operation_task_id"),
        )
        object.__setattr__(
            self,
            "project_root",
            normalize_memory_project_root(self.project_root),
        )
        _validate_memory_operation_text(self.actor, "actor", MAX_MEMORY_ACTOR_BYTES)
        _validate_memory_operation_text(self.trace_id, "trace_id", MAX_MEMORY_TRACE_ID_BYTES)


@dataclass(frozen=True, slots=True)
class RecoveryReference:
    """One exact included ContextItem identity and digest."""

    ordinal: int
    source_kind: ContextSourceKind
    source_id: str
    source_version: int
    content_sha256: str

    def __post_init__(self) -> None:
        _recovery_integer(self.ordinal, "ordinal", maximum=MAX_RECOVERY_REFERENCES - 1)
        if not isinstance(self.source_kind, ContextSourceKind):
            raise ValidationError("source_kind", "must be a ContextSourceKind")
        object.__setattr__(
            self,
            "source_id",
            _recovery_source_identity(self.source_kind, self.source_id, "source_id"),
        )
        minimum = 1 if self.source_kind in {ContextSourceKind.EVENT, ContextSourceKind.MEMORY, ContextSourceKind.SKILL} else 0
        _recovery_integer(self.source_version, "source_version", minimum=minimum)
        if self.source_kind is ContextSourceKind.SKILL and self.source_version != SKILL_METADATA_SCHEMA_VERSION:
            raise ValidationError("source_version", "skill reference version must equal metadata schema")
        object.__setattr__(
            self,
            "content_sha256",
            _recovery_sha256(self.content_sha256, "content_sha256"),
        )


@dataclass(frozen=True, slots=True)
class RecoveryManifest:
    """Immutable canonical identity for one captured packet."""

    manifest_id: str
    manifest_schema_version: int
    task_id: str
    task_version: int
    workspace_root_sha256: str
    event_count: int
    event_watermark: int
    packet_schema_version: int
    references: tuple[RecoveryReference, ...]
    omissions: tuple[ContextOmission, ...]
    expected_packet_sha256: str
    created_at: str
    created_event_id: str
    created_event_sequence: int
    manifest_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "manifest_id", _recovery_uuid(self.manifest_id, "manifest_id"))
        _recovery_integer(self.manifest_schema_version, "manifest_schema_version", maximum=1)
        if self.manifest_schema_version not in SUPPORTED_RECOVERY_MANIFEST_SCHEMA_VERSIONS:
            raise ValidationError("manifest_schema_version", "unsupported recovery manifest version")
        object.__setattr__(self, "task_id", _recovery_uuid(self.task_id, "task_id"))
        _recovery_integer(self.task_version, "task_version")
        object.__setattr__(self, "workspace_root_sha256", _recovery_sha256(self.workspace_root_sha256, "workspace_root_sha256"))
        _recovery_integer(self.event_count, "event_count")
        _recovery_integer(self.event_watermark, "event_watermark")
        if self.packet_schema_version not in SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS:
            raise ValidationError("packet_schema_version", "unsupported context packet schema")
        if not isinstance(self.references, tuple) or not 1 <= len(self.references) <= MAX_RECOVERY_REFERENCES:
            raise ValidationError("references", "must contain between 1 and 256 values")
        if tuple(reference.ordinal for reference in self.references) != tuple(range(len(self.references))):
            raise ValidationError("references", "ordinals must be contiguous")
        if not all(isinstance(reference, RecoveryReference) for reference in self.references):
            raise ValidationError("references", "must contain RecoveryReference values")
        if self.references[0].source_kind is not ContextSourceKind.TASK:
            raise ValidationError("references", "first reference must be the task")
        task_ref = self.references[0]
        if task_ref.source_id != self.task_id or task_ref.source_version != self.task_version:
            raise ValidationError("references", "task reference must match manifest task")
        if any(
            reference.source_kind is ContextSourceKind.TASK
            for reference in self.references[1:]
        ):
            raise ValidationError(
                "references",
                "task reference must appear only at ordinal zero",
            )
        kind_order = {ContextSourceKind.TASK: 0, ContextSourceKind.EVENT: 1, ContextSourceKind.MEMORY: 2, ContextSourceKind.SKILL: 3}
        kinds = tuple(kind_order[item.source_kind] for item in self.references)
        if kinds != tuple(sorted(kinds)):
            raise ValidationError("references", "references must use task/event/memory/skill order")
        identities = {(item.source_kind, item.source_id) for item in self.references}
        if len(identities) != len(self.references):
            raise ValidationError("references", "reference identities must be unique")
        if not isinstance(self.omissions, tuple) or len(self.omissions) > MAX_RECOVERY_OMISSIONS:
            raise ValidationError("omissions", "must contain at most four values")
        if not all(isinstance(item, ContextOmission) for item in self.omissions):
            raise ValidationError("omissions", "must contain ContextOmission values")
        if any(item.source_kind is ContextSourceKind.TASK for item in self.omissions):
            raise ValidationError("omissions", "task omissions are not allowed")
        for item in self.omissions:
            if item.reason is ContextOmissionReason.CANDIDATE_LIMIT and item.source_kind is not ContextSourceKind.EVENT:
                raise ValidationError("omissions", "candidate_limit is event-only")
            if item.source_kind is ContextSourceKind.SKILL and item.first_omitted_source_version != SKILL_METADATA_SCHEMA_VERSION:
                raise ValidationError("omissions", "skill omission version must equal metadata schema")
        omission_kinds = tuple(kind_order[item.source_kind] for item in self.omissions)
        if omission_kinds != tuple(sorted(omission_kinds)):
            raise ValidationError("omissions", "omissions must use category order")
        omission_identities = {(item.source_kind, item.first_omitted_source_id) for item in self.omissions}
        if len(omission_identities) != len(self.omissions):
            raise ValidationError("omissions", "omission anchors must be unique")
        if self.packet_schema_version == CONTEXT_PACKET_SCHEMA_VERSION:
            if any(item.first_omitted_position is not None for item in self.omissions):
                raise ValidationError("omissions", "schema 1 omission positions must be null")
        elif any(item.first_omitted_position is None for item in self.omissions):
            raise ValidationError("omissions", "schema 2/3 omission positions are required")
        event_refs = tuple(item for item in self.references if item.source_kind is ContextSourceKind.EVENT)
        if any(item.source_version > self.event_watermark for item in event_refs):
            raise ValidationError(
                "references",
                "event references must be inside the event watermark",
            )
        event_omissions = tuple(item for item in self.omissions if item.source_kind is ContextSourceKind.EVENT)
        expected_event_count = len(event_refs) + sum(item.omitted_item_count for item in event_omissions)
        if expected_event_count != self.event_count:
            raise ValidationError("event_count", "must equal included events plus event omissions")
        if self.event_count == 0 and self.event_watermark != 0:
            raise ValidationError("event_watermark", "must be zero for an empty event history")
        if self.event_count > 0 and self.event_watermark <= 0:
            raise ValidationError("event_watermark", "must be positive for a nonempty event history")
        object.__setattr__(self, "expected_packet_sha256", _recovery_sha256(self.expected_packet_sha256, "expected_packet_sha256"))
        object.__setattr__(self, "created_at", _recovery_timestamp(self.created_at, "created_at"))
        object.__setattr__(self, "created_event_id", _recovery_uuid(self.created_event_id, "created_event_id"))
        _recovery_integer(self.created_event_sequence, "created_event_sequence", minimum=1)
        object.__setattr__(self, "manifest_sha256", _recovery_sha256(self.manifest_sha256, "manifest_sha256"))
        expected_digest = hashlib.sha256(
            canonicalize_context_json(_recovery_manifest_unsigned_value(
                manifest_id=self.manifest_id,
                manifest_schema_version=self.manifest_schema_version,
                task_id=self.task_id,
                task_version=self.task_version,
                workspace_root_sha256=self.workspace_root_sha256,
                event_count=self.event_count,
                event_watermark=self.event_watermark,
                packet_schema_version=self.packet_schema_version,
                references=self.references,
                omissions=self.omissions,
                expected_packet_sha256=self.expected_packet_sha256,
                created_at=self.created_at,
                created_event_id=self.created_event_id,
                created_event_sequence=self.created_event_sequence,
            )).encode("utf-8")
        ).hexdigest()
        if self.manifest_sha256 != expected_digest:
            raise ValidationError("manifest_sha256", "must match the canonical manifest")


def _recovery_manifest_unsigned_value(
    *,
    manifest_id: str,
    manifest_schema_version: int,
    task_id: str,
    task_version: int,
    workspace_root_sha256: str,
    event_count: int,
    event_watermark: int,
    packet_schema_version: int,
    references: tuple[RecoveryReference, ...],
    omissions: tuple[ContextOmission, ...],
    expected_packet_sha256: str,
    created_at: str,
    created_event_id: str,
    created_event_sequence: int,
) -> dict[str, object]:
    return {
        "created_at": created_at,
        "created_event_id": created_event_id,
        "created_event_sequence": created_event_sequence,
        "event_count": event_count,
        "event_watermark": event_watermark,
        "expected_packet_sha256": expected_packet_sha256,
        "manifest_id": manifest_id,
        "manifest_schema_version": manifest_schema_version,
        "omissions": [
            {
                "first_omitted_position": item.first_omitted_position,
                "first_omitted_source_id": item.first_omitted_source_id,
                "first_omitted_source_version": item.first_omitted_source_version,
                "omitted_item_count": item.omitted_item_count,
                "reason": item.reason.value,
                "source_kind": item.source_kind.value,
            }
            for item in omissions
        ],
        "packet_schema_version": packet_schema_version,
        "references": [
            {
                "content_sha256": item.content_sha256,
                "ordinal": item.ordinal,
                "source_id": item.source_id,
                "source_kind": item.source_kind.value,
                "source_version": item.source_version,
            }
            for item in references
        ],
        "task_id": task_id,
        "task_version": task_version,
        "workspace_root_sha256": workspace_root_sha256,
    }


def _recovery_manifest_value(manifest: RecoveryManifest) -> dict[str, object]:
    return _recovery_manifest_unsigned_value(
            manifest_id=manifest.manifest_id,
            manifest_schema_version=manifest.manifest_schema_version,
            task_id=manifest.task_id,
            task_version=manifest.task_version,
            workspace_root_sha256=manifest.workspace_root_sha256,
            event_count=manifest.event_count,
            event_watermark=manifest.event_watermark,
            packet_schema_version=manifest.packet_schema_version,
            references=manifest.references,
            omissions=manifest.omissions,
            expected_packet_sha256=manifest.expected_packet_sha256,
            created_at=manifest.created_at,
            created_event_id=manifest.created_event_id,
            created_event_sequence=manifest.created_event_sequence,
        )


def canonicalize_recovery_manifest(manifest: RecoveryManifest) -> str:
    """Return canonical manifest JSON without its self-referential digest."""

    if not isinstance(manifest, RecoveryManifest):
        raise ValidationError("manifest", "must be a RecoveryManifest")
    return canonicalize_context_json(_recovery_manifest_value(manifest))


def recovery_manifest_sha256(manifest: RecoveryManifest) -> str:
    """Calculate the SHA-256 identity of a canonical manifest header."""

    return hashlib.sha256(canonicalize_recovery_manifest(manifest).encode("utf-8")).hexdigest()


def recovery_manifest_sha256_from_parts(
    *,
    manifest_id: str,
    manifest_schema_version: int,
    task_id: str,
    task_version: int,
    workspace_root_sha256: str,
    event_count: int,
    event_watermark: int,
    packet_schema_version: int,
    references: tuple[RecoveryReference, ...],
    omissions: tuple[ContextOmission, ...],
    expected_packet_sha256: str,
    created_at: str,
    created_event_id: str,
    created_event_sequence: int,
) -> str:
    unsigned = canonicalize_context_json(_recovery_manifest_unsigned_value(
        manifest_id=manifest_id,
        manifest_schema_version=manifest_schema_version,
        task_id=task_id,
        task_version=task_version,
        workspace_root_sha256=workspace_root_sha256,
        event_count=event_count,
        event_watermark=event_watermark,
        packet_schema_version=packet_schema_version,
        references=references,
        omissions=omissions,
        expected_packet_sha256=expected_packet_sha256,
        created_at=created_at,
        created_event_id=created_event_id,
        created_event_sequence=created_event_sequence,
    ))
    return hashlib.sha256(unsigned.encode("utf-8")).hexdigest()


def compute_recovery_manifest_sha256(manifest: RecoveryManifest) -> str:
    """Compatibility alias for callers that use an explicit compute prefix."""

    return recovery_manifest_sha256(manifest)


# ---------------------------------------------------------------------------
# V3.0 bounded code snapshots
# ---------------------------------------------------------------------------

CODE_SOURCE_SNAPSHOT_SCHEMA_VERSION = 1
CODE_FILE_SCHEMA_VERSION = 1
CODE_BUILD_SCHEMA_VERSION = 5
CODE_RESULT_SCHEMA_VERSION = 1
CODE_CONTEXT_PACKET_SCHEMA_VERSION = 1
CODE_CONTEXT_FACT_SCHEMA_VERSION = 1
CODE_PARSER_STATUS_SNAPSHOT_ONLY = "snapshot_only"

MAX_CODE_FILES = 10_000
MAX_CODE_FILE_BYTES = 1_048_576
MAX_CODE_SNAPSHOT_BYTES = 33_554_432
MAX_CAPTURE_PROVENANCE_BYTES = 128
MAX_SOURCE_PROVENANCE_BYTES = 512
MAX_CODE_PROJECT_ID_BYTES = 256
MAX_CODE_IDENTIFIER_BYTES = 128
MAX_CODE_LANGUAGE_BYTES = 32
MAX_CODE_PATH_BYTES = 4_096
MAX_CODE_ACTOR_BYTES = 256
MAX_CODE_TRACE_ID_BYTES = 256
MAX_CODE_AUDIT_PAYLOAD_BYTES = 65_536
MAX_CODE_ERROR_MESSAGE_BYTES = 2_048
MAX_PAGE_SIZE = 256
MAX_LOOKUP_ITEMS = 256
MAX_LOOKUP_BYTES = 262_144
MAX_CODE_CURSOR_BYTES = 4_096
MAX_CONTEXT_CANDIDATES = 10_000
MAX_CONTEXT_BYTES = 262_144


class CodeFailureCode(str, Enum):
    """Finite public V3.0-V3.3 code-capability failure codes."""

    INVALID_SCOPE = "invalid_scope"
    INVALID_PATH = "invalid_path"
    INVALID_SNAPSHOT = "invalid_snapshot"
    BOUND_EXCEEDED = "bound_exceeded"
    UNSUPPORTED_LANGUAGE = "unsupported_language"
    PARSER_PROFILE_UNSUPPORTED = "parser_profile_unsupported"
    PARSER_RUNTIME_MISMATCH = "parser_runtime_mismatch"
    PARSE_FAILED = "parse_failed"
    DIGEST_MISMATCH = "digest_mismatch"
    BUILD_IDENTITY_MISMATCH = "build_identity_mismatch"
    BUILD_NOT_FOUND = "build_not_found"
    GRAPH_BUILD_NOT_FOUND = "graph_build_not_found"
    GRAPH_CORRUPTION = "graph_corruption"
    CURSOR_SCOPE_MISMATCH = "cursor_scope_mismatch"
    CURSOR_ANCHOR_MISMATCH = "cursor_anchor_mismatch"
    IMPACT_RESULT_MISMATCH = "impact_result_mismatch"
    IMPACT_LIMIT = "impact_limit"
    CONTEXT_LIMIT = "context_limit"
    MANDATORY_ROOT_LIMIT = "mandatory_root_limit"


class CodeSnapshotError(HarnessGatewayError, ValueError):
    """Bounded, machine-readable V3.0 snapshot failure."""

    def __init__(self, code: CodeFailureCode | str, message: str = "code snapshot operation failed") -> None:
        try:
            self.code = code if isinstance(code, CodeFailureCode) else CodeFailureCode(code)
        except (TypeError, ValueError) as exc:
            raise ValueError("code must be a finite CodeFailureCode") from exc
        if not isinstance(message, str) or not message or "\x00" in message:
            raise ValueError("code snapshot error message must be bounded text")
        try:
            message_bytes = message.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("code snapshot error message must be valid UTF-8") from exc
        if len(message_bytes) > MAX_CODE_ERROR_MESSAGE_BYTES:
            raise ValueError("code snapshot error message exceeds its bound")
        super().__init__(message)


def _code_input_error(error: ValidationError) -> CodeSnapshotError:
    """Map typed-constructor validation to the finite V3.0 input domain.

    ``ValidationError`` remains the internal/output-contract diagnostic used
    by the older V1/V2 dataclasses.  V3.0 caller-facing source/request
    contracts instead expose only the finite ``CodeFailureCode`` set.  Keep
    the original detail private and return a bounded generic message.
    """

    field_value = getattr(error, "field", "")
    reason_value = getattr(error, "reason", "")
    field = field_value if isinstance(field_value, str) else ""
    reason = reason_value if isinstance(reason_value, str) else ""
    # A size/capacity failure is distinct from malformed content.  Match the
    # validator's bounded wording rather than exposing its field/reason text.
    reason_lower = reason.lower()
    if any(
        marker in reason_lower
        for marker in (
            "at most",
            "exceeds",
            "bounded",
            "below the configured bound",
            "byte bound exceeded",
        )
    ):
        return CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "code snapshot input exceeds a bound")
    # Paths and the file tuple's canonical path-order/duplicate invariant have
    # their own finite code.  Other file-tuple shape errors are snapshot errors.
    if field == "path_posix" or (
        field == "files"
        and any(
            marker in reason_lower
            for marker in ("path", "duplicate", "ordered", "canonical")
        )
    ):
        return CodeSnapshotError(CodeFailureCode.INVALID_PATH, "code snapshot path input is invalid")
    if field == "cursor":
        return CodeSnapshotError(CodeFailureCode.CURSOR_SCOPE_MISMATCH, "code snapshot cursor is invalid")
    return CodeSnapshotError(CodeFailureCode.INVALID_SNAPSHOT, "code snapshot input is invalid")


def _code_input_guard(method):
    """Convert constructor-only validation into finite V3.0 failures."""

    @wraps(method)
    def guarded(self):
        try:
            return method(self)
        except CodeSnapshotError:
            raise
        except ValidationError as exc:
            raise _code_input_error(exc) from None
        except (TypeError, ValueError):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SNAPSHOT, "code snapshot input is invalid") from None

    return guarded


def _code_function_guard(function):
    """Apply the finite V3.0 input domain to public identity helpers."""

    @wraps(function)
    def guarded(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except CodeSnapshotError:
            raise
        except ValidationError as exc:
            raise _code_input_error(exc) from None
        except (TypeError, ValueError):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SNAPSHOT, "code snapshot input is invalid") from None

    return guarded


def _code_text(value: object, field: str, maximum: int, *, ascii_only: bool = False) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValidationError(field, "must be nonempty NUL-free text")
    if unicodedata.normalize("NFC", value) != value:
        raise ValidationError(field, "must be NFC-normalized text")
    try:
        encoded = value.encode("ascii" if ascii_only else "utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(field, "must be valid UTF-8 text") from exc
    if len(encoded) > maximum:
        raise ValidationError(field, f"must be at most {maximum} bytes")
    return value


def _code_uuid(value: object, field: str) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise ValidationError(field, "must be a canonical UUID")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ValidationError(field, "must be a canonical UUID") from exc
    canonical = str(parsed)
    if value != canonical:
        raise ValidationError(field, "must be a canonical lowercase UUID")
    return canonical


def _code_sha(value: object, field: str) -> str:
    if not isinstance(value, str) or _LOWERCASE_SHA256_PATTERN.fullmatch(value) is None:
        raise ValidationError(field, "must be a lowercase SHA-256 digest")
    return value


def _code_int(value: object, field: str, minimum: int, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(field, "must be an integer")
    if value < minimum:
        raise ValidationError(field, "is below the configured bound")
    if maximum is not None and value > maximum:
        raise ValidationError(field, "exceeds the configured bound")
    return value


def _code_cursor_text(value: object, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ValidationError(field, "must be nonempty encoded cursor or null")
    try:
        byte_count = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValidationError(field, "must be valid UTF-8 cursor text") from exc
    if byte_count > MAX_CODE_CURSOR_BYTES:
        raise ValidationError(field, "exceeds the cursor byte bound")
    return value


def _code_result_cursor_text(
    value: object,
    field: str,
    *,
    expected_kind: str | None = None,
    expected_fields: frozenset[str] | None = None,
) -> str | None:
    text = _code_cursor_text(value, field)
    if text is None:
        return None
    try:
        decoded = _decode_code_cursor(text)
        if expected_kind is not None and decoded.get("kind") != expected_kind:
            raise ValueError("cursor kind differs")
        if expected_fields is not None and frozenset(decoded) != expected_fields:
            raise ValueError("cursor fields differ")
        if expected_kind == "snapshot":
            _code_uuid(decoded["operation_task_id"], "cursor.operation_task_id")
            _code_text(decoded["project_id"], "cursor.project_id", MAX_CODE_PROJECT_ID_BYTES)
            _code_sha(decoded["workspace_root_sha256"], "cursor.workspace_root_sha256")
            _code_timestamp(decoded["after_created_at"], "cursor.after_created_at")
            _code_uuid(decoded["after_build_id"], "cursor.after_build_id")
            _code_sha(decoded["anchor_build_sha256"], "cursor.anchor_build_sha256")
        elif expected_kind == "file":
            _code_uuid(decoded["operation_task_id"], "cursor.operation_task_id")
            _code_uuid(decoded["snapshot_build_id"], "cursor.snapshot_build_id")
            _code_int(decoded["after_file_ordinal"], "cursor.after_file_ordinal", 0, MAX_CODE_FILES - 1)
            _code_sha(decoded["after_file_id"], "cursor.after_file_id")
            _code_sha(decoded["anchor_file_sha256"], "cursor.anchor_file_sha256")
        elif expected_kind == "symbol":
            _code_uuid(decoded["operation_task_id"], "cursor.operation_task_id")
            _code_uuid(decoded["snapshot_build_id"], "cursor.snapshot_build_id")
            _code_uuid(decoded["graph_build_id"], "cursor.graph_build_id")
            _code_sha(decoded["graph_sha256"], "cursor.graph_sha256")
            _code_sha(decoded["after_file_id"], "cursor.after_file_id")
            _code_graph_span(
                decoded["after_start_line"],
                decoded["after_start_col_utf8"],
                decoded["after_end_line"],
                decoded["after_end_col_utf8"],
                "cursor.after_span",
            )
            cursor_symbol_kind = _code_graph_choice(
                decoded["after_kind"],
                "cursor.after_kind",
                _CODE_SYMBOL_KIND_VALUES,
            )
            cursor_qualified_name = _code_graph_qualified_name(
                decoded["after_qualified_name"],
                "cursor.after_qualified_name",
            )
            _code_graph_validate_qualified_name(
                kind=cursor_symbol_kind,
                qualified_name=cursor_qualified_name,
            )
            _code_sha(decoded["after_symbol_id"], "cursor.after_symbol_id")
            _code_sha(decoded["anchor_symbol_sha256"], "cursor.anchor_symbol_sha256")
        elif expected_kind == "edge":
            _code_uuid(decoded["operation_task_id"], "cursor.operation_task_id")
            _code_uuid(decoded["snapshot_build_id"], "cursor.snapshot_build_id")
            _code_uuid(decoded["graph_build_id"], "cursor.graph_build_id")
            _code_sha(decoded["graph_sha256"], "cursor.graph_sha256")
            _code_sha(decoded["after_source_file_id"], "cursor.after_source_file_id")
            _code_graph_span(
                decoded["after_start_line"],
                decoded["after_start_col_utf8"],
                decoded["after_end_line"],
                decoded["after_end_col_utf8"],
                "cursor.after_span",
            )
            _code_graph_choice(decoded["after_kind"], "cursor.after_kind", _CODE_EDGE_KIND_VALUES)
            _code_graph_choice(decoded["after_source_node_kind"], "cursor.after_source_node_kind", _CODE_NODE_KIND_VALUES)
            _code_sha(decoded["after_source_node_id"], "cursor.after_source_node_id")
            _code_graph_choice(decoded["after_destination_node_kind"], "cursor.after_destination_node_kind", _CODE_NODE_KIND_VALUES)
            _code_sha(decoded["after_destination_node_id"], "cursor.after_destination_node_id")
            _code_sha(decoded["after_edge_id"], "cursor.after_edge_id")
            _code_sha(decoded["anchor_edge_sha256"], "cursor.anchor_edge_sha256")
        elif expected_kind == "omission":
            _code_uuid(decoded["operation_task_id"], "cursor.operation_task_id")
            _code_uuid(decoded["snapshot_build_id"], "cursor.snapshot_build_id")
            _code_uuid(decoded["graph_build_id"], "cursor.graph_build_id")
            _code_sha(decoded["graph_sha256"], "cursor.graph_sha256")
            _code_sha(decoded["after_file_id"], "cursor.after_file_id")
            if type(decoded["after_span_present"]) is not bool:
                raise ValueError("cursor omission span presence differs")
            span_present = decoded["after_span_present"]
            coordinates = (
                decoded["after_start_line"],
                decoded["after_start_col_utf8"],
                decoded["after_end_line"],
                decoded["after_end_col_utf8"],
            )
            if span_present:
                _code_graph_span(*coordinates, "cursor.after_span")
            elif any(value is not None for value in coordinates):
                raise ValueError("cursor omission null span differs")
            _code_graph_choice(decoded["after_reason"], "cursor.after_reason", _CODE_GRAPH_OMISSION_REASON_VALUES)
            if type(decoded["after_target_present"]) is not bool:
                raise ValueError("cursor omission target presence differs")
            if decoded["after_target_present"]:
                _code_sha(decoded["after_target_sha256"], "cursor.after_target_sha256")
            elif decoded["after_target_sha256"] is not None:
                raise ValueError("cursor omission null target differs")
            _code_int(decoded["after_omission_ordinal"], "cursor.after_omission_ordinal", 0, MAX_GRAPH_OMISSIONS_PER_BUILD - 1)
            _code_sha(decoded["after_omission_id"], "cursor.after_omission_id")
            _code_sha(decoded["anchor_omission_sha256"], "cursor.anchor_omission_sha256")
    except (CodeSnapshotError, TypeError, ValueError) as exc:
        raise ValidationError(field, "must be a canonical encoded cursor") from exc
    return text


def _code_timestamp(value: object, field: str) -> str:
    """Validate the one fixed UTC timestamp representation used by V3.0."""

    if (
        not isinstance(value, str)
        or _FIXED_UTC_TIMESTAMP_PATTERN.fullmatch(value) is None
    ):
        raise ValidationError(field, "must be a fixed-microsecond UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValidationError(field, "must be a valid UTC timestamp") from exc
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValidationError(field, "must use UTC")
    if parsed.isoformat(timespec="microseconds").replace("+00:00", "Z") != value:
        raise ValidationError(field, "must use canonical UTC spelling")
    return value


def _code_path(value: object, field: str = "path_posix") -> str:
    text = _code_text(value, field, MAX_CODE_PATH_BYTES)
    if "\\" in text or text.startswith("/"):
        raise ValidationError(field, "must be a relative POSIX path")
    components = text.split("/")
    if any(component in {"", ".", ".."} for component in components):
        raise ValidationError(field, "contains an invalid path component")
    if "/".join(components) != text:
        raise ValidationError(field, "must use canonical POSIX spelling")
    return text


def _code_language(value: object) -> str:
    text = _code_text(value, "language", MAX_CODE_LANGUAGE_BYTES, ascii_only=True)
    if text.lower() != text or not re.fullmatch(r"[a-z][a-z0-9_-]*", text):
        raise ValidationError("language", "must be a lowercase ASCII token")
    return text


def _code_identifier(value: object, field: str, maximum: int) -> str:
    text = _code_text(value, field, maximum, ascii_only=True)
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]*", text) is None:
        raise ValidationError(field, "must be an ASCII identifier")
    return text


def _code_source_provenance_text(value: object, field: str = "source_provenance") -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValidationError(field, "must be nonempty NUL-free text")
    normalized = unicodedata.normalize("NFC", value)
    try:
        encoded = normalized.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(field, "must be valid UTF-8 text") from exc
    if len(encoded) > MAX_SOURCE_PROVENANCE_BYTES:
        raise ValidationError(field, f"must be at most {MAX_SOURCE_PROVENANCE_BYTES} bytes")
    return normalized


def _code_provenance_digest(value: object, field: str = "source_provenance") -> str | None:
    if value is None:
        return None
    text = _code_source_provenance_text(value, field)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _code_canonical_json(value: object) -> str:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValidationError("code", "value is not canonical UTF-8 JSON") from exc


def _code_digest(value: object) -> str:
    return hashlib.sha256(_code_canonical_json(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class CodeSourceFile:
    path_posix: str
    byte_length: int
    content_sha256: str
    language: str
    source_provenance: str | None = None
    source_bytes: bytes = field(default=b"", repr=False, compare=False)

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(self, "path_posix", _code_path(self.path_posix))
        object.__setattr__(self, "byte_length", _code_int(self.byte_length, "byte_length", 0, MAX_CODE_FILE_BYTES))
        object.__setattr__(self, "content_sha256", _code_sha(self.content_sha256, "content_sha256"))
        object.__setattr__(self, "language", _code_language(self.language))
        if self.source_provenance is not None:
            object.__setattr__(self, "source_provenance", _code_source_provenance_text(self.source_provenance))
        if not isinstance(self.source_bytes, bytes):
            raise ValidationError("source_bytes", "must be bytes")
        if len(self.source_bytes) != self.byte_length:
            raise ValidationError("source_bytes", "byte length does not match byte_length")
        if self.source_bytes.startswith(b"\xef\xbb\xbf"):
            raise ValidationError("source_bytes", "must not contain a UTF-8 BOM")
        if b"\x00" in self.source_bytes:
            raise ValidationError("source_bytes", "must not contain NUL bytes")
        try:
            self.source_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError("source_bytes", "must be valid UTF-8") from exc
        if hashlib.sha256(self.source_bytes).hexdigest() != self.content_sha256:
            raise ValidationError("source_bytes", "does not match content_sha256")


@_code_function_guard
def code_source_snapshot_sha256(
    *,
    project_id: str,
    operation_task_id: str,
    workspace_root_sha256: str,
    capture_provenance: str,
    parser_profile_id: str,
    files: tuple[CodeSourceFile, ...],
) -> str:
    _code_uuid(operation_task_id, "operation_task_id")  # excluded from manifest identity by design
    project_id = _code_text(project_id, "project_id", MAX_CODE_PROJECT_ID_BYTES)
    workspace_root_sha256 = _code_sha(workspace_root_sha256, "workspace_root_sha256")
    capture_provenance = _code_identifier(capture_provenance, "capture_provenance", MAX_CAPTURE_PROVENANCE_BYTES)
    parser_profile_id = _code_identifier(parser_profile_id, "parser_profile_id", MAX_CODE_IDENTIFIER_BYTES)
    if not isinstance(files, tuple) or not all(isinstance(item, CodeSourceFile) for item in files):
        raise ValidationError("files", "must be a tuple of CodeSourceFile")
    deltas: list[dict[str, object]] = []
    for source_file in files:
        deltas.append(
            {
                "byte_length": source_file.byte_length,
                "content_sha256": source_file.content_sha256,
                "language": source_file.language,
                "path_posix": source_file.path_posix,
                "source_provenance_sha256": _code_provenance_digest(source_file.source_provenance),
            }
        )
    return _code_digest(
        {
            "capture_provenance": capture_provenance,
            "files": deltas,
            "parser_profile_id": parser_profile_id,
            "project_id": project_id,
            "snapshot_schema_version": CODE_SOURCE_SNAPSHOT_SCHEMA_VERSION,
            "workspace_root_sha256": workspace_root_sha256,
        }
    )


@dataclass(frozen=True, slots=True)
class CodeSymbol:
    symbol_id: str
    graph_build_id: str
    file_id: str
    kind: str
    qualified_name: str
    parent_symbol_id: str | None
    start_line: int
    start_col_utf8: int
    end_line: int
    end_col_utf8: int
    symbol_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "symbol_id", _code_sha(self.symbol_id, "symbol_id"))
        object.__setattr__(self, "graph_build_id", _code_uuid(self.graph_build_id, "graph_build_id"))
        object.__setattr__(self, "file_id", _code_sha(self.file_id, "file_id"))
        object.__setattr__(self, "kind", _code_graph_choice(self.kind, "kind", _CODE_SYMBOL_KIND_VALUES))
        object.__setattr__(self, "qualified_name", _code_graph_qualified_name(self.qualified_name))
        object.__setattr__(self, "parent_symbol_id", _code_graph_optional_sha(self.parent_symbol_id, "parent_symbol_id"))
        _code_graph_validate_symbol_shape(
            kind=self.kind,
            qualified_name=self.qualified_name,
            parent_symbol_id=self.parent_symbol_id,
        )
        span = _code_graph_span(
            self.start_line,
            self.start_col_utf8,
            self.end_line,
            self.end_col_utf8,
        )
        object.__setattr__(self, "start_line", span[0])
        object.__setattr__(self, "start_col_utf8", span[1])
        object.__setattr__(self, "end_line", span[2])
        object.__setattr__(self, "end_col_utf8", span[3])
        object.__setattr__(self, "symbol_sha256", _code_sha(self.symbol_sha256, "symbol_sha256"))
        expected = code_symbol_sha256(
            symbol_id=self.symbol_id,
            file_id=self.file_id,
            kind=self.kind,
            qualified_name=self.qualified_name,
            parent_symbol_id=self.parent_symbol_id,
            start_line=self.start_line,
            start_col_utf8=self.start_col_utf8,
            end_line=self.end_line,
            end_col_utf8=self.end_col_utf8,
        )
        if self.symbol_sha256 != expected:
            raise ValidationError("symbol_sha256", "does not match the symbol row")


@dataclass(frozen=True, slots=True)
class CodeEdge:
    edge_id: str
    graph_build_id: str
    kind: str
    source_node: NodeRef
    destination_node: NodeRef
    source_file_id: str
    start_line: int
    start_col_utf8: int
    end_line: int
    end_col_utf8: int
    certainty: str
    edge_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "edge_id", _code_sha(self.edge_id, "edge_id"))
        object.__setattr__(self, "graph_build_id", _code_uuid(self.graph_build_id, "graph_build_id"))
        object.__setattr__(self, "kind", _code_graph_choice(self.kind, "kind", _CODE_EDGE_KIND_VALUES))
        if not isinstance(self.source_node, NodeRef) or not isinstance(self.destination_node, NodeRef):
            raise ValidationError("node", "must be a NodeRef")
        object.__setattr__(self, "source_file_id", _code_sha(self.source_file_id, "source_file_id"))
        _code_graph_validate_edge_endpoints(
            kind=self.kind,
            source_node=self.source_node,
            destination_node=self.destination_node,
            source_file_id=self.source_file_id,
        )
        span = _code_graph_span(
            self.start_line,
            self.start_col_utf8,
            self.end_line,
            self.end_col_utf8,
        )
        object.__setattr__(self, "start_line", span[0])
        object.__setattr__(self, "start_col_utf8", span[1])
        object.__setattr__(self, "end_line", span[2])
        object.__setattr__(self, "end_col_utf8", span[3])
        if self.certainty != "syntactic":
            raise ValidationError("certainty", "must be syntactic")
        object.__setattr__(self, "edge_sha256", _code_sha(self.edge_sha256, "edge_sha256"))
        expected = code_edge_sha256(
            edge_id=self.edge_id,
            kind=self.kind,
            source_node=self.source_node,
            destination_node=self.destination_node,
            source_file_id=self.source_file_id,
            start_line=self.start_line,
            start_col_utf8=self.start_col_utf8,
            end_line=self.end_line,
            end_col_utf8=self.end_col_utf8,
            certainty=self.certainty,
        )
        if self.edge_sha256 != expected:
            raise ValidationError("edge_sha256", "does not match the edge row")


@dataclass(frozen=True, slots=True)
class CodeGraphOmission:
    omission_id: str
    graph_build_id: str
    file_id: str
    omission_ordinal: int
    reason: str
    start_line: int | None
    start_col_utf8: int | None
    end_line: int | None
    end_col_utf8: int | None
    target_sha256: str | None
    omission_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "omission_id", _code_sha(self.omission_id, "omission_id"))
        object.__setattr__(self, "graph_build_id", _code_uuid(self.graph_build_id, "graph_build_id"))
        object.__setattr__(self, "file_id", _code_sha(self.file_id, "file_id"))
        object.__setattr__(
            self,
            "omission_ordinal",
            _code_int(
                self.omission_ordinal,
                "omission_ordinal",
                0,
                MAX_GRAPH_OMISSIONS_PER_BUILD - 1,
            ),
        )
        object.__setattr__(
            self,
            "reason",
            _code_graph_choice(
                self.reason,
                "reason",
                _CODE_GRAPH_OMISSION_REASON_VALUES,
            ),
        )
        span, target_sha256 = _code_graph_omission_shape(
            reason=self.reason,
            start_line=self.start_line,
            start_col_utf8=self.start_col_utf8,
            end_line=self.end_line,
            end_col_utf8=self.end_col_utf8,
            target_sha256=self.target_sha256,
        )
        if span is not None:
            object.__setattr__(self, "start_line", span[0])
            object.__setattr__(self, "start_col_utf8", span[1])
            object.__setattr__(self, "end_line", span[2])
            object.__setattr__(self, "end_col_utf8", span[3])
        object.__setattr__(self, "target_sha256", target_sha256)
        object.__setattr__(self, "omission_sha256", _code_sha(self.omission_sha256, "omission_sha256"))
        expected = code_omission_sha256(
            omission_id=self.omission_id,
            file_id=self.file_id,
            omission_ordinal=self.omission_ordinal,
            reason=self.reason,
            start_line=self.start_line,
            start_col_utf8=self.start_col_utf8,
            end_line=self.end_line,
            end_col_utf8=self.end_col_utf8,
            target_sha256=self.target_sha256,
        )
        if self.omission_sha256 != expected:
            raise ValidationError("omission_sha256", "does not match the omission row")


def _code_symbol_value(symbol: CodeSymbol) -> dict[str, object]:
    return {
        "end_col_utf8": symbol.end_col_utf8,
        "end_line": symbol.end_line,
        "file_id": symbol.file_id,
        "graph_build_id": symbol.graph_build_id,
        "kind": symbol.kind,
        "parent_symbol_id": symbol.parent_symbol_id,
        "qualified_name": symbol.qualified_name,
        "start_col_utf8": symbol.start_col_utf8,
        "start_line": symbol.start_line,
        "symbol_id": symbol.symbol_id,
        "symbol_sha256": symbol.symbol_sha256,
    }


def _code_edge_value(edge: CodeEdge) -> dict[str, object]:
    return {
        "certainty": edge.certainty,
        "destination_node": _code_graph_node_value(edge.destination_node),
        "edge_id": edge.edge_id,
        "edge_sha256": edge.edge_sha256,
        "end_col_utf8": edge.end_col_utf8,
        "end_line": edge.end_line,
        "graph_build_id": edge.graph_build_id,
        "kind": edge.kind,
        "source_file_id": edge.source_file_id,
        "source_node": _code_graph_node_value(edge.source_node),
        "start_col_utf8": edge.start_col_utf8,
        "start_line": edge.start_line,
    }


def _code_omission_value(omission: CodeGraphOmission) -> dict[str, object]:
    return {
        "end_col_utf8": omission.end_col_utf8,
        "end_line": omission.end_line,
        "file_id": omission.file_id,
        "graph_build_id": omission.graph_build_id,
        "omission_id": omission.omission_id,
        "omission_ordinal": omission.omission_ordinal,
        "omission_sha256": omission.omission_sha256,
        "reason": omission.reason,
        "start_col_utf8": omission.start_col_utf8,
        "start_line": omission.start_line,
        "target_sha256": omission.target_sha256,
    }


def _code_symbol_sort_key(symbol: CodeSymbol) -> tuple[object, ...]:
    return (
        symbol.file_id,
        symbol.start_line,
        symbol.start_col_utf8,
        symbol.end_line,
        symbol.end_col_utf8,
        symbol.kind,
        symbol.qualified_name,
        symbol.symbol_id,
    )


def _code_edge_sort_key(edge: CodeEdge) -> tuple[object, ...]:
    return (
        edge.source_file_id,
        edge.start_line,
        edge.start_col_utf8,
        edge.end_line,
        edge.end_col_utf8,
        edge.kind,
        edge.source_node.node_kind,
        edge.source_node.node_id,
        edge.destination_node.node_kind,
        edge.destination_node.node_id,
        edge.edge_id,
    )


def _code_omission_sort_key(omission: CodeGraphOmission) -> tuple[object, ...]:
    span_present = omission.start_line is not None
    target_present = omission.target_sha256 is not None
    return (
        omission.file_id,
        1 if span_present else 0,
        omission.start_line if span_present else 0,
        omission.start_col_utf8 if span_present else 0,
        omission.end_line if span_present else 0,
        omission.end_col_utf8 if span_present else 0,
        omission.reason,
        1 if target_present else 0,
        omission.target_sha256 if target_present else "",
        omission.omission_ordinal,
        omission.omission_id,
    )


@dataclass(frozen=True, slots=True)
class CodeSourceSnapshot:
    project_id: str
    operation_task_id: str
    workspace_root_sha256: str
    capture_provenance: str
    parser_profile_id: str
    files: tuple[CodeSourceFile, ...]
    snapshot_sha256: str

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(self, "project_id", _code_text(self.project_id, "project_id", MAX_CODE_PROJECT_ID_BYTES))
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        object.__setattr__(self, "workspace_root_sha256", _code_sha(self.workspace_root_sha256, "workspace_root_sha256"))
        object.__setattr__(self, "capture_provenance", _code_identifier(self.capture_provenance, "capture_provenance", MAX_CAPTURE_PROVENANCE_BYTES))
        object.__setattr__(self, "parser_profile_id", _code_identifier(self.parser_profile_id, "parser_profile_id", MAX_CODE_IDENTIFIER_BYTES))
        if not isinstance(self.files, tuple) or len(self.files) > MAX_CODE_FILES:
            raise ValidationError("files", "must be a bounded tuple")
        if not all(isinstance(item, CodeSourceFile) for item in self.files):
            raise ValidationError("files", "must contain CodeSourceFile values")
        paths = tuple(item.path_posix.encode("utf-8") for item in self.files)
        if paths != tuple(sorted(paths)) or len(set(paths)) != len(paths):
            raise ValidationError("files", "must be unique and canonical path ordered")
        total_bytes = sum(item.byte_length for item in self.files)
        if total_bytes > MAX_CODE_SNAPSHOT_BYTES:
            raise ValidationError("files", "snapshot byte bound exceeded")
        if any(hashlib.sha256(item.source_bytes).hexdigest() != item.content_sha256 for item in self.files):
            raise ValidationError("files", "source bytes do not match content digests")
        expected = code_source_snapshot_sha256(
            project_id=self.project_id,
            operation_task_id=self.operation_task_id,
            workspace_root_sha256=self.workspace_root_sha256,
            capture_provenance=self.capture_provenance,
            parser_profile_id=self.parser_profile_id,
            files=self.files,
        )
        if self.snapshot_sha256 != expected:
            raise CodeSnapshotError(CodeFailureCode.DIGEST_MISMATCH, "snapshot digest does not match descriptors")

    @property
    def manifest_sha256(self) -> str:
        return self.snapshot_sha256


@_code_function_guard
def code_file_sha256(source_file: CodeSourceFile, parser_profile_id: str) -> str:
    if not isinstance(source_file, CodeSourceFile):
        raise ValidationError("source_file", "must be CodeSourceFile")
    profile = _code_identifier(parser_profile_id, "parser_profile_id", MAX_CODE_IDENTIFIER_BYTES)
    return _code_digest(
        {
            "byte_length": source_file.byte_length,
            "content_sha256": source_file.content_sha256,
            "file_schema_version": CODE_FILE_SCHEMA_VERSION,
            "language": source_file.language,
            "parser_profile_id": profile,
            "path_posix": source_file.path_posix,
            "source_provenance_sha256": _code_provenance_digest(source_file.source_provenance),
        }
    )


@_code_function_guard
def code_file_id(manifest_sha256: str, path_posix: str) -> str:
    return _code_digest(
        {
            "file_id_schema_version": 1,
            "path_posix": _code_path(path_posix),
            "snapshot_manifest_sha256": _code_sha(manifest_sha256, "snapshot_manifest_sha256"),
        }
    )


@_code_function_guard
def code_build_sha256(
    *,
    operation_task_id: str,
    manifest_sha256: str,
    ordered_file_sha256: tuple[str, ...],
    file_count: int,
    total_bytes: int,
) -> str:
    file_count = _code_int(file_count, "file_count", 0, MAX_CODE_FILES)
    total_bytes = _code_int(total_bytes, "total_bytes", 0, MAX_CODE_SNAPSHOT_BYTES)
    if not isinstance(ordered_file_sha256, tuple):
        raise ValidationError("ordered_file_sha256", "must be a tuple")
    if len(ordered_file_sha256) != file_count:
        raise ValidationError("ordered_file_sha256", "must match file_count")
    for ordinal, digest in enumerate(ordered_file_sha256):
        _code_sha(digest, f"ordered_file_sha256[{ordinal}]")
    return _code_digest(
        {
            "build_schema_version": CODE_BUILD_SCHEMA_VERSION,
            "file_count": file_count,
            "manifest_sha256": _code_sha(manifest_sha256, "manifest_sha256"),
            "operation_task_id": _code_uuid(operation_task_id, "operation_task_id"),
            "ordered_file_sha256": list(ordered_file_sha256),
            "total_bytes": total_bytes,
        }
    )


@dataclass(frozen=True, slots=True)
class CodeSnapshotCreateRequest:
    snapshot: CodeSourceSnapshot
    actor: str
    trace_id: str

    @_code_input_guard
    def __post_init__(self) -> None:
        if not isinstance(self.snapshot, CodeSourceSnapshot):
            raise ValidationError("snapshot", "must be CodeSourceSnapshot")
        object.__setattr__(self, "actor", _code_text(self.actor, "actor", MAX_CODE_ACTOR_BYTES))
        object.__setattr__(self, "trace_id", _code_text(self.trace_id, "trace_id", MAX_CODE_TRACE_ID_BYTES))


@dataclass(frozen=True, slots=True)
class CodeSnapshotBuild:
    build_id: str
    project_id: str
    operation_task_id: str
    workspace_root_sha256: str
    capture_provenance: str
    parser_profile_id: str
    manifest_sha256: str
    file_count: int
    total_bytes: int
    created_at: str
    audit_event_id: str
    actor: str
    trace_id: str
    audit_payload_json: str
    audit_payload_sha256: str
    build_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "build_id", _code_uuid(self.build_id, "build_id"))
        object.__setattr__(self, "project_id", _code_text(self.project_id, "project_id", MAX_CODE_PROJECT_ID_BYTES))
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        object.__setattr__(self, "workspace_root_sha256", _code_sha(self.workspace_root_sha256, "workspace_root_sha256"))
        object.__setattr__(self, "capture_provenance", _code_identifier(self.capture_provenance, "capture_provenance", MAX_CAPTURE_PROVENANCE_BYTES))
        object.__setattr__(self, "parser_profile_id", _code_identifier(self.parser_profile_id, "parser_profile_id", MAX_CODE_IDENTIFIER_BYTES))
        object.__setattr__(self, "manifest_sha256", _code_sha(self.manifest_sha256, "manifest_sha256"))
        object.__setattr__(self, "file_count", _code_int(self.file_count, "file_count", 0, MAX_CODE_FILES))
        object.__setattr__(self, "total_bytes", _code_int(self.total_bytes, "total_bytes", 0, MAX_CODE_SNAPSHOT_BYTES))
        object.__setattr__(self, "created_at", _code_timestamp(self.created_at, "created_at"))
        object.__setattr__(self, "audit_event_id", _code_uuid(self.audit_event_id, "audit_event_id"))
        object.__setattr__(self, "actor", _code_text(self.actor, "actor", MAX_CODE_ACTOR_BYTES))
        object.__setattr__(self, "trace_id", _code_text(self.trace_id, "trace_id", MAX_CODE_TRACE_ID_BYTES))
        object.__setattr__(self, "audit_payload_json", _code_text(self.audit_payload_json, "audit_payload_json", MAX_CODE_AUDIT_PAYLOAD_BYTES))
        object.__setattr__(self, "audit_payload_sha256", _code_sha(self.audit_payload_sha256, "audit_payload_sha256"))
        object.__setattr__(self, "build_sha256", _code_sha(self.build_sha256, "build_sha256"))
        try:
            payload_value = json.loads(self.audit_payload_json)
        except json.JSONDecodeError as exc:
            raise ValidationError("audit_payload_json", "must be canonical JSON") from exc
        if (
            not isinstance(payload_value, dict)
            or _code_canonical_json(payload_value) != self.audit_payload_json
            or hashlib.sha256(self.audit_payload_json.encode("utf-8")).hexdigest()
            != self.audit_payload_sha256
        ):
            raise ValidationError("audit_payload_json", "must match its canonical digest")
        expected_payload_keys = {
            "schema_version", "event_kind", "task_id", "parent_event_id",
            "actor", "trace_id", "project_id", "build_id", "manifest_sha256",
            "file_count", "total_bytes", "build_sha256",
        }
        if set(payload_value) != expected_payload_keys:
            raise ValidationError("audit_payload_json", "has the wrong code audit fields")
        if (
            type(payload_value.get("schema_version")) is not int
            or payload_value.get("schema_version") != 1
            or payload_value.get("event_kind") != "code.snapshot_built"
        ):
            raise ValidationError("audit_payload_json", "has the wrong code audit kind")
        if payload_value.get("task_id") != self.operation_task_id:
            raise ValidationError("audit_payload_json", "task identity differs")
        if payload_value.get("actor") != self.actor or payload_value.get("trace_id") != self.trace_id:
            raise ValidationError("audit_payload_json", "actor or trace identity differs")
        if payload_value.get("project_id") != self.project_id or payload_value.get("build_id") != self.build_id:
            raise ValidationError("audit_payload_json", "build scope differs")
        if payload_value.get("manifest_sha256") != self.manifest_sha256 or payload_value.get("build_sha256") != self.build_sha256:
            raise ValidationError("audit_payload_json", "build digest differs")
        if (
            type(payload_value.get("file_count")) is not int
            or type(payload_value.get("total_bytes")) is not int
            or payload_value.get("file_count") != self.file_count
            or payload_value.get("total_bytes") != self.total_bytes
        ):
            raise ValidationError("audit_payload_json", "build counts differ")
        parent_event_id = payload_value.get("parent_event_id")
        if parent_event_id is not None:
            _code_uuid(parent_event_id, "parent_event_id")


@dataclass(frozen=True, slots=True)
class CodeFileFact:
    snapshot_build_id: str
    file_ordinal: int
    file_id: str
    path_posix: str
    language: str
    source_provenance_sha256: str | None
    byte_length: int
    content_sha256: str
    file_sha256: str
    parser_status: str = CODE_PARSER_STATUS_SNAPSHOT_ONLY

    def __post_init__(self) -> None:
        object.__setattr__(self, "snapshot_build_id", _code_uuid(self.snapshot_build_id, "snapshot_build_id"))
        object.__setattr__(self, "file_ordinal", _code_int(self.file_ordinal, "file_ordinal", 0, MAX_CODE_FILES - 1))
        object.__setattr__(self, "file_id", _code_sha(self.file_id, "file_id"))
        object.__setattr__(self, "path_posix", _code_path(self.path_posix))
        object.__setattr__(self, "language", _code_language(self.language))
        if self.source_provenance_sha256 is not None:
            object.__setattr__(self, "source_provenance_sha256", _code_sha(self.source_provenance_sha256, "source_provenance_sha256"))
        object.__setattr__(self, "byte_length", _code_int(self.byte_length, "byte_length", 0, MAX_CODE_FILE_BYTES))
        object.__setattr__(self, "content_sha256", _code_sha(self.content_sha256, "content_sha256"))
        object.__setattr__(self, "file_sha256", _code_sha(self.file_sha256, "file_sha256"))
        if self.parser_status != CODE_PARSER_STATUS_SNAPSHOT_ONLY:
            raise ValidationError("parser_status", "must be snapshot_only")


def _code_snapshot_build_value(build: CodeSnapshotBuild) -> dict[str, object]:
    return {
        "actor": build.actor,
        "audit_event_id": build.audit_event_id,
        "audit_payload_json": build.audit_payload_json,
        "audit_payload_sha256": build.audit_payload_sha256,
        "build_id": build.build_id,
        "build_sha256": build.build_sha256,
        "capture_provenance": build.capture_provenance,
        "created_at": build.created_at,
        "file_count": build.file_count,
        "manifest_sha256": build.manifest_sha256,
        "operation_task_id": build.operation_task_id,
        "parser_profile_id": build.parser_profile_id,
        "project_id": build.project_id,
        "total_bytes": build.total_bytes,
        "trace_id": build.trace_id,
        "workspace_root_sha256": build.workspace_root_sha256,
    }


def _code_file_fact_value(fact: CodeFileFact) -> dict[str, object]:
    return {
        "byte_length": fact.byte_length,
        "content_sha256": fact.content_sha256,
        "file_id": fact.file_id,
        "file_ordinal": fact.file_ordinal,
        "file_sha256": fact.file_sha256,
        "language": fact.language,
        "parser_status": fact.parser_status,
        "path_posix": fact.path_posix,
        "snapshot_build_id": fact.snapshot_build_id,
        "source_provenance_sha256": fact.source_provenance_sha256,
    }


def _code_list_result_sha256(
    result_kind: str,
    values: tuple[dict[str, object], ...],
    next_cursor: str | None,
    returned_count: int,
) -> str:
    if result_kind not in {"snapshot", "file", "symbol", "edge", "omission"}:
        raise ValidationError("result_kind", "must be a finite code result kind")
    return _code_digest(
        {
            "items": list(values),
            "next_cursor": next_cursor,
            "result_kind": result_kind,
            "result_schema_version": CODE_RESULT_SCHEMA_VERSION,
            "returned_count": returned_count,
        }
    )


@_code_function_guard
def code_snapshot_list_result_sha256(
    items: tuple[CodeSnapshotBuild, ...],
    next_cursor: str | None,
    returned_count: int,
) -> str:
    if not isinstance(items, tuple) or not all(isinstance(item, CodeSnapshotBuild) for item in items):
        raise ValidationError("items", "must be a tuple of CodeSnapshotBuild")
    next_cursor = _code_result_cursor_text(
        next_cursor,
        "next_cursor",
        expected_kind="snapshot",
        expected_fields=frozenset(
            {
                "kind", "operation_task_id", "project_id", "workspace_root_sha256",
                "after_created_at", "after_build_id", "anchor_build_sha256",
            }
        ),
    )
    _code_int(returned_count, "returned_count", 0, MAX_LOOKUP_ITEMS)
    if returned_count != len(items):
        raise ValidationError("returned_count", "must equal item count")
    return _code_list_result_sha256(
        "snapshot",
        tuple(_code_snapshot_build_value(item) for item in items),
        next_cursor,
        returned_count,
    )


@_code_function_guard
def code_file_list_result_sha256(
    items: tuple[CodeFileFact, ...],
    next_cursor: str | None,
    returned_count: int,
) -> str:
    if not isinstance(items, tuple) or not all(isinstance(item, CodeFileFact) for item in items):
        raise ValidationError("items", "must be a tuple of CodeFileFact")
    next_cursor = _code_result_cursor_text(
        next_cursor,
        "next_cursor",
        expected_kind="file",
        expected_fields=frozenset(
            {
                "kind", "operation_task_id", "snapshot_build_id",
                "anchor_file_sha256", "after_file_ordinal", "after_file_id",
            }
        ),
    )
    _code_int(returned_count, "returned_count", 0, MAX_LOOKUP_ITEMS)
    if returned_count != len(items):
        raise ValidationError("returned_count", "must equal item count")
    return _code_list_result_sha256(
        "file",
        tuple(_code_file_fact_value(item) for item in items),
        next_cursor,
        returned_count,
    )


@dataclass(frozen=True, slots=True)
class CodeSnapshotListRequest:
    operation_task_id: str
    project_id: str
    workspace_root_sha256: str
    page_size: int
    cursor: str | None = None

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        object.__setattr__(self, "project_id", _code_text(self.project_id, "project_id", MAX_CODE_PROJECT_ID_BYTES))
        object.__setattr__(self, "workspace_root_sha256", _code_sha(self.workspace_root_sha256, "workspace_root_sha256"))
        object.__setattr__(self, "page_size", _code_int(self.page_size, "page_size", 1, MAX_PAGE_SIZE))
        object.__setattr__(self, "cursor", _code_cursor_text(self.cursor, "cursor"))


@dataclass(frozen=True, slots=True)
class CodeSnapshotListResult:
    items: tuple[CodeSnapshotBuild, ...]
    next_cursor: str | None
    returned_count: int
    result_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.items, tuple) or not all(isinstance(item, CodeSnapshotBuild) for item in self.items):
            raise ValidationError("items", "must be a tuple of CodeSnapshotBuild")
        object.__setattr__(self, "returned_count", _code_int(self.returned_count, "returned_count", 0, MAX_LOOKUP_ITEMS))
        if self.returned_count != len(self.items):
            raise ValidationError("returned_count", "must equal item count")
        object.__setattr__(
            self,
            "next_cursor",
            _code_result_cursor_text(
                self.next_cursor,
                "next_cursor",
                expected_kind="snapshot",
                expected_fields=frozenset(
                    {
                        "kind", "operation_task_id", "project_id", "workspace_root_sha256",
                        "after_created_at", "after_build_id", "anchor_build_sha256",
                    }
                ),
            ),
        )
        object.__setattr__(self, "result_sha256", _code_sha(self.result_sha256, "result_sha256"))
        if self.result_sha256 != code_snapshot_list_result_sha256(
            self.items,
            self.next_cursor,
            self.returned_count,
        ):
            raise ValidationError("result_sha256", "does not match the result envelope")
        if len(
            _code_canonical_json(
                {
                    "items": [_code_snapshot_build_value(item) for item in self.items],
                    "next_cursor": self.next_cursor,
                    "returned_count": self.returned_count,
                    "result_sha256": self.result_sha256,
                }
            ).encode("utf-8")
        ) > MAX_LOOKUP_BYTES:
            raise ValidationError("result", "exceeds the lookup byte bound")


@dataclass(frozen=True, slots=True)
class CodeSnapshotLookupRequest:
    operation_task_id: str
    snapshot_build_id: str
    expected_build_sha256: str

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        object.__setattr__(self, "snapshot_build_id", _code_uuid(self.snapshot_build_id, "snapshot_build_id"))
        object.__setattr__(self, "expected_build_sha256", _code_sha(self.expected_build_sha256, "expected_build_sha256"))


@dataclass(frozen=True, slots=True)
class CodeFileListRequest:
    operation_task_id: str
    snapshot_build_id: str
    expected_build_sha256: str
    page_size: int
    cursor: str | None = None

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        object.__setattr__(self, "snapshot_build_id", _code_uuid(self.snapshot_build_id, "snapshot_build_id"))
        object.__setattr__(self, "expected_build_sha256", _code_sha(self.expected_build_sha256, "expected_build_sha256"))
        object.__setattr__(self, "page_size", _code_int(self.page_size, "page_size", 1, MAX_PAGE_SIZE))
        object.__setattr__(self, "cursor", _code_cursor_text(self.cursor, "cursor"))


@dataclass(frozen=True, slots=True)
class CodeFileListResult:
    items: tuple[CodeFileFact, ...]
    next_cursor: str | None
    returned_count: int
    result_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.items, tuple) or not all(isinstance(item, CodeFileFact) for item in self.items):
            raise ValidationError("items", "must be a tuple of CodeFileFact")
        object.__setattr__(self, "returned_count", _code_int(self.returned_count, "returned_count", 0, MAX_LOOKUP_ITEMS))
        if self.returned_count != len(self.items):
            raise ValidationError("returned_count", "must equal item count")
        object.__setattr__(
            self,
            "next_cursor",
            _code_result_cursor_text(
                self.next_cursor,
                "next_cursor",
                expected_kind="file",
                expected_fields=frozenset(
                    {
                        "kind", "operation_task_id", "snapshot_build_id",
                        "anchor_file_sha256", "after_file_ordinal", "after_file_id",
                    }
                ),
            ),
        )
        object.__setattr__(self, "result_sha256", _code_sha(self.result_sha256, "result_sha256"))
        if self.result_sha256 != code_file_list_result_sha256(
            self.items,
            self.next_cursor,
            self.returned_count,
        ):
            raise ValidationError("result_sha256", "does not match the result envelope")
        if len(
            _code_canonical_json(
                {
                    "items": [_code_file_fact_value(item) for item in self.items],
                    "next_cursor": self.next_cursor,
                    "returned_count": self.returned_count,
                    "result_sha256": self.result_sha256,
                }
            ).encode("utf-8")
        ) > MAX_LOOKUP_BYTES:
            raise ValidationError("result", "exceeds the lookup byte bound")


@dataclass(frozen=True, slots=True)
class CodeSnapshotCreateResult:
    build: CodeSnapshotBuild
    created: bool

    def __post_init__(self) -> None:
        if not isinstance(self.build, CodeSnapshotBuild) or not isinstance(self.created, bool):
            raise ValidationError("result", "has invalid code snapshot result fields")


def _encode_code_cursor(value: dict[str, object]) -> str:
    """Encode one canonical V3 cursor as unpadded base64url.

    Cursor wire values are deliberately kept behind the storage boundary.  A
    caller receives/returns only the opaque ``str`` field on a request/result;
    exposing this dictionary encoder would create an unconstrained public JSON
    seam that is not part of the V3.0 contract.
    """

    raw = _code_canonical_json(value).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if len(encoded) > MAX_CODE_CURSOR_BYTES:
        raise ValidationError("cursor", "exceeds the cursor byte bound")
    return encoded


def _decode_code_cursor(value: object) -> dict[str, object]:
    if not isinstance(value, str) or not value or "=" in value:
        raise CodeSnapshotError(CodeFailureCode.CURSOR_SCOPE_MISMATCH, "cursor encoding is invalid")
    try:
        if len(value.encode("utf-8")) > MAX_CODE_CURSOR_BYTES:
            raise CodeSnapshotError(CodeFailureCode.CURSOR_SCOPE_MISMATCH, "cursor encoding is invalid")
    except UnicodeEncodeError:
        raise CodeSnapshotError(
            CodeFailureCode.CURSOR_SCOPE_MISMATCH,
            "cursor encoding is invalid",
        ) from None
    try:
        padded = value + "=" * (-len(value) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        decoded = raw.decode("utf-8")
        parsed = json.loads(decoded)
        if not isinstance(parsed, dict) or _code_canonical_json(parsed) != decoded:
            raise ValueError("cursor JSON is not canonical")
        if _encode_code_cursor(parsed) != value:
            raise ValueError("cursor encoding is not canonical")
    except (
        binascii.Error,
        ValueError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        UnicodeEncodeError,
        RecursionError,
        OverflowError,
    ):
        raise CodeSnapshotError(
            CodeFailureCode.CURSOR_SCOPE_MISMATCH,
            "cursor encoding is invalid",
        ) from None
    return parsed


# ---------------------------------------------------------------------------
# V3.1 deterministic code graph
# ---------------------------------------------------------------------------

CODE_GRAPH_SCHEMA_VERSION = 6
CODE_GRAPH_ROW_SCHEMA_VERSION = 1
CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1 = "python-ast-3.11.15-canonical-v1"
CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15 = "cpython-3.11.15"
CODE_PARSER_STATUS_PARSED = "parsed"

MAX_SYMBOLS_PER_FILE = 20_000
MAX_SYMBOLS_PER_BUILD = 200_000
MAX_EDGES_PER_BUILD = 200_000
MAX_GRAPH_OMISSIONS_PER_BUILD = 200_000
MAX_IMPACT_DEPTH = 256
MAX_IMPACT_NODES = 10_000
MAX_IMPACT_EDGES = 20_000
MAX_IMPACT_ROOTS = 256
MAX_CODE_QUALIFIED_NAME_BYTES = 4_096
MAX_CODE_TARGET_BYTES = 4_096
_MAX_CODE_SQLITE_INTEGER = (1 << 63) - 1
_MAX_IMPACT_CANDIDATES = MAX_EDGES_PER_BUILD + MAX_SYMBOLS_PER_BUILD + MAX_CODE_FILES


class ParserFailure(str, Enum):
    """The finite V3.1 parser boundary failures."""

    UNSUPPORTED_LANGUAGE = CodeFailureCode.UNSUPPORTED_LANGUAGE.value
    PARSER_PROFILE_UNSUPPORTED = CodeFailureCode.PARSER_PROFILE_UNSUPPORTED.value
    PARSER_RUNTIME_MISMATCH = CodeFailureCode.PARSER_RUNTIME_MISMATCH.value
    PARSE_FAILED = CodeFailureCode.PARSE_FAILED.value


class CodeNodeKind(str, Enum):
    FILE = "file"
    SYMBOL = "symbol"


class CodeSymbolKind(str, Enum):
    MODULE = "module"
    CLASS = "class"
    FUNCTION = "function"
    ASYNC_FUNCTION = "async_function"
    METHOD = "method"
    ASYNC_METHOD = "async_method"
    IMPORT_BINDING = "import_binding"
    ASSIGNMENT_BINDING = "assignment_binding"
    PARAMETER = "parameter"


class CodeEdgeKind(str, Enum):
    CONTAINS = "contains"
    IMPORTS = "imports"
    DEFINES = "defines"
    REFERENCES = "references"
    INHERITS = "inherits"


class CodeGraphOmissionReason(str, Enum):
    UNRESOLVED_IMPORT = "unresolved_import"
    AMBIGUOUS_IMPORT = "ambiguous_import"
    UNRESOLVED_REFERENCE = "unresolved_reference"
    AMBIGUOUS_REFERENCE = "ambiguous_reference"
    DYNAMIC_REFERENCE = "dynamic_reference"
    REFLECTION = "reflection"
    GENERATED_CONSTRUCT = "generated_construct"
    UNSUPPORTED_SYNTAX = "unsupported_syntax"


_CODE_NODE_KIND_VALUES = frozenset(item.value for item in CodeNodeKind)
_CODE_SYMBOL_KIND_VALUES = frozenset(item.value for item in CodeSymbolKind)
_CODE_EDGE_KIND_VALUES = frozenset(item.value for item in CodeEdgeKind)
_CODE_GRAPH_OMISSION_REASON_VALUES = frozenset(
    item.value for item in CodeGraphOmissionReason
)


def _code_graph_choice(value: object, field: str, choices: frozenset[str]) -> str:
    if isinstance(value, Enum):
        value = value.value
    if not isinstance(value, str) or value not in choices:
        raise ValidationError(field, "must be a supported deterministic graph value")
    return value


def _code_graph_qualified_name(value: object, field: str = "qualified_name") -> str:
    return _code_text(value, field, MAX_CODE_QUALIFIED_NAME_BYTES)


def _code_graph_validate_qualified_name(*, kind: str, qualified_name: str) -> None:
    qualified_name = _code_graph_qualified_name(qualified_name)
    if kind == CodeSymbolKind.MODULE.value:
        if qualified_name != "<module>":
            raise ValidationError("qualified_name", "must match the module symbol")
        return
    if qualified_name == "<module>":
        raise ValidationError("qualified_name", "must not use the module sentinel")
    components = qualified_name.split(".")
    if not components or any(not component for component in components):
        raise ValidationError("qualified_name", "must use nonempty lexical components")
    for ordinal, component in enumerate(components):
        if component == "*":
            if kind != CodeSymbolKind.IMPORT_BINDING.value or ordinal != len(components) - 1:
                raise ValidationError(
                    "qualified_name",
                    "only an import binding may end with a star component",
                )
        elif not component.isidentifier() or keyword.iskeyword(component):
            raise ValidationError(
                "qualified_name",
                "must use Python identifier components",
            )


def _code_graph_span(
    start_line: object,
    start_col_utf8: object,
    end_line: object,
    end_col_utf8: object,
    field: str = "span",
) -> tuple[int, int, int, int]:
    start_line_value = _code_int(
        start_line,
        f"{field}.start_line",
        1,
        _MAX_CODE_SQLITE_INTEGER,
    )
    start_col_value = _code_int(
        start_col_utf8,
        f"{field}.start_col_utf8",
        0,
        _MAX_CODE_SQLITE_INTEGER,
    )
    end_line_value = _code_int(
        end_line,
        f"{field}.end_line",
        1,
        _MAX_CODE_SQLITE_INTEGER,
    )
    end_col_value = _code_int(
        end_col_utf8,
        f"{field}.end_col_utf8",
        0,
        _MAX_CODE_SQLITE_INTEGER,
    )
    if (end_line_value, end_col_value) < (start_line_value, start_col_value):
        raise ValidationError(field, "must be end-exclusive and non-inverted")
    return (start_line_value, start_col_value, end_line_value, end_col_value)


def _code_graph_optional_sha(value: object, field: str) -> str | None:
    if value is None:
        return None
    return _code_sha(value, field)


def _code_graph_omission_shape(
    *,
    reason: str,
    start_line: object,
    start_col_utf8: object,
    end_line: object,
    end_col_utf8: object,
    target_sha256: object,
) -> tuple[tuple[int, int, int, int] | None, str | None]:
    """Validate the exact nullable-span/target matrix for one omission."""

    coordinates = (start_line, start_col_utf8, end_line, end_col_utf8)
    if reason == CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value:
        if any(value is not None for value in coordinates):
            raise ValidationError("span", "must be wholly null for unsupported syntax")
        if target_sha256 is not None:
            raise ValidationError("target_sha256", "must be null for unsupported syntax")
        return None, None
    if any(value is None for value in coordinates):
        raise ValidationError("span", "must be wholly present outside unsupported syntax")
    if target_sha256 is None:
        raise ValidationError("target_sha256", "must be present outside unsupported syntax")
    return _code_graph_span(*coordinates), _code_sha(target_sha256, "target_sha256")


def _code_graph_validate_symbol_shape(
    *,
    kind: str,
    qualified_name: str,
    parent_symbol_id: str | None,
) -> None:
    _code_graph_validate_qualified_name(
        kind=kind,
        qualified_name=qualified_name,
    )
    if kind == CodeSymbolKind.MODULE.value:
        if parent_symbol_id is not None:
            raise ValidationError(
                "symbol",
                "module symbols require the exact module name and a null parent",
            )
    elif parent_symbol_id is None:
        raise ValidationError(
            "symbol",
            "non-module symbols require a containing parent and non-module name",
        )


def _code_graph_node_value(node: "NodeRef") -> dict[str, str]:
    return {"node_id": node.node_id, "node_kind": node.node_kind}


def _code_graph_span_value(
    start_line: int | None,
    start_col_utf8: int | None,
    end_line: int | None,
    end_col_utf8: int | None,
) -> list[int] | None:
    if start_line is None:
        return None
    assert start_col_utf8 is not None and end_line is not None and end_col_utf8 is not None
    return [start_line, start_col_utf8, end_line, end_col_utf8]


@dataclass(frozen=True, slots=True)
class NodeRef:
    """One closed file-or-symbol endpoint in a V3.1 graph."""

    node_kind: str
    node_id: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "node_kind",
            _code_graph_choice(self.node_kind, "node_kind", _CODE_NODE_KIND_VALUES),
        )
        object.__setattr__(self, "node_id", _code_sha(self.node_id, "node_id"))


def _code_graph_validate_edge_endpoints(
    *,
    kind: str,
    source_node: NodeRef,
    destination_node: NodeRef,
    source_file_id: str,
) -> None:
    endpoint_kinds = (source_node.node_kind, destination_node.node_kind)
    allowed_endpoint_kinds = {
        CodeEdgeKind.CONTAINS.value: {
            (CodeNodeKind.FILE.value, CodeNodeKind.SYMBOL.value),
            (CodeNodeKind.SYMBOL.value, CodeNodeKind.SYMBOL.value),
        },
        CodeEdgeKind.IMPORTS.value: {
            (CodeNodeKind.FILE.value, CodeNodeKind.FILE.value),
        },
        CodeEdgeKind.DEFINES.value: {
            (CodeNodeKind.FILE.value, CodeNodeKind.SYMBOL.value),
            (CodeNodeKind.SYMBOL.value, CodeNodeKind.SYMBOL.value),
        },
        CodeEdgeKind.REFERENCES.value: {
            (CodeNodeKind.SYMBOL.value, CodeNodeKind.SYMBOL.value),
        },
        CodeEdgeKind.INHERITS.value: {
            (CodeNodeKind.SYMBOL.value, CodeNodeKind.SYMBOL.value),
        },
    }
    if endpoint_kinds not in allowed_endpoint_kinds[kind]:
        raise ValidationError("node", "does not match the edge-kind endpoint contract")
    if source_node.node_kind == CodeNodeKind.FILE.value and source_node.node_id != source_file_id:
        raise ValidationError("source_file_id", "must match a file source endpoint")


@_code_function_guard
def code_graph_target_sha256(*, target_kind: str, normalized_target: str) -> str:
    target_kind_value = _code_identifier(
        target_kind,
        "target_kind",
        MAX_CODE_IDENTIFIER_BYTES,
    )
    target_value = _code_text(
        normalized_target,
        "normalized_target",
        MAX_CODE_TARGET_BYTES,
    )
    return _code_digest(
        {
            "normalized_target": target_value,
            "target_kind": target_kind_value,
        }
    )


@_code_function_guard
def code_symbol_id(
    *,
    snapshot_manifest_sha256: str,
    parser_runtime_id: str,
    file_id: str,
    file_path: str,
    qualified_name: str,
    kind: str,
    start_line: int,
    start_col_utf8: int,
    end_line: int,
    end_col_utf8: int,
) -> str:
    span = _code_graph_span(
        start_line,
        start_col_utf8,
        end_line,
        end_col_utf8,
    )
    parser_runtime_value = _code_identifier(
        parser_runtime_id,
        "parser_runtime_id",
        MAX_CODE_IDENTIFIER_BYTES,
    )
    if parser_runtime_value != CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15:
        raise ValidationError("parser_runtime_id", "must use the frozen V3.1 parser runtime")
    kind_value = _code_graph_choice(kind, "kind", _CODE_SYMBOL_KIND_VALUES)
    qualified_name_value = _code_graph_qualified_name(qualified_name)
    _code_graph_validate_qualified_name(
        kind=kind_value,
        qualified_name=qualified_name_value,
    )
    return _code_digest(
        {
            "file_id": _code_sha(file_id, "file_id"),
            "file_path": _code_path(file_path, "file_path"),
            "kind": kind_value,
            "parser_runtime_id": parser_runtime_value,
            "qualified_name": qualified_name_value,
            "snapshot_manifest_sha256": _code_sha(
                snapshot_manifest_sha256,
                "snapshot_manifest_sha256",
            ),
            "span": list(span),
        }
    )


@_code_function_guard
def code_edge_id(
    *,
    snapshot_manifest_sha256: str,
    kind: str,
    source_node: NodeRef,
    destination_node: NodeRef,
    source_file_id: str,
    start_line: int,
    start_col_utf8: int,
    end_line: int,
    end_col_utf8: int,
    certainty: str,
) -> str:
    if not isinstance(source_node, NodeRef) or not isinstance(destination_node, NodeRef):
        raise ValidationError("node", "must be a NodeRef")
    span = _code_graph_span(
        start_line,
        start_col_utf8,
        end_line,
        end_col_utf8,
    )
    if certainty != "syntactic":
        raise ValidationError("certainty", "must be syntactic")
    kind_value = _code_graph_choice(kind, "kind", _CODE_EDGE_KIND_VALUES)
    source_file_id_value = _code_sha(source_file_id, "source_file_id")
    _code_graph_validate_edge_endpoints(
        kind=kind_value,
        source_node=source_node,
        destination_node=destination_node,
        source_file_id=source_file_id_value,
    )
    return _code_digest(
        {
            "certainty": certainty,
            "destination_node": _code_graph_node_value(destination_node),
            "edge_id_schema_version": CODE_GRAPH_ROW_SCHEMA_VERSION,
            "kind": kind_value,
            "snapshot_manifest_sha256": _code_sha(
                snapshot_manifest_sha256,
                "snapshot_manifest_sha256",
            ),
            "source_file_id": source_file_id_value,
            "source_node": _code_graph_node_value(source_node),
            "span": list(span),
        }
    )


@_code_function_guard
def code_omission_id(
    *,
    snapshot_manifest_sha256: str,
    file_id: str,
    omission_ordinal: int,
    reason: str,
    start_line: int | None,
    start_col_utf8: int | None,
    end_line: int | None,
    end_col_utf8: int | None,
    target_sha256: str | None,
) -> str:
    reason_value = _code_graph_choice(
        reason,
        "reason",
        _CODE_GRAPH_OMISSION_REASON_VALUES,
    )
    span, target_value = _code_graph_omission_shape(
        reason=reason_value,
        start_line=start_line,
        start_col_utf8=start_col_utf8,
        end_line=end_line,
        end_col_utf8=end_col_utf8,
        target_sha256=target_sha256,
    )
    span_value = None if span is None else list(span)
    return _code_digest(
        {
            "file_id": _code_sha(file_id, "file_id"),
            "omission_id_schema_version": CODE_GRAPH_ROW_SCHEMA_VERSION,
            "omission_ordinal": _code_int(
                omission_ordinal,
                "omission_ordinal",
                0,
                MAX_GRAPH_OMISSIONS_PER_BUILD - 1,
            ),
            "reason": reason_value,
            "snapshot_manifest_sha256": _code_sha(
                snapshot_manifest_sha256,
                "snapshot_manifest_sha256",
            ),
            "span": span_value,
            "target_sha256": target_value,
        }
    )


@_code_function_guard
def code_symbol_sha256(
    *,
    symbol_id: str,
    file_id: str,
    kind: str,
    qualified_name: str,
    parent_symbol_id: str | None,
    start_line: int,
    start_col_utf8: int,
    end_line: int,
    end_col_utf8: int,
) -> str:
    span = _code_graph_span(start_line, start_col_utf8, end_line, end_col_utf8)
    kind_value = _code_graph_choice(kind, "kind", _CODE_SYMBOL_KIND_VALUES)
    qualified_name_value = _code_graph_qualified_name(qualified_name)
    parent_symbol_id_value = _code_graph_optional_sha(parent_symbol_id, "parent_symbol_id")
    _code_graph_validate_symbol_shape(
        kind=kind_value,
        qualified_name=qualified_name_value,
        parent_symbol_id=parent_symbol_id_value,
    )
    return _code_digest(
        {
            "file_id": _code_sha(file_id, "file_id"),
            "kind": kind_value,
            "parent_symbol_id": parent_symbol_id_value,
            "qualified_name": qualified_name_value,
            "span": list(span),
            "symbol_id": _code_sha(symbol_id, "symbol_id"),
            "symbol_row_schema_version": CODE_GRAPH_ROW_SCHEMA_VERSION,
        }
    )


@_code_function_guard
def code_edge_sha256(
    *,
    edge_id: str,
    kind: str,
    source_node: NodeRef,
    destination_node: NodeRef,
    source_file_id: str,
    start_line: int,
    start_col_utf8: int,
    end_line: int,
    end_col_utf8: int,
    certainty: str,
) -> str:
    if not isinstance(source_node, NodeRef) or not isinstance(destination_node, NodeRef):
        raise ValidationError("node", "must be a NodeRef")
    span = _code_graph_span(start_line, start_col_utf8, end_line, end_col_utf8)
    if certainty != "syntactic":
        raise ValidationError("certainty", "must be syntactic")
    kind_value = _code_graph_choice(kind, "kind", _CODE_EDGE_KIND_VALUES)
    source_file_id_value = _code_sha(source_file_id, "source_file_id")
    _code_graph_validate_edge_endpoints(
        kind=kind_value,
        source_node=source_node,
        destination_node=destination_node,
        source_file_id=source_file_id_value,
    )
    return _code_digest(
        {
            "certainty": certainty,
            "destination_node": _code_graph_node_value(destination_node),
            "edge_id": _code_sha(edge_id, "edge_id"),
            "edge_row_schema_version": CODE_GRAPH_ROW_SCHEMA_VERSION,
            "kind": kind_value,
            "source_file_id": source_file_id_value,
            "source_node": _code_graph_node_value(source_node),
            "span": list(span),
        }
    )


@_code_function_guard
def code_omission_sha256(
    *,
    omission_id: str,
    file_id: str,
    omission_ordinal: int,
    reason: str,
    start_line: int | None,
    start_col_utf8: int | None,
    end_line: int | None,
    end_col_utf8: int | None,
    target_sha256: str | None,
) -> str:
    reason_value = _code_graph_choice(reason, "reason", _CODE_GRAPH_OMISSION_REASON_VALUES)
    span, target_value = _code_graph_omission_shape(
        reason=reason_value,
        start_line=start_line,
        start_col_utf8=start_col_utf8,
        end_line=end_line,
        end_col_utf8=end_col_utf8,
        target_sha256=target_sha256,
    )
    span_value = None if span is None else list(span)
    return _code_digest(
        {
            "file_id": _code_sha(file_id, "file_id"),
            "omission_id": _code_sha(omission_id, "omission_id"),
            "omission_ordinal": _code_int(
                omission_ordinal,
                "omission_ordinal",
                0,
                MAX_GRAPH_OMISSIONS_PER_BUILD - 1,
            ),
            "omission_row_schema_version": CODE_GRAPH_ROW_SCHEMA_VERSION,
            "reason": reason_value,
            "span": span_value,
            "target_sha256": target_value,
        }
    )

@_code_function_guard
def code_graph_children_sha256(*, child_kind: str, ordered_row_sha256: tuple[str, ...]) -> str:
    if child_kind not in {"symbol", "edge", "omission"}:
        raise ValidationError("child_kind", "must be a supported graph child kind")
    if not isinstance(ordered_row_sha256, tuple):
        raise ValidationError("ordered_row_sha256", "must be a tuple")
    maximum = {
        "symbol": MAX_SYMBOLS_PER_BUILD,
        "edge": MAX_EDGES_PER_BUILD,
        "omission": MAX_GRAPH_OMISSIONS_PER_BUILD,
    }[child_kind]
    if len(ordered_row_sha256) > maximum:
        raise ValidationError("ordered_row_sha256", "exceeds the graph child bound")
    for ordinal, digest in enumerate(ordered_row_sha256):
        _code_sha(digest, f"ordered_row_sha256[{ordinal}]")
    return _code_digest(list(ordered_row_sha256))


@_code_function_guard
def code_graph_sha256(
    *,
    snapshot_build_sha256: str,
    snapshot_manifest_sha256: str,
    parser_profile_id: str,
    parser_runtime_id: str,
    parser_status: str,
    symbol_count: int,
    edge_count: int,
    omission_count: int,
    symbol_sha256: str,
    edge_sha256: str,
    omission_sha256: str,
) -> str:
    parser_profile_value = _code_identifier(
        parser_profile_id,
        "parser_profile_id",
        MAX_CODE_IDENTIFIER_BYTES,
    )
    parser_runtime_value = _code_identifier(
        parser_runtime_id,
        "parser_runtime_id",
        MAX_CODE_IDENTIFIER_BYTES,
    )
    if parser_profile_value != CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1:
        raise ValidationError("parser_profile_id", "must use the frozen V3.1 parser profile")
    if parser_runtime_value != CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15:
        raise ValidationError("parser_runtime_id", "must use the frozen V3.1 parser runtime")
    if parser_status != CODE_PARSER_STATUS_PARSED:
        raise ValidationError("parser_status", "must be parsed")
    return _code_digest(
        {
            "edge_count": _code_int(edge_count, "edge_count", 0, MAX_EDGES_PER_BUILD),
            "edge_sha256": _code_sha(edge_sha256, "edge_sha256"),
            "graph_schema_version": CODE_GRAPH_SCHEMA_VERSION,
            "omission_count": _code_int(
                omission_count,
                "omission_count",
                0,
                MAX_GRAPH_OMISSIONS_PER_BUILD,
            ),
            "omission_sha256": _code_sha(omission_sha256, "omission_sha256"),
            "parser_profile_id": parser_profile_value,
            "parser_runtime_id": parser_runtime_value,
            "parser_status": parser_status,
            "snapshot_build_sha256": _code_sha(
                snapshot_build_sha256,
                "snapshot_build_sha256",
            ),
            "snapshot_manifest_sha256": _code_sha(
                snapshot_manifest_sha256,
                "snapshot_manifest_sha256",
            ),
            "symbol_count": _code_int(
                symbol_count,
                "symbol_count",
                0,
                MAX_SYMBOLS_PER_BUILD,
            ),
            "symbol_sha256": _code_sha(symbol_sha256, "symbol_sha256"),
        }
    )


@dataclass(frozen=True, slots=True)
class CodeGraphBuild:
    graph_build_id: str
    snapshot_build_id: str
    operation_task_id: str
    parser_profile_id: str
    parser_runtime_id: str
    parser_status: str
    symbol_count: int
    edge_count: int
    omission_count: int
    symbol_sha256: str
    edge_sha256: str
    omission_sha256: str
    graph_sha256: str
    created_at: str
    audit_event_id: str
    actor: str
    trace_id: str
    audit_payload_json: str
    audit_payload_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "graph_build_id", _code_uuid(self.graph_build_id, "graph_build_id"))
        object.__setattr__(self, "snapshot_build_id", _code_uuid(self.snapshot_build_id, "snapshot_build_id"))
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        object.__setattr__(self, "parser_profile_id", _code_identifier(self.parser_profile_id, "parser_profile_id", MAX_CODE_IDENTIFIER_BYTES))
        object.__setattr__(self, "parser_runtime_id", _code_identifier(self.parser_runtime_id, "parser_runtime_id", MAX_CODE_IDENTIFIER_BYTES))
        if self.parser_profile_id != CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1:
            raise ValidationError("parser_profile_id", "must use the frozen V3.1 parser profile")
        if self.parser_runtime_id != CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15:
            raise ValidationError("parser_runtime_id", "must use the frozen V3.1 parser runtime")
        if self.parser_status != CODE_PARSER_STATUS_PARSED:
            raise ValidationError("parser_status", "must be parsed")
        object.__setattr__(self, "symbol_count", _code_int(self.symbol_count, "symbol_count", 0, MAX_SYMBOLS_PER_BUILD))
        object.__setattr__(self, "edge_count", _code_int(self.edge_count, "edge_count", 0, MAX_EDGES_PER_BUILD))
        object.__setattr__(self, "omission_count", _code_int(self.omission_count, "omission_count", 0, MAX_GRAPH_OMISSIONS_PER_BUILD))
        object.__setattr__(self, "symbol_sha256", _code_sha(self.symbol_sha256, "symbol_sha256"))
        object.__setattr__(self, "edge_sha256", _code_sha(self.edge_sha256, "edge_sha256"))
        object.__setattr__(self, "omission_sha256", _code_sha(self.omission_sha256, "omission_sha256"))
        object.__setattr__(self, "graph_sha256", _code_sha(self.graph_sha256, "graph_sha256"))
        object.__setattr__(self, "created_at", _code_timestamp(self.created_at, "created_at"))
        object.__setattr__(self, "audit_event_id", _code_uuid(self.audit_event_id, "audit_event_id"))
        object.__setattr__(self, "actor", _code_text(self.actor, "actor", MAX_CODE_ACTOR_BYTES))
        object.__setattr__(self, "trace_id", _code_text(self.trace_id, "trace_id", MAX_CODE_TRACE_ID_BYTES))
        object.__setattr__(self, "audit_payload_json", _code_text(self.audit_payload_json, "audit_payload_json", MAX_CODE_AUDIT_PAYLOAD_BYTES))
        object.__setattr__(self, "audit_payload_sha256", _code_sha(self.audit_payload_sha256, "audit_payload_sha256"))
        try:
            payload_value = json.loads(self.audit_payload_json)
            canonical_payload = _code_canonical_json(payload_value)
        except (json.JSONDecodeError, RecursionError, OverflowError):
            raise ValidationError(
                "audit_payload_json",
                "must be canonical JSON",
            ) from None
        if (
            not isinstance(payload_value, dict)
            or canonical_payload != self.audit_payload_json
            or hashlib.sha256(self.audit_payload_json.encode("utf-8")).hexdigest()
            != self.audit_payload_sha256
        ):
            raise ValidationError("audit_payload_json", "must match its canonical digest")
        expected_keys = {
            "schema_version", "event_kind", "task_id", "parent_event_id", "actor", "trace_id",
            "snapshot_build_id", "graph_build_id", "parser_profile_id", "parser_runtime_id",
            "parser_status", "symbol_count", "edge_count", "omission_count", "symbol_sha256",
            "edge_sha256", "omission_sha256", "graph_sha256",
        }
        if set(payload_value) != expected_keys:
            raise ValidationError("audit_payload_json", "has the wrong graph audit fields")
        if type(payload_value.get("schema_version")) is not int or payload_value.get("schema_version") != 1:
            raise ValidationError("audit_payload_json", "has the wrong graph audit schema")
        if payload_value.get("event_kind") != "code.graph_built":
            raise ValidationError("audit_payload_json", "has the wrong graph audit kind")
        expected_values = {
            "task_id": self.operation_task_id,
            "actor": self.actor,
            "trace_id": self.trace_id,
            "snapshot_build_id": self.snapshot_build_id,
            "graph_build_id": self.graph_build_id,
            "parser_profile_id": self.parser_profile_id,
            "parser_runtime_id": self.parser_runtime_id,
            "parser_status": self.parser_status,
            "symbol_count": self.symbol_count,
            "edge_count": self.edge_count,
            "omission_count": self.omission_count,
            "symbol_sha256": self.symbol_sha256,
            "edge_sha256": self.edge_sha256,
            "omission_sha256": self.omission_sha256,
            "graph_sha256": self.graph_sha256,
        }
        if any(payload_value.get(field) != expected for field, expected in expected_values.items()):
            raise ValidationError("audit_payload_json", "graph audit values differ")
        if payload_value.get("parent_event_id") is not None:
            _code_uuid(payload_value["parent_event_id"], "parent_event_id")


def _code_graph_build_value(build: CodeGraphBuild) -> dict[str, object]:
    return {
        "actor": build.actor,
        "audit_event_id": build.audit_event_id,
        "audit_payload_json": build.audit_payload_json,
        "audit_payload_sha256": build.audit_payload_sha256,
        "created_at": build.created_at,
        "edge_count": build.edge_count,
        "edge_sha256": build.edge_sha256,
        "graph_build_id": build.graph_build_id,
        "graph_sha256": build.graph_sha256,
        "omission_count": build.omission_count,
        "omission_sha256": build.omission_sha256,
        "operation_task_id": build.operation_task_id,
        "parser_profile_id": build.parser_profile_id,
        "parser_runtime_id": build.parser_runtime_id,
        "parser_status": build.parser_status,
        "snapshot_build_id": build.snapshot_build_id,
        "symbol_count": build.symbol_count,
        "symbol_sha256": build.symbol_sha256,
        "trace_id": build.trace_id,
    }


@dataclass(frozen=True, slots=True)
class CodeGraphBuildRequest:
    snapshot_build_id: str
    snapshot: CodeSourceSnapshot
    operation_task_id: str
    actor: str
    trace_id: str

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(self, "snapshot_build_id", _code_uuid(self.snapshot_build_id, "snapshot_build_id"))
        if not isinstance(self.snapshot, CodeSourceSnapshot):
            raise ValidationError("snapshot", "must be CodeSourceSnapshot")
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        if self.snapshot.operation_task_id != self.operation_task_id:
            raise ValidationError("operation_task_id", "must match snapshot operation task")
        object.__setattr__(self, "actor", _code_text(self.actor, "actor", MAX_CODE_ACTOR_BYTES))
        object.__setattr__(self, "trace_id", _code_text(self.trace_id, "trace_id", MAX_CODE_TRACE_ID_BYTES))

    @property
    def snapshot_bytes(self) -> tuple[bytes, ...]:
        """Return the validated, transaction-only source bytes in file order."""

        return tuple(item.source_bytes for item in self.snapshot.files)


@dataclass(frozen=True, slots=True)
class CodeGraphBuildResult:
    graph: CodeGraphBuild
    created: bool

    def __post_init__(self) -> None:
        if not isinstance(self.graph, CodeGraphBuild) or not isinstance(self.created, bool):
            raise ValidationError("result", "has invalid code graph result fields")


@dataclass(frozen=True, slots=True)
class CodeGraphLookupRequest:
    operation_task_id: str
    snapshot_build_id: str
    graph_build_id: str
    expected_graph_sha256: str

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        object.__setattr__(self, "snapshot_build_id", _code_uuid(self.snapshot_build_id, "snapshot_build_id"))
        object.__setattr__(self, "graph_build_id", _code_uuid(self.graph_build_id, "graph_build_id"))
        object.__setattr__(self, "expected_graph_sha256", _code_sha(self.expected_graph_sha256, "expected_graph_sha256"))


@dataclass(frozen=True, slots=True)
class _CodeGraphListRequest:
    operation_task_id: str
    snapshot_build_id: str
    graph_build_id: str
    expected_graph_sha256: str
    page_size: int
    cursor: str | None = None

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        object.__setattr__(self, "snapshot_build_id", _code_uuid(self.snapshot_build_id, "snapshot_build_id"))
        object.__setattr__(self, "graph_build_id", _code_uuid(self.graph_build_id, "graph_build_id"))
        object.__setattr__(self, "expected_graph_sha256", _code_sha(self.expected_graph_sha256, "expected_graph_sha256"))
        object.__setattr__(self, "page_size", _code_int(self.page_size, "page_size", 1, MAX_PAGE_SIZE))
        object.__setattr__(self, "cursor", _code_cursor_text(self.cursor, "cursor"))


@dataclass(frozen=True, slots=True)
class CodeSymbolListRequest(_CodeGraphListRequest):
    pass


@dataclass(frozen=True, slots=True)
class CodeEdgeListRequest(_CodeGraphListRequest):
    pass


@dataclass(frozen=True, slots=True)
class CodeOmissionListRequest(_CodeGraphListRequest):
    pass


@dataclass(frozen=True, slots=True)
class _CodeGraphListResult:
    """Private common validation used by the three typed public results."""

    @staticmethod
    def _validate(
        *,
        result_kind: str,
        items: tuple[object, ...],
        expected_item_type: type[object],
        next_cursor: str | None,
        returned_count: int,
        result_sha256: str,
        cursor_fields: frozenset[str],
        value_factory: Callable[[object], dict[str, object]],
        sort_key: Callable[[object], tuple[object, ...]],
    ) -> tuple[str | None, int, str]:
        if not isinstance(items, tuple) or not all(isinstance(item, expected_item_type) for item in items):
            raise ValidationError("items", "must be a typed immutable graph tuple")
        if tuple(sorted(items, key=sort_key)) != items:
            raise ValidationError("items", "must use the canonical graph order")
        returned = _code_int(returned_count, "returned_count", 0, MAX_LOOKUP_ITEMS)
        if returned != len(items):
            raise ValidationError("returned_count", "must equal item count")
        canonical_cursor = _code_result_cursor_text(
            next_cursor,
            "next_cursor",
            expected_kind=result_kind,
            expected_fields=cursor_fields,
        )
        digest = _code_sha(result_sha256, "result_sha256")
        expected = _code_list_result_sha256(
            result_kind,
            tuple(value_factory(item) for item in items),
            canonical_cursor,
            returned,
        )
        if digest != expected:
            raise ValidationError("result_sha256", "does not match the result envelope")
        if len(
            _code_canonical_json(
                {
                    "items": [value_factory(item) for item in items],
                    "next_cursor": canonical_cursor,
                    "returned_count": returned,
                    "result_sha256": digest,
                }
            ).encode("utf-8")
        ) > MAX_LOOKUP_BYTES:
            raise ValidationError("result", "exceeds the lookup byte bound")
        return canonical_cursor, returned, digest


_CODE_SYMBOL_CURSOR_FIELDS = frozenset(
    {
        "kind", "operation_task_id", "snapshot_build_id", "graph_build_id", "graph_sha256",
        "after_file_id", "after_start_line", "after_start_col_utf8", "after_end_line",
        "after_end_col_utf8", "after_kind", "after_qualified_name", "after_symbol_id",
        "anchor_symbol_sha256",
    }
)
_CODE_EDGE_CURSOR_FIELDS = frozenset(
    {
        "kind", "operation_task_id", "snapshot_build_id", "graph_build_id", "graph_sha256",
        "after_source_file_id", "after_start_line", "after_start_col_utf8", "after_end_line",
        "after_end_col_utf8", "after_kind", "after_source_node_kind", "after_source_node_id",
        "after_destination_node_kind", "after_destination_node_id", "after_edge_id",
        "anchor_edge_sha256",
    }
)
_CODE_OMISSION_CURSOR_FIELDS = frozenset(
    {
        "kind", "operation_task_id", "snapshot_build_id", "graph_build_id", "graph_sha256",
        "after_file_id", "after_span_present", "after_start_line", "after_start_col_utf8",
        "after_end_line", "after_end_col_utf8", "after_reason", "after_target_present",
        "after_target_sha256", "after_omission_ordinal", "after_omission_id",
        "anchor_omission_sha256",
    }
)


@_code_function_guard
def code_symbol_list_result_sha256(
    items: tuple[CodeSymbol, ...],
    next_cursor: str | None,
    returned_count: int,
) -> str:
    _CodeGraphListResult._validate(
        result_kind="symbol",
        items=items,
        expected_item_type=CodeSymbol,
        next_cursor=next_cursor,
        returned_count=returned_count,
        result_sha256=_code_list_result_sha256(
            "symbol",
            tuple(_code_symbol_value(item) for item in items) if isinstance(items, tuple) and all(isinstance(item, CodeSymbol) for item in items) else (),
            next_cursor,
            returned_count,
        ),
        cursor_fields=_CODE_SYMBOL_CURSOR_FIELDS,
        value_factory=lambda item: _code_symbol_value(cast(CodeSymbol, item)),
        sort_key=lambda item: _code_symbol_sort_key(cast(CodeSymbol, item)),
    )
    return _code_list_result_sha256(
        "symbol",
        tuple(_code_symbol_value(item) for item in items),
        _code_result_cursor_text(next_cursor, "next_cursor", expected_kind="symbol", expected_fields=_CODE_SYMBOL_CURSOR_FIELDS),
        _code_int(returned_count, "returned_count", 0, MAX_LOOKUP_ITEMS),
    )


@_code_function_guard
def code_edge_list_result_sha256(
    items: tuple[CodeEdge, ...],
    next_cursor: str | None,
    returned_count: int,
) -> str:
    digest = _code_list_result_sha256(
        "edge",
        tuple(_code_edge_value(item) for item in items)
        if isinstance(items, tuple) and all(isinstance(item, CodeEdge) for item in items)
        else (),
        next_cursor,
        returned_count,
    )
    canonical_cursor, returned, _ = _CodeGraphListResult._validate(
        result_kind="edge",
        items=items,
        expected_item_type=CodeEdge,
        next_cursor=next_cursor,
        returned_count=returned_count,
        result_sha256=digest,
        cursor_fields=_CODE_EDGE_CURSOR_FIELDS,
        value_factory=lambda item: _code_edge_value(cast(CodeEdge, item)),
        sort_key=lambda item: _code_edge_sort_key(cast(CodeEdge, item)),
    )
    return _code_list_result_sha256(
        "edge",
        tuple(_code_edge_value(item) for item in items),
        canonical_cursor,
        returned,
    )


@_code_function_guard
def code_omission_list_result_sha256(
    items: tuple[CodeGraphOmission, ...],
    next_cursor: str | None,
    returned_count: int,
) -> str:
    digest = _code_list_result_sha256(
        "omission",
        tuple(_code_omission_value(item) for item in items)
        if isinstance(items, tuple) and all(isinstance(item, CodeGraphOmission) for item in items)
        else (),
        next_cursor,
        returned_count,
    )
    canonical_cursor, returned, _ = _CodeGraphListResult._validate(
        result_kind="omission",
        items=items,
        expected_item_type=CodeGraphOmission,
        next_cursor=next_cursor,
        returned_count=returned_count,
        result_sha256=digest,
        cursor_fields=_CODE_OMISSION_CURSOR_FIELDS,
        value_factory=lambda item: _code_omission_value(cast(CodeGraphOmission, item)),
        sort_key=lambda item: _code_omission_sort_key(cast(CodeGraphOmission, item)),
    )
    return _code_list_result_sha256(
        "omission",
        tuple(_code_omission_value(item) for item in items),
        canonical_cursor,
        returned,
    )


@dataclass(frozen=True, slots=True)
class CodeSymbolListResult:
    items: tuple[CodeSymbol, ...]
    next_cursor: str | None
    returned_count: int
    result_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.items, tuple) or not all(isinstance(item, CodeSymbol) for item in self.items):
            raise ValidationError("items", "must be a tuple of CodeSymbol")
        if tuple(sorted(self.items, key=_code_symbol_sort_key)) != self.items:
            raise ValidationError("items", "must use the canonical graph order")
        object.__setattr__(self, "next_cursor", _code_result_cursor_text(self.next_cursor, "next_cursor", expected_kind="symbol", expected_fields=_CODE_SYMBOL_CURSOR_FIELDS))
        object.__setattr__(self, "returned_count", _code_int(self.returned_count, "returned_count", 0, MAX_LOOKUP_ITEMS))
        if self.returned_count != len(self.items):
            raise ValidationError("returned_count", "must equal item count")
        object.__setattr__(self, "result_sha256", _code_sha(self.result_sha256, "result_sha256"))
        if self.result_sha256 != code_symbol_list_result_sha256(self.items, self.next_cursor, self.returned_count):
            raise ValidationError("result_sha256", "does not match the result envelope")


@dataclass(frozen=True, slots=True)
class CodeEdgeListResult:
    items: tuple[CodeEdge, ...]
    next_cursor: str | None
    returned_count: int
    result_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.items, tuple) or not all(isinstance(item, CodeEdge) for item in self.items):
            raise ValidationError("items", "must be a tuple of CodeEdge")
        if tuple(sorted(self.items, key=_code_edge_sort_key)) != self.items:
            raise ValidationError("items", "must use the canonical graph order")
        object.__setattr__(self, "next_cursor", _code_result_cursor_text(self.next_cursor, "next_cursor", expected_kind="edge", expected_fields=_CODE_EDGE_CURSOR_FIELDS))
        object.__setattr__(self, "returned_count", _code_int(self.returned_count, "returned_count", 0, MAX_LOOKUP_ITEMS))
        if self.returned_count != len(self.items):
            raise ValidationError("returned_count", "must equal item count")
        object.__setattr__(self, "result_sha256", _code_sha(self.result_sha256, "result_sha256"))
        if self.result_sha256 != code_edge_list_result_sha256(self.items, self.next_cursor, self.returned_count):
            raise ValidationError("result_sha256", "does not match the result envelope")


@dataclass(frozen=True, slots=True)
class CodeOmissionListResult:
    items: tuple[CodeGraphOmission, ...]
    next_cursor: str | None
    returned_count: int
    result_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.items, tuple) or not all(isinstance(item, CodeGraphOmission) for item in self.items):
            raise ValidationError("items", "must be a tuple of CodeGraphOmission")
        if tuple(sorted(self.items, key=_code_omission_sort_key)) != self.items:
            raise ValidationError("items", "must use the canonical graph order")
        object.__setattr__(self, "next_cursor", _code_result_cursor_text(self.next_cursor, "next_cursor", expected_kind="omission", expected_fields=_CODE_OMISSION_CURSOR_FIELDS))
        object.__setattr__(self, "returned_count", _code_int(self.returned_count, "returned_count", 0, MAX_LOOKUP_ITEMS))
        if self.returned_count != len(self.items):
            raise ValidationError("returned_count", "must equal item count")
        object.__setattr__(self, "result_sha256", _code_sha(self.result_sha256, "result_sha256"))
        if self.result_sha256 != code_omission_list_result_sha256(self.items, self.next_cursor, self.returned_count):
            raise ValidationError("result_sha256", "does not match the result envelope")


# ---------------------------------------------------------------------------
# V3.2 deterministic bounded impact analysis
# ---------------------------------------------------------------------------


class ImpactDirection(str, Enum):
    FORWARD = "forward"
    REVERSE = "reverse"


class ImpactCandidateKind(str, Enum):
    NODE = "node"
    EDGE = "edge"


class ImpactOmissionReason(str, Enum):
    DEPTH_LIMIT = "depth_limit"
    EDGE_LIMIT = "edge_limit"
    NODE_LIMIT = "node_limit"


_IMPACT_DIRECTION_VALUES = frozenset(item.value for item in ImpactDirection)
_IMPACT_CANDIDATE_KIND_VALUES = frozenset(item.value for item in ImpactCandidateKind)
_IMPACT_OMISSION_REASON_VALUES = frozenset(item.value for item in ImpactOmissionReason)
_IMPACT_OMISSION_REASON_ORDER = {
    ImpactOmissionReason.DEPTH_LIMIT.value: 0,
    ImpactOmissionReason.EDGE_LIMIT.value: 1,
    ImpactOmissionReason.NODE_LIMIT.value: 2,
}


def _impact_node_sort_key(node: NodeRef) -> tuple[str, str]:
    return (node.node_kind, node.node_id)


def _impact_candidate_value(candidate: "ImpactCandidate") -> dict[str, object]:
    candidate_id: object
    if candidate.candidate_kind == ImpactCandidateKind.NODE.value:
        assert isinstance(candidate.candidate_id, NodeRef)
        candidate_id = _code_graph_node_value(candidate.candidate_id)
    else:
        assert isinstance(candidate.candidate_id, str)
        candidate_id = candidate.candidate_id
    return {
        "candidate_id": candidate_id,
        "candidate_kind": candidate.candidate_kind,
        "depth": candidate.depth,
    }


def _impact_candidate_sort_key(candidate: "ImpactCandidate") -> tuple[object, ...]:
    if candidate.candidate_kind == ImpactCandidateKind.NODE.value:
        assert isinstance(candidate.candidate_id, NodeRef)
        identity: tuple[object, ...] = (
            candidate.candidate_id.node_kind,
            candidate.candidate_id.node_id,
        )
    else:
        assert isinstance(candidate.candidate_id, str)
        identity = (candidate.candidate_id,)
    return (candidate.candidate_kind, *identity, candidate.depth)


def _impact_edge_visit_value(visit: "ImpactEdgeVisit") -> dict[str, object]:
    return {
        "edge_id": visit.edge_id,
        "source_depth": visit.source_depth,
        "traversal_from": _code_graph_node_value(visit.traversal_from),
        "traversal_to": _code_graph_node_value(visit.traversal_to),
    }


def _impact_omission_value(omission: "ImpactOmission") -> dict[str, object]:
    return {
        "first_candidate": _impact_candidate_value(omission.first_candidate),
        "omission_sha256": omission.omission_sha256,
        "omitted_count": omission.omitted_count,
        "reason": omission.reason,
    }


@dataclass(frozen=True, slots=True)
class ImpactAnalysisRequest:
    operation_task_id: str
    graph_build_id: str
    graph_sha256: str
    roots: tuple[NodeRef, ...]
    direction: str
    edge_kinds: tuple[str, ...]
    max_depth: int
    max_nodes: int
    max_edges: int

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(self, "operation_task_id", _code_uuid(self.operation_task_id, "operation_task_id"))
        object.__setattr__(self, "graph_build_id", _code_uuid(self.graph_build_id, "graph_build_id"))
        object.__setattr__(self, "graph_sha256", _code_sha(self.graph_sha256, "graph_sha256"))
        if not isinstance(self.roots, tuple):
            raise ValidationError("roots", "must be a tuple of NodeRef")
        root_count = tuple.__len__(self.roots)
        if not 1 <= root_count <= MAX_IMPACT_ROOTS:
            raise CodeSnapshotError(CodeFailureCode.IMPACT_LIMIT, "impact roots exceed their bound")
        roots = tuple(tuple.__iter__(self.roots))
        if not all(isinstance(root, NodeRef) for root in roots):
            raise ValidationError("roots", "must be a tuple of NodeRef")
        canonical_roots = tuple(sorted(roots, key=_impact_node_sort_key))
        if len(set(_impact_node_sort_key(root) for root in canonical_roots)) != len(canonical_roots):
            raise ValidationError("roots", "must not contain duplicate nodes")
        object.__setattr__(self, "roots", canonical_roots)
        object.__setattr__(
            self,
            "direction",
            _code_graph_choice(self.direction, "direction", _IMPACT_DIRECTION_VALUES),
        )
        if not isinstance(self.edge_kinds, tuple):
            raise ValidationError("edge_kinds", "must be a nonempty tuple")
        edge_kind_count = tuple.__len__(self.edge_kinds)
        if edge_kind_count < 1:
            raise ValidationError("edge_kinds", "must be a nonempty tuple")
        if edge_kind_count > len(_CODE_EDGE_KIND_VALUES):
            raise ValidationError("edge_kinds", "contains too many values")
        edge_kinds = tuple(tuple.__iter__(self.edge_kinds))
        canonical_edge_kinds = tuple(
            sorted(
                _code_graph_choice(kind, "edge_kinds", _CODE_EDGE_KIND_VALUES)
                for kind in edge_kinds
            )
        )
        if len(set(canonical_edge_kinds)) != len(canonical_edge_kinds):
            raise ValidationError("edge_kinds", "must not contain duplicates")
        object.__setattr__(self, "edge_kinds", canonical_edge_kinds)
        for field_name, value, minimum, maximum in (
            ("max_depth", self.max_depth, 0, MAX_IMPACT_DEPTH),
            ("max_nodes", self.max_nodes, 1, MAX_IMPACT_NODES),
            ("max_edges", self.max_edges, 1, MAX_IMPACT_EDGES),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise CodeSnapshotError(CodeFailureCode.IMPACT_LIMIT, "impact request limit is invalid")
            object.__setattr__(self, field_name, value)
        if self.max_nodes < len(self.roots):
            raise CodeSnapshotError(CodeFailureCode.IMPACT_LIMIT, "impact node limit cannot contain roots")


@dataclass(frozen=True, slots=True)
class ImpactCandidate:
    candidate_kind: str
    candidate_id: NodeRef | str
    depth: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "candidate_kind",
            _code_graph_choice(
                self.candidate_kind,
                "candidate_kind",
                _IMPACT_CANDIDATE_KIND_VALUES,
            ),
        )
        if self.candidate_kind == ImpactCandidateKind.NODE.value:
            if not isinstance(self.candidate_id, NodeRef):
                raise ValidationError("candidate_id", "must be a NodeRef for a node candidate")
        else:
            object.__setattr__(self, "candidate_id", _code_sha(self.candidate_id, "candidate_id"))
        object.__setattr__(
            self,
            "depth",
            _code_int(self.depth, "depth", 0, MAX_IMPACT_DEPTH + 1),
        )


@dataclass(frozen=True, slots=True)
class ImpactEdgeVisit:
    edge_id: str
    traversal_from: NodeRef
    traversal_to: NodeRef
    source_depth: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "edge_id", _code_sha(self.edge_id, "edge_id"))
        if not isinstance(self.traversal_from, NodeRef) or not isinstance(self.traversal_to, NodeRef):
            raise ValidationError("traversal", "must use NodeRef endpoints")
        object.__setattr__(
            self,
            "source_depth",
            _code_int(self.source_depth, "source_depth", 0, MAX_IMPACT_DEPTH),
        )


@_code_function_guard
def impact_omission_sha256(
    *,
    reason: str,
    first_candidate: ImpactCandidate,
    omitted_count: int,
) -> str:
    reason_value = _code_graph_choice(reason, "reason", _IMPACT_OMISSION_REASON_VALUES)
    if not isinstance(first_candidate, ImpactCandidate):
        raise ValidationError("first_candidate", "must be an ImpactCandidate")
    count = _code_int(omitted_count, "omitted_count", 1, _MAX_IMPACT_CANDIDATES)
    return _code_digest(
        {
            "first_candidate": _impact_candidate_value(first_candidate),
            "omitted_count": count,
            "reason": reason_value,
        }
    )


@dataclass(frozen=True, slots=True)
class ImpactOmission:
    reason: str
    first_candidate: ImpactCandidate
    omitted_count: int
    omission_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "reason",
            _code_graph_choice(self.reason, "reason", _IMPACT_OMISSION_REASON_VALUES),
        )
        if not isinstance(self.first_candidate, ImpactCandidate):
            raise ValidationError("first_candidate", "must be an ImpactCandidate")
        expected_kind = (
            ImpactCandidateKind.NODE.value
            if self.reason == ImpactOmissionReason.NODE_LIMIT.value
            else ImpactCandidateKind.EDGE.value
        )
        if self.first_candidate.candidate_kind != expected_kind:
            raise ValidationError("first_candidate", "does not match the omission reason")
        object.__setattr__(
            self,
            "omitted_count",
            _code_int(self.omitted_count, "omitted_count", 1, _MAX_IMPACT_CANDIDATES),
        )
        object.__setattr__(self, "omission_sha256", _code_sha(self.omission_sha256, "omission_sha256"))
        expected = impact_omission_sha256(
            reason=self.reason,
            first_candidate=self.first_candidate,
            omitted_count=self.omitted_count,
        )
        if self.omission_sha256 != expected:
            raise ValidationError("omission_sha256", "does not match the impact omission")


def _impact_result_value(
    *,
    operation_task_id: str,
    graph_build_id: str,
    graph_sha256: str,
    roots: tuple[NodeRef, ...],
    direction: str,
    edge_kinds: tuple[str, ...],
    max_depth: int,
    max_nodes: int,
    max_edges: int,
    visited_nodes: tuple[ImpactCandidate, ...],
    traversed_edges: tuple[ImpactEdgeVisit, ...],
    omissions: tuple[ImpactOmission, ...],
    candidate_count: int,
) -> dict[str, object]:
    return {
        "candidate_count": candidate_count,
        "direction": direction,
        "edge_kinds": list(edge_kinds),
        "graph_build_id": graph_build_id,
        "graph_sha256": graph_sha256,
        "max_depth": max_depth,
        "max_edges": max_edges,
        "max_nodes": max_nodes,
        "omissions": [_impact_omission_value(item) for item in omissions],
        "operation_task_id": operation_task_id,
        "roots": [_code_graph_node_value(root) for root in roots],
        "traversed_edges": [_impact_edge_visit_value(item) for item in traversed_edges],
        "visited_nodes": [_impact_candidate_value(item) for item in visited_nodes],
    }


@_code_function_guard
def impact_result_sha256(
    *,
    operation_task_id: str,
    graph_build_id: str,
    graph_sha256: str,
    roots: tuple[NodeRef, ...],
    direction: str,
    edge_kinds: tuple[str, ...],
    max_depth: int,
    max_nodes: int,
    max_edges: int,
    visited_nodes: tuple[ImpactCandidate, ...],
    traversed_edges: tuple[ImpactEdgeVisit, ...],
    omissions: tuple[ImpactOmission, ...],
    candidate_count: int,
) -> str:
    request = ImpactAnalysisRequest(
        operation_task_id,
        graph_build_id,
        graph_sha256,
        roots,
        direction,
        edge_kinds,
        max_depth,
        max_nodes,
        max_edges,
    )
    if not isinstance(visited_nodes, tuple):
        raise ValidationError("visited_nodes", "must be a tuple of ImpactCandidate")
    if tuple.__len__(visited_nodes) > request.max_nodes - len(request.roots):
        raise ValidationError("visited_nodes", "contains too many values")
    visited_node_values = tuple(tuple.__iter__(visited_nodes))
    if not all(isinstance(item, ImpactCandidate) for item in visited_node_values):
        raise ValidationError("visited_nodes", "must be a tuple of ImpactCandidate")
    if not isinstance(traversed_edges, tuple):
        raise ValidationError("traversed_edges", "must be a tuple of ImpactEdgeVisit")
    if tuple.__len__(traversed_edges) > request.max_edges:
        raise ValidationError("traversed_edges", "contains too many values")
    traversed_edge_values = tuple(tuple.__iter__(traversed_edges))
    if not all(isinstance(item, ImpactEdgeVisit) for item in traversed_edge_values):
        raise ValidationError("traversed_edges", "must be a tuple of ImpactEdgeVisit")
    if not isinstance(omissions, tuple):
        raise ValidationError("omissions", "must be a tuple of ImpactOmission")
    if tuple.__len__(omissions) > len(_IMPACT_OMISSION_REASON_VALUES):
        raise ValidationError("omissions", "contains too many values")
    omission_values = tuple(tuple.__iter__(omissions))
    if not all(isinstance(item, ImpactOmission) for item in omission_values):
        raise ValidationError("omissions", "must be a tuple of ImpactOmission")
    count = _code_int(candidate_count, "candidate_count", 0, _MAX_IMPACT_CANDIDATES)
    return _code_digest(
        _impact_result_value(
            operation_task_id=request.operation_task_id,
            graph_build_id=request.graph_build_id,
            graph_sha256=request.graph_sha256,
            roots=request.roots,
            direction=request.direction,
            edge_kinds=request.edge_kinds,
            max_depth=request.max_depth,
            max_nodes=request.max_nodes,
            max_edges=request.max_edges,
            visited_nodes=visited_node_values,
            traversed_edges=traversed_edge_values,
            omissions=omission_values,
            candidate_count=count,
        )
    )


@dataclass(frozen=True, slots=True)
class ImpactResult:
    operation_task_id: str
    graph_build_id: str
    graph_sha256: str
    roots: tuple[NodeRef, ...]
    direction: str
    edge_kinds: tuple[str, ...]
    max_depth: int
    max_nodes: int
    max_edges: int
    visited_nodes: tuple[ImpactCandidate, ...]
    traversed_edges: tuple[ImpactEdgeVisit, ...]
    omissions: tuple[ImpactOmission, ...]
    candidate_count: int
    result_sha256: str

    def __post_init__(self) -> None:
        request = ImpactAnalysisRequest(
            self.operation_task_id,
            self.graph_build_id,
            self.graph_sha256,
            self.roots,
            self.direction,
            self.edge_kinds,
            self.max_depth,
            self.max_nodes,
            self.max_edges,
        )
        for field_name in (
            "operation_task_id", "graph_build_id", "graph_sha256", "roots",
            "direction", "edge_kinds", "max_depth", "max_nodes", "max_edges",
        ):
            object.__setattr__(self, field_name, getattr(request, field_name))
        if not isinstance(self.visited_nodes, tuple):
            raise ValidationError("visited_nodes", "must be a tuple of ImpactCandidate")
        if tuple.__len__(self.visited_nodes) > self.max_nodes - len(self.roots):
            raise ValidationError("visited_nodes", "contains too many values")
        visited_nodes = tuple(tuple.__iter__(self.visited_nodes))
        if not all(isinstance(item, ImpactCandidate) for item in visited_nodes):
            raise ValidationError("visited_nodes", "must be a tuple of ImpactCandidate")
        object.__setattr__(self, "visited_nodes", visited_nodes)
        if any(item.candidate_kind != ImpactCandidateKind.NODE.value or item.depth == 0 for item in self.visited_nodes):
            raise ValidationError("visited_nodes", "must contain only non-root node candidates")
        if tuple(sorted(self.visited_nodes, key=lambda item: (item.depth, *_impact_node_sort_key(cast(NodeRef, item.candidate_id))))) != self.visited_nodes:
            raise ValidationError("visited_nodes", "must use canonical impact order")
        visited_ids = tuple(_impact_node_sort_key(cast(NodeRef, item.candidate_id)) for item in self.visited_nodes)
        if len(set(visited_ids)) != len(visited_ids) or any(NodeRef(*identity) in self.roots for identity in visited_ids):
            raise ValidationError("visited_nodes", "must be unique and exclude roots")
        if any(item.depth > self.max_depth for item in self.visited_nodes):
            raise ValidationError("visited_nodes", "must fit the requested depth")
        admitted_depths = {
            _impact_node_sort_key(root): 0
            for root in self.roots
        }
        admitted_depths.update(
            {
                _impact_node_sort_key(cast(NodeRef, item.candidate_id)): item.depth
                for item in self.visited_nodes
            }
        )
        if not isinstance(self.traversed_edges, tuple):
            raise ValidationError("traversed_edges", "must be a tuple of ImpactEdgeVisit")
        if tuple.__len__(self.traversed_edges) > self.max_edges:
            raise ValidationError("traversed_edges", "contains too many values")
        traversed_edges = tuple(tuple.__iter__(self.traversed_edges))
        if not all(isinstance(item, ImpactEdgeVisit) for item in traversed_edges):
            raise ValidationError("traversed_edges", "must be a tuple of ImpactEdgeVisit")
        object.__setattr__(self, "traversed_edges", traversed_edges)
        if len({item.edge_id for item in self.traversed_edges}) != len(self.traversed_edges):
            raise ValidationError("traversed_edges", "must not repeat edges")
        if any(item.source_depth + 1 > self.max_depth for item in self.traversed_edges):
            raise ValidationError("traversed_edges", "must fit the requested depth")
        traversal_source_order = tuple(
            (item.source_depth, *_impact_node_sort_key(item.traversal_from))
            for item in self.traversed_edges
        )
        if tuple(sorted(traversal_source_order)) != traversal_source_order:
            raise ValidationError("traversed_edges", "must use canonical frontier-source order")
        if any(
            admitted_depths.get(_impact_node_sort_key(item.traversal_from))
            != item.source_depth
            for item in self.traversed_edges
        ):
            raise ValidationError("traversed_edges", "must originate from an admitted node at its exact depth")
        root_ids = {_impact_node_sort_key(root) for root in self.roots}
        reached_min_depths: dict[tuple[str, str], int] = {}
        for item in self.traversed_edges:
            identity = _impact_node_sort_key(item.traversal_to)
            if identity in root_ids:
                continue
            candidate_depth = item.source_depth + 1
            prior_depth = reached_min_depths.get(identity)
            if prior_depth is None or candidate_depth < prior_depth:
                reached_min_depths[identity] = candidate_depth
        visited_depths = {
            _impact_node_sort_key(cast(NodeRef, item.candidate_id)): item.depth
            for item in self.visited_nodes
        }
        if any(
            reached_min_depths.get(identity) != depth
            for identity, depth in visited_depths.items()
        ):
            raise ValidationError("visited_nodes", "must use the first admitted reach depth")
        missing_node_candidates = tuple(
            ImpactCandidate(
                ImpactCandidateKind.NODE.value,
                NodeRef(*identity),
                depth,
            )
            for identity, depth in reached_min_depths.items()
            if identity not in visited_depths
        )
        if len(self.roots) + len(self.visited_nodes) > self.max_nodes or len(self.traversed_edges) > self.max_edges:
            raise ValidationError("impact", "admitted facts exceed request limits")
        if not isinstance(self.omissions, tuple):
            raise ValidationError("omissions", "must be a tuple of ImpactOmission")
        if tuple.__len__(self.omissions) > len(_IMPACT_OMISSION_REASON_VALUES):
            raise ValidationError("omissions", "contains too many values")
        omissions = tuple(tuple.__iter__(self.omissions))
        if not all(isinstance(item, ImpactOmission) for item in omissions):
            raise ValidationError("omissions", "must be a tuple of ImpactOmission")
        object.__setattr__(self, "omissions", omissions)
        omission_order = tuple(_IMPACT_OMISSION_REASON_ORDER[item.reason] for item in self.omissions)
        if tuple(sorted(omission_order)) != omission_order or len(set(omission_order)) != len(omission_order):
            raise ValidationError("omissions", "must use the fixed unique reason order")
        node_omission = next(
            (
                item
                for item in self.omissions
                if item.reason == ImpactOmissionReason.NODE_LIMIT.value
            ),
            None,
        )
        if missing_node_candidates:
            if node_omission is None:
                raise ValidationError("visited_nodes", "must include every admitted destination")
            if node_omission.omitted_count != len(missing_node_candidates):
                raise ValidationError("omissions", "node omission count does not match rejected destinations")
            expected_first_node = min(missing_node_candidates, key=_impact_candidate_sort_key)
            if node_omission.first_candidate != expected_first_node:
                raise ValidationError("omissions", "node omission first candidate is not canonical")
        elif node_omission is not None:
            raise ValidationError("omissions", "node omission has no rejected destination")
        object.__setattr__(
            self,
            "candidate_count",
            _code_int(self.candidate_count, "candidate_count", 0, _MAX_IMPACT_CANDIDATES),
        )
        examined_count = (
            len(self.visited_nodes)
            + len(self.traversed_edges)
            + sum(item.omitted_count for item in self.omissions)
        )
        if self.candidate_count != examined_count:
            raise ValidationError("candidate_count", "must equal all admitted and rejected candidates")
        for omission in self.omissions:
            if omission.first_candidate.depth < 1:
                raise ValidationError("omissions", "candidate depth must follow an admitted source")
            if (
                omission.reason == ImpactOmissionReason.DEPTH_LIMIT.value
                and omission.first_candidate.depth != self.max_depth + 1
            ) or (
                omission.reason != ImpactOmissionReason.DEPTH_LIMIT.value
                and omission.first_candidate.depth > self.max_depth
            ):
                raise ValidationError("omissions", "does not match the requested depth")
            if (
                omission.reason == ImpactOmissionReason.EDGE_LIMIT.value
                and len(self.traversed_edges) != self.max_edges
            ):
                raise ValidationError("omissions", "edge limit omission requires a saturated edge result")
            if (
                omission.reason == ImpactOmissionReason.NODE_LIMIT.value
                and len(self.roots) + len(self.visited_nodes) != self.max_nodes
            ):
                raise ValidationError("omissions", "node limit omission requires a saturated node result")
        object.__setattr__(self, "result_sha256", _code_sha(self.result_sha256, "result_sha256"))
        expected = impact_result_sha256(
            operation_task_id=self.operation_task_id,
            graph_build_id=self.graph_build_id,
            graph_sha256=self.graph_sha256,
            roots=self.roots,
            direction=self.direction,
            edge_kinds=self.edge_kinds,
            max_depth=self.max_depth,
            max_nodes=self.max_nodes,
            max_edges=self.max_edges,
            visited_nodes=self.visited_nodes,
            traversed_edges=self.traversed_edges,
            omissions=self.omissions,
            candidate_count=self.candidate_count,
        )
        if self.result_sha256 != expected:
            raise ValidationError("result_sha256", "does not match the impact result")


# ---------------------------------------------------------------------------
# V3.3 deterministic mechanical code context
# ---------------------------------------------------------------------------


class CodeContextKind(str, Enum):
    ROOT = "root"
    FILE_NODE = "file_node"
    SYMBOL = "symbol"
    RELATIONSHIP = "relationship"
    FILE_SPAN = "file_span"


class CodeContextOmissionReason(str, Enum):
    ITEM_LIMIT = "item_limit"
    BYTE_LIMIT = "byte_limit"


_CODE_CONTEXT_KIND_VALUES = frozenset(item.value for item in CodeContextKind)
_CODE_CONTEXT_NODE_KIND_VALUES = frozenset(
    {
        CodeContextKind.ROOT.value,
        CodeContextKind.FILE_NODE.value,
        CodeContextKind.SYMBOL.value,
    }
)
_CODE_CONTEXT_OMISSION_REASON_VALUES = frozenset(
    item.value for item in CodeContextOmissionReason
)


def _code_context_span(
    start_line: object,
    start_col_utf8: object,
    end_line: object,
    end_col_utf8: object,
    field: str = "span",
) -> tuple[int, int, int, int] | None:
    values = (start_line, start_col_utf8, end_line, end_col_utf8)
    if all(value is None for value in values):
        return None
    if any(value is None for value in values):
        raise ValidationError(field, "must be either a complete span or all null")
    return _code_graph_span(*values, field)


def _code_context_span_value(
    span: tuple[int, int, int, int] | None,
) -> list[int] | None:
    return None if span is None else list(span)


def _code_context_span_from_value(
    value: object,
    field: str = "span",
) -> tuple[int, int, int, int] | None:
    if value is None:
        return None
    if type(value) is not list or len(value) != 4:
        raise ValidationError(field, "must be a four-coordinate JSON span or null")
    return _code_graph_span(*value, field)


def _code_context_candidate_id_value(
    candidate_kind: str,
    candidate_id: NodeRef | str,
) -> object:
    if candidate_kind in _CODE_CONTEXT_NODE_KIND_VALUES:
        if not isinstance(candidate_id, NodeRef):
            raise ValidationError("candidate_id", "must be a NodeRef for a node fact")
        if (
            candidate_kind == CodeContextKind.FILE_NODE.value
            and candidate_id.node_kind != CodeNodeKind.FILE.value
        ) or (
            candidate_kind == CodeContextKind.SYMBOL.value
            and candidate_id.node_kind != CodeNodeKind.SYMBOL.value
        ):
            raise ValidationError("candidate_id", "node kind does not match the context tag")
        return _code_graph_node_value(candidate_id)
    return _code_sha(candidate_id, "candidate_id")


@_code_function_guard
def code_context_span_id(
    *,
    file_id: str,
    start_line: int,
    start_col_utf8: int,
    end_line: int,
    end_col_utf8: int,
) -> str:
    span = _code_graph_span(
        start_line,
        start_col_utf8,
        end_line,
        end_col_utf8,
    )
    return _code_digest(
        {
            "end_col_utf8": span[3],
            "end_line": span[2],
            "file_id": _code_sha(file_id, "file_id"),
            "start_col_utf8": span[1],
            "start_line": span[0],
        }
    )


@dataclass(frozen=True, slots=True)
class CodeContextRequest:
    operation_task_id: str
    graph_build_id: str
    graph_sha256: str
    roots: tuple[NodeRef, ...]
    impact_result: ImpactResult | None
    explicit_symbol_ids: tuple[str, ...] | None
    max_items: int
    max_bytes: int

    @_code_input_guard
    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "operation_task_id",
            _code_uuid(self.operation_task_id, "operation_task_id"),
        )
        object.__setattr__(
            self,
            "graph_build_id",
            _code_uuid(self.graph_build_id, "graph_build_id"),
        )
        object.__setattr__(
            self,
            "graph_sha256",
            _code_sha(self.graph_sha256, "graph_sha256"),
        )
        if not isinstance(self.roots, tuple):
            raise ValidationError("roots", "must be a nonempty tuple of NodeRef")
        root_count = tuple.__len__(self.roots)
        if root_count > MAX_CONTEXT_CANDIDATES:
            raise CodeSnapshotError(
                CodeFailureCode.CONTEXT_LIMIT,
                "code context roots exceed the candidate bound",
            )
        if root_count < 1:
            raise ValidationError("roots", "must be a nonempty tuple of NodeRef")
        roots = tuple(tuple.__iter__(self.roots))
        if not all(isinstance(root, NodeRef) for root in roots):
            raise ValidationError("roots", "must be a tuple of NodeRef")
        identities = tuple(_impact_node_sort_key(root) for root in roots)
        if len(set(identities)) != len(identities):
            raise ValidationError("roots", "must not contain duplicate nodes")
        object.__setattr__(self, "roots", roots)

        has_impact = self.impact_result is not None
        has_explicit = self.explicit_symbol_ids is not None
        if has_impact == has_explicit:
            raise ValidationError(
                "selection",
                "exactly one of impact_result and explicit_symbol_ids is required",
            )
        if has_impact:
            if type(self.impact_result) is not ImpactResult:
                raise ValidationError("impact_result", "must be an exact ImpactResult")
            assert self.impact_result is not None
            if (
                self.impact_result.operation_task_id != self.operation_task_id
                or self.impact_result.graph_build_id != self.graph_build_id
                or self.impact_result.graph_sha256 != self.graph_sha256
                or self.impact_result.roots != self.roots
            ):
                raise CodeSnapshotError(
                    CodeFailureCode.IMPACT_RESULT_MISMATCH,
                    "impact result binding differs from the context request",
                )
        else:
            assert self.explicit_symbol_ids is not None
            if not isinstance(self.explicit_symbol_ids, tuple):
                raise ValidationError("explicit_symbol_ids", "must be a sorted tuple")
            explicit_count = tuple.__len__(self.explicit_symbol_ids)
            if explicit_count > MAX_CONTEXT_CANDIDATES:
                raise CodeSnapshotError(
                    CodeFailureCode.CONTEXT_LIMIT,
                    "explicit symbols exceed the candidate bound",
                )
            explicit_symbol_ids = tuple(tuple.__iter__(self.explicit_symbol_ids))
            normalized = tuple(
                _code_sha(symbol_id, "explicit_symbol_ids")
                for symbol_id in explicit_symbol_ids
            )
            if normalized != tuple(sorted(normalized)) or len(set(normalized)) != len(normalized):
                raise ValidationError(
                    "explicit_symbol_ids",
                    "must be a sorted tuple without duplicates",
                )
            object.__setattr__(self, "explicit_symbol_ids", normalized)

        for field_name, value, maximum in (
            ("max_items", self.max_items, MAX_CONTEXT_ITEMS),
            ("max_bytes", self.max_bytes, MAX_CONTEXT_BYTES),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
                raise CodeSnapshotError(
                    CodeFailureCode.CONTEXT_LIMIT,
                    "code context request limit is invalid",
                )
            object.__setattr__(self, field_name, value)


@dataclass(frozen=True, slots=True)
class CodeContextCandidate:
    candidate_kind: str
    candidate_id: NodeRef | str
    ordinal: int
    fact_type: str
    node_kind: str | None
    file_path: str
    start_line: int | None
    start_col_utf8: int | None
    end_line: int | None
    end_col_utf8: int | None
    fact_sha256: str

    def __post_init__(self) -> None:
        candidate_kind = _code_graph_choice(
            self.candidate_kind,
            "candidate_kind",
            _CODE_CONTEXT_KIND_VALUES,
        )
        fact_type = _code_graph_choice(
            self.fact_type,
            "fact_type",
            _CODE_CONTEXT_KIND_VALUES,
        )
        if candidate_kind != fact_type:
            raise ValidationError("fact_type", "must match candidate_kind")
        object.__setattr__(self, "candidate_kind", candidate_kind)
        object.__setattr__(self, "fact_type", fact_type)
        if candidate_kind in _CODE_CONTEXT_NODE_KIND_VALUES:
            if not isinstance(self.candidate_id, NodeRef):
                raise ValidationError("candidate_id", "must be a NodeRef for a node fact")
            node_kind = _code_graph_choice(
                self.node_kind,
                "node_kind",
                _CODE_NODE_KIND_VALUES,
            )
            if node_kind != self.candidate_id.node_kind:
                raise ValidationError("node_kind", "must match the candidate node")
            object.__setattr__(self, "node_kind", node_kind)
        else:
            object.__setattr__(
                self,
                "candidate_id",
                _code_sha(self.candidate_id, "candidate_id"),
            )
            if self.node_kind is not None:
                raise ValidationError("node_kind", "must be null for a non-node fact")
        object.__setattr__(
            self,
            "ordinal",
            _code_int(self.ordinal, "ordinal", 0, MAX_CONTEXT_CANDIDATES - 1),
        )
        object.__setattr__(self, "file_path", _code_path(self.file_path, "file_path"))
        span = _code_context_span(
            self.start_line,
            self.start_col_utf8,
            self.end_line,
            self.end_col_utf8,
        )
        if candidate_kind == CodeContextKind.FILE_NODE.value:
            if self.node_kind != CodeNodeKind.FILE.value or span is not None:
                raise ValidationError("span", "file-node facts require a file node and null span")
        elif candidate_kind == CodeContextKind.ROOT.value:
            if (self.node_kind == CodeNodeKind.FILE.value) != (span is None):
                raise ValidationError("span", "root span must match the root node kind")
        elif candidate_kind == CodeContextKind.SYMBOL.value:
            if self.node_kind != CodeNodeKind.SYMBOL.value or span is None:
                raise ValidationError("span", "symbol facts require a symbol node and span")
        elif candidate_kind in {
            CodeContextKind.RELATIONSHIP.value,
            CodeContextKind.FILE_SPAN.value,
        } and span is None:
            raise ValidationError("span", "the context fact requires a non-null span")
        if span is not None:
            object.__setattr__(self, "start_line", span[0])
            object.__setattr__(self, "start_col_utf8", span[1])
            object.__setattr__(self, "end_line", span[2])
            object.__setattr__(self, "end_col_utf8", span[3])
        object.__setattr__(
            self,
            "fact_sha256",
            _code_sha(self.fact_sha256, "fact_sha256"),
        )


def _code_context_fact_payload(
    *,
    item_kind: str,
    fact_json: object,
    fact_sha256: object,
) -> dict[str, object]:
    fact_text = _code_text(fact_json, "fact_json", MAX_LOOKUP_BYTES)
    try:
        payload = json.loads(fact_text)
    except (json.JSONDecodeError, RecursionError, OverflowError):
        raise ValidationError("fact_json", "must be canonical JSON") from None
    if type(payload) is not dict or _code_canonical_json(payload) != fact_text:
        raise ValidationError("fact_json", "must be a canonical JSON object")
    digest = _code_sha(fact_sha256, "fact_sha256")
    if hashlib.sha256(fact_text.encode("utf-8")).hexdigest() != digest:
        raise ValidationError("fact_sha256", "must match fact_json")
    if (
        type(payload.get("fact_schema_version")) is not int
        or payload.get("fact_schema_version") != CODE_CONTEXT_FACT_SCHEMA_VERSION
        or payload.get("fact_type") != item_kind
    ):
        raise ValidationError("fact_json", "has the wrong fact schema or tag")
    return cast(dict[str, object], payload)


def _code_context_node_from_value(value: object, field: str) -> NodeRef:
    if type(value) is not dict or set(value) != {"node_id", "node_kind"}:
        raise ValidationError(field, "must be an exact NodeRef object")
    return NodeRef(value["node_kind"], value["node_id"])


def _code_context_validate_symbol_fact(payload: dict[str, object]) -> tuple[
    str,
    str,
    str,
    str | None,
    tuple[int, int, int, int],
    str,
]:
    expected_keys = {
        "fact_schema_version",
        "fact_type",
        "symbol_id",
        "file_id",
        "kind",
        "qualified_name",
        "parent_symbol_id",
        "span",
        "symbol_sha256",
    }
    if set(payload) != expected_keys:
        raise ValidationError("fact_json", "has the wrong symbol fact fields")
    symbol_id = _code_sha(payload["symbol_id"], "fact.symbol_id")
    file_id = _code_sha(payload["file_id"], "fact.file_id")
    kind = _code_graph_choice(payload["kind"], "fact.kind", _CODE_SYMBOL_KIND_VALUES)
    qualified_name = _code_graph_qualified_name(
        payload["qualified_name"],
        "fact.qualified_name",
    )
    parent_symbol_id = _code_graph_optional_sha(
        payload["parent_symbol_id"],
        "fact.parent_symbol_id",
    )
    _code_graph_validate_symbol_shape(
        kind=kind,
        qualified_name=qualified_name,
        parent_symbol_id=parent_symbol_id,
    )
    span = _code_context_span_from_value(payload["span"], "fact.span")
    if span is None:
        raise ValidationError("fact.span", "symbol facts require a span")
    symbol_sha256 = _code_sha(payload["symbol_sha256"], "fact.symbol_sha256")
    expected_sha256 = _code_digest(
        {
            "file_id": file_id,
            "kind": kind,
            "parent_symbol_id": parent_symbol_id,
            "qualified_name": qualified_name,
            "span": list(span),
            "symbol_id": symbol_id,
            "symbol_row_schema_version": CODE_GRAPH_ROW_SCHEMA_VERSION,
        }
    )
    if symbol_sha256 != expected_sha256:
        raise ValidationError("fact.symbol_sha256", "does not match the symbol fact")
    return symbol_id, file_id, kind, parent_symbol_id, span, symbol_sha256


def _code_context_validate_edge_fact(payload: dict[str, object]) -> tuple[
    str,
    NodeRef,
    NodeRef,
    NodeRef,
    NodeRef,
    str,
    tuple[int, int, int, int],
    str,
]:
    expected_keys = {
        "fact_schema_version",
        "fact_type",
        "edge_id",
        "kind",
        "persisted_source_node",
        "persisted_destination_node",
        "traversal_from",
        "traversal_to",
        "direction",
        "source_file_id",
        "span",
        "certainty",
        "edge_sha256",
    }
    if set(payload) != expected_keys:
        raise ValidationError("fact_json", "has the wrong relationship fact fields")
    edge_id = _code_sha(payload["edge_id"], "fact.edge_id")
    kind = _code_graph_choice(payload["kind"], "fact.kind", _CODE_EDGE_KIND_VALUES)
    source_node = _code_context_node_from_value(
        payload["persisted_source_node"],
        "fact.persisted_source_node",
    )
    destination_node = _code_context_node_from_value(
        payload["persisted_destination_node"],
        "fact.persisted_destination_node",
    )
    traversal_from = _code_context_node_from_value(
        payload["traversal_from"],
        "fact.traversal_from",
    )
    traversal_to = _code_context_node_from_value(
        payload["traversal_to"],
        "fact.traversal_to",
    )
    direction = payload["direction"]
    if direction not in {
        ImpactDirection.FORWARD.value,
        ImpactDirection.REVERSE.value,
        "none",
    }:
        raise ValidationError("fact.direction", "must be a finite traversal direction")
    if direction in {ImpactDirection.FORWARD.value, "none"}:
        expected_traversal = (source_node, destination_node)
    else:
        expected_traversal = (destination_node, source_node)
    if (traversal_from, traversal_to) != expected_traversal:
        raise ValidationError("fact.traversal", "does not match the declared direction")
    source_file_id = _code_sha(payload["source_file_id"], "fact.source_file_id")
    span = _code_context_span_from_value(payload["span"], "fact.span")
    if span is None:
        raise ValidationError("fact.span", "relationship facts require a span")
    if payload["certainty"] != "syntactic":
        raise ValidationError("fact.certainty", "must be syntactic")
    _code_graph_validate_edge_endpoints(
        kind=kind,
        source_node=source_node,
        destination_node=destination_node,
        source_file_id=source_file_id,
    )
    edge_sha256 = _code_sha(payload["edge_sha256"], "fact.edge_sha256")
    expected_sha256 = _code_digest(
        {
            "certainty": "syntactic",
            "destination_node": _code_graph_node_value(destination_node),
            "edge_id": edge_id,
            "edge_row_schema_version": CODE_GRAPH_ROW_SCHEMA_VERSION,
            "kind": kind,
            "source_file_id": source_file_id,
            "source_node": _code_graph_node_value(source_node),
            "span": list(span),
        }
    )
    if edge_sha256 != expected_sha256:
        raise ValidationError("fact.edge_sha256", "does not match the relationship fact")
    return (
        edge_id,
        source_node,
        destination_node,
        traversal_from,
        traversal_to,
        source_file_id,
        span,
        edge_sha256,
    )


@dataclass(frozen=True, slots=True)
class CodeContextItem:
    """Base for the exact tagged V3.3 context item wire variants."""

    item_kind: str
    fact_json: str
    fact_sha256: str

    def __post_init__(self) -> None:
        if type(self) is CodeContextItem:
            raise ValidationError("item_kind", "must use an exact context item variant")
        item_kind = _code_graph_choice(
            self.item_kind,
            "item_kind",
            _CODE_CONTEXT_KIND_VALUES,
        )
        object.__setattr__(self, "item_kind", item_kind)
        fact_json = _code_text(self.fact_json, "fact_json", MAX_LOOKUP_BYTES)
        fact_sha256 = _code_sha(self.fact_sha256, "fact_sha256")
        _code_context_fact_payload(
            item_kind=item_kind,
            fact_json=fact_json,
            fact_sha256=fact_sha256,
        )
        object.__setattr__(self, "fact_json", fact_json)
        object.__setattr__(self, "fact_sha256", fact_sha256)


@dataclass(frozen=True, slots=True)
class _CodeContextNodeItem(CodeContextItem):
    node_kind: str
    node_id: str
    file_path: str
    start_line: int | None
    start_col_utf8: int | None
    end_line: int | None
    end_col_utf8: int | None

    def __post_init__(self) -> None:
        CodeContextItem.__post_init__(self)
        if self.item_kind not in _CODE_CONTEXT_NODE_KIND_VALUES:
            raise ValidationError("item_kind", "must be a node context tag")
        node_kind = _code_graph_choice(
            self.node_kind,
            "node_kind",
            _CODE_NODE_KIND_VALUES,
        )
        node_id = _code_sha(self.node_id, "node_id")
        file_path = _code_path(self.file_path, "file_path")
        span = _code_context_span(
            self.start_line,
            self.start_col_utf8,
            self.end_line,
            self.end_col_utf8,
        )
        object.__setattr__(self, "node_kind", node_kind)
        object.__setattr__(self, "node_id", node_id)
        object.__setattr__(self, "file_path", file_path)
        if span is not None:
            object.__setattr__(self, "start_line", span[0])
            object.__setattr__(self, "start_col_utf8", span[1])
            object.__setattr__(self, "end_line", span[2])
            object.__setattr__(self, "end_col_utf8", span[3])

        payload = _code_context_fact_payload(
            item_kind=self.item_kind,
            fact_json=self.fact_json,
            fact_sha256=self.fact_sha256,
        )
        if self.item_kind in {
            CodeContextKind.ROOT.value,
            CodeContextKind.FILE_NODE.value,
        }:
            expected_keys = {
                "fact_schema_version",
                "fact_type",
                "node_kind",
                "node_id",
                "file_id",
                "file_path",
                "span",
            }
            if set(payload) != expected_keys:
                raise ValidationError("fact_json", "has the wrong node fact fields")
            fact_node_kind = _code_graph_choice(
                payload["node_kind"],
                "fact.node_kind",
                _CODE_NODE_KIND_VALUES,
            )
            fact_node_id = _code_sha(payload["node_id"], "fact.node_id")
            fact_file_id = _code_sha(payload["file_id"], "fact.file_id")
            fact_file_path = _code_path(payload["file_path"], "fact.file_path")
            fact_span = _code_context_span_from_value(payload["span"], "fact.span")
            if (
                fact_node_kind != node_kind
                or fact_node_id != node_id
                or fact_file_path != file_path
                or fact_span != span
            ):
                raise ValidationError("fact_json", "does not match the outer node item")
            if fact_node_kind == CodeNodeKind.FILE.value:
                if fact_node_id != fact_file_id or fact_span is not None:
                    raise ValidationError("fact_json", "file node identity or span differs")
            elif fact_span is None:
                raise ValidationError("fact_json", "symbol roots require a span")
            if self.item_kind == CodeContextKind.FILE_NODE.value and fact_node_kind != CodeNodeKind.FILE.value:
                raise ValidationError("item_kind", "file_node requires a file NodeRef")
        else:
            if node_kind != CodeNodeKind.SYMBOL.value or span is None:
                raise ValidationError("item_kind", "symbol items require a symbol node and span")
            symbol_id, _, _, _, fact_span, _ = _code_context_validate_symbol_fact(payload)
            if symbol_id != node_id or fact_span != span:
                raise ValidationError("fact_json", "does not match the outer symbol item")


@dataclass(frozen=True, slots=True)
class _CodeContextRelationshipItem(CodeContextItem):
    edge_id: str
    source_node: NodeRef
    destination_node: NodeRef
    file_path: str
    start_line: int
    start_col_utf8: int
    end_line: int
    end_col_utf8: int

    def __post_init__(self) -> None:
        CodeContextItem.__post_init__(self)
        if self.item_kind != CodeContextKind.RELATIONSHIP.value:
            raise ValidationError("item_kind", "must be relationship")
        edge_id = _code_sha(self.edge_id, "edge_id")
        if not isinstance(self.source_node, NodeRef) or not isinstance(self.destination_node, NodeRef):
            raise ValidationError("node", "relationship endpoints must be NodeRef values")
        file_path = _code_path(self.file_path, "file_path")
        span = _code_graph_span(
            self.start_line,
            self.start_col_utf8,
            self.end_line,
            self.end_col_utf8,
        )
        object.__setattr__(self, "edge_id", edge_id)
        object.__setattr__(self, "file_path", file_path)
        object.__setattr__(self, "start_line", span[0])
        object.__setattr__(self, "start_col_utf8", span[1])
        object.__setattr__(self, "end_line", span[2])
        object.__setattr__(self, "end_col_utf8", span[3])
        payload = _code_context_fact_payload(
            item_kind=self.item_kind,
            fact_json=self.fact_json,
            fact_sha256=self.fact_sha256,
        )
        (
            fact_edge_id,
            fact_source,
            fact_destination,
            _,
            _,
            _,
            fact_span,
            _,
        ) = _code_context_validate_edge_fact(payload)
        if (
            fact_edge_id != edge_id
            or fact_source != self.source_node
            or fact_destination != self.destination_node
            or fact_span != span
        ):
            raise ValidationError("fact_json", "does not match the outer relationship item")


@dataclass(frozen=True, slots=True)
class _CodeContextFileSpanItem(CodeContextItem):
    file_id: str
    file_path: str
    start_line: int
    start_col_utf8: int
    end_line: int
    end_col_utf8: int

    def __post_init__(self) -> None:
        CodeContextItem.__post_init__(self)
        if self.item_kind != CodeContextKind.FILE_SPAN.value:
            raise ValidationError("item_kind", "must be file_span")
        file_id = _code_sha(self.file_id, "file_id")
        file_path = _code_path(self.file_path, "file_path")
        span = _code_graph_span(
            self.start_line,
            self.start_col_utf8,
            self.end_line,
            self.end_col_utf8,
        )
        object.__setattr__(self, "file_id", file_id)
        object.__setattr__(self, "file_path", file_path)
        object.__setattr__(self, "start_line", span[0])
        object.__setattr__(self, "start_col_utf8", span[1])
        object.__setattr__(self, "end_line", span[2])
        object.__setattr__(self, "end_col_utf8", span[3])
        payload = _code_context_fact_payload(
            item_kind=self.item_kind,
            fact_json=self.fact_json,
            fact_sha256=self.fact_sha256,
        )
        expected_keys = {
            "fact_schema_version",
            "fact_type",
            "file_id",
            "file_path",
            "span",
        }
        if set(payload) != expected_keys:
            raise ValidationError("fact_json", "has the wrong file-span fact fields")
        fact_file_id = _code_sha(payload["file_id"], "fact.file_id")
        fact_file_path = _code_path(payload["file_path"], "fact.file_path")
        fact_span = _code_context_span_from_value(payload["span"], "fact.span")
        if fact_file_id != file_id or fact_file_path != file_path or fact_span != span:
            raise ValidationError("fact_json", "does not match the outer file-span item")


def _code_context_item_value(item: CodeContextItem) -> dict[str, object]:
    if isinstance(item, _CodeContextNodeItem):
        return {
            "end_col_utf8": item.end_col_utf8,
            "end_line": item.end_line,
            "fact_json": item.fact_json,
            "fact_sha256": item.fact_sha256,
            "file_path": item.file_path,
            "item_kind": item.item_kind,
            "node_id": item.node_id,
            "node_kind": item.node_kind,
            "start_col_utf8": item.start_col_utf8,
            "start_line": item.start_line,
        }
    if isinstance(item, _CodeContextRelationshipItem):
        return {
            "destination_node": _code_graph_node_value(item.destination_node),
            "edge_id": item.edge_id,
            "end_col_utf8": item.end_col_utf8,
            "end_line": item.end_line,
            "fact_json": item.fact_json,
            "fact_sha256": item.fact_sha256,
            "file_path": item.file_path,
            "item_kind": item.item_kind,
            "source_node": _code_graph_node_value(item.source_node),
            "start_col_utf8": item.start_col_utf8,
            "start_line": item.start_line,
        }
    if isinstance(item, _CodeContextFileSpanItem):
        return {
            "end_col_utf8": item.end_col_utf8,
            "end_line": item.end_line,
            "fact_json": item.fact_json,
            "fact_sha256": item.fact_sha256,
            "file_id": item.file_id,
            "file_path": item.file_path,
            "item_kind": item.item_kind,
            "start_col_utf8": item.start_col_utf8,
            "start_line": item.start_line,
        }
    raise ValidationError("items", "contains an unknown context item variant")


def _code_context_omission_unsigned_value(
    *,
    reason: str,
    first_candidate_kind: str,
    first_candidate_id: NodeRef | str,
    first_candidate_ordinal: int,
    omitted_count: int,
) -> dict[str, object]:
    return {
        "first_candidate_id": _code_context_candidate_id_value(
            first_candidate_kind,
            first_candidate_id,
        ),
        "first_candidate_kind": first_candidate_kind,
        "first_candidate_ordinal": first_candidate_ordinal,
        "omitted_count": omitted_count,
        "reason": reason,
    }


@_code_function_guard
def code_context_omission_sha256(
    *,
    reason: str,
    first_candidate_kind: str,
    first_candidate_id: NodeRef | str,
    first_candidate_ordinal: int,
    omitted_count: int,
) -> str:
    reason_value = _code_graph_choice(
        reason,
        "reason",
        _CODE_CONTEXT_OMISSION_REASON_VALUES,
    )
    candidate_kind = _code_graph_choice(
        first_candidate_kind,
        "first_candidate_kind",
        _CODE_CONTEXT_KIND_VALUES,
    )
    ordinal = _code_int(
        first_candidate_ordinal,
        "first_candidate_ordinal",
        0,
        MAX_CONTEXT_CANDIDATES - 1,
    )
    count = _code_int(
        omitted_count,
        "omitted_count",
        1,
        MAX_CONTEXT_CANDIDATES,
    )
    return _code_digest(
        _code_context_omission_unsigned_value(
            reason=reason_value,
            first_candidate_kind=candidate_kind,
            first_candidate_id=first_candidate_id,
            first_candidate_ordinal=ordinal,
            omitted_count=count,
        )
    )


@dataclass(frozen=True, slots=True)
class CodeContextOmission:
    reason: str
    first_candidate_kind: str
    first_candidate_id: NodeRef | str
    first_candidate_ordinal: int
    omitted_count: int
    omission_sha256: str

    def __post_init__(self) -> None:
        reason = _code_graph_choice(
            self.reason,
            "reason",
            _CODE_CONTEXT_OMISSION_REASON_VALUES,
        )
        candidate_kind = _code_graph_choice(
            self.first_candidate_kind,
            "first_candidate_kind",
            _CODE_CONTEXT_KIND_VALUES,
        )
        if candidate_kind in _CODE_CONTEXT_NODE_KIND_VALUES:
            if not isinstance(self.first_candidate_id, NodeRef):
                raise ValidationError("first_candidate_id", "must be a NodeRef")
            _code_context_candidate_id_value(candidate_kind, self.first_candidate_id)
        else:
            object.__setattr__(
                self,
                "first_candidate_id",
                _code_sha(self.first_candidate_id, "first_candidate_id"),
            )
        ordinal = _code_int(
            self.first_candidate_ordinal,
            "first_candidate_ordinal",
            0,
            MAX_CONTEXT_CANDIDATES - 1,
        )
        count = _code_int(
            self.omitted_count,
            "omitted_count",
            1,
            MAX_CONTEXT_CANDIDATES,
        )
        digest = _code_sha(self.omission_sha256, "omission_sha256")
        object.__setattr__(self, "reason", reason)
        object.__setattr__(self, "first_candidate_kind", candidate_kind)
        object.__setattr__(self, "first_candidate_ordinal", ordinal)
        object.__setattr__(self, "omitted_count", count)
        object.__setattr__(self, "omission_sha256", digest)
        expected = code_context_omission_sha256(
            reason=reason,
            first_candidate_kind=candidate_kind,
            first_candidate_id=self.first_candidate_id,
            first_candidate_ordinal=ordinal,
            omitted_count=count,
        )
        if digest != expected:
            raise ValidationError("omission_sha256", "does not match the context omission")


def _code_context_omission_value(omission: CodeContextOmission) -> dict[str, object]:
    value = _code_context_omission_unsigned_value(
        reason=omission.reason,
        first_candidate_kind=omission.first_candidate_kind,
        first_candidate_id=omission.first_candidate_id,
        first_candidate_ordinal=omission.first_candidate_ordinal,
        omitted_count=omission.omitted_count,
    )
    value["omission_sha256"] = omission.omission_sha256
    return value


def _code_context_packet_value(
    *,
    packet_schema_version: int,
    graph_build_id: str,
    operation_task_id: str,
    graph_sha256: str,
    roots: tuple[NodeRef, ...],
    items: tuple[CodeContextItem, ...],
    item_count: int,
    byte_count: int,
    candidate_count: int,
    omissions: tuple[CodeContextOmission, ...],
    packet_sha256: str | None,
) -> dict[str, object]:
    value: dict[str, object] = {
        "byte_count": byte_count,
        "candidate_count": candidate_count,
        "graph_build_id": graph_build_id,
        "graph_sha256": graph_sha256,
        "item_count": item_count,
        "items": [_code_context_item_value(item) for item in items],
        "omissions": [_code_context_omission_value(item) for item in omissions],
        "operation_task_id": operation_task_id,
        "packet_schema_version": packet_schema_version,
        "roots": [_code_graph_node_value(root) for root in roots],
    }
    if packet_sha256 is not None:
        value["packet_sha256"] = packet_sha256
    return value


def _code_context_fixed_byte_count(
    *,
    graph_build_id: str,
    operation_task_id: str,
    graph_sha256: str,
    roots: tuple[NodeRef, ...],
    items: tuple[CodeContextItem, ...],
    candidate_count: int,
    omissions: tuple[CodeContextOmission, ...],
) -> int:
    item_count = len(items)
    byte_count = 0
    for _ in range(16):
        value = _code_context_packet_value(
            packet_schema_version=CODE_CONTEXT_PACKET_SCHEMA_VERSION,
            graph_build_id=graph_build_id,
            operation_task_id=operation_task_id,
            graph_sha256=graph_sha256,
            roots=roots,
            items=items,
            item_count=item_count,
            byte_count=byte_count,
            candidate_count=candidate_count,
            omissions=omissions,
            packet_sha256="0" * 64,
        )
        next_count = len(_code_canonical_json(value).encode("utf-8"))
        if next_count == byte_count:
            return byte_count
        byte_count = next_count
    raise ValidationError("byte_count", "did not reach a stable packet size")


@dataclass(frozen=True, slots=True)
class CodeContextPacket:
    packet_schema_version: int
    graph_build_id: str
    operation_task_id: str
    graph_sha256: str
    roots: tuple[NodeRef, ...]
    items: tuple[CodeContextItem, ...]
    item_count: int
    byte_count: int
    candidate_count: int
    omissions: tuple[CodeContextOmission, ...]
    packet_sha256: str

    def __post_init__(self) -> None:
        if (
            isinstance(self.packet_schema_version, bool)
            or type(self.packet_schema_version) is not int
            or self.packet_schema_version != CODE_CONTEXT_PACKET_SCHEMA_VERSION
        ):
            raise ValidationError("packet_schema_version", "must be the V3.3 schema")
        object.__setattr__(
            self,
            "graph_build_id",
            _code_uuid(self.graph_build_id, "graph_build_id"),
        )
        object.__setattr__(
            self,
            "operation_task_id",
            _code_uuid(self.operation_task_id, "operation_task_id"),
        )
        object.__setattr__(
            self,
            "graph_sha256",
            _code_sha(self.graph_sha256, "graph_sha256"),
        )
        if not isinstance(self.roots, tuple):
            raise ValidationError("roots", "must be a nonempty tuple of NodeRef")
        root_count = tuple.__len__(self.roots)
        if not 1 <= root_count <= MAX_CONTEXT_CANDIDATES:
            raise ValidationError("roots", "must fit the context candidate bound")
        roots = tuple(tuple.__iter__(self.roots))
        if not all(isinstance(root, NodeRef) for root in roots):
            raise ValidationError("roots", "must be a tuple of NodeRef")
        root_ids = tuple(_impact_node_sort_key(root) for root in roots)
        if len(set(root_ids)) != len(root_ids):
            raise ValidationError("roots", "must not contain duplicate nodes")
        object.__setattr__(self, "roots", roots)

        if not isinstance(self.items, tuple):
            raise ValidationError("items", "must be a tuple of CodeContextItem")
        if tuple.__len__(self.items) > MAX_CONTEXT_ITEMS:
            raise ValidationError("items", "exceeds the context item bound")
        items = tuple(tuple.__iter__(self.items))
        if not items or not all(isinstance(item, CodeContextItem) for item in items):
            raise ValidationError("items", "must be a nonempty tuple of CodeContextItem")
        object.__setattr__(self, "items", items)
        if root_count > len(items):
            raise ValidationError("items", "must contain the mandatory root prefix")
        for ordinal, root in enumerate(roots):
            item = items[ordinal]
            if (
                not isinstance(item, _CodeContextNodeItem)
                or item.item_kind != CodeContextKind.ROOT.value
                or item.node_kind != root.node_kind
                or item.node_id != root.node_id
            ):
                raise ValidationError("items", "mandatory roots must be the exact item prefix")
        if any(item.item_kind == CodeContextKind.ROOT.value for item in items[root_count:]):
            raise ValidationError("items", "must not contain a root after the mandatory prefix")
        phase = {
            CodeContextKind.ROOT.value: 0,
            CodeContextKind.FILE_NODE.value: 1,
            CodeContextKind.SYMBOL.value: 1,
            CodeContextKind.RELATIONSHIP.value: 2,
            CodeContextKind.FILE_SPAN.value: 3,
        }
        phases = tuple(phase[item.item_kind] for item in items)
        if phases != tuple(sorted(phases)):
            raise ValidationError("items", "must use the canonical context category order")
        identities: list[tuple[object, ...]] = []
        for item in items:
            if isinstance(item, _CodeContextNodeItem):
                identity = ("node", item.node_kind, item.node_id)
            elif isinstance(item, _CodeContextRelationshipItem):
                identity = ("edge", item.edge_id)
            elif isinstance(item, _CodeContextFileSpanItem):
                identity = (
                    "span",
                    item.file_id,
                    item.start_line,
                    item.start_col_utf8,
                    item.end_line,
                    item.end_col_utf8,
                )
            else:
                raise ValidationError("items", "contains an unknown context item variant")
            identities.append(identity)
        if len(set(identities)) != len(identities):
            raise ValidationError("items", "must not contain duplicate context facts")

        item_count = _code_int(self.item_count, "item_count", 1, MAX_CONTEXT_ITEMS)
        if item_count != len(items):
            raise ValidationError("item_count", "must equal item tuple length")
        candidate_count = _code_int(
            self.candidate_count,
            "candidate_count",
            item_count,
            MAX_CONTEXT_CANDIDATES,
        )
        object.__setattr__(self, "item_count", item_count)
        object.__setattr__(self, "candidate_count", candidate_count)

        if not isinstance(self.omissions, tuple):
            raise ValidationError("omissions", "must be a tuple of CodeContextOmission")
        if tuple.__len__(self.omissions) > 1:
            raise ValidationError("omissions", "canonical prefix selection has at most one omission")
        omissions = tuple(tuple.__iter__(self.omissions))
        if not all(isinstance(item, CodeContextOmission) for item in omissions):
            raise ValidationError("omissions", "must be a tuple of CodeContextOmission")
        object.__setattr__(self, "omissions", omissions)
        omitted_count = candidate_count - item_count
        if omitted_count == 0:
            if omissions:
                raise ValidationError("omissions", "must be empty for a complete prefix")
        elif (
            len(omissions) != 1
            or omissions[0].first_candidate_ordinal != item_count
            or omissions[0].omitted_count != omitted_count
        ):
            raise ValidationError("omissions", "must close the exact omitted suffix")

        byte_count = _code_int(self.byte_count, "byte_count", 1, MAX_CONTEXT_BYTES)
        packet_sha256 = _code_sha(self.packet_sha256, "packet_sha256")
        object.__setattr__(self, "byte_count", byte_count)
        object.__setattr__(self, "packet_sha256", packet_sha256)
        unsigned_value = _code_context_packet_value(
            packet_schema_version=self.packet_schema_version,
            graph_build_id=self.graph_build_id,
            operation_task_id=self.operation_task_id,
            graph_sha256=self.graph_sha256,
            roots=self.roots,
            items=self.items,
            item_count=self.item_count,
            byte_count=self.byte_count,
            candidate_count=self.candidate_count,
            omissions=self.omissions,
            packet_sha256=None,
        )
        expected_sha256 = _code_digest(unsigned_value)
        if packet_sha256 != expected_sha256:
            raise ValidationError("packet_sha256", "does not match the code context packet")
        if len(self.canonical_json.encode("utf-8")) != byte_count:
            raise ValidationError("byte_count", "does not match the complete packet wrapper")

    @classmethod
    def create(
        cls,
        *,
        graph_build_id: str,
        operation_task_id: str,
        graph_sha256: str,
        roots: tuple[NodeRef, ...],
        items: tuple[CodeContextItem, ...],
        candidate_count: int,
        omissions: tuple[CodeContextOmission, ...],
    ) -> "CodeContextPacket":
        graph_build_id = _code_uuid(graph_build_id, "graph_build_id")
        operation_task_id = _code_uuid(operation_task_id, "operation_task_id")
        graph_sha256 = _code_sha(graph_sha256, "graph_sha256")
        if not isinstance(roots, tuple):
            raise ValidationError("roots", "must be a nonempty tuple of NodeRef")
        root_count = tuple.__len__(roots)
        if not 1 <= root_count <= MAX_CONTEXT_CANDIDATES:
            raise ValidationError("roots", "must fit the context candidate bound")
        roots = tuple(tuple.__iter__(roots))
        if not all(isinstance(root, NodeRef) for root in roots):
            raise ValidationError("roots", "must be a tuple of NodeRef")
        if not isinstance(items, tuple):
            raise ValidationError("items", "must be a tuple of CodeContextItem")
        item_count = tuple.__len__(items)
        if not 1 <= item_count <= MAX_CONTEXT_ITEMS:
            raise ValidationError("items", "must fit the context item bound")
        items = tuple(tuple.__iter__(items))
        if not all(isinstance(item, CodeContextItem) for item in items):
            raise ValidationError("items", "must be a tuple of CodeContextItem")
        if not isinstance(omissions, tuple):
            raise ValidationError("omissions", "must be a tuple of CodeContextOmission")
        if tuple.__len__(omissions) > 1:
            raise ValidationError("omissions", "canonical prefix selection has at most one omission")
        omissions = tuple(tuple.__iter__(omissions))
        if not all(isinstance(item, CodeContextOmission) for item in omissions):
            raise ValidationError("omissions", "must be a tuple of CodeContextOmission")
        candidate_count = _code_int(
            candidate_count,
            "candidate_count",
            item_count,
            MAX_CONTEXT_CANDIDATES,
        )
        byte_count = _code_context_fixed_byte_count(
            graph_build_id=graph_build_id,
            operation_task_id=operation_task_id,
            graph_sha256=graph_sha256,
            roots=roots,
            items=items,
            candidate_count=candidate_count,
            omissions=omissions,
        )
        unsigned_value = _code_context_packet_value(
            packet_schema_version=CODE_CONTEXT_PACKET_SCHEMA_VERSION,
            graph_build_id=graph_build_id,
            operation_task_id=operation_task_id,
            graph_sha256=graph_sha256,
            roots=roots,
            items=items,
            item_count=item_count,
            byte_count=byte_count,
            candidate_count=candidate_count,
            omissions=omissions,
            packet_sha256=None,
        )
        return cls(
            CODE_CONTEXT_PACKET_SCHEMA_VERSION,
            graph_build_id,
            operation_task_id,
            graph_sha256,
            roots,
            items,
            item_count,
            byte_count,
            candidate_count,
            omissions,
            _code_digest(unsigned_value),
        )

    @property
    def canonical_json(self) -> str:
        return _code_canonical_json(
            _code_context_packet_value(
                packet_schema_version=self.packet_schema_version,
                graph_build_id=self.graph_build_id,
                operation_task_id=self.operation_task_id,
                graph_sha256=self.graph_sha256,
                roots=self.roots,
                items=self.items,
                item_count=self.item_count,
                byte_count=self.byte_count,
                candidate_count=self.candidate_count,
                omissions=self.omissions,
                packet_sha256=self.packet_sha256,
            )
        )


@dataclass(frozen=True, slots=True)
class RecoverySnapshot:
    manifest: RecoveryManifest
    current_task: TaskRecord
    items: tuple[ContextItem, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.manifest, RecoveryManifest):
            raise ValidationError("manifest", "must be a RecoveryManifest")
        if not isinstance(self.current_task, TaskRecord):
            raise ValidationError("current_task", "must be a TaskRecord")
        if self.current_task.task_id != self.manifest.task_id:
            raise ValidationError("current_task", "must match manifest task")
        expected_workspace_root_sha256 = hashlib.sha256(
            self.current_task.workspace_root.encode("utf-8")
        ).hexdigest()
        if expected_workspace_root_sha256 != self.manifest.workspace_root_sha256:
            raise ValidationError(
                "current_task",
                "workspace root digest differs from manifest",
            )
        if not isinstance(self.items, tuple) or len(self.items) != len(self.manifest.references):
            raise ValidationError("items", "must exactly match manifest references")
        if not all(isinstance(item, ContextItem) for item in self.items):
            raise ValidationError("items", "must contain ContextItem values")
        for item, reference in zip(self.items, self.manifest.references, strict=True):
            provenance = item.provenance
            if (
                provenance.source_kind is not reference.source_kind
                or provenance.source_id != reference.source_id
                or provenance.source_version != reference.source_version
                or provenance.content_sha256 != reference.content_sha256
            ):
                raise ValidationError("items", "item provenance differs from its reference")


@dataclass(frozen=True, slots=True)
class RecoveryCaptureRequest:
    operation: RecoveryOperationContext
    packet: ContextPacket

    def __post_init__(self) -> None:
        if not isinstance(self.operation, RecoveryOperationContext):
            raise ValidationError("operation", "must be RecoveryOperationContext")
        if not isinstance(self.packet, ContextPacket):
            raise ValidationError("packet", "must be a ContextPacket")
        if self.packet.task_id != self.operation.operation_task_id:
            raise ValidationError("packet", "must match operation task")


@dataclass(frozen=True, slots=True)
class RecoverContextRequest:
    operation: RecoveryOperationContext
    manifest_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.operation, RecoveryOperationContext):
            raise ValidationError("operation", "must be RecoveryOperationContext")
        object.__setattr__(self, "manifest_id", _recovery_uuid(self.manifest_id, "manifest_id"))


@dataclass(frozen=True, slots=True)
class RecoveryTaskCursor:
    workspace_root_sha256: str
    created_at: str
    task_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "workspace_root_sha256", _recovery_sha256(self.workspace_root_sha256, "workspace_root_sha256"))
        object.__setattr__(self, "created_at", _recovery_timestamp(self.created_at, "created_at"))
        object.__setattr__(self, "task_id", _recovery_uuid(self.task_id, "task_id"))


@dataclass(frozen=True, slots=True)
class RecoveryManifestCursor:
    task_id: str
    created_event_sequence: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "task_id", _recovery_uuid(self.task_id, "task_id"))
        _recovery_integer(self.created_event_sequence, "created_event_sequence", minimum=1)


@dataclass(frozen=True, slots=True)
class RecoverableTaskListRequest:
    project_root: str
    after: RecoveryTaskCursor | None
    result_limit: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "project_root", normalize_memory_project_root(self.project_root))
        if self.after is not None and not isinstance(self.after, RecoveryTaskCursor):
            raise ValidationError("after", "must be RecoveryTaskCursor or None")
        _recovery_integer(self.result_limit, "result_limit", minimum=1, maximum=MAX_RECOVERY_PAGE_SIZE)


@dataclass(frozen=True, slots=True)
class RecoveryManifestListRequest:
    operation: RecoveryOperationContext
    after: RecoveryManifestCursor | None
    result_limit: int

    def __post_init__(self) -> None:
        if not isinstance(self.operation, RecoveryOperationContext):
            raise ValidationError("operation", "must be RecoveryOperationContext")
        if self.after is not None and not isinstance(self.after, RecoveryManifestCursor):
            raise ValidationError("after", "must be RecoveryManifestCursor or None")
        _recovery_integer(self.result_limit, "result_limit", minimum=1, maximum=MAX_RECOVERY_PAGE_SIZE)


@dataclass(frozen=True, slots=True)
class RecoverableTaskSummary:
    task_id: str
    current_task_version: int
    status: TaskStatus
    created_at: str
    updated_at: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "task_id", _recovery_uuid(self.task_id, "task_id"))
        _recovery_integer(self.current_task_version, "current_task_version")
        if not isinstance(self.status, TaskStatus):
            raise ValidationError("status", "must be a TaskStatus")
        _recovery_timestamp(self.created_at, "created_at")
        _recovery_timestamp(self.updated_at, "updated_at")


@dataclass(frozen=True, slots=True)
class RecoveryManifestSummary:
    manifest_id: str
    task_id: str
    task_version: int
    packet_schema_version: int
    expected_packet_sha256: str
    reference_count: int
    omission_count: int
    created_at: str
    created_event_sequence: int
    manifest_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "manifest_id", _recovery_uuid(self.manifest_id, "manifest_id"))
        object.__setattr__(self, "task_id", _recovery_uuid(self.task_id, "task_id"))
        _recovery_integer(self.task_version, "task_version")
        if self.packet_schema_version not in SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS:
            raise ValidationError("packet_schema_version", "unsupported context packet schema")
        object.__setattr__(self, "expected_packet_sha256", _recovery_sha256(self.expected_packet_sha256, "expected_packet_sha256"))
        _recovery_integer(self.reference_count, "reference_count", minimum=1, maximum=MAX_RECOVERY_REFERENCES)
        _recovery_integer(self.omission_count, "omission_count", maximum=MAX_RECOVERY_OMISSIONS)
        _recovery_timestamp(self.created_at, "created_at")
        _recovery_integer(self.created_event_sequence, "created_event_sequence", minimum=1)
        object.__setattr__(self, "manifest_sha256", _recovery_sha256(self.manifest_sha256, "manifest_sha256"))


@dataclass(frozen=True, slots=True)
class RecoverableTaskListResult:
    tasks: tuple[RecoverableTaskSummary, ...]
    next_cursor: RecoveryTaskCursor | None

    def __post_init__(self) -> None:
        if not isinstance(self.tasks, tuple) or len(self.tasks) > MAX_RECOVERY_PAGE_SIZE:
            raise ValidationError("tasks", "must contain at most 100 values")
        if not all(isinstance(item, RecoverableTaskSummary) for item in self.tasks):
            raise ValidationError("tasks", "must contain RecoverableTaskSummary values")
        if self.next_cursor is not None and not isinstance(self.next_cursor, RecoveryTaskCursor):
            raise ValidationError("next_cursor", "must be RecoveryTaskCursor or None")


@dataclass(frozen=True, slots=True)
class RecoveryManifestListResult:
    manifests: tuple[RecoveryManifestSummary, ...]
    next_cursor: RecoveryManifestCursor | None

    def __post_init__(self) -> None:
        if not isinstance(self.manifests, tuple) or len(self.manifests) > MAX_RECOVERY_PAGE_SIZE:
            raise ValidationError("manifests", "must contain at most 100 values")
        if not all(isinstance(item, RecoveryManifestSummary) for item in self.manifests):
            raise ValidationError("manifests", "must contain RecoveryManifestSummary values")
        if self.next_cursor is not None and not isinstance(self.next_cursor, RecoveryManifestCursor):
            raise ValidationError("next_cursor", "must be RecoveryManifestCursor or None")


_SKILL_IDENTIFIER_PATTERN = re.compile(
    r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$"
)
_SKILL_SEMVER_PATTERN = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_SKILL_WINDOWS_DEVICE_PATTERN = re.compile(
    r"^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)",
    re.IGNORECASE,
)
_SKILL_WINDOWS_FORBIDDEN = frozenset('<>:"/\\|?*')
_SKILL_SCOPE_ORDER = {
    SkillScope.REPOSITORY: 0,
    SkillScope.ADMINISTRATOR: 1,
}
_SKILL_PERMISSION_ORDER = {
    permission: index for index, permission in enumerate(SkillPermission)
}


def _skill_utf8(
    value: object,
    field: str,
    maximum_bytes: int,
    *,
    nonempty: bool = True,
) -> str:
    if not isinstance(value, str):
        raise ValidationError(field, "must be text")
    if nonempty and not value:
        raise ValidationError(field, "must not be empty")
    if "\x00" in value or "\ufeff" in value:
        raise ValidationError(field, "contains a prohibited code point")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(field, "must be valid UTF-8 text") from exc
    if len(encoded) > maximum_bytes:
        raise ValidationError(
            field,
            f"must be at most {maximum_bytes} UTF-8 bytes",
        )
    return value


def _skill_has_path_control(value: str) -> bool:
    return any(ord(character) <= 0x1F or 0x7F <= ord(character) <= 0x9F for character in value)


def _validate_skill_identifier(value: object, field: str, maximum: int) -> str:
    text = _skill_utf8(value, field, maximum)
    try:
        text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValidationError(field, "must use canonical ASCII identifier text") from exc
    if _SKILL_IDENTIFIER_PATTERN.fullmatch(text) is None:
        raise ValidationError(field, "must use canonical skill identifier text")
    return text


def validate_skill_root_id(value: object, field: str = "configured_root_id") -> str:
    """Validate one stable configured-root identifier without rewriting it."""

    return _validate_skill_identifier(value, field, MAX_SKILL_ROOT_ID_BYTES)


def validate_skill_name(value: object, field: str = "name") -> str:
    """Validate one canonical skill name without case folding."""

    return _validate_skill_identifier(value, field, MAX_SKILL_NAME_BYTES)


def validate_skill_sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or _LOWERCASE_SHA256_PATTERN.fullmatch(value) is None:
        raise ValidationError(field, "must be 64 lowercase hexadecimal characters")
    return value


def _validate_skill_linux_absolute_path(value: str, field: str) -> str:
    if not value.startswith("/") or "\\" in value:
        raise ValidationError(field, "must be a canonical Linux absolute path")
    if value != "/" and value.endswith("/"):
        raise ValidationError(field, "must not have a trailing separator")
    if "//" in value or _skill_has_path_control(value):
        raise ValidationError(field, "must be a canonical Linux absolute path")
    if unicodedata.normalize("NFC", value) != value:
        raise ValidationError(field, "must already use NFC text")
    if value != "/" and any(component in {"", ".", ".."} for component in value[1:].split("/")):
        raise ValidationError(field, "contains a prohibited path component")
    return value


def _validate_skill_windows_component(component: str, field: str) -> None:
    if (
        not component
        or component in {".", ".."}
        or component[-1] in {" ", "."}
        or any(character in _SKILL_WINDOWS_FORBIDDEN for character in component)
        or _skill_has_path_control(component)
        or _SKILL_WINDOWS_DEVICE_PATTERN.match(component) is not None
        or unicodedata.normalize("NFC", component) != component
    ):
        raise ValidationError(field, "contains a prohibited Windows path component")


def _validate_skill_windows_absolute_path(value: str, field: str) -> str:
    if len(value) < 3 or not ("A" <= value[0] <= "Z") or value[1:3] != ":\\":
        raise ValidationError(field, "must be a canonical Windows drive-absolute path")
    if "/" in value or (len(value) > 3 and value.endswith("\\")):
        raise ValidationError(field, "must use canonical Windows separators")
    if len(value) == 3:
        return value
    components = value[3:].split("\\")
    if any(not component for component in components):
        raise ValidationError(field, "must not contain repeated separators")
    for component in components:
        _validate_skill_windows_component(component, field)
    return value


def validate_skill_absolute_path(value: object, field: str = "project_root") -> str:
    """Validate either frozen Linux or Windows absolute-path bytes."""

    text = _skill_utf8(value, field, MAX_MEMORY_PROJECT_ROOT_BYTES)
    if text.startswith("/"):
        return _validate_skill_linux_absolute_path(text, field)
    return _validate_skill_windows_absolute_path(text, field)


def validate_skill_source_relative_path(
    value: object,
    field: str = "source_relative_path",
) -> str:
    text = _skill_utf8(value, field, MAX_SKILL_SOURCE_RELATIVE_PATH_BYTES)
    if (
        text.startswith("/")
        or text.endswith("/")
        or "\\" in text
        or "//" in text
        or _skill_has_path_control(text)
        or unicodedata.normalize("NFC", text) != text
    ):
        raise ValidationError(field, "must be canonical NFC relative POSIX text")
    components = text.split("/")
    if any(component in {"", ".", ".."} for component in components):
        raise ValidationError(field, "contains a prohibited path component")
    if components[-1] != "SKILL.md":
        raise ValidationError(field, "must identify an exact SKILL.md source")
    return text


def validate_skill_description(value: object, field: str = "description") -> str:
    text = _skill_utf8(value, field, MAX_SKILL_DESCRIPTION_BYTES)
    if text != text.strip() or unicodedata.normalize("NFC", text) != text:
        raise ValidationError(field, "must be trimmed NFC text")
    if (
        "\t" in text
        or "\n" in text
        or "\r" in text
        or "\u2028" in text
        or "\u2029" in text
        or _skill_has_path_control(text)
    ):
        raise ValidationError(field, "must be one control-free line")
    return text


def validate_skill_permissions(
    value: object,
    field: str = "permissions",
) -> tuple[SkillPermission, ...]:
    if not isinstance(value, tuple):
        raise ValidationError(field, "must be an immutable tuple")
    if len(value) > len(SkillPermission) or not all(
        isinstance(permission, SkillPermission) for permission in value
    ):
        raise ValidationError(field, "must contain only allowed skill permissions")
    positions = tuple(_SKILL_PERMISSION_ORDER[permission] for permission in value)
    if positions != tuple(sorted(set(positions))):
        raise ValidationError(field, "must be unique and canonically ordered")
    return cast(tuple[SkillPermission, ...], value)


def _parse_skill_semver(value: object, field: str = "version") -> tuple[
    tuple[int, int, int, int, tuple[tuple[int, int | bytes], ...]],
    bytes,
]:
    text = _skill_utf8(value, field, MAX_SKILL_VERSION_BYTES)
    try:
        encoded = text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValidationError(field, "must use ASCII SemVer text") from exc
    match = _SKILL_SEMVER_PATTERN.fullmatch(text)
    if match is None:
        raise ValidationError(field, "must be canonical strict SemVer text")
    prerelease_text = match.group(4)
    prerelease_key: tuple[tuple[int, int | bytes], ...] = ()
    release_rank = 1
    if prerelease_text is not None:
        release_rank = 0
        keys: list[tuple[int, int | bytes]] = []
        for identifier in prerelease_text.split("."):
            if identifier.isdigit():
                if len(identifier) > 1 and identifier.startswith("0"):
                    raise ValidationError(
                        field,
                        "numeric prerelease identifiers must not have leading zeroes",
                    )
                keys.append((0, int(identifier)))
            else:
                keys.append((1, identifier.encode("ascii")))
        prerelease_key = tuple(keys)
    precedence = (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
        release_rank,
        prerelease_key,
    )
    return precedence, encoded


def validate_skill_version(value: object, field: str = "version") -> str:
    _parse_skill_semver(value, field)
    return cast(str, value)


def skill_semver_sort_key(
    version: object,
) -> tuple[
    tuple[int, int, int, int, tuple[tuple[int, int | bytes], ...]],
    bytes,
]:
    """Return SemVer precedence followed by exact ASCII identity bytes."""

    return _parse_skill_semver(version)


def _canonical_skill_json(value: object) -> str:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValidationError("skill_identity", "must be canonical JSON data") from exc


def canonicalize_skill_metadata(
    *,
    name: object,
    version: object,
    description: object,
    permissions: object,
) -> str:
    validated_name = validate_skill_name(name)
    validated_version = validate_skill_version(version)
    validated_description = validate_skill_description(description)
    validated_permissions = validate_skill_permissions(permissions)
    return _canonical_skill_json(
        {
            "description": validated_description,
            "name": validated_name,
            "permissions": [item.value for item in validated_permissions],
            "schema_version": SKILL_METADATA_SCHEMA_VERSION,
            "version": validated_version,
        }
    )


def canonicalize_skill_source(
    *,
    name: object,
    version: object,
    description: object,
    permissions: object,
    markdown_content: object,
) -> str:
    validated_name = validate_skill_name(name)
    validated_version = validate_skill_version(version)
    validated_description = validate_skill_description(description)
    validated_permissions = validate_skill_permissions(permissions)
    body = _skill_utf8(
        markdown_content,
        "markdown_content",
        MAX_SKILL_SOURCE_BYTES,
    )
    if not body.strip():
        raise ValidationError("markdown_content", "must not be blank")
    lines = [
        "---",
        f"schema-version: {SKILL_METADATA_SCHEMA_VERSION}",
        f"name: {validated_name}",
        f"version: {validated_version}",
        f"description: {validated_description}",
    ]
    if validated_permissions:
        lines.append("permissions:")
        lines.extend(f"  - {permission.value}" for permission in validated_permissions)
    else:
        lines.append("permissions: []")
    lines.append("---")
    source = "\n".join(lines) + "\n" + body
    if len(source.encode("utf-8")) > MAX_SKILL_SOURCE_BYTES:
        raise ValidationError(
            "skill_source",
            f"must be at most {MAX_SKILL_SOURCE_BYTES} UTF-8 bytes",
        )
    return source


def skill_source_content_sha256(
    *,
    name: object,
    version: object,
    description: object,
    permissions: object,
    markdown_content: object,
) -> str:
    source = canonicalize_skill_source(
        name=name,
        version=version,
        description=description,
        permissions=permissions,
        markdown_content=markdown_content,
    )
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def skill_snapshot_id(
    *,
    name: object,
    version: object,
    description: object,
    scope: object,
    source_relative_path: object,
    permissions: object,
    markdown_content: object,
) -> str:
    if not isinstance(scope, SkillScope):
        raise ValidationError("scope", "must be SkillScope")
    path = validate_skill_source_relative_path(source_relative_path)
    body = _skill_utf8(
        markdown_content,
        "markdown_content",
        MAX_SKILL_SOURCE_BYTES,
    )
    if not body.strip():
        raise ValidationError("markdown_content", "must not be blank")
    metadata = json.loads(
        canonicalize_skill_metadata(
            name=name,
            version=version,
            description=description,
            permissions=permissions,
        )
    )
    preimage = _canonical_skill_json(
        {
            "markdown_content": body,
            "metadata": metadata,
            "scope": scope.value,
            "source_relative_path": path,
        }
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def skill_source_binding_id(
    *,
    configured_root_id: object,
    scope: object,
    project_root: object,
    source_relative_path: object,
    name: object,
    version: object,
) -> str:
    root_id = validate_skill_root_id(configured_root_id)
    if not isinstance(scope, SkillScope):
        raise ValidationError("scope", "must be SkillScope")
    if scope is SkillScope.REPOSITORY:
        project = validate_skill_absolute_path(project_root)
    elif project_root is None:
        project = None
    else:
        raise ValidationError(
            "project_root",
            "must be None for administrator scope",
        )
    path = validate_skill_source_relative_path(source_relative_path)
    validated_name = validate_skill_name(name)
    validated_version = validate_skill_version(version)
    preimage = _canonical_skill_json(
        {
            "configured_root_id": root_id,
            "name": validated_name,
            "project_root": project,
            "schema_version": 1,
            "scope": scope.value,
            "source_relative_path": path,
            "version": validated_version,
        }
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def skill_source_observation_id(
    *,
    configuration_sha256: object,
    source_binding_id: object,
) -> str:
    configuration = validate_skill_sha256(
        configuration_sha256,
        "configuration_sha256",
    )
    binding = validate_skill_sha256(source_binding_id, "source_binding_id")
    preimage = _canonical_skill_json(
        {
            "configuration_sha256": configuration,
            "schema_version": 1,
            "source_binding_id": binding,
        }
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def skill_registry_build_id(
    *,
    configuration_sha256: object,
    project_root: object,
    observation_ids: object,
) -> str:
    configuration = validate_skill_sha256(
        configuration_sha256,
        "configuration_sha256",
    )
    project = validate_skill_absolute_path(project_root)
    if not isinstance(observation_ids, tuple) or len(observation_ids) > MAX_SKILL_REGISTRY_ENTRIES:
        raise ValidationError(
            "observation_ids",
            f"must be an immutable tuple of at most {MAX_SKILL_REGISTRY_ENTRIES} values",
        )
    observations = tuple(
        validate_skill_sha256(value, "observation_ids") for value in observation_ids
    )
    if len(set(observations)) != len(observations):
        raise ValidationError("observation_ids", "must not contain duplicates")
    preimage = _canonical_skill_json(
        {
            "configuration_sha256": configuration,
            "observation_ids": list(observations),
            "project_root": project,
            "schema_version": 1,
        }
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class SkillOperationContext:
    """Exact task/project attribution for every V2.2 operation."""

    operation_task_id: str
    project_root: str
    actor: str
    trace_id: str

    def __post_init__(self) -> None:
        _validate_memory_uuid(self.operation_task_id, "operation_task_id")
        validate_skill_absolute_path(self.project_root)
        for field, value in (("actor", self.actor), ("trace_id", self.trace_id)):
            text = _skill_utf8(value, field, MAX_MEMORY_ACTOR_BYTES)
            if not text.strip():
                raise ValidationError(field, "must not be blank")


@dataclass(frozen=True, slots=True)
class SkillDescriptor:
    """Complete inert skill content with deterministic snapshot identity."""

    snapshot_id: str
    metadata_schema_version: int
    name: str
    version: str
    description: str
    scope: SkillScope
    source_relative_path: str
    permissions: tuple[SkillPermission, ...]
    source_content_sha256: str
    markdown_content: str = field(repr=False)

    def __post_init__(self) -> None:
        validate_skill_sha256(self.snapshot_id, "snapshot_id")
        if (
            isinstance(self.metadata_schema_version, bool)
            or self.metadata_schema_version != SKILL_METADATA_SCHEMA_VERSION
        ):
            raise ValidationError(
                "metadata_schema_version",
                f"must equal {SKILL_METADATA_SCHEMA_VERSION}",
            )
        validate_skill_name(self.name)
        validate_skill_version(self.version)
        validate_skill_description(self.description)
        if not isinstance(self.scope, SkillScope):
            raise ValidationError("scope", "must be SkillScope")
        validate_skill_source_relative_path(self.source_relative_path)
        validate_skill_permissions(self.permissions)
        validate_skill_sha256(
            self.source_content_sha256,
            "source_content_sha256",
        )
        expected_source = skill_source_content_sha256(
            name=self.name,
            version=self.version,
            description=self.description,
            permissions=self.permissions,
            markdown_content=self.markdown_content,
        )
        if self.source_content_sha256 != expected_source:
            raise ValidationError(
                "source_content_sha256",
                "must match the canonical normalized source",
            )
        expected_snapshot = skill_snapshot_id(
            name=self.name,
            version=self.version,
            description=self.description,
            scope=self.scope,
            source_relative_path=self.source_relative_path,
            permissions=self.permissions,
            markdown_content=self.markdown_content,
        )
        if self.snapshot_id != expected_snapshot:
            raise ValidationError(
                "snapshot_id",
                "must match the canonical snapshot identity",
            )

    @property
    def canonical_metadata_json(self) -> str:
        return canonicalize_skill_metadata(
            name=self.name,
            version=self.version,
            description=self.description,
            permissions=self.permissions,
        )


@dataclass(frozen=True, slots=True)
class SkillSourceObservation:
    """Persisted provenance for one binding under one configuration."""

    source_observation_id: str
    snapshot_id: str
    configuration_sha256: str
    configured_root_id: str
    scope: SkillScope
    project_root: str | None
    source_relative_path: str
    first_observed_task_id: str
    first_observed_at: str

    def __post_init__(self) -> None:
        validate_skill_sha256(
            self.source_observation_id,
            "source_observation_id",
        )
        validate_skill_sha256(self.snapshot_id, "snapshot_id")
        validate_skill_sha256(
            self.configuration_sha256,
            "configuration_sha256",
        )
        validate_skill_root_id(self.configured_root_id)
        if not isinstance(self.scope, SkillScope):
            raise ValidationError("scope", "must be SkillScope")
        if self.scope is SkillScope.REPOSITORY:
            validate_skill_absolute_path(self.project_root)
        elif self.project_root is not None:
            raise ValidationError(
                "project_root",
                "must be None for administrator scope",
            )
        validate_skill_source_relative_path(self.source_relative_path)
        _validate_memory_uuid(self.first_observed_task_id, "first_observed_task_id")
        _validate_memory_timestamp(self.first_observed_at, "first_observed_at")


@dataclass(frozen=True, slots=True)
class SkillRegistryEntry:
    """One descriptor plus immutable root/observation provenance."""

    descriptor: SkillDescriptor
    configured_root_id: str
    source_observation_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.descriptor, SkillDescriptor):
            raise ValidationError("descriptor", "must be SkillDescriptor")
        validate_skill_root_id(self.configured_root_id)
        validate_skill_sha256(
            self.source_observation_id,
            "source_observation_id",
        )


def skill_registry_entry_sort_key(entry: SkillRegistryEntry) -> tuple[object, ...]:
    if not isinstance(entry, SkillRegistryEntry):
        raise ValidationError("entry", "must be SkillRegistryEntry")
    descriptor = entry.descriptor
    precedence, exact_version = skill_semver_sort_key(descriptor.version)
    return (
        _SKILL_SCOPE_ORDER[descriptor.scope],
        descriptor.source_relative_path.encode("utf-8"),
        descriptor.name.encode("utf-8"),
        precedence,
        exact_version,
        descriptor.snapshot_id.encode("ascii"),
    )


@dataclass(frozen=True, slots=True)
class SkillRegistryBuild:
    """One immutable, ordered, explicitly addressed registry build."""

    build_id: str
    configuration_sha256: str
    project_root: str
    created_at: str
    origin_task_id: str
    origin_event_id: str
    entries: tuple[SkillRegistryEntry, ...]

    def __post_init__(self) -> None:
        validate_skill_sha256(self.build_id, "build_id")
        validate_skill_sha256(
            self.configuration_sha256,
            "configuration_sha256",
        )
        validate_skill_absolute_path(self.project_root)
        _validate_memory_timestamp(self.created_at, "created_at")
        _validate_memory_uuid(self.origin_task_id, "origin_task_id")
        _validate_memory_uuid(self.origin_event_id, "origin_event_id")
        if not isinstance(self.entries, tuple) or len(self.entries) > MAX_SKILL_REGISTRY_ENTRIES:
            raise ValidationError(
                "entries",
                f"must be an immutable tuple of at most {MAX_SKILL_REGISTRY_ENTRIES} entries",
            )
        if not all(isinstance(entry, SkillRegistryEntry) for entry in self.entries):
            raise ValidationError("entries", "must contain only SkillRegistryEntry values")
        keys = tuple(skill_registry_entry_sort_key(entry) for entry in self.entries)
        if keys != tuple(sorted(keys)) or len(set(keys)) != len(keys):
            raise ValidationError("entries", "must use a unique canonical total order")
        observation_ids = tuple(entry.source_observation_id for entry in self.entries)
        snapshot_ids = tuple(entry.descriptor.snapshot_id for entry in self.entries)
        if len(set(observation_ids)) != len(observation_ids):
            raise ValidationError("entries", "must use unique observation identities")
        if len(set(snapshot_ids)) != len(snapshot_ids):
            raise ValidationError("entries", "must use unique snapshot identities")
        expected = skill_registry_build_id(
            configuration_sha256=self.configuration_sha256,
            project_root=self.project_root,
            observation_ids=observation_ids,
        )
        if self.build_id != expected:
            raise ValidationError("build_id", "must match exact ordered membership")


@dataclass(frozen=True, slots=True)
class SkillSnapshotReference:
    """Exact observation/root/snapshot selection and expected source digest."""

    source_observation_id: str
    configured_root_id: str
    snapshot_id: str
    source_content_sha256: str

    def __post_init__(self) -> None:
        validate_skill_sha256(
            self.source_observation_id,
            "source_observation_id",
        )
        validate_skill_root_id(self.configured_root_id)
        validate_skill_sha256(self.snapshot_id, "snapshot_id")
        validate_skill_sha256(
            self.source_content_sha256,
            "source_content_sha256",
        )


@dataclass(frozen=True, slots=True)
class SkillRegistryRefreshRequest:
    operation: SkillOperationContext

    def __post_init__(self) -> None:
        if not isinstance(self.operation, SkillOperationContext):
            raise ValidationError("operation", "must be SkillOperationContext")


def _validate_skill_scope_tuple(
    value: object,
    *,
    allow_empty: bool = False,
    field: str = "enabled_scopes",
) -> tuple[SkillScope, ...]:
    if not isinstance(value, tuple):
        raise ValidationError(field, "must be an immutable tuple")
    allowed = {
        (),
        (SkillScope.REPOSITORY,),
        (SkillScope.ADMINISTRATOR,),
        (SkillScope.REPOSITORY, SkillScope.ADMINISTRATOR),
    }
    if value not in allowed or (not allow_empty and not value):
        raise ValidationError(field, "must use canonical unique skill-scope order")
    return cast(tuple[SkillScope, ...], value)


@dataclass(frozen=True, slots=True)
class SkillListRequest:
    operation: SkillOperationContext
    build_id: str
    enabled_scopes: tuple[SkillScope, ...]
    result_limit: int

    def __post_init__(self) -> None:
        if not isinstance(self.operation, SkillOperationContext):
            raise ValidationError("operation", "must be SkillOperationContext")
        validate_skill_sha256(self.build_id, "build_id")
        _validate_skill_scope_tuple(self.enabled_scopes)
        if (
            isinstance(self.result_limit, bool)
            or not isinstance(self.result_limit, int)
            or not 1 <= self.result_limit <= MAX_SKILL_REGISTRY_ENTRIES
        ):
            raise ValidationError(
                "result_limit",
                f"must be an integer from 1 to {MAX_SKILL_REGISTRY_ENTRIES}",
            )


@dataclass(frozen=True, slots=True)
class SkillSnapshotLookupRequest:
    operation: SkillOperationContext
    source_observation_id: str
    configured_root_id: str
    snapshot_id: str
    source_content_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.operation, SkillOperationContext):
            raise ValidationError("operation", "must be SkillOperationContext")
        SkillSnapshotReference(
            source_observation_id=self.source_observation_id,
            configured_root_id=self.configured_root_id,
            snapshot_id=self.snapshot_id,
            source_content_sha256=self.source_content_sha256,
        )


@dataclass(frozen=True, slots=True)
class SkillVersionLookupRequest:
    operation: SkillOperationContext
    build_id: str
    scope: SkillScope
    configured_root_id: str
    source_relative_path: str
    name: str
    version: str

    def __post_init__(self) -> None:
        if not isinstance(self.operation, SkillOperationContext):
            raise ValidationError("operation", "must be SkillOperationContext")
        validate_skill_sha256(self.build_id, "build_id")
        if not isinstance(self.scope, SkillScope):
            raise ValidationError("scope", "must be SkillScope")
        validate_skill_root_id(self.configured_root_id)
        validate_skill_source_relative_path(self.source_relative_path)
        validate_skill_name(self.name)
        validate_skill_version(self.version)


@dataclass(frozen=True, slots=True)
class SkillListResult:
    build_id: str
    enabled_scopes: tuple[SkillScope, ...]
    candidate_count: int
    entries: tuple[SkillRegistryEntry, ...]

    def __post_init__(self) -> None:
        validate_skill_sha256(self.build_id, "build_id")
        scopes = _validate_skill_scope_tuple(self.enabled_scopes)
        if (
            isinstance(self.candidate_count, bool)
            or not isinstance(self.candidate_count, int)
            or not 0 <= self.candidate_count <= MAX_SKILL_REGISTRY_ENTRIES
        ):
            raise ValidationError(
                "candidate_count",
                f"must be between 0 and {MAX_SKILL_REGISTRY_ENTRIES}",
            )
        if not isinstance(self.entries, tuple) or len(self.entries) > self.candidate_count:
            raise ValidationError("entries", "must be a bounded immutable candidate prefix")
        if self.candidate_count > 0 and not self.entries:
            raise ValidationError("entries", "must include the requested nonempty prefix")
        if not all(isinstance(entry, SkillRegistryEntry) for entry in self.entries):
            raise ValidationError("entries", "must contain only SkillRegistryEntry values")
        if any(entry.descriptor.scope not in scopes for entry in self.entries):
            raise ValidationError("entries", "must stay within enabled scopes")
        keys = tuple(skill_registry_entry_sort_key(entry) for entry in self.entries)
        if keys != tuple(sorted(keys)) or len(set(keys)) != len(keys):
            raise ValidationError("entries", "must use canonical unique order")


@dataclass(frozen=True, slots=True)
class SkillContextBuildRequest:
    """Explicit schema-3 task, memory, build, and exact skill selection."""

    operation: SkillOperationContext
    memory_selection: MemorySelection | None
    build_id: str
    enabled_skill_scopes: tuple[SkillScope, ...]
    skill_references: tuple[SkillSnapshotReference, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.operation, SkillOperationContext):
            raise ValidationError("operation", "must be SkillOperationContext")
        if self.memory_selection is not None and not isinstance(
            self.memory_selection,
            (ExactMemorySelection, LexicalMemorySelection),
        ):
            raise ValidationError(
                "memory_selection",
                "must be an exact/lexical selection or None",
            )
        if (
            isinstance(self.memory_selection, LexicalMemorySelection)
            and MemoryScope.TASK in self.memory_selection.enabled_scopes
            and self.memory_selection.task_scope_id
            != self.operation.operation_task_id
        ):
            raise MemoryAccessError(MemoryAccessFailure.OPERATION_TASK_MISMATCH)
        validate_skill_sha256(self.build_id, "build_id")
        scopes = _validate_skill_scope_tuple(
            self.enabled_skill_scopes,
            allow_empty=True,
            field="enabled_skill_scopes",
        )
        if not isinstance(self.skill_references, tuple) or len(
            self.skill_references
        ) > MAX_EXACT_SKILL_SELECTIONS:
            raise ValidationError(
                "skill_references",
                f"must be an immutable tuple of at most {MAX_EXACT_SKILL_SELECTIONS} values",
            )
        if not all(
            isinstance(reference, SkillSnapshotReference)
            for reference in self.skill_references
        ):
            raise ValidationError(
                "skill_references",
                "must contain only SkillSnapshotReference values",
            )
        if not scopes and self.skill_references:
            raise ValidationError(
                "skill_references",
                "must be empty when no skill scope is enabled",
            )
        observation_ids = tuple(
            reference.source_observation_id for reference in self.skill_references
        )
        snapshot_ids = tuple(
            reference.snapshot_id for reference in self.skill_references
        )
        if len(set(observation_ids)) != len(observation_ids) or len(
            set(snapshot_ids)
        ) != len(snapshot_ids):
            raise ValidationError(
                "skill_references",
                "must use unique observation and snapshot identities",
            )


@dataclass(frozen=True, slots=True)
class SkillContextSnapshot:
    """One immutable task/event/memory/skill snapshot from one read transaction."""

    operation: SkillOperationContext
    memory_selection: MemorySelection | None
    build_id: str
    enabled_skill_scopes: tuple[SkillScope, ...]
    skill_references: tuple[SkillSnapshotReference, ...]
    context: ContextSnapshot
    selected_memory_revisions: tuple[MemoryContextRevision, ...]
    lexical_memory_candidate_count: int | None
    registry_build: SkillRegistryBuild
    selected_skill_entries: tuple[SkillRegistryEntry, ...]

    def __post_init__(self) -> None:
        request = SkillContextBuildRequest(
            operation=self.operation,
            memory_selection=self.memory_selection,
            build_id=self.build_id,
            enabled_skill_scopes=self.enabled_skill_scopes,
            skill_references=self.skill_references,
        )
        if not isinstance(self.context, ContextSnapshot):
            raise ValidationError("context", "must be ContextSnapshot")
        if (
            self.context.task.task_id != self.operation.operation_task_id
            or self.context.task.workspace_root != self.operation.project_root
        ):
            raise ValidationError(
                "context",
                "must match the exact operation task and project",
            )
        if not isinstance(self.registry_build, SkillRegistryBuild):
            raise ValidationError(
                "registry_build",
                "must be SkillRegistryBuild",
            )
        if (
            self.registry_build.build_id != request.build_id
            or self.registry_build.project_root != self.operation.project_root
        ):
            raise ValidationError(
                "registry_build",
                "must match the requested build and project",
            )

        if self.memory_selection is None:
            if self.selected_memory_revisions or self.lexical_memory_candidate_count is not None:
                raise ValidationError(
                    "selected_memory_revisions",
                    "must be empty when memory selection is None",
                )
        else:
            MemoryContextSnapshot(
                operation=MemoryOperationContext(
                    operation_task_id=self.operation.operation_task_id,
                    project_root=self.operation.project_root,
                    actor=self.operation.actor,
                    trace_id=self.operation.trace_id,
                ),
                selection=self.memory_selection,
                context=self.context,
                selected_revisions=self.selected_memory_revisions,
                lexical_candidate_count=self.lexical_memory_candidate_count,
            )

        if not isinstance(self.selected_skill_entries, tuple) or len(
            self.selected_skill_entries
        ) != len(self.skill_references):
            raise ValidationError(
                "selected_skill_entries",
                "must exactly match the requested skill references",
            )
        if not all(
            isinstance(entry, SkillRegistryEntry)
            for entry in self.selected_skill_entries
        ):
            raise ValidationError(
                "selected_skill_entries",
                "must contain only SkillRegistryEntry values",
            )
        build_positions = {
            entry.source_observation_id: index
            for index, entry in enumerate(self.registry_build.entries)
        }
        previous_position = -1
        for reference, entry in zip(
            self.skill_references,
            self.selected_skill_entries,
            strict=True,
        ):
            position = build_positions.get(reference.source_observation_id)
            if position is None or position <= previous_position:
                raise ValidationError(
                    "selected_skill_entries",
                    "must be exact build members in build-entry order",
                )
            previous_position = position
            if self.registry_build.entries[position] != entry:
                raise ValidationError(
                    "selected_skill_entries",
                    "must equal the immutable build member",
                )
            descriptor = entry.descriptor
            if (
                descriptor.scope not in self.enabled_skill_scopes
                or entry.configured_root_id != reference.configured_root_id
                or descriptor.snapshot_id != reference.snapshot_id
                or descriptor.source_content_sha256
                != reference.source_content_sha256
            ):
                raise ValidationError(
                    "selected_skill_entries",
                    "must match scope, root, snapshot, and source digest",
                )


_SKILL_CONTEXT_CONTENT_KEYS = frozenset(
    {
        "configured_root_id",
        "description",
        "markdown_content",
        "metadata_schema_version",
        "name",
        "permissions",
        "scope",
        "snapshot_id",
        "source_content_sha256",
        "source_observation_id",
        "source_relative_path",
        "version",
    }
)


def _skill_context_entry_value(entry: SkillRegistryEntry) -> dict[str, object]:
    descriptor = entry.descriptor
    return {
        "configured_root_id": entry.configured_root_id,
        "description": descriptor.description,
        "markdown_content": descriptor.markdown_content,
        "metadata_schema_version": descriptor.metadata_schema_version,
        "name": descriptor.name,
        "permissions": [permission.value for permission in descriptor.permissions],
        "scope": descriptor.scope.value,
        "snapshot_id": descriptor.snapshot_id,
        "source_content_sha256": descriptor.source_content_sha256,
        "source_observation_id": entry.source_observation_id,
        "source_relative_path": descriptor.source_relative_path,
        "version": descriptor.version,
    }


def canonicalize_skill_context_entry(entry: SkillRegistryEntry) -> str:
    """Return the complete canonical schema-3 skill item content."""

    if not isinstance(entry, SkillRegistryEntry):
        raise ValidationError("entry", "must be SkillRegistryEntry")
    return canonicalize_context_json(_skill_context_entry_value(entry))


def _skill_registry_entry_from_item(item: ContextItem, field: str) -> SkillRegistryEntry:
    content = _validate_context_item_object(
        item,
        field,
        _SKILL_CONTEXT_CONTENT_KEYS,
    )
    permissions_value = content["permissions"]
    if not isinstance(permissions_value, list):
        raise ValidationError(f"{field}.permissions", "must be a canonical JSON array")
    try:
        scope = SkillScope(content["scope"])
        permissions = tuple(SkillPermission(value) for value in permissions_value)
    except (TypeError, ValueError):
        raise ValidationError(field, "contains an unsupported skill enum value") from None
    descriptor = SkillDescriptor(
        snapshot_id=content["snapshot_id"],
        metadata_schema_version=content["metadata_schema_version"],
        name=content["name"],
        version=content["version"],
        description=content["description"],
        scope=scope,
        source_relative_path=content["source_relative_path"],
        permissions=permissions,
        source_content_sha256=content["source_content_sha256"],
        markdown_content=content["markdown_content"],
    )
    entry = SkillRegistryEntry(
        descriptor=descriptor,
        configured_root_id=content["configured_root_id"],
        source_observation_id=content["source_observation_id"],
    )
    if canonicalize_skill_context_entry(entry) != item.content:
        raise ValidationError(field, "must use the complete canonical skill shape")
    if (
        item.provenance.source_id != entry.source_observation_id
        or item.provenance.source_version != descriptor.metadata_schema_version
        or item.provenance.source_locator != descriptor.source_relative_path
    ):
        raise ValidationError(field, "must match the outer skill provenance")
    return entry


def _validate_context_packet_components_schema3(
    task_id: object,
    task_version: object,
    event_watermark: object,
    items: object,
    omissions: object,
) -> None:
    if not isinstance(items, tuple) or not 1 <= len(items) <= MAX_CONTEXT_ITEMS:
        raise ValidationError("items", "must be a bounded immutable tuple")
    if not all(isinstance(item, ContextItem) for item in items):
        raise ValidationError("items", "must contain only ContextItem values")
    if not isinstance(omissions, tuple) or len(omissions) > MAX_CONTEXT_OMISSIONS:
        raise ValidationError("omissions", "must be a bounded immutable tuple")
    if not all(isinstance(omission, ContextOmission) for omission in omissions):
        raise ValidationError("omissions", "must contain only ContextOmission values")
    if any(omission.first_omitted_position is None for omission in omissions):
        raise ValidationError("omissions", "schema 3 omissions must include source positions")

    event_items: list[ContextItem] = []
    memory_items: list[ContextItem] = []
    skill_items: list[ContextItem] = []
    phase = 0
    for item in items[1:]:
        kind = item.provenance.source_kind
        if kind is ContextSourceKind.EVENT and phase == 0:
            event_items.append(item)
        elif kind is ContextSourceKind.MEMORY and phase <= 1:
            phase = 1
            memory_items.append(item)
        elif kind is ContextSourceKind.SKILL:
            phase = 2
            skill_items.append(item)
        else:
            raise ValidationError(
                "items",
                "schema 3 order is task, events, memories, then skills",
            )
    if len(skill_items) > MAX_EXACT_SKILL_SELECTIONS:
        raise ValidationError("items", "skill items exceed the explicit selection bound")

    event_omissions: list[ContextOmission] = []
    memory_omissions: list[ContextOmission] = []
    skill_omissions: list[ContextOmission] = []
    omission_phase = 0
    for omission in omissions:
        kind = omission.source_kind
        if kind is ContextSourceKind.EVENT and omission_phase == 0:
            event_omissions.append(omission)
        elif kind is ContextSourceKind.MEMORY and omission_phase <= 1:
            omission_phase = 1
            memory_omissions.append(omission)
        elif kind is ContextSourceKind.SKILL:
            omission_phase = 2
            skill_omissions.append(omission)
        else:
            raise ValidationError(
                "omissions",
                "schema 3 omissions must use event, memory, then skill order",
            )
    if len(memory_omissions) > 1 or len(skill_omissions) > 1:
        raise ValidationError("omissions", "memory and skill omissions are singular")

    _validate_context_packet_components_schema2(
        task_id,
        task_version,
        event_watermark,
        (items[0], *event_items, *memory_items),
        (*event_omissions, *memory_omissions),
    )

    entries: list[SkillRegistryEntry] = []
    start = 1 + len(event_items) + len(memory_items)
    for offset, item in enumerate(skill_items):
        if item.provenance.source_kind is not ContextSourceKind.SKILL:
            raise ValidationError("items", "skill item provenance is invalid")
        entry = _skill_registry_entry_from_item(
            item,
            f"items[{start + offset}].content",
        )
        entries.append(entry)
    entry_tuple = tuple(entries)
    keys = tuple(skill_registry_entry_sort_key(entry) for entry in entry_tuple)
    if keys != tuple(sorted(keys)) or len(set(keys)) != len(keys):
        raise ValidationError("items", "skill items must use canonical unique order")
    observation_ids = {entry.source_observation_id for entry in entry_tuple}
    snapshot_ids = {entry.descriptor.snapshot_id for entry in entry_tuple}
    if len(observation_ids) != len(entry_tuple) or len(snapshot_ids) != len(entry_tuple):
        raise ValidationError("items", "skill items must use unique identities")

    if not skill_omissions:
        return
    omission = skill_omissions[0]
    if omission.reason is ContextOmissionReason.CANDIDATE_LIMIT:
        raise ValidationError("omissions", "skill omission cannot use candidate_limit")
    included_count = len(entry_tuple)
    if omission.first_omitted_position != included_count:
        raise ValidationError("omissions", "skill omission position must equal its prefix")
    if omission.first_omitted_source_id in observation_ids:
        raise ValidationError("omissions", "first omitted skill is already included")
    if omission.first_omitted_source_version != SKILL_METADATA_SCHEMA_VERSION:
        raise ValidationError("omissions", "skill omission version must equal metadata schema")
    if included_count + omission.omitted_item_count > MAX_EXACT_SKILL_SELECTIONS:
        raise ValidationError("omissions", "skill omission exceeds selection bound")
    if omission.reason is ContextOmissionReason.ITEM_LIMIT and len(items) != MAX_CONTEXT_ITEMS:
        raise ValidationError("omissions", "skill item_limit requires all item slots")
    if omission.reason is ContextOmissionReason.BYTE_LIMIT and len(items) >= MAX_CONTEXT_ITEMS:
        raise ValidationError("omissions", "skill byte_limit requires an available item slot")


# ---------------------------------------------------------------------------
# Replacement-E1 capability authority contracts
# ---------------------------------------------------------------------------

AUTHORITY_SCHEMA_VERSION = 1
TASK_CAPABILITY_SCHEMA_VERSION = 1
TASK_CAPABILITY_LEASE_SCHEMA_VERSION = 1
TASK_AUTHORIZATION_SCHEMA_VERSION = 1
TOOL_BINDING_SCHEMA_VERSION = 1

MAX_TASK_CAPABILITY_GRANTS = 32
MAX_TASK_CAPABILITY_GRANTS_JSON_BYTES = 8_192
MAX_CAPABILITY_BYTES = 64
MAX_RESOURCE_KIND_BYTES = 32
MAX_TASK_CAPABILITY_LEASE_SECONDS = 3_600
MAX_AUTHORITY_CLOCK_SKEW_SECONDS = 30
MAX_AUTHORITY_PROVIDER_ID_BYTES = 128
MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES = 128
MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES = 256
MAX_PRINCIPAL_HMAC_KEY_ID_BYTES = 64
MAX_PROJECT_ID_BYTES = 256
MAX_EXECUTION_TARGET_ID_BYTES = 256
MAX_AUTHORITY_RECEIPT_REFERENCE_BYTES = 2_048
MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES = 16_384

AUTHORITY_BLOCK_WINDOW_SECONDS = 60
MAX_AUTHORITY_BLOCK_FULL_PER_KEY_PER_WINDOW = 1
MAX_AUTHORITY_BLOCK_DELTAS_PER_KEY_PER_WINDOW = 8
MAX_AUTHORITY_BLOCK_DUPLICATES_PER_DELTA = 255
MAX_AUTHORITY_BLOCK_UNIQUE_KEYS_PER_PRINCIPAL_TASK_WINDOW = 64
MAX_TOOL_AUTHORIZATION_DENIALS_PER_PRINCIPAL_TASK_WINDOW = 256
MAX_AUTHORITY_CHANGE_DENIALS_PER_PRINCIPAL_TASK_WINDOW = 128
MAX_AUTHORITY_BLOCK_ROWS_PER_WINDOW = 4_096
MAX_AUTHORITY_BLOCK_ROWS_GLOBAL = 100_000
MAX_AUTHORITY_BLOCK_RECORD_BYTES = 8_192
MAX_AUTHORITY_BLOCK_RETENTION_SECONDS = 2_592_000

EXPECTED_EMPTY_HEAD_SHA256 = "0" * 64


class TaskCapability(str, Enum):
    TASK_READ = "harness.task.read"
    TASK_WRITE = "harness.task.write"
    WORKSPACE_READ = "coding.workspace.read"
    WORKSPACE_WRITE = "coding.workspace.write"
    GIT_READ = "coding.git.read"
    GIT_WRITE = "coding.git.write"
    PROCESS_EXEC = "coding.process.exec"
    PROCESS_SESSION = "coding.process.session"
    NETWORK_OUTBOUND = "coding.network.outbound"


class AuthorityResourceKind(str, Enum):
    OPERATION_TASK = "operation_task"
    EXECUTION_TARGET = "execution_target"
    WORKSPACE_ROOT = "workspace_root"


_CAPABILITY_RESOURCE_KINDS: dict[TaskCapability, frozenset[AuthorityResourceKind]] = {
    TaskCapability.TASK_READ: frozenset({AuthorityResourceKind.OPERATION_TASK}),
    TaskCapability.TASK_WRITE: frozenset({AuthorityResourceKind.OPERATION_TASK}),
    TaskCapability.WORKSPACE_READ: frozenset({AuthorityResourceKind.WORKSPACE_ROOT}),
    TaskCapability.WORKSPACE_WRITE: frozenset({AuthorityResourceKind.WORKSPACE_ROOT}),
    TaskCapability.GIT_READ: frozenset({AuthorityResourceKind.WORKSPACE_ROOT}),
    TaskCapability.GIT_WRITE: frozenset({AuthorityResourceKind.WORKSPACE_ROOT}),
    TaskCapability.PROCESS_EXEC: frozenset(
        {AuthorityResourceKind.EXECUTION_TARGET, AuthorityResourceKind.WORKSPACE_ROOT}
    ),
    TaskCapability.PROCESS_SESSION: frozenset(
        {AuthorityResourceKind.EXECUTION_TARGET, AuthorityResourceKind.WORKSPACE_ROOT}
    ),
    TaskCapability.NETWORK_OUTBOUND: frozenset(
        {AuthorityResourceKind.EXECUTION_TARGET, AuthorityResourceKind.WORKSPACE_ROOT}
    ),
}


class AuthorityAction(str, Enum):
    ISSUE = "issue"
    REPLACE = "replace"
    GRANT = "grant"
    RESTRICT = "restrict"
    RENEW = "renew"
    REISSUE = "reissue"
    REVOKE = "revoke"
    OBSERVE_EXPIRY = "observe_expiry"


class AuthorityHeadKind(str, Enum):
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED_OBSERVED = "expired_observed"


class AuthorityEvidenceObservationKind(str, Enum):
    REJECTED_ORIGINAL = "rejected_original"
    IDEMPOTENT_DUPLICATE = "idempotent_duplicate"
    CONFLICTING_REUSE = "conflicting_reuse"
    REPLAY_REJECTED = "replay_rejected"


class AuthorityEvidenceOriginalMatchDomain(str, Enum):
    EVIDENCE_ID = "evidence_id"
    PROVIDER_KEY_NONCE = "provider_key_nonce"
    SELF = "self"


class AuthorityEvidenceOriginalRecordKind(str, Enum):
    RECEIPT = "receipt"
    REJECTED_ORIGINAL_OBSERVATION = "rejected_original_observation"
    SELF = "self"


class AuthorityBlockRecordKind(str, Enum):
    TOOL_AUTHORIZATION_DENIAL = "tool_authorization_denial"
    AUTHORITY_CHANGE_DENIAL = "authority_change_denial"


class AuthorityBlockRecordShape(str, Enum):
    FULL = "full"
    DELTA = "delta"
    SATURATION = "saturation"


class AuthorityIdentifierKind(str, Enum):
    PROJECT = "project"
    STABLE_PRINCIPAL_BINDING = "stable_principal_binding"
    PROVIDER = "provider"
    PROVIDER_KEY = "provider_key"
    TOOL_INVOCATION = "tool_invocation"
    AUTHORITY_RECEIPT = "authority_receipt"
    UPSTREAM_SESSION = "upstream_session"
    JSON_RPC = "json_rpc"


class AuthorizationPhase(str, Enum):
    PREPARE = "prepare"
    DISPATCH = "dispatch"


class ToolAuthorizationPublicReason(str, Enum):
    CAPABILITY_REQUIRED = "capability_required"
    AUTHORITY_UNAVAILABLE = "authority_unavailable"
    OPERATION_UNAVAILABLE = "operation_unavailable"


class ToolAuthorizationInternalReason(str, Enum):
    MISSING_FAMILY_OR_HEAD = "missing_family_or_head"
    FUTURE_ACTIVATION = "future_activation"
    EXPIRED = "expired"
    REVOKED = "revoked"
    BINDING_MISMATCH = "binding_mismatch"
    GRANT_MISSING = "grant_missing"
    EVIDENCE_REPLAY = "evidence_replay"
    AMBIGUOUS_HEAD = "ambiguous_head"
    UNTRUSTED_CLOCK = "untrusted_clock"
    AUDIT_FAILURE = "audit_failure"
    QUOTA = "quota"


class AdmissionDecisionCode(str, Enum):
    ALLOW = "allow"
    TASK_INELIGIBLE = "task_ineligible"
    KILL_SWITCH = "kill_switch"
    INTEGRATION_UNAVAILABLE = "integration_unavailable"
    ENFORCEMENT_UNAVAILABLE = "enforcement_unavailable"
    QUOTA_EXCEEDED = "quota_exceeded"
    DEADLINE_EXPIRED = "deadline_expired"
    CANCELLED = "cancelled"
    ADAPTER_BUDGET_EXHAUSTED = "adapter_budget_exhausted"


def _authority_canonical_json(value: Mapping[str, object] | list[object]) -> str:
    """Return the sole replacement-E1 compact canonical JSON representation."""

    try:
        result = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        result.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValidationError("canonical_json", "must be finite UTF-8 JSON") from exc
    return result


def _authority_digest(domain: str, **members: object) -> str:
    value: dict[str, object] = {
        "schema_version": AUTHORITY_SCHEMA_VERSION,
        "digest_domain": domain,
    }
    value.update(members)
    return hashlib.sha256(_authority_canonical_json(value).encode("utf-8")).hexdigest()


def _authority_token(value: object, field_name: str, maximum: int) -> str:
    return _tool_text(
        value,
        field_name,
        maximum,
        ascii_only=True,
        token_pattern=r"[a-z0-9][a-z0-9._:-]*",
    )


def _authority_datetime(value: object, field_name: str) -> datetime:
    return _tool_timestamp_datetime(value, field_name)


@dataclass(frozen=True, slots=True, order=True)
class TaskCapabilityGrant:
    capability: TaskCapability
    resource_kind: AuthorityResourceKind
    resource_identity_digest: str

    def __post_init__(self) -> None:
        capability = _tool_enum(self.capability, TaskCapability, "capability")
        resource_kind = _tool_enum(
            self.resource_kind, AuthorityResourceKind, "resource_kind"
        )
        _tool_sha(self.resource_identity_digest, "resource_identity_digest")
        if resource_kind not in _CAPABILITY_RESOURCE_KINDS[capability]:
            raise ValidationError(
                "resource_kind", "is not allowed for the selected capability"
            )
        object.__setattr__(self, "capability", capability)
        object.__setattr__(self, "resource_kind", resource_kind)

    @property
    def canonical_value(self) -> dict[str, str]:
        return {
            "capability": self.capability.value,
            "resource_kind": self.resource_kind.value,
            "resource_identity_digest": self.resource_identity_digest,
        }


def canonicalize_task_capability_grants(
    values: Iterable[TaskCapabilityGrant], *, require_nonempty: bool = False
) -> str:
    try:
        grants = tuple(values)
    except TypeError as exc:
        raise ValidationError("grants", "must be a finite grant iterable") from exc
    if len(grants) > MAX_TASK_CAPABILITY_GRANTS:
        raise ValidationError("grants", "exceeds the grant count bound")
    if require_nonempty and not grants:
        raise ValidationError("grants", "must not be empty")
    if any(not isinstance(grant, TaskCapabilityGrant) for grant in grants):
        raise ValidationError("grants", "must contain TaskCapabilityGrant values")
    keys = tuple(
        (
            grant.capability.value.encode("utf-8"),
            grant.resource_kind.value.encode("utf-8"),
            grant.resource_identity_digest.encode("ascii"),
        )
        for grant in grants
    )
    if keys != tuple(sorted(keys)):
        raise ValidationError("grants", "must be sorted lexicographically")
    if len(set(keys)) != len(keys):
        raise ValidationError("grants", "must not contain duplicates")
    canonical = _authority_canonical_json(
        [cast(TaskCapabilityGrant, grant).canonical_value for grant in grants]
    )
    if len(canonical.encode("utf-8")) > MAX_TASK_CAPABILITY_GRANTS_JSON_BYTES:
        raise ValidationError("grants", "canonical JSON exceeds its byte bound")
    return canonical


def task_capability_grant_facts(
    values: Iterable[TaskCapabilityGrant], *, require_nonempty: bool = False
) -> tuple[tuple[TaskCapabilityGrant, ...], str, str, int]:
    grants = tuple(values)
    canonical = canonicalize_task_capability_grants(
        grants, require_nonempty=require_nonempty
    )
    digest = _authority_digest(
        "harness.gateway.authority.grants.v1",
        grants_json=json.loads(canonical),
        grants_count=len(grants),
    )
    return grants, canonical, digest, len(grants)


def task_capability_grants_cover(
    effective_grants: Iterable[TaskCapabilityGrant],
    required_grants: Iterable[TaskCapabilityGrant],
) -> bool:
    effective = tuple(effective_grants)
    required = tuple(required_grants)
    canonicalize_task_capability_grants(effective)
    canonicalize_task_capability_grants(required)
    return set(required).issubset(effective)


def missing_task_capability_grants(
    effective_grants: Iterable[TaskCapabilityGrant],
    required_grants: Iterable[TaskCapabilityGrant],
) -> tuple[TaskCapabilityGrant, ...]:
    effective = tuple(effective_grants)
    required = tuple(required_grants)
    canonicalize_task_capability_grants(effective)
    canonicalize_task_capability_grants(required)
    effective_set = set(effective)
    return tuple(grant for grant in required if grant not in effective_set)


def operation_task_resource_sha256(operation_task_id: str) -> str:
    operation_task_id = _tool_uuid(operation_task_id, "operation_task_id")
    return _authority_digest(
        "harness.gateway.resource.operation_task.v1",
        operation_task_id=operation_task_id,
    )


def execution_target_resource_sha256(execution_target_id: str) -> str:
    execution_target_id = _authority_token(
        execution_target_id, "execution_target_id", MAX_EXECUTION_TARGET_ID_BYTES
    )
    return _authority_digest(
        "harness.gateway.resource.execution_target.v1",
        execution_target_id=execution_target_id,
    )


def workspace_root_resource_sha256(workspace_root: str | os.PathLike[str]) -> str:
    # Importing here avoids a contracts/tasks import cycle.
    from .tasks import normalize_workspace_root

    normalized = normalize_workspace_root(workspace_root)
    return _authority_digest(
        "harness.gateway.resource.workspace_root.v1", workspace_root=normalized
    )


@dataclass(frozen=True, slots=True)
class AuthorityBinding:
    project_id: str
    operation_task_id: str
    stable_principal_binding_id: str
    principal_binding_hmac_key_id: str
    principal_binding_hmac_sha256: str
    execution_target_id: str
    workspace_root_sha256: str

    def __post_init__(self) -> None:
        _tool_text(self.project_id, "project_id", MAX_PROJECT_ID_BYTES)
        _tool_uuid(self.operation_task_id, "operation_task_id")
        _tool_text(
            self.stable_principal_binding_id,
            "stable_principal_binding_id",
            MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES,
        )
        _authority_token(
            self.principal_binding_hmac_key_id,
            "principal_binding_hmac_key_id",
            MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
        )
        _tool_sha(self.principal_binding_hmac_sha256, "principal_binding_hmac_sha256")
        _authority_token(
            self.execution_target_id,
            "execution_target_id",
            MAX_EXECUTION_TARGET_ID_BYTES,
        )
        _tool_sha(self.workspace_root_sha256, "workspace_root_sha256")

    @property
    def stable_family_key(self) -> tuple[str, str, str, str, str]:
        return (
            self.project_id,
            self.operation_task_id,
            self.stable_principal_binding_id,
            self.execution_target_id,
            self.workspace_root_sha256,
        )


@dataclass(frozen=True, slots=True)
class AuthorityTime:
    source_now: str
    authority_time_high_water_before: str
    effective_authority_at: str
    authority_time_high_water_after: str
    authority_time_version: int

    def __post_init__(self) -> None:
        source = _authority_datetime(self.source_now, "source_now")
        before = _authority_datetime(
            self.authority_time_high_water_before,
            "authority_time_high_water_before",
        )
        effective = _authority_datetime(
            self.effective_authority_at, "effective_authority_at"
        )
        after = _authority_datetime(
            self.authority_time_high_water_after, "authority_time_high_water_after"
        )
        _tool_integer(
            self.authority_time_version,
            "authority_time_version",
            1,
            _MAX_CODE_SQLITE_INTEGER,
        )
        if effective != max(source, before) or after != effective:
            raise ValidationError("effective_authority_at", "violates monotonic clamp")
        if source + timedelta(seconds=MAX_AUTHORITY_CLOCK_SKEW_SECONDS) < before:
            raise ValidationError("source_now", "exceeds the trusted rollback bound")


def capture_authority_time(
    source_now: str,
    *,
    high_water_before: str | None,
    previous_version: int = 0,
) -> AuthorityTime:
    source = _authority_datetime(source_now, "source_now")
    prior_version = _tool_integer(
        previous_version,
        "previous_version",
        0,
        _MAX_CODE_SQLITE_INTEGER - 1,
    )
    if high_water_before is None:
        if prior_version != 0:
            raise ValidationError(
                "previous_version",
                "must be zero when the authority high-water mark is absent",
            )
        before_text = source_now
        before = source
    else:
        if prior_version == 0:
            raise ValidationError(
                "previous_version",
                "must be positive when the authority high-water mark is present",
            )
        before_text = _tool_timestamp(high_water_before, "high_water_before")
        before = _authority_datetime(before_text, "high_water_before")
    if source + timedelta(seconds=MAX_AUTHORITY_CLOCK_SKEW_SECONDS) < before:
        raise ValidationError("source_now", "exceeds the trusted rollback bound")
    effective = max(source, before)
    effective_text = effective.isoformat(timespec="microseconds").replace("+00:00", "Z")
    return AuthorityTime(
        source_now=source_now,
        authority_time_high_water_before=before_text,
        effective_authority_at=effective_text,
        authority_time_high_water_after=effective_text,
        authority_time_version=prior_version + 1,
    )


@dataclass(frozen=True, slots=True)
class AuthorityHeadSnapshot:
    head_kind: AuthorityHeadKind
    selected_lease_version_id: str
    selected_lease_sha256: str
    selected_lease_version: int
    head_ordinal: int
    head_transition_id: str
    head_transition_sha256: str

    def __post_init__(self) -> None:
        kind = _tool_enum(self.head_kind, AuthorityHeadKind, "head_kind")
        object.__setattr__(self, "head_kind", kind)
        _tool_uuid(self.selected_lease_version_id, "selected_lease_version_id")
        _tool_sha(self.selected_lease_sha256, "selected_lease_sha256")
        _tool_integer(self.selected_lease_version, "selected_lease_version", 1)
        _tool_integer(self.head_ordinal, "head_ordinal", 0)
        _tool_uuid(self.head_transition_id, "head_transition_id")
        _tool_sha(self.head_transition_sha256, "head_transition_sha256")

    @property
    def canonical_value(self) -> dict[str, object]:
        return {
            "head_kind": self.head_kind.value,
            "selected_lease_version_id": self.selected_lease_version_id,
            "selected_lease_sha256": self.selected_lease_sha256,
            "selected_lease_version": self.selected_lease_version,
            "head_ordinal": self.head_ordinal,
            "head_transition_id": self.head_transition_id,
            "head_transition_sha256": self.head_transition_sha256,
        }

    @property
    def head_sha256(self) -> str:
        return _authority_digest(
            "harness.gateway.authority.head-snapshot.v1", **self.canonical_value
        )


@dataclass(frozen=True, slots=True)
class TaskCapabilityLease:
    lease_version_id: str
    lease_family_id: str
    lease_version: int
    binding: AuthorityBinding
    grants: tuple[TaskCapabilityGrant, ...]
    issued_at: str
    not_before: str
    expires_at: str
    receipt_id: str
    previous_lease_sha256: str | None
    lease_sha256: str

    def __post_init__(self) -> None:
        _tool_uuid(self.lease_version_id, "lease_version_id")
        _tool_uuid(self.lease_family_id, "lease_family_id")
        lease_version = _tool_integer(self.lease_version, "lease_version", 1)
        if not isinstance(self.binding, AuthorityBinding):
            raise ValidationError("binding", "must be an AuthorityBinding")
        grants, _, grants_sha256, count = task_capability_grant_facts(
            self.grants, require_nonempty=True
        )
        object.__setattr__(self, "grants", grants)
        issued = _authority_datetime(self.issued_at, "issued_at")
        not_before = _authority_datetime(self.not_before, "not_before")
        expires = _authority_datetime(self.expires_at, "expires_at")
        if issued != not_before or not issued < expires:
            raise ValidationError("expires_at", "requires issued_at=not_before<expires_at")
        if (expires - issued).total_seconds() > MAX_TASK_CAPABILITY_LEASE_SECONDS:
            raise ValidationError("expires_at", "exceeds maximum lease lifetime")
        _tool_uuid(self.receipt_id, "receipt_id")
        if self.previous_lease_sha256 is not None:
            _tool_sha(self.previous_lease_sha256, "previous_lease_sha256")
        if (lease_version == 1) != (self.previous_lease_sha256 is None):
            raise ValidationError(
                "previous_lease_sha256",
                "must be null exactly for lease version one",
            )
        expected = _authority_digest(
            "harness.gateway.authority.lease.v1",
            lease_version_id=self.lease_version_id,
            lease_family_id=self.lease_family_id,
            lease_version=self.lease_version,
            project_id=self.binding.project_id,
            operation_task_id=self.binding.operation_task_id,
            stable_principal_binding_id=self.binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.binding.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=self.binding.principal_binding_hmac_sha256,
            execution_target_id=self.binding.execution_target_id,
            workspace_root_sha256=self.binding.workspace_root_sha256,
            grants_sha256=grants_sha256,
            grants_count=count,
            issued_at=self.issued_at,
            not_before=self.not_before,
            expires_at=self.expires_at,
            receipt_id=self.receipt_id,
            previous_lease_sha256=self.previous_lease_sha256,
        )
        _tool_sha(self.lease_sha256, "lease_sha256")
        if self.lease_sha256 != expected:
            raise ValidationError("lease_sha256", "does not match lease semantics")

    def effective_grants(
        self, head: AuthorityHeadSnapshot, effective_at: str
    ) -> tuple[TaskCapabilityGrant, ...]:
        if not isinstance(head, AuthorityHeadSnapshot):
            raise ValidationError("head", "must be an AuthorityHeadSnapshot")
        now = _authority_datetime(effective_at, "effective_at")
        if (
            head.head_kind is AuthorityHeadKind.ACTIVE
            and head.selected_lease_version_id == self.lease_version_id
            and head.selected_lease_sha256 == self.lease_sha256
            and head.selected_lease_version == self.lease_version
            and _authority_datetime(self.not_before, "not_before") <= now
            and now < _authority_datetime(self.expires_at, "expires_at")
        ):
            return self.grants
        return ()


def compute_task_capability_lease_sha256(
    *,
    lease_version_id: str,
    lease_family_id: str,
    lease_version: int,
    binding: AuthorityBinding,
    grants: Iterable[TaskCapabilityGrant],
    issued_at: str,
    not_before: str,
    expires_at: str,
    receipt_id: str,
    previous_lease_sha256: str | None,
) -> str:
    if not isinstance(binding, AuthorityBinding):
        raise ValidationError("binding", "must be an AuthorityBinding")
    lease_version_value = _tool_integer(lease_version, "lease_version", 1)
    issued_text = _tool_timestamp(issued_at, "issued_at")
    not_before_text = _tool_timestamp(not_before, "not_before")
    expires_text = _tool_timestamp(expires_at, "expires_at")
    issued = _authority_datetime(issued_text, "issued_at")
    not_before_value = _authority_datetime(not_before_text, "not_before")
    expires = _authority_datetime(expires_text, "expires_at")
    if issued != not_before_value or not issued < expires:
        raise ValidationError(
            "expires_at", "requires issued_at=not_before<expires_at"
        )
    if (expires - issued).total_seconds() > MAX_TASK_CAPABILITY_LEASE_SECONDS:
        raise ValidationError("expires_at", "exceeds maximum lease lifetime")
    previous_digest = (
        None
        if previous_lease_sha256 is None
        else _tool_sha(previous_lease_sha256, "previous_lease_sha256")
    )
    if (lease_version_value == 1) != (previous_digest is None):
        raise ValidationError(
            "previous_lease_sha256",
            "must be null exactly for lease version one",
        )
    grants_tuple, _, grants_sha256, count = task_capability_grant_facts(
        grants, require_nonempty=True
    )
    _ = grants_tuple
    return _authority_digest(
        "harness.gateway.authority.lease.v1",
        lease_version_id=_tool_uuid(lease_version_id, "lease_version_id"),
        lease_family_id=_tool_uuid(lease_family_id, "lease_family_id"),
        lease_version=lease_version_value,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        grants_sha256=grants_sha256,
        grants_count=count,
        issued_at=issued_text,
        not_before=not_before_text,
        expires_at=expires_text,
        receipt_id=_tool_uuid(receipt_id, "receipt_id"),
        previous_lease_sha256=previous_digest,
    )


def classify_authority_change(
    prior_grants: Iterable[TaskCapabilityGrant],
    prior_expires_at: str,
    proposed_grants: Iterable[TaskCapabilityGrant],
    proposed_expires_at: str,
) -> AuthorityAction:
    prior = tuple(prior_grants)
    proposed = tuple(proposed_grants)
    canonicalize_task_capability_grants(prior, require_nonempty=True)
    canonicalize_task_capability_grants(proposed, require_nonempty=True)
    prior_expiry = _authority_datetime(prior_expires_at, "prior_expires_at")
    proposed_expiry = _authority_datetime(proposed_expires_at, "proposed_expires_at")
    prior_set = set(prior)
    proposed_set = set(proposed)
    if prior_set == proposed_set and prior_expiry == proposed_expiry:
        raise ValidationError("proposal", "semantic equality is not a lifecycle change")
    if prior_set < proposed_set and proposed_expiry >= prior_expiry:
        return AuthorityAction.GRANT
    if proposed_set <= prior_set and proposed_expiry <= prior_expiry and (
        proposed_set < prior_set or proposed_expiry < prior_expiry
    ):
        return AuthorityAction.RESTRICT
    if proposed_set == prior_set and proposed_expiry > prior_expiry:
        return AuthorityAction.RENEW
    return AuthorityAction.REPLACE


@dataclass(frozen=True, slots=True)
class ToolBinding:
    adapter_id: str
    tool_name: str
    effect: "ToolEffect"
    execution_target_id: str
    required_grants: tuple[TaskCapabilityGrant, ...]
    required_grants_json: str
    required_grants_sha256: str
    required_grants_count: int
    tool_binding_sha256: str
    binding_schema_version: int = 1
    endpoint_sha256: str | None = None
    profile_id: str | None = None
    protocol_version: str | None = None
    catalog_lock_sha256: str | None = None
    policy_sha256: str | None = None
    dispatch_claim_seconds: int | None = None

    def __post_init__(self) -> None:
        _authority_token(self.adapter_id, "adapter_id", MAX_TOOL_ADAPTER_ID_BYTES)
        _tool_text(self.tool_name, "tool_name", MAX_TOOL_NAME_BYTES)
        effect = _tool_enum(self.effect, ToolEffect, "effect")
        object.__setattr__(self, "effect", effect)
        _authority_token(
            self.execution_target_id,
            "execution_target_id",
            MAX_EXECUTION_TARGET_ID_BYTES,
        )
        grants, canonical, digest, count = task_capability_grant_facts(
            self.required_grants, require_nonempty=True
        )
        object.__setattr__(self, "required_grants", grants)
        if (
            self.required_grants_json != canonical
            or self.required_grants_sha256 != digest
            or self.required_grants_count != count
        ):
            raise ValidationError("required_grants", "projection facts do not match")
        adapter = _tool_enum(self.adapter_id, ToolAdapterId, "adapter_id")
        integration_group = (
            self.endpoint_sha256,
            self.profile_id,
            self.protocol_version,
            self.catalog_lock_sha256,
            self.policy_sha256,
            self.dispatch_claim_seconds,
        )
        if adapter is ToolAdapterId.OFFLINE_FAKE:
            if self.binding_schema_version != 1 or any(
                value is not None for value in integration_group
            ):
                raise ValidationError(
                    "binding_schema_version",
                    "offline bindings must retain the exact schema-1 projection",
                )
            expected = _authority_digest(
                "harness.gateway.tool.binding.v1",
                adapter_id=self.adapter_id,
                tool_name=self.tool_name,
                effect=effect.value,
                execution_target_id=self.execution_target_id,
                required_grants_sha256=digest,
                required_grants_count=count,
            )
        else:
            if self.binding_schema_version != 2 or not all(
                value is not None for value in integration_group
            ):
                raise ValidationError(
                    "binding_schema_version",
                    "Coding Tools bindings require the complete schema-2 projection",
                )
            endpoint_sha256 = _tool_sha(self.endpoint_sha256, "endpoint_sha256")
            profile_id = _authority_token(
                self.profile_id, "profile_id", MAX_TOOL_ADAPTER_ID_BYTES
            )
            protocol_version = _tool_text(
                self.protocol_version, "protocol_version", 64, ascii_only=True
            )
            catalog_lock_sha256 = _tool_sha(
                self.catalog_lock_sha256, "catalog_lock_sha256"
            )
            policy_sha256 = _tool_sha(self.policy_sha256, "policy_sha256")
            claim_seconds = _tool_integer(
                self.dispatch_claim_seconds,
                "dispatch_claim_seconds",
                1,
                MAX_DISPATCH_CLAIM_SECONDS,
            )
            expected = _authority_digest(
                "harness.gateway.tool.binding.v2",
                adapter_id=self.adapter_id,
                tool_name=self.tool_name,
                effect=effect.value,
                execution_target_id=self.execution_target_id,
                required_grants_sha256=digest,
                required_grants_count=count,
                endpoint_sha256=endpoint_sha256,
                profile_id=profile_id,
                protocol_version=protocol_version,
                catalog_lock_sha256=catalog_lock_sha256,
                policy_sha256=policy_sha256,
                dispatch_claim_seconds=claim_seconds,
            )
        _tool_sha(self.tool_binding_sha256, "tool_binding_sha256")
        if expected != self.tool_binding_sha256:
            raise ValidationError("tool_binding_sha256", "does not match binding")

    @property
    def binding_sha256(self) -> str:
        return self.tool_binding_sha256

    @classmethod
    def create(
        cls,
        *,
        adapter_id: str,
        tool_name: str,
        effect: "ToolEffect",
        execution_target_id: str,
        required_grants: Iterable[TaskCapabilityGrant],
        endpoint_sha256: str | None = None,
        profile_id: str | None = None,
        protocol_version: str | None = None,
        catalog_lock_sha256: str | None = None,
        policy_sha256: str | None = None,
        dispatch_claim_seconds: int | None = None,
    ) -> "ToolBinding":
        grants, canonical, digest, count = task_capability_grant_facts(
            required_grants, require_nonempty=True
        )
        effect_value = _tool_enum(effect, ToolEffect, "effect")
        adapter = _tool_enum(adapter_id, ToolAdapterId, "adapter_id")
        if adapter is ToolAdapterId.OFFLINE_FAKE:
            if any(
                value is not None
                for value in (
                    endpoint_sha256,
                    profile_id,
                    protocol_version,
                    catalog_lock_sha256,
                    policy_sha256,
                    dispatch_claim_seconds,
                )
            ):
                raise ValidationError(
                    "adapter_id", "offline bindings cannot carry integration facts"
                )
            binding_schema_version = 1
            binding_digest = _authority_digest(
                "harness.gateway.tool.binding.v1",
                adapter_id=adapter_id,
                tool_name=tool_name,
                effect=effect_value.value,
                execution_target_id=execution_target_id,
                required_grants_sha256=digest,
                required_grants_count=count,
            )
        else:
            binding_schema_version = 2
            endpoint_sha256 = _tool_sha(endpoint_sha256, "endpoint_sha256")
            profile_id = _authority_token(
                profile_id, "profile_id", MAX_TOOL_ADAPTER_ID_BYTES
            )
            protocol_version = _tool_text(
                protocol_version, "protocol_version", 64, ascii_only=True
            )
            catalog_lock_sha256 = _tool_sha(
                catalog_lock_sha256, "catalog_lock_sha256"
            )
            policy_sha256 = _tool_sha(policy_sha256, "policy_sha256")
            dispatch_claim_seconds = _tool_integer(
                dispatch_claim_seconds,
                "dispatch_claim_seconds",
                1,
                MAX_DISPATCH_CLAIM_SECONDS,
            )
            binding_digest = _authority_digest(
                "harness.gateway.tool.binding.v2",
                adapter_id=adapter_id,
                tool_name=tool_name,
                effect=effect_value.value,
                execution_target_id=execution_target_id,
                required_grants_sha256=digest,
                required_grants_count=count,
                endpoint_sha256=endpoint_sha256,
                profile_id=profile_id,
                protocol_version=protocol_version,
                catalog_lock_sha256=catalog_lock_sha256,
                policy_sha256=policy_sha256,
                dispatch_claim_seconds=dispatch_claim_seconds,
            )
        return cls(
            adapter_id=adapter_id,
            tool_name=tool_name,
            effect=effect_value,
            execution_target_id=execution_target_id,
            required_grants=grants,
            required_grants_json=canonical,
            required_grants_sha256=digest,
            required_grants_count=count,
            tool_binding_sha256=binding_digest,
            binding_schema_version=binding_schema_version,
            endpoint_sha256=endpoint_sha256,
            profile_id=profile_id,
            protocol_version=protocol_version,
            catalog_lock_sha256=catalog_lock_sha256,
            policy_sha256=policy_sha256,
            dispatch_claim_seconds=dispatch_claim_seconds,
        )


@dataclass(frozen=True, slots=True)
class ToolAuthorizationBlock:
    decision: ToolAuthorizationPublicReason
    internal_reason: ToolAuthorizationInternalReason
    missing_grants: tuple[TaskCapabilityGrant, ...] = ()
    audit_id: str | None = None

    def __post_init__(self) -> None:
        public = _tool_enum(self.decision, ToolAuthorizationPublicReason, "decision")
        internal = _tool_enum(
            self.internal_reason, ToolAuthorizationInternalReason, "internal_reason"
        )
        object.__setattr__(self, "decision", public)
        object.__setattr__(self, "internal_reason", internal)
        missing = tuple(self.missing_grants)
        canonicalize_task_capability_grants(missing)
        if public is ToolAuthorizationPublicReason.CAPABILITY_REQUIRED:
            if internal is not ToolAuthorizationInternalReason.GRANT_MISSING or not missing:
                raise ValidationError("missing_grants", "capability_required needs exact missing grants")
        elif missing:
            raise ValidationError("missing_grants", "generic blocks must not disclose grants")
        object.__setattr__(self, "missing_grants", missing)
        if self.audit_id is not None:
            _tool_uuid(self.audit_id, "audit_id")

    @property
    def allowed(self) -> bool:
        return False


def tool_transition_intent_sha256(
    *,
    invocation_id: str,
    request_sha256: str,
    phase: AuthorizationPhase | str,
    invocation_expected_state: str,
    invocation_expected_version: int,
    invocation_authorized_state: str,
    invocation_authorized_version: int,
    invocation_transition_id: str,
) -> str:
    phase_value = _tool_enum(phase, AuthorizationPhase, "phase")
    expected_version = _tool_integer(
        invocation_expected_version, "invocation_expected_version", -1
    )
    authorized_version = _tool_integer(
        invocation_authorized_version, "invocation_authorized_version", 0
    )
    if phase_value is AuthorizationPhase.PREPARE:
        valid = (
            invocation_expected_state == "absent"
            and expected_version == -1
            and invocation_authorized_state == "prepared"
            and authorized_version == 0
        )
    else:
        valid = (
            invocation_expected_state == "prepared"
            and expected_version >= 0
            and invocation_authorized_state == "dispatching"
            and authorized_version == expected_version + 1
        )
    if not valid:
        raise ValidationError("phase", "violates the exact Tool transition intent edge")
    return _authority_digest(
        "harness.gateway.tool.transition-intent.v1",
        invocation_id=_tool_uuid(invocation_id, "invocation_id"),
        request_sha256=_tool_sha(request_sha256, "request_sha256"),
        phase=phase_value.value,
        invocation_expected_state=invocation_expected_state,
        invocation_expected_version=expected_version,
        invocation_authorized_state=invocation_authorized_state,
        invocation_authorized_version=authorized_version,
        invocation_transition_id=_tool_uuid(
            invocation_transition_id, "invocation_transition_id"
        ),
    )


def compute_task_authorization_sha256(
    *,
    authorization_id: str,
    authorization_phase: AuthorizationPhase | str,
    invocation_id: str,
    request_sha256: str,
    operation_task_id: str,
    operation_task_version: int,
    invocation_expected_state: str,
    invocation_expected_version: int,
    invocation_authorized_state: str,
    invocation_authorized_version: int,
    invocation_transition_id: str,
    authorized_transition_intent_sha256: str,
    binding: AuthorityBinding,
    lease: TaskCapabilityLease,
    head: AuthorityHeadSnapshot,
    tool_binding_sha256: str,
    required_grants: Iterable[TaskCapabilityGrant],
    effective_grants: Iterable[TaskCapabilityGrant],
    authority_time: AuthorityTime,
    decision: str = "allow",
) -> str:
    phase = _tool_enum(authorization_phase, AuthorizationPhase, "authorization_phase")
    if not isinstance(binding, AuthorityBinding):
        raise ValidationError("binding", "must be an AuthorityBinding")
    if not isinstance(lease, TaskCapabilityLease):
        raise ValidationError("lease", "must be a TaskCapabilityLease")
    if not isinstance(head, AuthorityHeadSnapshot):
        raise ValidationError("head", "must be an AuthorityHeadSnapshot")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    expected_version = _tool_integer(
        invocation_expected_version, "invocation_expected_version", -1
    )
    authorized_version = _tool_integer(
        invocation_authorized_version, "invocation_authorized_version", 0
    )
    intent = tool_transition_intent_sha256(
        invocation_id=invocation_id,
        request_sha256=request_sha256,
        phase=phase,
        invocation_expected_state=invocation_expected_state,
        invocation_expected_version=expected_version,
        invocation_authorized_state=invocation_authorized_state,
        invocation_authorized_version=authorized_version,
        invocation_transition_id=invocation_transition_id,
    )
    _tool_sha(
        authorized_transition_intent_sha256,
        "authorized_transition_intent_sha256",
    )
    if authorized_transition_intent_sha256 != intent:
        raise ValidationError(
            "authorized_transition_intent_sha256",
            "does not match the phase transition intent",
        )
    required, required_json, required_sha, required_count = task_capability_grant_facts(
        required_grants, require_nonempty=True
    )
    effective, effective_json, effective_sha, effective_count = task_capability_grant_facts(
        effective_grants, require_nonempty=True
    )
    if not task_capability_grants_cover(effective, required):
        raise ValidationError("effective_grants", "does not cover required grants")
    if decision != "allow":
        raise ValidationError("decision", "positive decisions are exactly allow")
    return _authority_digest(
        "harness.gateway.authority.authorization.v1",
        authorization_id=_tool_uuid(authorization_id, "authorization_id"),
        authorization_phase=phase.value,
        invocation_id=_tool_uuid(invocation_id, "invocation_id"),
        request_sha256=_tool_sha(request_sha256, "request_sha256"),
        operation_task_id=_tool_uuid(operation_task_id, "operation_task_id"),
        operation_task_version=_tool_integer(
            operation_task_version, "operation_task_version", 0
        ),
        invocation_expected_state=invocation_expected_state,
        invocation_expected_version=expected_version,
        invocation_authorized_state=invocation_authorized_state,
        invocation_authorized_version=authorized_version,
        invocation_transition_id=_tool_uuid(
            invocation_transition_id, "invocation_transition_id"
        ),
        authorized_transition_intent_sha256=_tool_sha(
            authorized_transition_intent_sha256,
            "authorized_transition_intent_sha256",
        ),
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        capability_lease_family_id=lease.lease_family_id,
        capability_lease_version_id=lease.lease_version_id,
        capability_lease_version=lease.lease_version,
        capability_lease_sha256=lease.lease_sha256,
        current_head_ordinal=head.head_ordinal,
        current_head_transition_id=head.head_transition_id,
        current_head_transition_sha256=head.head_transition_sha256,
        tool_binding_sha256=_tool_sha(tool_binding_sha256, "tool_binding_sha256"),
        required_grants_json=json.loads(required_json),
        required_grants_sha256=required_sha,
        required_grants_count=required_count,
        effective_grants_json=json.loads(effective_json),
        effective_grants_sha256=effective_sha,
        effective_grants_count=effective_count,
        source_now=authority_time.source_now,
        authority_time_high_water_before=authority_time.authority_time_high_water_before,
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=authority_time.authority_time_high_water_after,
        authority_time_version=authority_time.authority_time_version,
        decision="allow",
    )


@dataclass(frozen=True, slots=True)
class TaskAuthorizationDecision:
    authorization_id: str
    authorization_phase: AuthorizationPhase
    invocation_id: str
    request_sha256: str
    operation_task_id: str
    operation_task_version: int
    invocation_expected_state: str
    invocation_expected_version: int
    invocation_authorized_state: str
    invocation_authorized_version: int
    invocation_transition_id: str
    authorized_transition_intent_sha256: str
    binding: AuthorityBinding
    lease: TaskCapabilityLease
    head: AuthorityHeadSnapshot
    tool_binding_sha256: str
    required_grants: tuple[TaskCapabilityGrant, ...]
    effective_grants: tuple[TaskCapabilityGrant, ...]
    authority_time: AuthorityTime
    authorization_sha256: str
    decision: str = "allow"

    def __post_init__(self) -> None:
        _tool_uuid(self.authorization_id, "authorization_id")
        phase = _tool_enum(self.authorization_phase, AuthorizationPhase, "authorization_phase")
        object.__setattr__(self, "authorization_phase", phase)
        _tool_uuid(self.invocation_id, "invocation_id")
        _tool_sha(self.request_sha256, "request_sha256")
        _tool_uuid(self.operation_task_id, "operation_task_id")
        _tool_integer(self.operation_task_version, "operation_task_version", 0)
        _tool_integer(self.invocation_expected_version, "invocation_expected_version", -1)
        _tool_integer(self.invocation_authorized_version, "invocation_authorized_version", 0)
        _tool_uuid(self.invocation_transition_id, "invocation_transition_id")
        _tool_sha(
            self.authorized_transition_intent_sha256,
            "authorized_transition_intent_sha256",
        )
        if not isinstance(self.binding, AuthorityBinding):
            raise ValidationError("binding", "must be an AuthorityBinding")
        if not isinstance(self.lease, TaskCapabilityLease):
            raise ValidationError("lease", "must be a TaskCapabilityLease")
        if not isinstance(self.head, AuthorityHeadSnapshot):
            raise ValidationError("head", "must be an AuthorityHeadSnapshot")
        required, _, _, _ = task_capability_grant_facts(
            self.required_grants, require_nonempty=True
        )
        effective, _, _, _ = task_capability_grant_facts(
            self.effective_grants, require_nonempty=True
        )
        object.__setattr__(self, "required_grants", required)
        object.__setattr__(self, "effective_grants", effective)
        if not task_capability_grants_cover(effective, required):
            raise ValidationError("effective_grants", "does not cover required grants")
        _tool_sha(self.tool_binding_sha256, "tool_binding_sha256")
        if self.decision != "allow":
            raise ValidationError("decision", "positive decisions are exactly allow")
        expected = compute_task_authorization_sha256(
            authorization_id=self.authorization_id,
            authorization_phase=phase,
            invocation_id=self.invocation_id,
            request_sha256=self.request_sha256,
            operation_task_id=self.operation_task_id,
            operation_task_version=self.operation_task_version,
            invocation_expected_state=self.invocation_expected_state,
            invocation_expected_version=self.invocation_expected_version,
            invocation_authorized_state=self.invocation_authorized_state,
            invocation_authorized_version=self.invocation_authorized_version,
            invocation_transition_id=self.invocation_transition_id,
            authorized_transition_intent_sha256=self.authorized_transition_intent_sha256,
            binding=self.binding,
            lease=self.lease,
            head=self.head,
            tool_binding_sha256=self.tool_binding_sha256,
            required_grants=required,
            effective_grants=effective,
            authority_time=self.authority_time,
            decision=self.decision,
        )
        _tool_sha(self.authorization_sha256, "authorization_sha256")
        if expected != self.authorization_sha256:
            raise ValidationError("authorization_sha256", "does not match decision")

    @property
    def allowed(self) -> bool:
        return True

    @property
    def authorization_facts(self) -> "TaskAuthorizationDecision":
        return self

    @property
    def lease_facts(self) -> TaskCapabilityLease:
        return self.lease

    @property
    def head_facts(self) -> AuthorityHeadSnapshot:
        return self.head


# ---------------------------------------------------------------------------
# E1 transport-free Tool Broker contracts
# ---------------------------------------------------------------------------

TOOL_INVOCATION_SCHEMA_VERSION = 1
TOOL_TRANSITION_SCHEMA_VERSION = 1
TOOL_OUTCOME_SCHEMA_VERSION = 1
TOOL_RESULT_SCHEMA_VERSION = 1
TOOL_ADMISSION_SCHEMA_VERSION = 1
TOOL_CLAIM_SCHEMA_VERSION = 1

MAX_TOOL_ADAPTER_ID_BYTES = 64
MAX_TOOL_NAME_BYTES = 128
MAX_TOOL_ACTOR_BYTES = 256
MAX_TOOL_TRACE_ID_BYTES = 256
MAX_TOOL_ARGUMENT_BYTES = 1_048_576
MAX_TOOL_ARGUMENT_DEPTH = 32
MAX_TOOL_ARGUMENT_VALUES = 16_384
MAX_TOOL_ARGUMENT_KEYS = 8_192
MAX_TOOL_RESULT_BYTES = 8_388_608
MAX_TOOL_RESULT_ITEMS = 256
MAX_TOOL_CONTENT_ITEM_BYTES = 4_194_304
MAX_TOOL_ERROR_METADATA_BYTES = 4_096
MAX_PREPARED_PER_TASK = 32
MAX_GLOBAL_ADAPTER_CALLS = 4
MAX_TASK_ADAPTER_CALLS = 1
MAX_TOOL_INVOCATIONS_PER_TASK = 10_000
TOOL_QUEUE_CAPACITY = 0
PREPARED_TTL_SECONDS = 300
DISPATCH_CLAIM_SECONDS = 660
MAX_DISPATCH_CLAIM_SECONDS = 1_260
HARD_CALL_TIMEOUT_SECONDS = 600
CANCEL_GRACE_SECONDS = 2
TERMINAL_COMMIT_GRACE_SECONDS = 30
DISPATCH_CLAIM_SAFETY_SECONDS = 28

TOOL_INVOCATION_TRANSITIONED_EVENT = "tool.invocation_transitioned"

if DISPATCH_CLAIM_SECONDS != 660:
    raise RuntimeError("replacement-E1 requires an exact 660-second DispatchClaim")
if not (
    DISPATCH_CLAIM_SECONDS <= MAX_DISPATCH_CLAIM_SECONDS
    and DISPATCH_CLAIM_SECONDS
    >= HARD_CALL_TIMEOUT_SECONDS
    + CANCEL_GRACE_SECONDS
    + TERMINAL_COMMIT_GRACE_SECONDS
    + DISPATCH_CLAIM_SAFETY_SECONDS
):
    raise RuntimeError("replacement-E1 DispatchClaim budget is invalid")


class ToolEffect(str, Enum):
    READ_ONLY = "read_only"
    MUTATING = "mutating"
    SESSION_CONTROL = "session_control"


class ToolAdapterId(str, Enum):
    OFFLINE_FAKE = "offline_fake"
    CODING_TOOLS_VPS = "coding_tools_vps"


class ToolInvocationState(str, Enum):
    PREPARED = "prepared"
    DISPATCHING = "dispatching"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    SUCCEEDED = "succeeded"
    TOOL_ERROR = "tool_error"
    PROTOCOL_ERROR = "protocol_error"
    OUTCOME_UNKNOWN = "outcome_unknown"


class ToolTransitionReason(str, Enum):
    INVOCATION_PREPARED = "invocation_prepared"
    DISPATCH_CLAIMED = "dispatch_claimed"
    PREDISPATCH_REJECTED = "predispatch_rejected"
    PREDISPATCH_CANCELLED = "predispatch_cancelled"
    PREDISPATCH_TIMED_OUT = "predispatch_timed_out"
    RESULT_SUCCEEDED = "result_succeeded"
    RESULT_TOOL_ERROR = "result_tool_error"
    SESSION_EXITED = "session_exited"
    SESSION_KILLED = "session_killed"
    PROTOCOL_NONEXECUTION = "protocol_nonexecution"
    DISPATCH_OUTCOME_AMBIGUOUS = "dispatch_outcome_ambiguous"


class AdapterDispatchProof(str, Enum):
    NOT_SENT = "not_sent"
    COMPLETE_NONEXECUTION = "complete_nonexecution"
    COMPLETE_RESULT = "complete_result"
    COMPLETE_SESSION_TERMINAL = "complete_session_terminal"
    AMBIGUOUS = "ambiguous"


class ToolUnknownReason(str, Enum):
    CRASH_AFTER_DISPATCH = "crash_after_dispatch"
    CONNECTION_LOST_AFTER_DISPATCH = "connection_lost_after_dispatch"
    RESPONSE_TIMEOUT = "response_timeout"
    CANCEL_UNCONFIRMED = "cancel_unconfirmed"
    RESPONSE_MALFORMED_AFTER_DISPATCH = "response_malformed_after_dispatch"
    RESPONSE_OVERSIZE_AFTER_DISPATCH = "response_oversize_after_dispatch"
    UPSTREAM_AMBIGUOUS_ERROR = "upstream_ambiguous_error"
    SESSION_LOST_AFTER_DISPATCH = "session_lost_after_dispatch"
    CATALOG_DRIFT_AFTER_DISPATCH = "catalog_drift_after_dispatch"
    TERMINAL_PERSISTENCE_FAILED = "terminal_persistence_failed"
    DISPATCH_CLAIM_EXPIRED = "dispatch_claim_expired"
    INPUT_REQUIRED_UNSUPPORTED = "input_required_unsupported"


class ToolFailureCode(str, Enum):
    INVALID_CONTRACT = "invalid_contract"
    INVALID_TOOL = "invalid_tool"
    INVALID_ARGUMENTS = "invalid_arguments"
    TASK_NOT_DISPATCHABLE = "task_not_dispatchable"
    CATALOG_UNAVAILABLE = "catalog_unavailable"
    CATALOG_MALFORMED = "catalog_malformed"
    CATALOG_DRIFT = "catalog_drift"
    CATALOG_PAGINATION_LOOP = "catalog_pagination_loop"
    PROTOCOL_VERSION_UNSUPPORTED = "protocol_version_unsupported"
    INGRESS_UNAUTHENTICATED = "ingress_unauthenticated"
    INGRESS_FORBIDDEN = "ingress_forbidden"
    INGRESS_AUTH_UNAVAILABLE = "ingress_auth_unavailable"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_INVALID = "approval_invalid"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_REPLAYED = "approval_replayed"
    APPROVAL_MISMATCH = "approval_mismatch"
    UPSTREAM_AUTH_FAILED = "upstream_auth_failed"
    TOKEN_AUDIENCE_MISMATCH = "token_audience_mismatch"
    ENDPOINT_MISMATCH = "endpoint_mismatch"
    DNS_REJECTED = "dns_rejected"
    TLS_FAILED = "tls_failed"
    REDIRECT_REJECTED = "redirect_rejected"
    ORIGIN_REJECTED = "origin_rejected"
    SESSION_INVALID = "session_invalid"
    SESSION_EXPIRED = "session_expired"
    SESSION_KILLED = "session_killed"
    QUOTA_EXCEEDED = "quota_exceeded"
    CONCURRENCY_CONFLICT = "concurrency_conflict"
    IDEMPOTENCY_CONFLICT = "idempotency_conflict"
    REPLAY_FORBIDDEN = "replay_forbidden"
    REQUEST_TIMEOUT_BEFORE_DISPATCH = "request_timeout_before_dispatch"
    REQUEST_CANCELLED_BEFORE_DISPATCH = "request_cancelled_before_dispatch"
    TOOL_ERROR = "tool_error"
    PROTOCOL_ERROR = "protocol_error"
    RESPONSE_MALFORMED = "response_malformed"
    RESPONSE_ID_MISMATCH = "response_id_mismatch"
    RESPONSE_SCHEMA_INVALID = "response_schema_invalid"
    INPUT_REQUIRED_UNSUPPORTED = "input_required_unsupported"
    RESULT_TOO_LARGE = "result_too_large"
    STORAGE_UNAVAILABLE = "storage_unavailable"
    MIGRATION_NOT_READY = "migration_not_ready"
    AUDIT_REDACTION_FAILED = "audit_redaction_failed"
    INTERNAL_BOUNDED_ERROR = "internal_bounded_error"


class ToolOutcomeDigestKind(str, Enum):
    NONE = "none"
    NORMALIZED_RESULT = "normalized_result"
    NORMALIZED_PROTOCOL_ERROR = "normalized_protocol_error"
    NORMALIZED_HTTP_NONEXECUTION = "normalized_http_nonexecution"
    UNSUPPORTED_COMPLETE_RESULT = "unsupported_complete_result"
    UNTRUSTED_RESPONSE_FRAGMENT = "untrusted_response_fragment"
    SESSION_TERMINAL = "session_terminal"


_TOOL_UNKNOWN_FAILURE_MATRIX = {
    ToolUnknownReason.CRASH_AFTER_DISPATCH: ToolFailureCode.INTERNAL_BOUNDED_ERROR,
    ToolUnknownReason.CONNECTION_LOST_AFTER_DISPATCH: ToolFailureCode.PROTOCOL_ERROR,
    ToolUnknownReason.RESPONSE_TIMEOUT: ToolFailureCode.PROTOCOL_ERROR,
    ToolUnknownReason.CANCEL_UNCONFIRMED: ToolFailureCode.PROTOCOL_ERROR,
    ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH: ToolFailureCode.RESPONSE_MALFORMED,
    ToolUnknownReason.RESPONSE_OVERSIZE_AFTER_DISPATCH: ToolFailureCode.RESULT_TOO_LARGE,
    ToolUnknownReason.UPSTREAM_AMBIGUOUS_ERROR: ToolFailureCode.PROTOCOL_ERROR,
    ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH: ToolFailureCode.SESSION_INVALID,
    ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH: ToolFailureCode.CATALOG_DRIFT,
    ToolUnknownReason.TERMINAL_PERSISTENCE_FAILED: ToolFailureCode.STORAGE_UNAVAILABLE,
    ToolUnknownReason.DISPATCH_CLAIM_EXPIRED: ToolFailureCode.INTERNAL_BOUNDED_ERROR,
    ToolUnknownReason.INPUT_REQUIRED_UNSUPPORTED: ToolFailureCode.INPUT_REQUIRED_UNSUPPORTED,
}


class ToolContentType(str, Enum):
    TEXT = "text"
    IMAGE = "image"
    AUDIO = "audio"
    RESOURCE_LINK = "resource_link"
    EMBEDDED_TEXT_RESOURCE = "embedded_text_resource"
    EMBEDDED_BLOB_RESOURCE = "embedded_blob_resource"


class DispatchClaimReleaseKind(str, Enum):
    WORKER_RESULT = "worker_result"
    DISPATCH_CLAIM_EXPIRED = "dispatch_claim_expired"


_TOOL_TERMINAL_STATES = frozenset(
    {
        ToolInvocationState.REJECTED,
        ToolInvocationState.CANCELLED,
        ToolInvocationState.TIMED_OUT,
        ToolInvocationState.SUCCEEDED,
        ToolInvocationState.TOOL_ERROR,
        ToolInvocationState.PROTOCOL_ERROR,
        ToolInvocationState.OUTCOME_UNKNOWN,
    }
)
_TOOL_PREDISPATCH_TERMINAL_STATES = frozenset(
    {
        ToolInvocationState.REJECTED,
        ToolInvocationState.CANCELLED,
        ToolInvocationState.TIMED_OUT,
    }
)


class ToolBrokerError(HarnessGatewayError):
    def __init__(
        self, code: ToolFailureCode | str, *, metadata_json: str | None = None
    ) -> None:
        try:
            self.code = ToolFailureCode(code)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported Tool failure code") from exc
        if metadata_json is not None:
            metadata_json = canonicalize_tool_json(
                metadata_json,
                maximum_bytes=MAX_TOOL_ERROR_METADATA_BYTES,
                require_object=True,
            )
        self.metadata_json = metadata_json
        super().__init__(self.code.value)


def _tool_enum(value: object, enum_type: type[Enum], field_name: str):
    try:
        return enum_type(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError(field_name, "must use a frozen Tool value") from exc


def _tool_text(
    value: object,
    field_name: str,
    maximum_bytes: int,
    *,
    ascii_only: bool = False,
    token_pattern: str | None = None,
) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValidationError(field_name, "must be nonempty NUL-free text")
    if unicodedata.normalize("NFC", value) != value:
        raise ValidationError(field_name, "must use NFC-normalized text")
    try:
        encoded = value.encode("ascii" if ascii_only else "utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(field_name, "must use valid bounded text") from exc
    if len(encoded) > maximum_bytes:
        raise ValidationError(field_name, f"must be at most {maximum_bytes} bytes")
    if token_pattern is not None and re.fullmatch(token_pattern, value) is None:
        raise ValidationError(field_name, "must use the canonical token spelling")
    return value


def _tool_uuid(value: object, field_name: str) -> str:
    return _code_uuid(value, field_name)


def _tool_sha(value: object, field_name: str) -> str:
    return _code_sha(value, field_name)


def _tool_integer(
    value: object, field_name: str, minimum: int, maximum: int | None = None
) -> int:
    return _code_int(value, field_name, minimum, maximum)


def _tool_timestamp(value: object, field_name: str) -> str:
    return _code_timestamp(value, field_name)


def _tool_timestamp_datetime(value: object, field_name: str) -> datetime:
    canonical = _tool_timestamp(value, field_name)
    return datetime.fromisoformat(canonical[:-1] + "+00:00")


def _tool_json_pairs(pairs: list[tuple[object, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if not isinstance(key, str) or key in result:
            raise ValueError("JSON object keys must be unique text")
        result[key] = value
    return result


def canonicalize_tool_json(
    value: object,
    *,
    maximum_bytes: int,
    require_object: bool = False,
) -> str:
    if isinstance(value, str):
        def finite_decimal(token: str) -> Decimal:
            try:
                number = Decimal(token)
            except DecimalException as exc:
                raise ValueError("invalid JSON number") from exc
            if not number.is_finite():
                raise ValueError("non-finite JSON number")
            return number

        try:
            parsed = json.loads(
                value,
                parse_constant=lambda _token: (_ for _ in ()).throw(
                    ValueError("non-finite constant")
                ),
                object_pairs_hook=_tool_json_pairs,
                parse_float=finite_decimal,
            )
        except (TypeError, ValueError, json.JSONDecodeError, DecimalException) as exc:
            raise ValidationError("json", "must be valid duplicate-free JSON") from exc
    else:
        parsed = value
    values = 0
    keys = 0
    active: set[int] = set()

    def normalize(item: object, depth: int) -> JsonValue:
        nonlocal values, keys
        values += 1
        if values > MAX_TOOL_ARGUMENT_VALUES or depth > MAX_TOOL_ARGUMENT_DEPTH:
            raise ValidationError("json", "exceeds structural bounds")
        if item is None or type(item) in {bool, int, str}:
            if isinstance(item, str) and ("\x00" in item or unicodedata.normalize("NFC", item) != item):
                raise ValidationError("json", "text must be NFC and NUL-free")
            return cast(JsonValue, item)
        if type(item) is float:
            if not math.isfinite(cast(float, item)):
                raise ValidationError("json", "numbers must be finite")
            return cast(float, item)
        if isinstance(item, Decimal):
            if not item.is_finite():
                raise ValidationError("json", "numbers must be finite")
            return cast(JsonValue, item)
        if isinstance(item, Mapping):
            identity = id(item)
            if identity in active:
                raise ValidationError("json", "must not contain cycles")
            active.add(identity)
            try:
                result: dict[str, JsonValue] = {}
                for key, nested in item.items():
                    keys += 1
                    if keys > MAX_TOOL_ARGUMENT_KEYS or not isinstance(key, str) or "\x00" in key:
                        raise ValidationError("json", "object keys exceed bounds")
                    result[key] = normalize(nested, depth + 1)
                return result
            finally:
                active.remove(identity)
        if isinstance(item, (list, tuple)):
            identity = id(item)
            if identity in active:
                raise ValidationError("json", "must not contain cycles")
            active.add(identity)
            try:
                return [normalize(nested, depth + 1) for nested in item]
            finally:
                active.remove(identity)
        raise ValidationError("json", "contains a non-JSON value")

    normalized = normalize(parsed, 0)
    if require_object and not isinstance(normalized, dict):
        raise ValidationError("json", "must have an object root")
    def decimal_text(number: Decimal) -> str:
        if number.is_zero():
            return "0"
        parts = number.as_tuple()
        digits = list(parts.digits)
        exponent = parts.exponent
        if not isinstance(exponent, int):
            raise ValidationError("json", "has an invalid decimal exponent")
        while len(digits) > 1 and digits[-1] == 0:
            digits.pop()
            exponent += 1
        coefficient = "".join(str(digit) for digit in digits)
        scientific_exponent = len(coefficient) + exponent - 1
        if -6 <= scientific_exponent < 21:
            decimal_point = len(coefficient) + exponent
            if decimal_point <= 0:
                text = "0." + ("0" * -decimal_point) + coefficient
            elif decimal_point >= len(coefficient):
                text = coefficient + ("0" * (decimal_point - len(coefficient)))
            else:
                text = coefficient[:decimal_point] + "." + coefficient[decimal_point:]
        else:
            mantissa = coefficient[0]
            if len(coefficient) > 1:
                mantissa += "." + coefficient[1:]
            text = f"{mantissa}e{scientific_exponent}"
        return "-" + text if parts.sign else text

    def encode(item: object) -> str:
        if item is None:
            return "null"
        if type(item) is bool:
            return "true" if item else "false"
        if type(item) is int:
            return str(item)
        if isinstance(item, Decimal):
            return decimal_text(item)
        if type(item) is float:
            if not math.isfinite(cast(float, item)):
                raise ValidationError("json", "numbers must be finite")
            return decimal_text(Decimal(repr(item)))
        if isinstance(item, str):
            return json.dumps(item, ensure_ascii=False)
        if isinstance(item, list):
            return "[" + ",".join(encode(child) for child in item) + "]"
        if isinstance(item, dict):
            return "{" + ",".join(
                f"{json.dumps(key, ensure_ascii=False)}:{encode(item[key])}"
                for key in sorted(item)
            ) + "}"
        raise ValidationError("json", "contains a non-JSON value")

    try:
        canonical = encode(normalized)
        canonical.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, DecimalException) as exc:
        if isinstance(exc, ValidationError):
            raise
        raise ValidationError("json", "must be finite UTF-8 JSON") from exc
    if len(canonical.encode("utf-8")) > maximum_bytes:
        raise ValidationError("json", "exceeds its byte bound")
    return canonical


def canonicalize_tool_arguments(value: object) -> str:
    return canonicalize_tool_json(
        value, maximum_bytes=MAX_TOOL_ARGUMENT_BYTES, require_object=True
    )


def tool_argument_facts(value: object) -> tuple[str, str, int, int]:
    canonical = canonicalize_tool_arguments(value)
    parsed = json.loads(canonical)

    def count(item: object) -> int:
        if isinstance(item, dict):
            return 1 + sum(count(child) for child in item.values())
        if isinstance(item, list):
            return 1 + sum(count(child) for child in item)
        return 1

    encoded = canonical.encode("utf-8")
    return canonical, hashlib.sha256(encoded).hexdigest(), len(encoded), count(parsed)


@dataclass(frozen=True, slots=True)
class ToolInvocationRequest:
    invocation_id: str
    operation_task_id: str
    tool_name: str
    arguments_json: str = field(repr=False)
    actor: str
    trace_id: str
    deadline_at: str
    retry_of_invocation_id: str | None = None
    expected_operation_task_version: int | None = None
    expected_tool_binding_sha256: str | None = None

    def __post_init__(self) -> None:
        _tool_uuid(self.invocation_id, "invocation_id")
        _tool_uuid(self.operation_task_id, "operation_task_id")
        _tool_text(self.tool_name, "tool_name", MAX_TOOL_NAME_BYTES)
        if canonicalize_tool_arguments(self.arguments_json) != self.arguments_json:
            raise ValidationError("arguments_json", "must use canonical JSON")
        _tool_text(self.actor, "actor", MAX_TOOL_ACTOR_BYTES)
        _tool_text(self.trace_id, "trace_id", MAX_TOOL_TRACE_ID_BYTES)
        _tool_timestamp(self.deadline_at, "deadline_at")
        if self.retry_of_invocation_id is not None:
            _tool_uuid(self.retry_of_invocation_id, "retry_of_invocation_id")
            if self.retry_of_invocation_id == self.invocation_id:
                raise ValidationError("retry_of_invocation_id", "must differ from invocation_id")
        if self.expected_operation_task_version is not None:
            _tool_integer(self.expected_operation_task_version, "expected_operation_task_version", 0)
        if self.expected_tool_binding_sha256 is not None:
            _tool_sha(self.expected_tool_binding_sha256, "expected_tool_binding_sha256")


def tool_request_sha256(
    *,
    invocation_id: str,
    operation_task_id: str,
    operation_task_version: int,
    project_id: str,
    stable_principal_binding_id: str,
    principal_binding_hmac_key_id: str,
    principal_binding_hmac_sha256: str,
    execution_target_id: str,
    workspace_root_sha256: str,
    adapter_id: ToolAdapterId | str,
    tool_name: str,
    effect: ToolEffect | str,
    arguments_sha256: str,
    arguments_byte_count: int,
    arguments_item_count: int,
    tool_binding_sha256: str,
    required_grants_sha256: str,
    required_grants_count: int,
    deadline_at: str,
    retry_of_invocation_id: str | None,
) -> str:
    adapter = _tool_enum(adapter_id, ToolAdapterId, "adapter_id")
    resolved_effect = _tool_enum(effect, ToolEffect, "effect")
    value = dict(
        invocation_id=_tool_uuid(invocation_id, "invocation_id"),
        operation_task_id=_tool_uuid(operation_task_id, "operation_task_id"),
        operation_task_version=_tool_integer(operation_task_version, "operation_task_version", 0),
        project_id=_tool_text(project_id, "project_id", MAX_PROJECT_ID_BYTES),
        stable_principal_binding_id=_tool_text(stable_principal_binding_id, "stable_principal_binding_id", MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES),
        principal_binding_hmac_key_id=_authority_token(principal_binding_hmac_key_id, "principal_binding_hmac_key_id", MAX_PRINCIPAL_HMAC_KEY_ID_BYTES),
        principal_binding_hmac_sha256=_tool_sha(principal_binding_hmac_sha256, "principal_binding_hmac_sha256"),
        execution_target_id=_authority_token(execution_target_id, "execution_target_id", MAX_EXECUTION_TARGET_ID_BYTES),
        workspace_root_sha256=_tool_sha(workspace_root_sha256, "workspace_root_sha256"),
        adapter_id=adapter.value,
        tool_name=_tool_text(tool_name, "tool_name", MAX_TOOL_NAME_BYTES),
        effect=resolved_effect.value,
        arguments_sha256=_tool_sha(arguments_sha256, "arguments_sha256"),
        arguments_byte_count=_tool_integer(arguments_byte_count, "arguments_byte_count", 2, MAX_TOOL_ARGUMENT_BYTES),
        arguments_item_count=_tool_integer(arguments_item_count, "arguments_item_count", 1, MAX_TOOL_ARGUMENT_VALUES),
        tool_binding_sha256=_tool_sha(tool_binding_sha256, "tool_binding_sha256"),
        required_grants_sha256=_tool_sha(required_grants_sha256, "required_grants_sha256"),
        required_grants_count=_tool_integer(required_grants_count, "required_grants_count", 1, MAX_TASK_CAPABILITY_GRANTS),
        deadline_at=_tool_timestamp(deadline_at, "deadline_at"),
        retry_of_invocation_id=(None if retry_of_invocation_id is None else _tool_uuid(retry_of_invocation_id, "retry_of_invocation_id")),
    )
    return _authority_digest("harness.gateway.tool.request.v1", **value)


@dataclass(frozen=True, slots=True)
class ToolAdmissionEvidence:
    task_lifecycle: str
    kill_switch: str
    integration_readiness: str
    enforcement_readiness: str
    quota_state: str
    deadline_state: str
    cancellation_state: str
    adapter_budget: str

    def __post_init__(self) -> None:
        closed = {
            "task_lifecycle": {"created", "active", "blocked", "completed", "failed", "cancelled"},
            "kill_switch": {"clear", "engaged"},
            "integration_readiness": {"ready", "unavailable"},
            "enforcement_readiness": {"ready", "unavailable"},
            "quota_state": {"within_budget", "exhausted"},
            "deadline_state": {"within_deadline", "expired"},
            "cancellation_state": {"not_cancelled", "cancelled"},
            "adapter_budget": {"available", "exhausted"},
        }
        for name, allowed in closed.items():
            if getattr(self, name) not in allowed:
                raise ValidationError(name, "must use a closed admission value")

    @property
    def canonical_value(self) -> dict[str, str]:
        return {
            "task_lifecycle": self.task_lifecycle,
            "kill_switch": self.kill_switch,
            "integration_readiness": self.integration_readiness,
            "enforcement_readiness": self.enforcement_readiness,
            "quota_state": self.quota_state,
            "deadline_state": self.deadline_state,
            "cancellation_state": self.cancellation_state,
            "adapter_budget": self.adapter_budget,
        }

    def decision_code(self) -> AdmissionDecisionCode:
        if self.task_lifecycle != "active":
            return AdmissionDecisionCode.TASK_INELIGIBLE
        if self.kill_switch != "clear":
            return AdmissionDecisionCode.KILL_SWITCH
        if self.integration_readiness != "ready":
            return AdmissionDecisionCode.INTEGRATION_UNAVAILABLE
        if self.enforcement_readiness != "ready":
            return AdmissionDecisionCode.ENFORCEMENT_UNAVAILABLE
        if self.quota_state != "within_budget":
            return AdmissionDecisionCode.QUOTA_EXCEEDED
        if self.deadline_state != "within_deadline":
            return AdmissionDecisionCode.DEADLINE_EXPIRED
        if self.cancellation_state != "not_cancelled":
            return AdmissionDecisionCode.CANCELLED
        if self.adapter_budget != "available":
            return AdmissionDecisionCode.ADAPTER_BUDGET_EXHAUSTED
        return AdmissionDecisionCode.ALLOW


@dataclass(frozen=True, slots=True)
class ToolAdmissionDecision:
    admission_id: str
    invocation_id: str
    phase: AuthorizationPhase
    request_sha256: str
    operation_task_id: str
    operation_task_version: int
    invocation_expected_state: str
    invocation_expected_version: int
    invocation_authorized_state: str
    invocation_authorized_version: int
    invocation_transition_id: str
    transition_intent_sha256: str
    evaluated_at: str
    authority_time_version: int
    evidence: ToolAdmissionEvidence
    decision_code: AdmissionDecisionCode
    admission_sha256: str

    def __post_init__(self) -> None:
        _tool_uuid(self.admission_id, "admission_id")
        _tool_uuid(self.invocation_id, "invocation_id")
        phase = _tool_enum(self.phase, AuthorizationPhase, "phase")
        decision = _tool_enum(self.decision_code, AdmissionDecisionCode, "decision_code")
        object.__setattr__(self, "phase", phase)
        object.__setattr__(self, "decision_code", decision)
        _tool_sha(self.request_sha256, "request_sha256")
        _tool_uuid(self.operation_task_id, "operation_task_id")
        _tool_integer(self.operation_task_version, "operation_task_version", 0)
        _tool_integer(self.invocation_expected_version, "invocation_expected_version", -1)
        _tool_integer(self.invocation_authorized_version, "invocation_authorized_version", 0)
        _tool_uuid(self.invocation_transition_id, "invocation_transition_id")
        _tool_sha(self.transition_intent_sha256, "transition_intent_sha256")
        expected_intent = tool_transition_intent_sha256(
            invocation_id=self.invocation_id,
            request_sha256=self.request_sha256,
            phase=phase,
            invocation_expected_state=self.invocation_expected_state,
            invocation_expected_version=self.invocation_expected_version,
            invocation_authorized_state=self.invocation_authorized_state,
            invocation_authorized_version=self.invocation_authorized_version,
            invocation_transition_id=self.invocation_transition_id,
        )
        if expected_intent != self.transition_intent_sha256:
            raise ValidationError(
                "transition_intent_sha256", "does not match the phase transition intent"
            )
        _tool_timestamp(self.evaluated_at, "evaluated_at")
        _tool_integer(self.authority_time_version, "authority_time_version", 1)
        if not isinstance(self.evidence, ToolAdmissionEvidence):
            raise ValidationError("evidence", "must be ToolAdmissionEvidence")
        if decision is not self.evidence.decision_code():
            raise ValidationError("decision_code", "does not match admission evidence")
        evidence_json = self.evidence.canonical_value
        evidence_sha = _authority_digest(
            "harness.gateway.tool.admission-evidence.v1",
            phase=phase.value,
            evidence_json=evidence_json,
            evidence_count=8,
        )
        expected = _authority_digest(
            "harness.gateway.tool.admission.v1",
            admission_id=self.admission_id,
            invocation_id=self.invocation_id,
            phase=phase.value,
            request_sha256=self.request_sha256,
            operation_task_id=self.operation_task_id,
            operation_task_version=self.operation_task_version,
            invocation_expected_state=self.invocation_expected_state,
            invocation_expected_version=self.invocation_expected_version,
            invocation_authorized_state=self.invocation_authorized_state,
            invocation_authorized_version=self.invocation_authorized_version,
            invocation_transition_id=self.invocation_transition_id,
            transition_intent_sha256=self.transition_intent_sha256,
            evaluated_at=self.evaluated_at,
            authority_time_version=self.authority_time_version,
            decision_code=decision.value,
            evidence_json=evidence_json,
            evidence_sha256=evidence_sha,
            evidence_count=8,
        )
        _tool_sha(self.admission_sha256, "admission_sha256")
        if expected != self.admission_sha256:
            raise ValidationError("admission_sha256", "does not match admission")

    @property
    def allowed(self) -> bool:
        return self.decision_code is AdmissionDecisionCode.ALLOW


@dataclass(frozen=True, slots=True)
class ToolAdmissionBlock:
    decision_code: AdmissionDecisionCode

    def __post_init__(self) -> None:
        decision = _tool_enum(self.decision_code, AdmissionDecisionCode, "decision_code")
        if decision is AdmissionDecisionCode.ALLOW:
            raise ValidationError("decision_code", "a block cannot be allow")
        object.__setattr__(self, "decision_code", decision)

    @property
    def allowed(self) -> bool:
        return False


@dataclass(frozen=True, slots=True, repr=False)
class ToolTextContent:
    text: str
    annotations_json: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _tool_text(self.text, "text", MAX_TOOL_CONTENT_ITEM_BYTES)
        if self.annotations_json is not None:
            canonical = canonicalize_tool_json(
                self.annotations_json,
                maximum_bytes=MAX_TOOL_ERROR_METADATA_BYTES,
                require_object=True,
            )
            if canonical != self.annotations_json:
                raise ValidationError("annotations_json", "must use canonical JSON")


@dataclass(frozen=True, slots=True, repr=False)
class ToolImageContent:
    data_base64: str
    mime_type: str
    annotations_json: str | None = field(default=None, repr=False)
    decoded_byte_count: int = field(init=False)
    sha256: str = field(init=False)

    def __post_init__(self) -> None:
        _tool_text(self.mime_type, "mime_type", 256, ascii_only=True)
        decoded = _validated_base64(self.data_base64, "data_base64")
        object.__setattr__(self, "decoded_byte_count", len(decoded))
        object.__setattr__(self, "sha256", hashlib.sha256(decoded).hexdigest())
        if self.annotations_json is not None:
            canonical = canonicalize_tool_json(
                self.annotations_json,
                maximum_bytes=MAX_TOOL_ERROR_METADATA_BYTES,
                require_object=True,
            )
            if canonical != self.annotations_json:
                raise ValidationError("annotations_json", "must use canonical JSON")


@dataclass(frozen=True, slots=True, repr=False)
class ToolAudioContent:
    data_base64: str
    mime_type: str
    annotations_json: str | None = field(default=None, repr=False)
    decoded_byte_count: int = field(init=False)
    sha256: str = field(init=False)

    def __post_init__(self) -> None:
        _tool_text(self.mime_type, "mime_type", 256, ascii_only=True)
        decoded = _validated_base64(self.data_base64, "data_base64")
        object.__setattr__(self, "decoded_byte_count", len(decoded))
        object.__setattr__(self, "sha256", hashlib.sha256(decoded).hexdigest())
        if self.annotations_json is not None:
            canonical = canonicalize_tool_json(
                self.annotations_json,
                maximum_bytes=MAX_TOOL_ERROR_METADATA_BYTES,
                require_object=True,
            )
            if canonical != self.annotations_json:
                raise ValidationError("annotations_json", "must use canonical JSON")


@dataclass(frozen=True, slots=True, repr=False)
class ToolResourceLinkContent:
    uri: str
    name: str
    title: str | None = None
    description: str | None = None
    mime_type: str | None = None
    size: int | None = None
    annotations_json: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _validated_absolute_uri(self.uri, "uri")
        _tool_text(self.name, "name", 1_024)
        if self.title is not None:
            _tool_text(self.title, "title", 1_024)
        if self.description is not None:
            _tool_text(self.description, "description", 8_192)
        if self.mime_type is not None:
            _tool_text(self.mime_type, "mime_type", 256, ascii_only=True)
        if self.size is not None:
            _tool_integer(self.size, "size", 0, MAX_TOOL_RESULT_BYTES)
        if self.annotations_json is not None:
            canonical = canonicalize_tool_json(
                self.annotations_json,
                maximum_bytes=MAX_TOOL_ERROR_METADATA_BYTES,
                require_object=True,
            )
            if canonical != self.annotations_json:
                raise ValidationError("annotations_json", "must use canonical JSON")


@dataclass(frozen=True, slots=True, repr=False)
class ToolEmbeddedTextResourceContent:
    uri: str
    text: str
    mime_type: str | None = None
    annotations_json: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _validated_absolute_uri(self.uri, "uri")
        _tool_text(self.text, "text", MAX_TOOL_CONTENT_ITEM_BYTES)
        if self.mime_type is not None:
            _tool_text(self.mime_type, "mime_type", 256, ascii_only=True)
        if self.annotations_json is not None:
            canonical = canonicalize_tool_json(
                self.annotations_json,
                maximum_bytes=MAX_TOOL_ERROR_METADATA_BYTES,
                require_object=True,
            )
            if canonical != self.annotations_json:
                raise ValidationError("annotations_json", "must use canonical JSON")


@dataclass(frozen=True, slots=True, repr=False)
class ToolEmbeddedBlobResourceContent:
    uri: str
    blob_base64: str
    mime_type: str | None = None
    annotations_json: str | None = field(default=None, repr=False)
    decoded_byte_count: int = field(init=False)
    sha256: str = field(init=False)

    def __post_init__(self) -> None:
        _validated_absolute_uri(self.uri, "uri")
        decoded = _validated_base64(self.blob_base64, "blob_base64")
        object.__setattr__(self, "decoded_byte_count", len(decoded))
        object.__setattr__(self, "sha256", hashlib.sha256(decoded).hexdigest())
        if self.mime_type is not None:
            _tool_text(self.mime_type, "mime_type", 256, ascii_only=True)
        if self.annotations_json is not None:
            canonical = canonicalize_tool_json(
                self.annotations_json,
                maximum_bytes=MAX_TOOL_ERROR_METADATA_BYTES,
                require_object=True,
            )
            if canonical != self.annotations_json:
                raise ValidationError("annotations_json", "must use canonical JSON")


ToolContent: TypeAlias = (
    ToolTextContent
    | ToolImageContent
    | ToolAudioContent
    | ToolResourceLinkContent
    | ToolEmbeddedTextResourceContent
    | ToolEmbeddedBlobResourceContent
)


def _validated_base64(value: object, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValidationError(field_name, "must be nonempty base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValidationError(field_name, "must be canonical base64") from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise ValidationError(field_name, "must use canonical padded base64")
    if len(decoded) > MAX_TOOL_CONTENT_ITEM_BYTES:
        raise ValidationError(field_name, "decoded content exceeds bound")
    return decoded


def _validated_absolute_uri(value: object, field_name: str) -> str:
    text = _tool_text(value, field_name, 4_096)
    parsed = urlsplit(text)
    if not parsed.scheme or parsed.fragment or urlunsplit(parsed) != text:
        raise ValidationError(field_name, "must be a canonical absolute URI without fragment")
    return text


def tool_content_value(content: ToolContent) -> dict[str, JsonValue]:
    if isinstance(content, ToolTextContent):
        return {
            "type": "text",
            "text": content.text,
            "annotations_json": content.annotations_json,
        }
    if isinstance(content, ToolImageContent):
        return {
            "type": "image",
            "mime_type": content.mime_type,
            "data_base64": content.data_base64,
            "decoded_byte_count": content.decoded_byte_count,
            "sha256": content.sha256,
            "annotations_json": content.annotations_json,
        }
    if isinstance(content, ToolAudioContent):
        return {
            "type": "audio",
            "mime_type": content.mime_type,
            "data_base64": content.data_base64,
            "decoded_byte_count": content.decoded_byte_count,
            "sha256": content.sha256,
            "annotations_json": content.annotations_json,
        }
    if isinstance(content, ToolResourceLinkContent):
        return {
            "type": "resource_link",
            "uri": content.uri,
            "name": content.name,
            "title": content.title,
            "description": content.description,
            "mime_type": content.mime_type,
            "size": content.size,
            "annotations_json": content.annotations_json,
        }
    if isinstance(content, ToolEmbeddedTextResourceContent):
        return {
            "type": "embedded_text_resource",
            "uri": content.uri,
            "text": content.text,
            "mime_type": content.mime_type,
            "annotations_json": content.annotations_json,
        }
    if isinstance(content, ToolEmbeddedBlobResourceContent):
        return {
            "type": "embedded_blob_resource",
            "uri": content.uri,
            "blob_base64": content.blob_base64,
            "decoded_byte_count": content.decoded_byte_count,
            "sha256": content.sha256,
            "mime_type": content.mime_type,
            "annotations_json": content.annotations_json,
        }
    raise ValidationError("content", "uses an unsupported Tool content type")


@dataclass(frozen=True, slots=True, repr=False)
class ToolResult:
    content: tuple[ToolContent, ...]
    is_error: bool = False
    structured_content_json: str | None = field(default=None, repr=False)
    metadata_json: str | None = field(default=None, repr=False)
    result_schema_version: int = 1

    def __post_init__(self) -> None:
        content = tuple(self.content)
        if len(content) > MAX_TOOL_RESULT_ITEMS or any(
            not isinstance(item, (ToolTextContent, ToolImageContent, ToolAudioContent, ToolResourceLinkContent, ToolEmbeddedTextResourceContent, ToolEmbeddedBlobResourceContent))
            for item in content
        ):
            raise ValidationError("content", "contains invalid or too many items")
        if type(self.is_error) is not bool:
            raise ValidationError("is_error", "must be a boolean")
        if self.result_schema_version != TOOL_RESULT_SCHEMA_VERSION:
            raise ValidationError("result_schema_version", "must equal 1")
        if self.structured_content_json is not None:
            canonical = canonicalize_tool_json(
                self.structured_content_json,
                maximum_bytes=MAX_TOOL_RESULT_BYTES,
            )
            if canonical != self.structured_content_json:
                raise ValidationError("structured_content_json", "must use canonical JSON")
        if self.metadata_json is not None:
            canonical = canonicalize_tool_json(
                self.metadata_json,
                maximum_bytes=MAX_TOOL_ERROR_METADATA_BYTES,
                require_object=True,
            )
            if canonical != self.metadata_json:
                raise ValidationError("metadata_json", "must use canonical JSON")
        object.__setattr__(self, "content", content)
        if self.byte_count > MAX_TOOL_RESULT_BYTES:
            raise ValidationError("result", "canonical result exceeds byte bound")

    @property
    def canonical_json(self) -> str:
        value: dict[str, object] = {
            "result_schema_version": self.result_schema_version,
            "is_error": self.is_error,
            "content": [tool_content_value(item) for item in self.content],
            "structured_content_json": self.structured_content_json,
            "metadata_json": self.metadata_json,
        }
        return _authority_canonical_json(value)

    @property
    def result_sha256(self) -> str:
        return hashlib.sha256(self.canonical_json.encode("utf-8")).hexdigest()

    @property
    def byte_count(self) -> int:
        return len(self.canonical_json.encode("utf-8"))

    @property
    def item_count(self) -> int:
        return len(self.content)


@dataclass(frozen=True, slots=True)
class ToolInvocation:
    invocation_schema_version: int
    invocation_id: str
    operation_task_id: str
    operation_task_version: int
    project_id: str
    stable_principal_binding_id: str
    principal_binding_hmac_key_id: str
    principal_binding_hmac_sha256: str
    execution_target_id: str
    workspace_root_sha256: str
    adapter_id: ToolAdapterId
    tool_name: str
    effect: ToolEffect
    arguments_sha256: str
    arguments_byte_count: int
    arguments_item_count: int
    request_sha256: str
    tool_binding_sha256: str
    required_grants_json: str
    required_grants_sha256: str
    required_grants_count: int
    deadline_at: str
    prepared_expires_at: str
    retry_of_invocation_id: str | None
    prepare_authorization_id: str
    prepare_authorization_sha256: str
    prepare_admission_id: str
    prepare_admission_sha256: str
    prepare_capability_lease_family_id: str
    prepare_capability_lease_version_id: str
    prepare_capability_lease_version: int
    prepare_capability_lease_sha256: str
    prepare_current_head_ordinal: int
    prepare_current_head_transition_id: str
    prepare_current_head_transition_sha256: str
    dispatch_authorization_id: str | None
    dispatch_authorization_sha256: str | None
    dispatch_admission_id: str | None
    dispatch_admission_sha256: str | None
    dispatch_capability_lease_family_id: str | None
    dispatch_capability_lease_version_id: str | None
    dispatch_capability_lease_version: int | None
    dispatch_capability_lease_sha256: str | None
    dispatch_current_head_ordinal: int | None
    dispatch_current_head_transition_id: str | None
    dispatch_current_head_transition_sha256: str | None
    state: ToolInvocationState
    state_version: int
    created_at: str
    updated_at: str
    dispatched_at: str | None
    terminal_at: str | None
    actor: str
    trace_id: str
    current_transition_ordinal: int

    def __post_init__(self) -> None:
        if self.invocation_schema_version != TOOL_INVOCATION_SCHEMA_VERSION:
            raise ValidationError("invocation_schema_version", "must equal 1")
        _tool_uuid(self.invocation_id, "invocation_id")
        _tool_uuid(self.operation_task_id, "operation_task_id")
        _tool_integer(self.operation_task_version, "operation_task_version", 0)
        _tool_text(self.project_id, "project_id", MAX_PROJECT_ID_BYTES)
        _tool_text(self.stable_principal_binding_id, "stable_principal_binding_id", MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES)
        _authority_token(self.principal_binding_hmac_key_id, "principal_binding_hmac_key_id", MAX_PRINCIPAL_HMAC_KEY_ID_BYTES)
        _tool_sha(self.principal_binding_hmac_sha256, "principal_binding_hmac_sha256")
        _authority_token(self.execution_target_id, "execution_target_id", MAX_EXECUTION_TARGET_ID_BYTES)
        _tool_sha(self.workspace_root_sha256, "workspace_root_sha256")
        adapter = _tool_enum(self.adapter_id, ToolAdapterId, "adapter_id")
        effect = _tool_enum(self.effect, ToolEffect, "effect")
        state = _tool_enum(self.state, ToolInvocationState, "state")
        object.__setattr__(self, "adapter_id", adapter)
        object.__setattr__(self, "effect", effect)
        object.__setattr__(self, "state", state)
        _tool_text(self.tool_name, "tool_name", MAX_TOOL_NAME_BYTES)
        _tool_sha(self.arguments_sha256, "arguments_sha256")
        _tool_integer(self.arguments_byte_count, "arguments_byte_count", 2, MAX_TOOL_ARGUMENT_BYTES)
        _tool_integer(self.arguments_item_count, "arguments_item_count", 1, MAX_TOOL_ARGUMENT_VALUES)
        _tool_sha(self.request_sha256, "request_sha256")
        _tool_sha(self.tool_binding_sha256, "tool_binding_sha256")
        parsed_grants = json.loads(canonicalize_tool_json(self.required_grants_json, maximum_bytes=MAX_TASK_CAPABILITY_GRANTS_JSON_BYTES))
        try:
            grants = tuple(
                TaskCapabilityGrant(
                    capability=value["capability"],
                    resource_kind=value["resource_kind"],
                    resource_identity_digest=value["resource_identity_digest"],
                )
                for value in parsed_grants
            )
        except (KeyError, TypeError) as exc:
            raise ValidationError("required_grants_json", "must be a canonical grant array") from exc
        _, canonical, digest, count = task_capability_grant_facts(grants, require_nonempty=True)
        if (canonical, digest, count) != (self.required_grants_json, self.required_grants_sha256, self.required_grants_count):
            raise ValidationError("required_grants", "projection facts do not match")
        expected_request = tool_request_sha256(
            invocation_id=self.invocation_id,
            operation_task_id=self.operation_task_id,
            operation_task_version=self.operation_task_version,
            project_id=self.project_id,
            stable_principal_binding_id=self.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=self.principal_binding_hmac_sha256,
            execution_target_id=self.execution_target_id,
            workspace_root_sha256=self.workspace_root_sha256,
            adapter_id=adapter,
            tool_name=self.tool_name,
            effect=effect,
            arguments_sha256=self.arguments_sha256,
            arguments_byte_count=self.arguments_byte_count,
            arguments_item_count=self.arguments_item_count,
            tool_binding_sha256=self.tool_binding_sha256,
            required_grants_sha256=self.required_grants_sha256,
            required_grants_count=self.required_grants_count,
            deadline_at=self.deadline_at,
            retry_of_invocation_id=self.retry_of_invocation_id,
        )
        if expected_request != self.request_sha256:
            raise ValidationError("request_sha256", "does not match request semantics")
        deadline = _tool_timestamp_datetime(self.deadline_at, "deadline_at")
        prepared_expires = _tool_timestamp_datetime(self.prepared_expires_at, "prepared_expires_at")
        created = _tool_timestamp_datetime(self.created_at, "created_at")
        updated = _tool_timestamp_datetime(self.updated_at, "updated_at")
        if not created <= prepared_expires <= deadline or (prepared_expires - created).total_seconds() > PREPARED_TTL_SECONDS:
            raise ValidationError("prepared_expires_at", "violates fixed prepared TTL bound")
        if self.retry_of_invocation_id is not None:
            _tool_uuid(self.retry_of_invocation_id, "retry_of_invocation_id")
        for name in (
            "prepare_authorization_id", "prepare_admission_id",
            "prepare_capability_lease_family_id", "prepare_capability_lease_version_id",
            "prepare_current_head_transition_id",
        ):
            _tool_uuid(getattr(self, name), name)
        for name in (
            "prepare_authorization_sha256", "prepare_admission_sha256",
            "prepare_capability_lease_sha256", "prepare_current_head_transition_sha256",
        ):
            _tool_sha(getattr(self, name), name)
        _tool_integer(self.prepare_capability_lease_version, "prepare_capability_lease_version", 1)
        _tool_integer(self.prepare_current_head_ordinal, "prepare_current_head_ordinal", 0)
        dispatch_names = (
            "dispatch_authorization_id", "dispatch_authorization_sha256",
            "dispatch_admission_id", "dispatch_admission_sha256",
            "dispatch_capability_lease_family_id", "dispatch_capability_lease_version_id",
            "dispatch_capability_lease_version", "dispatch_capability_lease_sha256",
            "dispatch_current_head_ordinal", "dispatch_current_head_transition_id",
            "dispatch_current_head_transition_sha256",
        )
        dispatch_present = tuple(getattr(self, name) is not None for name in dispatch_names)
        if any(dispatch_present) and not all(dispatch_present):
            raise ValidationError("dispatch_authorization", "dispatch projection must be all-null or all-present")
        if all(dispatch_present):
            for name in ("dispatch_authorization_id", "dispatch_admission_id", "dispatch_capability_lease_family_id", "dispatch_capability_lease_version_id", "dispatch_current_head_transition_id"):
                _tool_uuid(getattr(self, name), name)
            for name in ("dispatch_authorization_sha256", "dispatch_admission_sha256", "dispatch_capability_lease_sha256", "dispatch_current_head_transition_sha256"):
                _tool_sha(getattr(self, name), name)
            _tool_integer(self.dispatch_capability_lease_version, "dispatch_capability_lease_version", 1)
            _tool_integer(self.dispatch_current_head_ordinal, "dispatch_current_head_ordinal", 0)
        _tool_integer(self.state_version, "state_version", 0, 2)
        _tool_integer(self.current_transition_ordinal, "current_transition_ordinal", 0, 2)
        if self.state_version != self.current_transition_ordinal:
            raise ValidationError("state_version", "must equal transition ordinal")
        dispatched = None if self.dispatched_at is None else _tool_timestamp_datetime(self.dispatched_at, "dispatched_at")
        terminal = None if self.terminal_at is None else _tool_timestamp_datetime(self.terminal_at, "terminal_at")
        if state is ToolInvocationState.PREPARED:
            if self.state_version != 0 or all(dispatch_present) or dispatched is not None or terminal is not None or updated != created:
                raise ValidationError("state", "prepared projection is inconsistent")
        elif state is ToolInvocationState.DISPATCHING:
            if self.state_version != 1 or not all(dispatch_present) or dispatched is None or terminal is not None or updated != dispatched:
                raise ValidationError("state", "dispatching projection is inconsistent")
        elif state in _TOOL_PREDISPATCH_TERMINAL_STATES:
            if self.state_version != 1 or all(dispatch_present) or dispatched is not None or terminal is None or updated != terminal:
                raise ValidationError("state", "pre-dispatch terminal projection is inconsistent")
        else:
            if self.state_version != 2 or not all(dispatch_present) or dispatched is None or terminal is None or updated != terminal or terminal < dispatched:
                raise ValidationError("state", "post-dispatch terminal projection is inconsistent")
        _tool_text(self.actor, "actor", MAX_TOOL_ACTOR_BYTES)
        _tool_text(self.trace_id, "trace_id", MAX_TOOL_TRACE_ID_BYTES)

    @property
    def resolved_tool_effect(self) -> ToolEffect:
        return self.effect


def tool_transition_sha256(
    *,
    transition_id: str,
    invocation_id: str,
    operation_task_id: str,
    ordinal: int,
    from_state: ToolInvocationState | str | None,
    to_state: ToolInvocationState | str,
    reason: ToolTransitionReason | str,
    dispatch_proof: AdapterDispatchProof | str | None,
    authorization_id: str | None,
    authorization_sha256: str | None,
    admission_id: str | None,
    admission_sha256: str | None,
    occurred_at: str,
    claim_source_now: str | None,
    claim_high_water_before: str | None,
    claim_effective_at: str | None,
    claim_high_water_after: str | None,
    claim_authority_time_version: int | None,
    actor: str,
    trace_id: str,
    previous_transition_sha256: str | None,
    outcome_sha256: str | None,
) -> str:
    source = None if from_state is None else _tool_enum(from_state, ToolInvocationState, "from_state")
    destination = _tool_enum(to_state, ToolInvocationState, "to_state")
    transition_reason = _tool_enum(reason, ToolTransitionReason, "reason")
    proof = None if dispatch_proof is None else _tool_enum(dispatch_proof, AdapterDispatchProof, "dispatch_proof")
    auth_group = (authorization_id, authorization_sha256, admission_id, admission_sha256)
    if any(value is not None for value in auth_group) and not all(value is not None for value in auth_group):
        raise ValidationError("authorization_id", "authorization/admission group must be complete")
    if authorization_id is not None:
        _tool_uuid(authorization_id, "authorization_id")
        _tool_sha(authorization_sha256, "authorization_sha256")
        _tool_uuid(admission_id, "admission_id")
        _tool_sha(admission_sha256, "admission_sha256")
    claim_group = (
        claim_source_now,
        claim_high_water_before,
        claim_effective_at,
        claim_high_water_after,
        claim_authority_time_version,
    )
    if any(value is not None for value in claim_group) and not all(value is not None for value in claim_group):
        raise ValidationError("claim_source_now", "claim-time group must be complete")
    if claim_source_now is not None:
        AuthorityTime(
            source_now=cast(str, claim_source_now),
            authority_time_high_water_before=cast(str, claim_high_water_before),
            effective_authority_at=cast(str, claim_effective_at),
            authority_time_high_water_after=cast(str, claim_high_water_after),
            authority_time_version=cast(int, claim_authority_time_version),
        )
    if previous_transition_sha256 is not None:
        _tool_sha(previous_transition_sha256, "previous_transition_sha256")
    if outcome_sha256 is not None:
        _tool_sha(outcome_sha256, "outcome_sha256")
    return _authority_digest(
        "harness.gateway.tool.transition.v1",
        transition_id=_tool_uuid(transition_id, "transition_id"),
        invocation_id=_tool_uuid(invocation_id, "invocation_id"),
        operation_task_id=_tool_uuid(operation_task_id, "operation_task_id"),
        ordinal=_tool_integer(ordinal, "ordinal", 0, 2),
        from_state=None if source is None else source.value,
        to_state=destination.value,
        reason=transition_reason.value,
        dispatch_proof=None if proof is None else proof.value,
        authorization_id=authorization_id,
        authorization_sha256=authorization_sha256,
        admission_id=admission_id,
        admission_sha256=admission_sha256,
        occurred_at=_tool_timestamp(occurred_at, "occurred_at"),
        claim_source_now=claim_source_now,
        claim_high_water_before=claim_high_water_before,
        claim_effective_at=claim_effective_at,
        claim_high_water_after=claim_high_water_after,
        claim_authority_time_version=claim_authority_time_version,
        actor=_tool_text(actor, "actor", MAX_TOOL_ACTOR_BYTES),
        trace_id=_tool_text(trace_id, "trace_id", MAX_TOOL_TRACE_ID_BYTES),
        previous_transition_sha256=previous_transition_sha256,
        outcome_sha256=outcome_sha256,
    )


@dataclass(frozen=True, slots=True)
class ToolTransition:
    transition_schema_version: int
    transition_id: str
    invocation_id: str
    operation_task_id: str
    ordinal: int
    from_state: ToolInvocationState | None
    to_state: ToolInvocationState
    reason: ToolTransitionReason
    dispatch_proof: AdapterDispatchProof | None
    authorization_id: str | None
    authorization_sha256: str | None
    admission_id: str | None
    admission_sha256: str | None
    occurred_at: str
    claim_source_now: str | None
    claim_high_water_before: str | None
    claim_effective_at: str | None
    claim_high_water_after: str | None
    claim_authority_time_version: int | None
    actor: str
    trace_id: str
    harness_event_id: str
    parent_event_id: str | None
    previous_transition_sha256: str | None
    outcome_sha256: str | None
    transition_sha256: str

    def __post_init__(self) -> None:
        if self.transition_schema_version != TOOL_TRANSITION_SCHEMA_VERSION:
            raise ValidationError("transition_schema_version", "must equal 1")
        if self.ordinal == 0:
            if self.from_state is not None or self.parent_event_id is not None or self.previous_transition_sha256 is not None:
                raise ValidationError("ordinal", "ordinal zero has no predecessor")
        elif self.parent_event_id is None or self.previous_transition_sha256 is None:
            raise ValidationError("parent_event_id", "later transitions require the preceding Tool event")
        _tool_uuid(self.harness_event_id, "harness_event_id")
        if self.parent_event_id is not None:
            _tool_uuid(self.parent_event_id, "parent_event_id")
        expected = tool_transition_sha256(
            transition_id=self.transition_id,
            invocation_id=self.invocation_id,
            operation_task_id=self.operation_task_id,
            ordinal=self.ordinal,
            from_state=self.from_state,
            to_state=self.to_state,
            reason=self.reason,
            dispatch_proof=self.dispatch_proof,
            authorization_id=self.authorization_id,
            authorization_sha256=self.authorization_sha256,
            admission_id=self.admission_id,
            admission_sha256=self.admission_sha256,
            occurred_at=self.occurred_at,
            claim_source_now=self.claim_source_now,
            claim_high_water_before=self.claim_high_water_before,
            claim_effective_at=self.claim_effective_at,
            claim_high_water_after=self.claim_high_water_after,
            claim_authority_time_version=self.claim_authority_time_version,
            actor=self.actor,
            trace_id=self.trace_id,
            previous_transition_sha256=self.previous_transition_sha256,
            outcome_sha256=self.outcome_sha256,
        )
        _tool_sha(self.transition_sha256, "transition_sha256")
        if expected != self.transition_sha256:
            raise ValidationError("transition_sha256", "does not match transition")
        state = _tool_enum(self.to_state, ToolInvocationState, "to_state")
        if (state in _TOOL_TERMINAL_STATES) != (self.outcome_sha256 is not None):
            raise ValidationError("outcome_sha256", "must be present exactly for terminal transitions")


def tool_outcome_sha256(
    *,
    invocation_id: str,
    operation_task_id: str,
    terminal_transition_id: str,
    dispatch_claim_id: str | None,
    dispatch_claim_sha256: str | None,
    terminal_state: ToolInvocationState | str,
    result_schema_version: int | None,
    digest_kind: ToolOutcomeDigestKind | str,
    failure_code: ToolFailureCode | str | None,
    tool_is_error: bool | None,
    complete_response_sha256: str | None,
    complete_response_byte_count: int | None,
    complete_response_item_count: int | None,
    untrusted_fragment_sha256: str | None,
    untrusted_fragment_byte_count: int | None,
    protocol_code: int | None,
    unknown_reason: ToolUnknownReason | str | None,
    http_status_class: int | None,
    upstream_session_id_sha256: str | None,
    json_rpc_id_sha256: str | None,
    adapter_id: ToolAdapterId | str,
    completed_at: str,
) -> str:
    state = _tool_enum(terminal_state, ToolInvocationState, "terminal_state")
    if state not in _TOOL_TERMINAL_STATES:
        raise ValidationError("terminal_state", "must be terminal")
    kind = _tool_enum(digest_kind, ToolOutcomeDigestKind, "digest_kind")
    failure = None if failure_code is None else _tool_enum(failure_code, ToolFailureCode, "failure_code")
    unknown = None if unknown_reason is None else _tool_enum(unknown_reason, ToolUnknownReason, "unknown_reason")
    adapter = _tool_enum(adapter_id, ToolAdapterId, "adapter_id")
    claim_group = (dispatch_claim_id, dispatch_claim_sha256)
    if any(value is not None for value in claim_group) and not all(value is not None for value in claim_group):
        raise ValidationError("dispatch_claim_id", "claim identity must be paired")
    if dispatch_claim_id is not None:
        _tool_uuid(dispatch_claim_id, "dispatch_claim_id")
        _tool_sha(dispatch_claim_sha256, "dispatch_claim_sha256")
    if state is ToolInvocationState.OUTCOME_UNKNOWN:
        if unknown is None or failure is not _TOOL_UNKNOWN_FAILURE_MATRIX[unknown]:
            raise ValidationError(
                "unknown_reason",
                "outcome_unknown requires its exact finite failure-code pair",
            )
    elif unknown is not None:
        raise ValidationError(
            "unknown_reason",
            "is allowed only for outcome_unknown",
        )
    for value, name in ((complete_response_sha256, "complete_response_sha256"), (untrusted_fragment_sha256, "untrusted_fragment_sha256"), (upstream_session_id_sha256, "upstream_session_id_sha256"), (json_rpc_id_sha256, "json_rpc_id_sha256")):
        if value is not None:
            _tool_sha(value, name)
    if complete_response_byte_count is not None:
        _tool_integer(
            complete_response_byte_count,
            "complete_response_byte_count",
            1,
            MAX_TOOL_RESULT_BYTES,
        )
    if complete_response_item_count is not None:
        _tool_integer(
            complete_response_item_count,
            "complete_response_item_count",
            0,
            MAX_TOOL_RESULT_ITEMS,
        )
    fragment_group = (untrusted_fragment_sha256, untrusted_fragment_byte_count)
    if any(value is not None for value in fragment_group) and not all(
        value is not None for value in fragment_group
    ):
        raise ValidationError(
            "untrusted_fragment_sha256", "fragment digest and byte count must pair"
        )
    if untrusted_fragment_byte_count is not None:
        _tool_integer(
            untrusted_fragment_byte_count,
            "untrusted_fragment_byte_count",
            1,
            MAX_TOOL_RESULT_BYTES,
        )
    if protocol_code is not None:
        _tool_integer(protocol_code, "protocol_code", -(2**63), (2**63) - 1)
    if http_status_class is not None:
        _tool_integer(http_status_class, "http_status_class", 1, 5)
    if tool_is_error is not None and type(tool_is_error) is not bool:
        raise ValidationError("tool_is_error", "must be a boolean when present")

    complete_pair = (complete_response_sha256, complete_response_byte_count)
    complete_present = all(value is not None for value in complete_pair)
    if any(value is not None for value in complete_pair) and not complete_present:
        raise ValidationError(
            "complete_response_sha256", "complete response digest and bytes must pair"
        )
    observations = (
        complete_response_sha256,
        complete_response_byte_count,
        complete_response_item_count,
        untrusted_fragment_sha256,
        untrusted_fragment_byte_count,
        protocol_code,
        http_status_class,
        upstream_session_id_sha256,
        json_rpc_id_sha256,
    )
    if kind is ToolOutcomeDigestKind.NONE:
        if (
            state
            not in {
                ToolInvocationState.REJECTED,
                ToolInvocationState.CANCELLED,
                ToolInvocationState.TIMED_OUT,
                ToolInvocationState.OUTCOME_UNKNOWN,
            }
            or result_schema_version is not None
            or tool_is_error is not None
            or any(value is not None for value in observations)
        ):
            raise ValidationError("digest_kind", "none cannot carry response facts")
    elif kind is ToolOutcomeDigestKind.NORMALIZED_RESULT:
        if (
            state not in {ToolInvocationState.SUCCEEDED, ToolInvocationState.TOOL_ERROR}
            or result_schema_version != TOOL_RESULT_SCHEMA_VERSION
            or not complete_present
            or complete_response_item_count is None
            or type(tool_is_error) is not bool
            or any(value is not None for value in fragment_group)
            or protocol_code is not None
        ):
            raise ValidationError(
                "complete_response_sha256", "normalized result facts are incomplete"
            )
        if state is ToolInvocationState.SUCCEEDED:
            if failure is not None or tool_is_error:
                raise ValidationError("failure_code", "success result facts mismatch")
        elif failure is not ToolFailureCode.TOOL_ERROR or not tool_is_error:
            raise ValidationError("failure_code", "Tool-error result facts mismatch")
        if adapter is ToolAdapterId.OFFLINE_FAKE:
            if any(
                value is not None
                for value in (
                    http_status_class,
                    upstream_session_id_sha256,
                    json_rpc_id_sha256,
                )
            ):
                raise ValidationError(
                    "adapter_id", "offline result cannot carry transport facts"
                )
        elif http_status_class is None or json_rpc_id_sha256 is None:
            raise ValidationError(
                "http_status_class", "Coding Tools result requires correlation facts"
            )
    elif kind is ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR:
        if (
            state is not ToolInvocationState.PROTOCOL_ERROR
            or failure is None
            or result_schema_version is not None
            or tool_is_error is not None
            or not complete_present
            or complete_response_item_count is not None
            or any(value is not None for value in fragment_group)
            or protocol_code is None
            or http_status_class is None
            or json_rpc_id_sha256 is None
        ):
            raise ValidationError(
                "digest_kind", "normalized protocol-error facts are incomplete"
            )
    elif kind is ToolOutcomeDigestKind.NORMALIZED_HTTP_NONEXECUTION:
        if (
            state is not ToolInvocationState.PROTOCOL_ERROR
            or failure is None
            or result_schema_version is not None
            or tool_is_error is not None
            or not complete_present
            or complete_response_item_count is not None
            or any(value is not None for value in fragment_group)
            or protocol_code is not None
            or http_status_class is None
            or upstream_session_id_sha256 is not None
            or json_rpc_id_sha256 is not None
        ):
            raise ValidationError(
                "digest_kind", "normalized HTTP nonexecution facts are incomplete"
            )
    elif kind is ToolOutcomeDigestKind.UNSUPPORTED_COMPLETE_RESULT:
        if (
            state is not ToolInvocationState.OUTCOME_UNKNOWN
            or unknown is not ToolUnknownReason.INPUT_REQUIRED_UNSUPPORTED
            or failure is not ToolFailureCode.INPUT_REQUIRED_UNSUPPORTED
            or result_schema_version is not None
            or tool_is_error is not None
            or not complete_present
            or complete_response_item_count is None
            or any(value is not None for value in fragment_group)
            or protocol_code is not None
            or http_status_class is None
            or upstream_session_id_sha256 is not None
            or json_rpc_id_sha256 is None
        ):
            raise ValidationError(
                "digest_kind", "unsupported complete-result facts are incomplete"
            )
    elif kind is ToolOutcomeDigestKind.UNTRUSTED_RESPONSE_FRAGMENT:
        if (
            state is not ToolInvocationState.OUTCOME_UNKNOWN
            or unknown is None
            or result_schema_version is not None
            or tool_is_error is not None
            or any(value is not None for value in complete_pair)
            or complete_response_item_count is not None
            or not all(value is not None for value in fragment_group)
            or any(
                value is not None
                for value in (
                    protocol_code,
                    http_status_class,
                    upstream_session_id_sha256,
                    json_rpc_id_sha256,
                )
            )
        ):
            raise ValidationError(
                "digest_kind", "untrusted-fragment facts are incomplete"
            )
    elif kind is ToolOutcomeDigestKind.SESSION_TERMINAL:
        if (
            state not in {ToolInvocationState.SUCCEEDED, ToolInvocationState.TOOL_ERROR}
            or result_schema_version is not None
            or tool_is_error is not None
            or not complete_present
            or complete_response_item_count is not None
            or any(value is not None for value in fragment_group)
            or protocol_code is not None
            or http_status_class is not None
            or upstream_session_id_sha256 is None
            or json_rpc_id_sha256 is not None
        ):
            raise ValidationError(
                "digest_kind", "session-terminal facts are incomplete"
            )
    else:  # pragma: no cover - enum exhaustiveness
        raise ValidationError("digest_kind", "unsupported outcome digest kind")
    if adapter is ToolAdapterId.OFFLINE_FAKE and kind not in {
        ToolOutcomeDigestKind.NONE,
        ToolOutcomeDigestKind.NORMALIZED_RESULT,
    }:
        raise ValidationError(
            "adapter_id", "offline adapter cannot emit transport outcome kinds"
        )
    return _authority_digest(
        "harness.gateway.tool.outcome.v1",
        invocation_id=_tool_uuid(invocation_id, "invocation_id"),
        operation_task_id=_tool_uuid(operation_task_id, "operation_task_id"),
        terminal_transition_id=_tool_uuid(terminal_transition_id, "terminal_transition_id"),
        dispatch_claim_id=dispatch_claim_id,
        dispatch_claim_sha256=dispatch_claim_sha256,
        terminal_state=state.value,
        result_schema_version=result_schema_version,
        digest_kind=kind.value,
        failure_code=None if failure is None else failure.value,
        tool_is_error=tool_is_error,
        complete_response_sha256=complete_response_sha256,
        complete_response_byte_count=complete_response_byte_count,
        complete_response_item_count=complete_response_item_count,
        untrusted_fragment_sha256=untrusted_fragment_sha256,
        untrusted_fragment_byte_count=untrusted_fragment_byte_count,
        protocol_code=protocol_code,
        unknown_reason=None if unknown is None else unknown.value,
        http_status_class=http_status_class,
        upstream_session_id_sha256=upstream_session_id_sha256,
        json_rpc_id_sha256=json_rpc_id_sha256,
        adapter_id=adapter.value,
        completed_at=_tool_timestamp(completed_at, "completed_at"),
    )


@dataclass(frozen=True, slots=True)
class ToolOutcome:
    outcome_schema_version: int
    invocation_id: str
    operation_task_id: str
    terminal_transition_id: str
    dispatch_claim_id: str | None
    dispatch_claim_sha256: str | None
    terminal_state: ToolInvocationState
    result_schema_version: int | None
    digest_kind: ToolOutcomeDigestKind
    failure_code: ToolFailureCode | None
    tool_is_error: bool | None
    complete_response_sha256: str | None
    complete_response_byte_count: int | None
    complete_response_item_count: int | None
    untrusted_fragment_sha256: str | None
    untrusted_fragment_byte_count: int | None
    protocol_code: int | None
    unknown_reason: ToolUnknownReason | None
    http_status_class: int | None
    upstream_session_id_sha256: str | None
    json_rpc_id_sha256: str | None
    adapter_id: ToolAdapterId
    completed_at: str
    outcome_sha256: str

    def __post_init__(self) -> None:
        if self.outcome_schema_version != TOOL_OUTCOME_SCHEMA_VERSION:
            raise ValidationError("outcome_schema_version", "must equal 1")
        expected = tool_outcome_sha256(
            invocation_id=self.invocation_id,
            operation_task_id=self.operation_task_id,
            terminal_transition_id=self.terminal_transition_id,
            dispatch_claim_id=self.dispatch_claim_id,
            dispatch_claim_sha256=self.dispatch_claim_sha256,
            terminal_state=self.terminal_state,
            result_schema_version=self.result_schema_version,
            digest_kind=self.digest_kind,
            failure_code=self.failure_code,
            tool_is_error=self.tool_is_error,
            complete_response_sha256=self.complete_response_sha256,
            complete_response_byte_count=self.complete_response_byte_count,
            complete_response_item_count=self.complete_response_item_count,
            untrusted_fragment_sha256=self.untrusted_fragment_sha256,
            untrusted_fragment_byte_count=self.untrusted_fragment_byte_count,
            protocol_code=self.protocol_code,
            unknown_reason=self.unknown_reason,
            http_status_class=self.http_status_class,
            upstream_session_id_sha256=self.upstream_session_id_sha256,
            json_rpc_id_sha256=self.json_rpc_id_sha256,
            adapter_id=self.adapter_id,
            completed_at=self.completed_at,
        )
        _tool_sha(self.outcome_sha256, "outcome_sha256")
        if expected != self.outcome_sha256:
            raise ValidationError("outcome_sha256", "does not match outcome")


def dispatch_claim_sha256(
    *,
    claim_id: str,
    invocation_id: str,
    worker_instance_hmac_sha256: str,
    nonce_sha256: str,
    claim_seconds: int,
    claimed_at: str,
    dispatch_claim_expires_at: str,
    dispatch_transition_id: str,
    dispatch_transition_sha256: str,
) -> str:
    claimed = _tool_timestamp_datetime(claimed_at, "claimed_at")
    expires = _tool_timestamp_datetime(dispatch_claim_expires_at, "dispatch_claim_expires_at")
    seconds = _tool_integer(claim_seconds, "claim_seconds", 1, MAX_DISPATCH_CLAIM_SECONDS)
    if expires != claimed + timedelta(seconds=seconds):
        raise ValidationError(
            "dispatch_claim_expires_at",
            "must equal claimed_at plus claim_seconds",
        )
    return _authority_digest(
        "harness.gateway.tool.dispatch-claim.v1",
        claim_id=_tool_uuid(claim_id, "claim_id"),
        invocation_id=_tool_uuid(invocation_id, "invocation_id"),
        worker_instance_hmac_sha256=_tool_sha(worker_instance_hmac_sha256, "worker_instance_hmac_sha256"),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
        claim_seconds=seconds,
        claimed_at=claimed_at,
        dispatch_claim_expires_at=dispatch_claim_expires_at,
        dispatch_transition_id=_tool_uuid(dispatch_transition_id, "dispatch_transition_id"),
        dispatch_transition_sha256=_tool_sha(dispatch_transition_sha256, "dispatch_transition_sha256"),
    )


@dataclass(frozen=True, slots=True)
class DispatchClaim:
    claim_id: str
    invocation_id: str
    worker_instance_hmac_sha256: str
    nonce_sha256: str
    claim_seconds: int
    claimed_at: str
    dispatch_claim_expires_at: str
    dispatch_transition_id: str
    dispatch_transition_sha256: str
    claim_sha256: str
    released_at: str | None = None
    release_kind: DispatchClaimReleaseKind | None = None
    release_transition_id: str | None = None
    release_transition_sha256: str | None = None

    def __post_init__(self) -> None:
        expected = dispatch_claim_sha256(
            claim_id=self.claim_id,
            invocation_id=self.invocation_id,
            worker_instance_hmac_sha256=self.worker_instance_hmac_sha256,
            nonce_sha256=self.nonce_sha256,
            claim_seconds=self.claim_seconds,
            claimed_at=self.claimed_at,
            dispatch_claim_expires_at=self.dispatch_claim_expires_at,
            dispatch_transition_id=self.dispatch_transition_id,
            dispatch_transition_sha256=self.dispatch_transition_sha256,
        )
        _tool_sha(self.claim_sha256, "claim_sha256")
        if expected != self.claim_sha256:
            raise ValidationError("claim_sha256", "does not match claim")
        release_group = (self.released_at, self.release_kind, self.release_transition_id, self.release_transition_sha256)
        if any(value is not None for value in release_group) and not all(value is not None for value in release_group):
            raise ValidationError("released_at", "release fields must be all-null or all-present")
        if self.released_at is not None:
            _tool_timestamp(self.released_at, "released_at")
            object.__setattr__(self, "release_kind", _tool_enum(self.release_kind, DispatchClaimReleaseKind, "release_kind"))
            _tool_uuid(self.release_transition_id, "release_transition_id")
            _tool_sha(self.release_transition_sha256, "release_transition_sha256")

    def owns_at(self, effective_at: str) -> bool:
        return self.released_at is None and _tool_timestamp_datetime(effective_at, "effective_at") < _tool_timestamp_datetime(self.dispatch_claim_expires_at, "dispatch_claim_expires_at")


def validate_tool_transition_outcome(
    transition: ToolTransition, outcome: ToolOutcome | None
) -> None:
    terminal = transition.to_state in _TOOL_TERMINAL_STATES
    if terminal != (outcome is not None):
        raise ValidationError("outcome", "must be present exactly for terminal transition")
    if outcome is not None and (
        outcome.invocation_id != transition.invocation_id
        or outcome.operation_task_id != transition.operation_task_id
        or outcome.terminal_transition_id != transition.transition_id
        or outcome.terminal_state != transition.to_state
        or outcome.completed_at != transition.occurred_at
        or outcome.outcome_sha256 != transition.outcome_sha256
    ):
        raise ValidationError("outcome", "does not match terminal transition")


@dataclass(frozen=True, slots=True)
class ToolDispatchResponse:
    invocation: ToolInvocation
    outcome: ToolOutcome | None
    result_available: bool
    result: ToolResult | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.invocation, ToolInvocation):
            raise ValidationError("invocation", "must be a ToolInvocation")
        if type(self.result_available) is not bool:
            raise ValidationError("result_available", "must be a boolean")
        terminal = self.invocation.state in _TOOL_TERMINAL_STATES
        if not terminal:
            if self.outcome is not None or self.result_available or self.result is not None:
                raise ValidationError("response", "nonterminal receipt cannot expose an outcome")
            return
        if not isinstance(self.outcome, ToolOutcome):
            raise ValidationError("outcome", "terminal receipt requires an outcome")
        if (
            self.outcome.invocation_id != self.invocation.invocation_id
            or self.outcome.operation_task_id != self.invocation.operation_task_id
            or self.outcome.terminal_state is not self.invocation.state
            or self.outcome.completed_at != self.invocation.terminal_at
        ):
            raise ValidationError("outcome", "does not match invocation")
        if not self.result_available:
            if self.result is not None:
                raise ValidationError("result", "must be absent when unavailable")
            return
        if self.invocation.state not in {ToolInvocationState.SUCCEEDED, ToolInvocationState.TOOL_ERROR} or not isinstance(self.result, ToolResult):
            raise ValidationError("result", "only complete results may be exposed")
        if (
            self.outcome.digest_kind is not ToolOutcomeDigestKind.NORMALIZED_RESULT
            or self.result.result_sha256 != self.outcome.complete_response_sha256
            or self.result.byte_count != self.outcome.complete_response_byte_count
            or self.result.item_count != self.outcome.complete_response_item_count
            or self.result.is_error != self.outcome.tool_is_error
        ):
            raise ValidationError("result", "does not match durable outcome facts")


# ---------------------------------------------------------------------------
# Authority evidence and lifecycle value objects
# ---------------------------------------------------------------------------

def authority_evidence_id_sha256(
    *,
    provider_id: str,
    provider_key_id: str,
    action: AuthorityAction | str,
    lease_family_id: str,
    expected_head_transition_sha256: str,
    project_id: str,
    operation_task_id: str,
    stable_principal_binding_id: str,
    principal_binding_hmac_key_id: str,
    principal_binding_hmac_sha256: str,
    execution_target_id: str,
    workspace_root_sha256: str,
    proposed_grants_sha256: str,
    proposed_grants_count: int,
    evidence_issued_at: str,
    evidence_expires_at: str,
    nonce_sha256: str,
) -> str:
    return _authority_digest(
        "harness.gateway.authority.evidence-id.v1",
        provider_id=_tool_text(provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES),
        provider_key_id=_tool_text(provider_key_id, "provider_key_id", MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES),
        action=_tool_enum(action, AuthorityAction, "action").value,
        lease_family_id=_tool_uuid(lease_family_id, "lease_family_id"),
        expected_head_transition_sha256=_tool_sha(expected_head_transition_sha256, "expected_head_transition_sha256"),
        project_id=_tool_text(project_id, "project_id", MAX_PROJECT_ID_BYTES),
        operation_task_id=_tool_uuid(operation_task_id, "operation_task_id"),
        stable_principal_binding_id=_tool_text(stable_principal_binding_id, "stable_principal_binding_id", MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES),
        principal_binding_hmac_key_id=_authority_token(principal_binding_hmac_key_id, "principal_binding_hmac_key_id", MAX_PRINCIPAL_HMAC_KEY_ID_BYTES),
        principal_binding_hmac_sha256=_tool_sha(principal_binding_hmac_sha256, "principal_binding_hmac_sha256"),
        execution_target_id=_authority_token(execution_target_id, "execution_target_id", MAX_EXECUTION_TARGET_ID_BYTES),
        workspace_root_sha256=_tool_sha(workspace_root_sha256, "workspace_root_sha256"),
        proposed_grants_sha256=_tool_sha(proposed_grants_sha256, "proposed_grants_sha256"),
        proposed_grants_count=_tool_integer(proposed_grants_count, "proposed_grants_count", 0, MAX_TASK_CAPABILITY_GRANTS),
        evidence_issued_at=_tool_timestamp(evidence_issued_at, "evidence_issued_at"),
        evidence_expires_at=_tool_timestamp(evidence_expires_at, "evidence_expires_at"),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
    )


def authority_evidence_comparison_sha256(
    *,
    provider_id: str,
    provider_key_id: str,
    evidence_id_sha256: str,
    nonce_sha256: str,
    presented_bytes_sha256: str,
    action: AuthorityAction | str,
    lease_family_id: str,
    expected_head_transition_sha256: str,
    project_id: str,
    operation_task_id: str,
    stable_principal_binding_id: str,
    principal_binding_hmac_key_id: str,
    principal_binding_hmac_sha256: str,
    execution_target_id: str,
    workspace_root_sha256: str,
    proposed_grants_sha256: str,
    proposed_grants_count: int,
    evidence_issued_at: str,
    evidence_expires_at: str,
) -> str:
    return _authority_digest(
        "harness.gateway.authority.evidence-comparison.v1",
        provider_id=provider_id,
        provider_key_id=provider_key_id,
        evidence_id_sha256=_tool_sha(evidence_id_sha256, "evidence_id_sha256"),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
        presented_bytes_sha256=_tool_sha(presented_bytes_sha256, "presented_bytes_sha256"),
        action=_tool_enum(action, AuthorityAction, "action").value,
        lease_family_id=_tool_uuid(lease_family_id, "lease_family_id"),
        expected_head_transition_sha256=_tool_sha(expected_head_transition_sha256, "expected_head_transition_sha256"),
        project_id=project_id,
        operation_task_id=_tool_uuid(operation_task_id, "operation_task_id"),
        stable_principal_binding_id=stable_principal_binding_id,
        principal_binding_hmac_key_id=principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=_tool_sha(principal_binding_hmac_sha256, "principal_binding_hmac_sha256"),
        execution_target_id=execution_target_id,
        workspace_root_sha256=_tool_sha(workspace_root_sha256, "workspace_root_sha256"),
        proposed_grants_sha256=_tool_sha(proposed_grants_sha256, "proposed_grants_sha256"),
        proposed_grants_count=_tool_integer(proposed_grants_count, "proposed_grants_count", 0, MAX_TASK_CAPABILITY_GRANTS),
        evidence_issued_at=_tool_timestamp(evidence_issued_at, "evidence_issued_at"),
        evidence_expires_at=_tool_timestamp(evidence_expires_at, "evidence_expires_at"),
    )


def presented_authority_evidence_sha256(presented_bytes: bytes) -> str:
    if not isinstance(presented_bytes, bytes) or not presented_bytes:
        raise ValidationError("presented_bytes", "must be nonempty bytes")
    if len(presented_bytes) > MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES:
        raise ValidationError("presented_bytes", "exceeds its bound")
    return hashlib.sha256(presented_bytes).hexdigest()


@dataclass(frozen=True, slots=True)
class AuthorityEvidence:
    provider_id: str
    provider_key_id: str
    receipt_id: str
    action: AuthorityAction
    lease_family_id: str
    expected_head_transition_sha256: str
    binding: AuthorityBinding
    proposed_grants: tuple[TaskCapabilityGrant, ...]
    evidence_issued_at: str
    evidence_expires_at: str
    evidence_id_sha256: str
    nonce_sha256: str
    presented_bytes_sha256: str
    presented_receipt_sha256: str
    presented_comparison_sha256: str
    external_reference: str | None = None

    def __post_init__(self) -> None:
        action = _tool_enum(self.action, AuthorityAction, "action")
        object.__setattr__(self, "action", action)
        _tool_text(self.provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES)
        _tool_text(self.provider_key_id, "provider_key_id", MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES)
        _tool_uuid(self.receipt_id, "receipt_id")
        _tool_uuid(self.lease_family_id, "lease_family_id")
        _tool_sha(self.expected_head_transition_sha256, "expected_head_transition_sha256")
        if not isinstance(self.binding, AuthorityBinding):
            raise ValidationError("binding", "must be AuthorityBinding")
        grants, _, proposed_sha, count = task_capability_grant_facts(self.proposed_grants)
        object.__setattr__(self, "proposed_grants", grants)
        expected_id = authority_evidence_id_sha256(
            provider_id=self.provider_id,
            provider_key_id=self.provider_key_id,
            action=action,
            lease_family_id=self.lease_family_id,
            expected_head_transition_sha256=self.expected_head_transition_sha256,
            project_id=self.binding.project_id,
            operation_task_id=self.binding.operation_task_id,
            stable_principal_binding_id=self.binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.binding.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=self.binding.principal_binding_hmac_sha256,
            execution_target_id=self.binding.execution_target_id,
            workspace_root_sha256=self.binding.workspace_root_sha256,
            proposed_grants_sha256=proposed_sha,
            proposed_grants_count=count,
            evidence_issued_at=self.evidence_issued_at,
            evidence_expires_at=self.evidence_expires_at,
            nonce_sha256=self.nonce_sha256,
        )
        _tool_sha(self.evidence_id_sha256, "evidence_id_sha256")
        if expected_id != self.evidence_id_sha256:
            raise ValidationError("evidence_id_sha256", "does not match evidence identity")
        expected_comparison = authority_evidence_comparison_sha256(
            provider_id=self.provider_id,
            provider_key_id=self.provider_key_id,
            evidence_id_sha256=self.evidence_id_sha256,
            nonce_sha256=self.nonce_sha256,
            presented_bytes_sha256=self.presented_bytes_sha256,
            action=action,
            lease_family_id=self.lease_family_id,
            expected_head_transition_sha256=self.expected_head_transition_sha256,
            project_id=self.binding.project_id,
            operation_task_id=self.binding.operation_task_id,
            stable_principal_binding_id=self.binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.binding.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=self.binding.principal_binding_hmac_sha256,
            execution_target_id=self.binding.execution_target_id,
            workspace_root_sha256=self.binding.workspace_root_sha256,
            proposed_grants_sha256=proposed_sha,
            proposed_grants_count=count,
            evidence_issued_at=self.evidence_issued_at,
            evidence_expires_at=self.evidence_expires_at,
        )
        _tool_sha(self.presented_bytes_sha256, "presented_bytes_sha256")
        _tool_sha(self.presented_receipt_sha256, "presented_receipt_sha256")
        _tool_sha(self.nonce_sha256, "nonce_sha256")
        _tool_sha(self.presented_comparison_sha256, "presented_comparison_sha256")
        if expected_comparison != self.presented_comparison_sha256:
            raise ValidationError("presented_comparison_sha256", "does not match evidence comparison")
        issued = _authority_datetime(self.evidence_issued_at, "evidence_issued_at")
        expires = _authority_datetime(self.evidence_expires_at, "evidence_expires_at")
        if issued >= expires:
            raise ValidationError("evidence_expires_at", "must follow evidence_issued_at")
        if self.external_reference is not None:
            _tool_text(self.external_reference, "external_reference", MAX_AUTHORITY_RECEIPT_REFERENCE_BYTES)


@dataclass(frozen=True, slots=True)
class AuthorityChangeRequest:
    evidence: AuthorityEvidence
    actor: str
    trace_id: str
    effective_authority_at: str
    current_head: AuthorityHeadSnapshot | None
    current_lease: TaskCapabilityLease | None
    requested_lease_expires_at: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.evidence, AuthorityEvidence):
            raise ValidationError("evidence", "must be AuthorityEvidence")
        _tool_text(self.actor, "actor", MAX_TOOL_ACTOR_BYTES)
        _tool_text(self.trace_id, "trace_id", MAX_TOOL_TRACE_ID_BYTES)
        _tool_timestamp(self.effective_authority_at, "effective_authority_at")
        if self.current_head is None and self.current_lease is not None:
            raise ValidationError("current_lease", "cannot exist without current_head")
        if self.evidence.action in {
            AuthorityAction.ISSUE,
            AuthorityAction.REPLACE,
            AuthorityAction.GRANT,
            AuthorityAction.RESTRICT,
            AuthorityAction.RENEW,
            AuthorityAction.REISSUE,
        }:
            if self.requested_lease_expires_at is None:
                raise ValidationError(
                    "requested_lease_expires_at",
                    "version-creating actions require a result expiry",
                )
            effective = _authority_datetime(
                self.effective_authority_at, "effective_authority_at"
            )
            expires = _authority_datetime(
                self.requested_lease_expires_at, "requested_lease_expires_at"
            )
            if not effective < expires <= effective + timedelta(
                seconds=MAX_TASK_CAPABILITY_LEASE_SECONDS
            ):
                raise ValidationError(
                    "requested_lease_expires_at", "violates the lease window"
                )
        elif self.evidence.action is AuthorityAction.REVOKE:
            if self.requested_lease_expires_at is not None:
                raise ValidationError(
                    "requested_lease_expires_at", "revoke has no result expiry"
                )
        else:
            raise ValidationError(
                "evidence.action", "observe_expiry is not user evidence"
            )


def _authority_grant_digest_members(
    prefix: str, grants: Iterable[TaskCapabilityGrant]
) -> tuple[tuple[TaskCapabilityGrant, ...], dict[str, object]]:
    values, canonical, digest, count = task_capability_grant_facts(grants)
    return values, {
        f"{prefix}_grants_json": json.loads(canonical),
        f"{prefix}_grants_sha256": digest,
        f"{prefix}_grants_count": count,
    }


def authority_head_snapshot_facts(
    head: AuthorityHeadSnapshot | None,
) -> tuple[str, str]:
    """Return the canonical expected-head JSON and its absence-aware digest."""

    if head is None:
        return "null", EXPECTED_EMPTY_HEAD_SHA256
    if not isinstance(head, AuthorityHeadSnapshot):
        raise ValidationError("head", "must be AuthorityHeadSnapshot or null")
    return _authority_canonical_json(head.canonical_value), head.head_sha256


@dataclass(frozen=True, slots=True)
class AuthorityHeadResultIntent:
    """Cycle-free result-head commitment used by lifecycle transitions."""

    head_kind: AuthorityHeadKind
    selected_lease_version_id: str
    selected_lease_sha256: str
    selected_lease_version: int
    head_ordinal: int
    head_transition_id: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "head_kind",
            _tool_enum(self.head_kind, AuthorityHeadKind, "head_kind"),
        )
        _tool_uuid(self.selected_lease_version_id, "selected_lease_version_id")
        _tool_sha(self.selected_lease_sha256, "selected_lease_sha256")
        _tool_integer(self.selected_lease_version, "selected_lease_version", 1)
        _tool_integer(self.head_ordinal, "head_ordinal", 0)
        _tool_uuid(self.head_transition_id, "head_transition_id")

    @property
    def canonical_value(self) -> dict[str, object]:
        return {
            "head_kind": self.head_kind.value,
            "selected_lease_version_id": self.selected_lease_version_id,
            "selected_lease_sha256": self.selected_lease_sha256,
            "selected_lease_version": self.selected_lease_version,
            "head_ordinal": self.head_ordinal,
            "head_transition_id": self.head_transition_id,
        }

    @property
    def canonical_json(self) -> str:
        return _authority_canonical_json(self.canonical_value)

    @property
    def result_head_sha256(self) -> str:
        return _authority_digest(
            "harness.gateway.authority.head-result-intent.v1",
            **self.canonical_value,
        )


def compute_authority_receipt_sha256(
    *,
    receipt_id: str,
    provider_id: str,
    provider_key_id: str,
    action: AuthorityAction | str,
    lease_family_id: str,
    expected_head_transition_sha256: str,
    binding: AuthorityBinding,
    prior_selected_grants: Iterable[TaskCapabilityGrant],
    prior_effective_grants: Iterable[TaskCapabilityGrant],
    result_selected_grants: Iterable[TaskCapabilityGrant],
    result_effective_grants: Iterable[TaskCapabilityGrant],
    proposed_grants: Iterable[TaskCapabilityGrant],
    old_lease_sha256: str | None,
    new_lease_sha256: str | None,
    result_selected_lease_sha256: str,
    authority_time: AuthorityTime,
    evidence_issued_at: str,
    evidence_expires_at: str,
    evidence_id_sha256: str,
    nonce_sha256: str,
    presented_bytes_sha256: str,
    evidence_comparison_sha256: str,
    consumption_outcome: str,
    authority_transition_id: str,
    authority_audit_event_id: str,
    external_reference: str | None,
) -> str:
    if not isinstance(binding, AuthorityBinding):
        raise ValidationError("binding", "must be AuthorityBinding")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    members: dict[str, object] = {}
    for prefix, values in (
        ("prior_selected", prior_selected_grants),
        ("prior_effective", prior_effective_grants),
        ("result_selected", result_selected_grants),
        ("result_effective", result_effective_grants),
        ("proposed", proposed_grants),
    ):
        _, facts = _authority_grant_digest_members(prefix, values)
        members.update(facts)
    if old_lease_sha256 is not None:
        _tool_sha(old_lease_sha256, "old_lease_sha256")
    if new_lease_sha256 is not None:
        _tool_sha(new_lease_sha256, "new_lease_sha256")
    if external_reference is not None:
        _tool_text(
            external_reference,
            "external_reference",
            MAX_AUTHORITY_RECEIPT_REFERENCE_BYTES,
        )
    return _authority_digest(
        "harness.gateway.authority.receipt.v1",
        receipt_id=_tool_uuid(receipt_id, "receipt_id"),
        provider_id=_tool_text(
            provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        provider_key_id=_tool_text(
            provider_key_id, "provider_key_id", MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES
        ),
        action=_tool_enum(action, AuthorityAction, "action").value,
        lease_family_id=_tool_uuid(lease_family_id, "lease_family_id"),
        expected_head_transition_sha256=_tool_sha(
            expected_head_transition_sha256,
            "expected_head_transition_sha256",
        ),
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        **members,
        old_lease_sha256=old_lease_sha256,
        new_lease_sha256=new_lease_sha256,
        result_selected_lease_sha256=_tool_sha(
            result_selected_lease_sha256, "result_selected_lease_sha256"
        ),
        source_now=authority_time.source_now,
        authority_time_high_water_before=authority_time.authority_time_high_water_before,
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=authority_time.authority_time_high_water_after,
        authority_time_version=authority_time.authority_time_version,
        evidence_issued_at=_tool_timestamp(evidence_issued_at, "evidence_issued_at"),
        evidence_expires_at=_tool_timestamp(
            evidence_expires_at, "evidence_expires_at"
        ),
        evidence_id_sha256=_tool_sha(evidence_id_sha256, "evidence_id_sha256"),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
        presented_bytes_sha256=_tool_sha(
            presented_bytes_sha256, "presented_bytes_sha256"
        ),
        evidence_comparison_sha256=_tool_sha(
            evidence_comparison_sha256, "evidence_comparison_sha256"
        ),
        consumption_outcome=consumption_outcome,
        authority_transition_id=_tool_uuid(
            authority_transition_id, "authority_transition_id"
        ),
        authority_audit_event_id=_tool_uuid(
            authority_audit_event_id, "authority_audit_event_id"
        ),
        external_reference=external_reference,
    )


@dataclass(frozen=True, slots=True)
class AuthorityReceipt:
    receipt_id: str
    provider_id: str
    provider_key_id: str
    action: AuthorityAction
    lease_family_id: str
    expected_head_transition_sha256: str
    binding: AuthorityBinding
    prior_selected_grants: tuple[TaskCapabilityGrant, ...]
    prior_effective_grants: tuple[TaskCapabilityGrant, ...]
    result_selected_grants: tuple[TaskCapabilityGrant, ...]
    result_effective_grants: tuple[TaskCapabilityGrant, ...]
    proposed_grants: tuple[TaskCapabilityGrant, ...]
    old_lease_sha256: str | None
    new_lease_sha256: str | None
    result_selected_lease_sha256: str
    authority_time: AuthorityTime
    evidence_issued_at: str
    evidence_expires_at: str
    evidence_id_sha256: str
    nonce_sha256: str
    presented_bytes_sha256: str
    evidence_comparison_sha256: str
    authority_transition_id: str
    authority_audit_event_id: str
    receipt_sha256: str
    consumption_outcome: str = "accepted_once"
    external_reference: str | None = None

    def __post_init__(self) -> None:
        action = _tool_enum(self.action, AuthorityAction, "action")
        object.__setattr__(self, "action", action)
        if action is AuthorityAction.OBSERVE_EXPIRY:
            raise ValidationError("action", "expiry observations are not receipts")
        if not isinstance(self.binding, AuthorityBinding):
            raise ValidationError("binding", "must be AuthorityBinding")
        for name in (
            "prior_selected_grants",
            "prior_effective_grants",
            "result_selected_grants",
            "result_effective_grants",
            "proposed_grants",
        ):
            values = tuple(getattr(self, name))
            canonicalize_task_capability_grants(values)
            object.__setattr__(self, name, values)
        if self.consumption_outcome != "accepted_once":
            raise ValidationError(
                "consumption_outcome", "must be exactly accepted_once"
            )
        self._validate_action_matrix()
        expected = compute_authority_receipt_sha256(
            receipt_id=self.receipt_id,
            provider_id=self.provider_id,
            provider_key_id=self.provider_key_id,
            action=action,
            lease_family_id=self.lease_family_id,
            expected_head_transition_sha256=self.expected_head_transition_sha256,
            binding=self.binding,
            prior_selected_grants=self.prior_selected_grants,
            prior_effective_grants=self.prior_effective_grants,
            result_selected_grants=self.result_selected_grants,
            result_effective_grants=self.result_effective_grants,
            proposed_grants=self.proposed_grants,
            old_lease_sha256=self.old_lease_sha256,
            new_lease_sha256=self.new_lease_sha256,
            result_selected_lease_sha256=self.result_selected_lease_sha256,
            authority_time=self.authority_time,
            evidence_issued_at=self.evidence_issued_at,
            evidence_expires_at=self.evidence_expires_at,
            evidence_id_sha256=self.evidence_id_sha256,
            nonce_sha256=self.nonce_sha256,
            presented_bytes_sha256=self.presented_bytes_sha256,
            evidence_comparison_sha256=self.evidence_comparison_sha256,
            consumption_outcome=self.consumption_outcome,
            authority_transition_id=self.authority_transition_id,
            authority_audit_event_id=self.authority_audit_event_id,
            external_reference=self.external_reference,
        )
        _tool_sha(self.receipt_sha256, "receipt_sha256")
        if expected != self.receipt_sha256:
            raise ValidationError("receipt_sha256", "does not match receipt")
        issued = _authority_datetime(self.evidence_issued_at, "evidence_issued_at")
        expires = _authority_datetime(self.evidence_expires_at, "evidence_expires_at")
        effective = _authority_datetime(
            self.authority_time.effective_authority_at, "effective_authority_at"
        )
        if not issued <= effective < expires:
            raise ValidationError("evidence_expires_at", "evidence is not effective")

    def _validate_action_matrix(self) -> None:
        prior_selected = self.prior_selected_grants
        prior_effective = self.prior_effective_grants
        result_selected = self.result_selected_grants
        result_effective = self.result_effective_grants
        proposed = self.proposed_grants
        if self.action is AuthorityAction.ISSUE:
            valid = (
                self.old_lease_sha256 is None
                and self.new_lease_sha256 is not None
                and not prior_selected
                and not prior_effective
                and bool(result_selected)
                and result_effective == result_selected
                and proposed == result_selected
                and self.expected_head_transition_sha256
                == EXPECTED_EMPTY_HEAD_SHA256
            )
        elif self.action in {
            AuthorityAction.REPLACE,
            AuthorityAction.GRANT,
            AuthorityAction.RESTRICT,
            AuthorityAction.RENEW,
        }:
            valid = (
                self.old_lease_sha256 is not None
                and self.new_lease_sha256 is not None
                and bool(prior_selected)
                and prior_effective == prior_selected
                and bool(result_selected)
                and result_effective == result_selected
                and proposed == result_selected
            )
        elif self.action is AuthorityAction.REISSUE:
            valid = (
                self.old_lease_sha256 is not None
                and self.new_lease_sha256 is not None
                and bool(prior_selected)
                and not prior_effective
                and bool(result_selected)
                and result_effective == result_selected
                and proposed == result_selected
            )
        else:  # revoke
            valid = (
                self.old_lease_sha256 is not None
                and self.new_lease_sha256 is None
                and bool(prior_selected)
                and prior_effective in {prior_selected, ()}
                and result_selected == prior_selected
                and not result_effective
                and not proposed
                and self.result_selected_lease_sha256 == self.old_lease_sha256
            )
        if not valid:
            raise ValidationError("action", "violates the receipt action matrix")


def compute_authority_transition_sha256(
    *,
    transition_id: str,
    lease_family_id: str,
    operation_task_id: str,
    head_ordinal: int,
    from_head_kind: AuthorityHeadKind | str | None,
    to_head_kind: AuthorityHeadKind | str,
    action: AuthorityAction | str,
    expected_head: AuthorityHeadSnapshot | None,
    result_head: AuthorityHeadResultIntent,
    selected_lease_version_id: str,
    selected_lease_sha256: str,
    receipt_id: str | None,
    receipt_sha256: str | None,
    expiry_observation_id: str | None,
    expiry_observation_sha256: str | None,
    authority_time: AuthorityTime,
    actor: str,
    trace_id: str,
    event_id: str,
    previous_sha256: str | None,
) -> str:
    if not isinstance(result_head, AuthorityHeadResultIntent):
        raise ValidationError("result_head", "must be AuthorityHeadResultIntent")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    expected_json, expected_sha = authority_head_snapshot_facts(expected_head)
    from_kind = (
        None
        if from_head_kind is None
        else _tool_enum(from_head_kind, AuthorityHeadKind, "from_head_kind").value
    )
    for value, name in (
        (receipt_id, "receipt_id"),
        (expiry_observation_id, "expiry_observation_id"),
    ):
        if value is not None:
            _tool_uuid(value, name)
    for value, name in (
        (receipt_sha256, "receipt_sha256"),
        (expiry_observation_sha256, "expiry_observation_sha256"),
        (previous_sha256, "previous_sha256"),
    ):
        if value is not None:
            _tool_sha(value, name)
    return _authority_digest(
        "harness.gateway.authority.transition.v1",
        transition_id=_tool_uuid(transition_id, "transition_id"),
        lease_family_id=_tool_uuid(lease_family_id, "lease_family_id"),
        operation_task_id=_tool_uuid(operation_task_id, "operation_task_id"),
        head_ordinal=_tool_integer(head_ordinal, "head_ordinal", 0),
        from_head_kind=from_kind,
        to_head_kind=_tool_enum(
            to_head_kind, AuthorityHeadKind, "to_head_kind"
        ).value,
        action=_tool_enum(action, AuthorityAction, "action").value,
        expected_head_json=json.loads(expected_json),
        expected_head_sha256=expected_sha,
        result_head_json=json.loads(result_head.canonical_json),
        result_head_sha256=result_head.result_head_sha256,
        selected_lease_version_id=_tool_uuid(
            selected_lease_version_id, "selected_lease_version_id"
        ),
        selected_lease_sha256=_tool_sha(
            selected_lease_sha256, "selected_lease_sha256"
        ),
        receipt_id=receipt_id,
        receipt_sha256=receipt_sha256,
        expiry_observation_id=expiry_observation_id,
        expiry_observation_sha256=expiry_observation_sha256,
        source_now=authority_time.source_now,
        authority_time_high_water_before=authority_time.authority_time_high_water_before,
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=authority_time.authority_time_high_water_after,
        authority_time_version=authority_time.authority_time_version,
        actor=_tool_text(actor, "actor", MAX_TOOL_ACTOR_BYTES),
        trace_id=_tool_text(trace_id, "trace_id", MAX_TOOL_TRACE_ID_BYTES),
        event_id=_tool_uuid(event_id, "event_id"),
        previous_sha256=previous_sha256,
    )


@dataclass(frozen=True, slots=True)
class AuthorityTransition:
    transition_id: str
    lease_family_id: str
    operation_task_id: str
    head_ordinal: int
    from_head_kind: AuthorityHeadKind | None
    to_head_kind: AuthorityHeadKind
    action: AuthorityAction
    expected_head: AuthorityHeadSnapshot | None
    result_head: AuthorityHeadResultIntent
    selected_lease_version_id: str
    selected_lease_sha256: str
    receipt_id: str | None
    receipt_sha256: str | None
    expiry_observation_id: str | None
    expiry_observation_sha256: str | None
    authority_time: AuthorityTime
    actor: str
    trace_id: str
    event_id: str
    previous_sha256: str | None
    transition_sha256: str

    def __post_init__(self) -> None:
        action = _tool_enum(self.action, AuthorityAction, "action")
        to_kind = _tool_enum(self.to_head_kind, AuthorityHeadKind, "to_head_kind")
        from_kind = (
            None
            if self.from_head_kind is None
            else _tool_enum(
                self.from_head_kind, AuthorityHeadKind, "from_head_kind"
            )
        )
        object.__setattr__(self, "action", action)
        object.__setattr__(self, "to_head_kind", to_kind)
        object.__setattr__(self, "from_head_kind", from_kind)
        if not isinstance(self.result_head, AuthorityHeadResultIntent):
            raise ValidationError("result_head", "must be AuthorityHeadResultIntent")
        if self.result_head.head_transition_id != self.transition_id:
            raise ValidationError("result_head", "must use this transition identity")
        if (
            self.result_head.head_kind is not to_kind
            or self.result_head.head_ordinal != self.head_ordinal
            or self.result_head.selected_lease_version_id
            != self.selected_lease_version_id
            or self.result_head.selected_lease_sha256 != self.selected_lease_sha256
        ):
            raise ValidationError("result_head", "does not match transition projection")
        if self.expected_head is None:
            if action is not AuthorityAction.ISSUE or from_kind is not None or self.head_ordinal != 0:
                raise ValidationError("expected_head", "absence is valid only for issue")
        else:
            if (
                not isinstance(self.expected_head, AuthorityHeadSnapshot)
                or action is AuthorityAction.ISSUE
                or from_kind is not self.expected_head.head_kind
                or self.head_ordinal != self.expected_head.head_ordinal + 1
            ):
                raise ValidationError("expected_head", "does not match prior head")
        if (self.previous_sha256 is None) != (self.head_ordinal == 0):
            raise ValidationError("previous_sha256", "must match head ordinal")
        receipt_pair = (self.receipt_id, self.receipt_sha256)
        expiry_pair = (self.expiry_observation_id, self.expiry_observation_sha256)
        if any(value is None for value in receipt_pair) != all(
            value is None for value in receipt_pair
        ):
            raise ValidationError("receipt_id", "receipt pair must be all-null or present")
        if any(value is None for value in expiry_pair) != all(
            value is None for value in expiry_pair
        ):
            raise ValidationError(
                "expiry_observation_id", "expiry pair must be all-null or present"
            )
        if (self.receipt_id is None) == (self.expiry_observation_id is None):
            raise ValidationError("receipt_id", "requires exact receipt/expiry XOR")
        if (action is AuthorityAction.OBSERVE_EXPIRY) != (self.receipt_id is None):
            raise ValidationError("action", "must match receipt/expiry source")
        expected_to = (
            AuthorityHeadKind.EXPIRED_OBSERVED
            if action is AuthorityAction.OBSERVE_EXPIRY
            else AuthorityHeadKind.REVOKED
            if action is AuthorityAction.REVOKE
            else AuthorityHeadKind.ACTIVE
        )
        if to_kind is not expected_to:
            raise ValidationError("to_head_kind", "does not match action")
        expected = compute_authority_transition_sha256(
            transition_id=self.transition_id,
            lease_family_id=self.lease_family_id,
            operation_task_id=self.operation_task_id,
            head_ordinal=self.head_ordinal,
            from_head_kind=from_kind,
            to_head_kind=to_kind,
            action=action,
            expected_head=self.expected_head,
            result_head=self.result_head,
            selected_lease_version_id=self.selected_lease_version_id,
            selected_lease_sha256=self.selected_lease_sha256,
            receipt_id=self.receipt_id,
            receipt_sha256=self.receipt_sha256,
            expiry_observation_id=self.expiry_observation_id,
            expiry_observation_sha256=self.expiry_observation_sha256,
            authority_time=self.authority_time,
            actor=self.actor,
            trace_id=self.trace_id,
            event_id=self.event_id,
            previous_sha256=self.previous_sha256,
        )
        _tool_sha(self.transition_sha256, "transition_sha256")
        if expected != self.transition_sha256:
            raise ValidationError("transition_sha256", "does not match transition")


@dataclass(frozen=True, slots=True)
class AuthorityLifecycleBundle:
    """Fully linked rows for one successful user-evidence lifecycle transaction."""

    receipt: AuthorityReceipt
    lease: TaskCapabilityLease | None
    transition: AuthorityTransition
    result_head: AuthorityHeadSnapshot

    def __post_init__(self) -> None:
        if not isinstance(self.receipt, AuthorityReceipt):
            raise ValidationError("receipt", "must be AuthorityReceipt")
        if self.lease is not None and not isinstance(self.lease, TaskCapabilityLease):
            raise ValidationError("lease", "must be TaskCapabilityLease or null")
        if not isinstance(self.transition, AuthorityTransition):
            raise ValidationError("transition", "must be AuthorityTransition")
        if not isinstance(self.result_head, AuthorityHeadSnapshot):
            raise ValidationError("result_head", "must be AuthorityHeadSnapshot")
        if (
            self.transition.receipt_id != self.receipt.receipt_id
            or self.transition.receipt_sha256 != self.receipt.receipt_sha256
            or self.transition.transition_id != self.receipt.authority_transition_id
            or self.transition.lease_family_id != self.receipt.lease_family_id
            or self.transition.operation_task_id != self.receipt.binding.operation_task_id
            or self.transition.authority_time != self.receipt.authority_time
            or self.result_head.head_transition_id != self.transition.transition_id
            or self.result_head.head_transition_sha256
            != self.transition.transition_sha256
            or self.result_head.head_kind is not self.transition.to_head_kind
            or self.result_head.head_ordinal != self.transition.head_ordinal
            or self.result_head.selected_lease_version_id
            != self.transition.selected_lease_version_id
            or self.result_head.selected_lease_sha256
            != self.transition.selected_lease_sha256
        ):
            raise ValidationError("lifecycle_bundle", "contains cross-row drift")
        if self.receipt.action is AuthorityAction.REVOKE:
            if self.lease is not None:
                raise ValidationError("lease", "revoke creates no lease version")
        else:
            if self.lease is None:
                raise ValidationError("lease", "version action requires a lease")
            if (
                self.lease.receipt_id != self.receipt.receipt_id
                or self.lease.lease_family_id != self.receipt.lease_family_id
                or self.lease.lease_sha256 != self.receipt.new_lease_sha256
                or self.lease.lease_version_id
                != self.transition.selected_lease_version_id
                or self.lease.lease_sha256 != self.transition.selected_lease_sha256
                or self.lease.binding != self.receipt.binding
                or self.lease.grants != self.receipt.result_selected_grants
                or self.lease.issued_at
                != self.receipt.authority_time.effective_authority_at
            ):
                raise ValidationError("lease", "does not match lifecycle rows")


def compute_authority_expiry_observation_sha256(
    *,
    observation_id: str,
    lease_family_id: str,
    operation_task_id: str,
    expected_head: AuthorityHeadSnapshot,
    result_head: AuthorityHeadResultIntent,
    prior_selected_grants: Iterable[TaskCapabilityGrant],
    prior_effective_grants: Iterable[TaskCapabilityGrant],
    result_selected_grants: Iterable[TaskCapabilityGrant],
    result_effective_grants: Iterable[TaskCapabilityGrant],
    expired_lease_sha256: str,
    authority_time: AuthorityTime,
    observation_ordinal: int,
    previous_sha256: str | None,
    authority_transition_id: str,
    authority_audit_event_id: str,
) -> str:
    if not isinstance(expected_head, AuthorityHeadSnapshot):
        raise ValidationError("expected_head", "must be AuthorityHeadSnapshot")
    if not isinstance(result_head, AuthorityHeadResultIntent):
        raise ValidationError("result_head", "must be AuthorityHeadResultIntent")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    expected_json, expected_sha = authority_head_snapshot_facts(expected_head)
    members: dict[str, object] = {}
    for prefix, values in (
        ("prior_selected", prior_selected_grants),
        ("prior_effective", prior_effective_grants),
        ("result_selected", result_selected_grants),
        ("result_effective", result_effective_grants),
    ):
        _, facts = _authority_grant_digest_members(prefix, values)
        members.update(facts)
    if previous_sha256 is not None:
        _tool_sha(previous_sha256, "previous_sha256")
    return _authority_digest(
        "harness.gateway.authority.expiry-observation.v1",
        observation_id=_tool_uuid(observation_id, "observation_id"),
        lease_family_id=_tool_uuid(lease_family_id, "lease_family_id"),
        operation_task_id=_tool_uuid(operation_task_id, "operation_task_id"),
        expected_head_json=json.loads(expected_json),
        expected_head_sha256=expected_sha,
        result_head_json=json.loads(result_head.canonical_json),
        result_head_sha256=result_head.result_head_sha256,
        **members,
        expired_lease_sha256=_tool_sha(
            expired_lease_sha256, "expired_lease_sha256"
        ),
        source_now=authority_time.source_now,
        authority_time_high_water_before=authority_time.authority_time_high_water_before,
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=authority_time.authority_time_high_water_after,
        authority_time_version=authority_time.authority_time_version,
        observation_ordinal=_tool_integer(
            observation_ordinal, "observation_ordinal", 0
        ),
        previous_sha256=previous_sha256,
        authority_transition_id=_tool_uuid(
            authority_transition_id, "authority_transition_id"
        ),
        authority_audit_event_id=_tool_uuid(
            authority_audit_event_id, "authority_audit_event_id"
        ),
    )


@dataclass(frozen=True, slots=True)
class AuthorityExpiryObservation:
    observation_id: str
    lease_family_id: str
    operation_task_id: str
    expected_head: AuthorityHeadSnapshot
    result_head: AuthorityHeadResultIntent
    prior_selected_grants: tuple[TaskCapabilityGrant, ...]
    prior_effective_grants: tuple[TaskCapabilityGrant, ...]
    result_selected_grants: tuple[TaskCapabilityGrant, ...]
    result_effective_grants: tuple[TaskCapabilityGrant, ...]
    expired_lease_sha256: str
    authority_time: AuthorityTime
    observation_ordinal: int
    previous_sha256: str | None
    authority_transition_id: str
    authority_audit_event_id: str
    observation_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.expected_head, AuthorityHeadSnapshot):
            raise ValidationError("expected_head", "must be AuthorityHeadSnapshot")
        if not isinstance(self.result_head, AuthorityHeadResultIntent):
            raise ValidationError("result_head", "must be AuthorityHeadResultIntent")
        for name in (
            "prior_selected_grants",
            "prior_effective_grants",
            "result_selected_grants",
            "result_effective_grants",
        ):
            values = tuple(getattr(self, name))
            canonicalize_task_capability_grants(values)
            object.__setattr__(self, name, values)
        if (
            self.expected_head.head_kind is not AuthorityHeadKind.ACTIVE
            or self.result_head.head_kind is not AuthorityHeadKind.EXPIRED_OBSERVED
            or self.result_head.head_ordinal != self.expected_head.head_ordinal + 1
            or self.result_head.head_transition_id != self.authority_transition_id
            or self.result_head.selected_lease_version_id
            != self.expected_head.selected_lease_version_id
            or self.result_head.selected_lease_sha256
            != self.expected_head.selected_lease_sha256
            or self.expired_lease_sha256 != self.expected_head.selected_lease_sha256
            or not self.prior_selected_grants
            or self.prior_effective_grants
            or self.result_selected_grants != self.prior_selected_grants
            or self.result_effective_grants
        ):
            raise ValidationError("expiry_observation", "violates expiry matrix")
        ordinal = _tool_integer(
            self.observation_ordinal, "observation_ordinal", 0
        )
        if (self.previous_sha256 is None) != (ordinal == 0):
            raise ValidationError("previous_sha256", "must match observation ordinal")
        expected = compute_authority_expiry_observation_sha256(
            observation_id=self.observation_id,
            lease_family_id=self.lease_family_id,
            operation_task_id=self.operation_task_id,
            expected_head=self.expected_head,
            result_head=self.result_head,
            prior_selected_grants=self.prior_selected_grants,
            prior_effective_grants=self.prior_effective_grants,
            result_selected_grants=self.result_selected_grants,
            result_effective_grants=self.result_effective_grants,
            expired_lease_sha256=self.expired_lease_sha256,
            authority_time=self.authority_time,
            observation_ordinal=ordinal,
            previous_sha256=self.previous_sha256,
            authority_transition_id=self.authority_transition_id,
            authority_audit_event_id=self.authority_audit_event_id,
        )
        _tool_sha(self.observation_sha256, "observation_sha256")
        if expected != self.observation_sha256:
            raise ValidationError(
                "observation_sha256", "does not match expiry observation"
            )


def compute_authority_evidence_observation_sha256(
    *,
    observation_id: str,
    evidence: AuthorityEvidence,
    original_match_domain: AuthorityEvidenceOriginalMatchDomain | str,
    original_record_kind: AuthorityEvidenceOriginalRecordKind | str,
    original_receipt_id: str | None,
    original_observation_id: str | None,
    original_comparison_sha256: str,
    observation_kind: AuthorityEvidenceObservationKind | str,
    authority_time: AuthorityTime,
    evidence_ordinal: int,
    previous_sha256: str | None,
    linked_block_audit_id: str | None,
    event_id: str,
) -> str:
    if not isinstance(evidence, AuthorityEvidence):
        raise ValidationError("evidence", "must be AuthorityEvidence")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    _, _, proposed_sha, proposed_count = task_capability_grant_facts(
        evidence.proposed_grants
    )
    for value, name in (
        (original_receipt_id, "original_receipt_id"),
        (original_observation_id, "original_observation_id"),
        (linked_block_audit_id, "linked_block_audit_id"),
    ):
        if value is not None:
            _tool_uuid(value, name)
    if previous_sha256 is not None:
        _tool_sha(previous_sha256, "previous_sha256")
    return _authority_digest(
        "harness.gateway.authority.evidence-observation.v1",
        observation_id=_tool_uuid(observation_id, "observation_id"),
        evidence_id_sha256=evidence.evidence_id_sha256,
        nonce_sha256=evidence.nonce_sha256,
        provider_id=evidence.provider_id,
        provider_key_id=evidence.provider_key_id,
        presented_bytes_sha256=evidence.presented_bytes_sha256,
        action=evidence.action.value,
        lease_family_id=evidence.lease_family_id,
        project_id=evidence.binding.project_id,
        operation_task_id=evidence.binding.operation_task_id,
        stable_principal_binding_id=evidence.binding.stable_principal_binding_id,
        execution_target_id=evidence.binding.execution_target_id,
        workspace_root_sha256=evidence.binding.workspace_root_sha256,
        expected_head_transition_sha256=evidence.expected_head_transition_sha256,
        presented_comparison_sha256=evidence.presented_comparison_sha256,
        original_match_domain=_tool_enum(
            original_match_domain,
            AuthorityEvidenceOriginalMatchDomain,
            "original_match_domain",
        ).value,
        original_record_kind=_tool_enum(
            original_record_kind,
            AuthorityEvidenceOriginalRecordKind,
            "original_record_kind",
        ).value,
        original_receipt_id=original_receipt_id,
        original_observation_id=original_observation_id,
        original_comparison_sha256=_tool_sha(
            original_comparison_sha256, "original_comparison_sha256"
        ),
        proposed_grants_sha256=proposed_sha,
        proposed_grants_count=proposed_count,
        evidence_issued_at=evidence.evidence_issued_at,
        evidence_expires_at=evidence.evidence_expires_at,
        principal_binding_hmac_key_id=evidence.binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=evidence.binding.principal_binding_hmac_sha256,
        observation_kind=_tool_enum(
            observation_kind,
            AuthorityEvidenceObservationKind,
            "observation_kind",
        ).value,
        source_now=authority_time.source_now,
        authority_time_high_water_before=authority_time.authority_time_high_water_before,
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=authority_time.authority_time_high_water_after,
        authority_time_version=authority_time.authority_time_version,
        evidence_ordinal=_tool_integer(evidence_ordinal, "evidence_ordinal", 0),
        previous_sha256=previous_sha256,
        linked_block_audit_id=linked_block_audit_id,
        event_id=_tool_uuid(event_id, "event_id"),
    )


@dataclass(frozen=True, slots=True)
class AuthorityEvidenceObservation:
    observation_id: str
    evidence: AuthorityEvidence
    original_match_domain: AuthorityEvidenceOriginalMatchDomain
    original_record_kind: AuthorityEvidenceOriginalRecordKind
    original_receipt_id: str | None
    original_observation_id: str | None
    original_comparison_sha256: str
    observation_kind: AuthorityEvidenceObservationKind
    authority_time: AuthorityTime
    evidence_ordinal: int
    previous_sha256: str | None
    linked_block_audit_id: str | None
    event_id: str
    observation_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.evidence, AuthorityEvidence):
            raise ValidationError("evidence", "must be AuthorityEvidence")
        domain = _tool_enum(
            self.original_match_domain,
            AuthorityEvidenceOriginalMatchDomain,
            "original_match_domain",
        )
        record = _tool_enum(
            self.original_record_kind,
            AuthorityEvidenceOriginalRecordKind,
            "original_record_kind",
        )
        kind = _tool_enum(
            self.observation_kind,
            AuthorityEvidenceObservationKind,
            "observation_kind",
        )
        object.__setattr__(self, "original_match_domain", domain)
        object.__setattr__(self, "original_record_kind", record)
        object.__setattr__(self, "observation_kind", kind)
        ordinal = _tool_integer(self.evidence_ordinal, "evidence_ordinal", 0)
        if (self.previous_sha256 is None) != (ordinal == 0):
            raise ValidationError("previous_sha256", "must match evidence ordinal")
        links = (self.original_receipt_id, self.original_observation_id)
        if kind is AuthorityEvidenceObservationKind.REJECTED_ORIGINAL:
            valid = (
                domain is AuthorityEvidenceOriginalMatchDomain.SELF
                and record is AuthorityEvidenceOriginalRecordKind.SELF
                and ordinal == 0
                and links == (None, None)
                and self.original_comparison_sha256
                == self.evidence.presented_comparison_sha256
                and self.linked_block_audit_id is not None
            )
        else:
            valid_link = (
                record is AuthorityEvidenceOriginalRecordKind.RECEIPT
                and self.original_receipt_id is not None
                and self.original_observation_id is None
            ) or (
                record
                is AuthorityEvidenceOriginalRecordKind.REJECTED_ORIGINAL_OBSERVATION
                and self.original_receipt_id is None
                and self.original_observation_id is not None
            )
            if kind is AuthorityEvidenceObservationKind.IDEMPOTENT_DUPLICATE:
                valid = (
                    valid_link
                    and domain is AuthorityEvidenceOriginalMatchDomain.EVIDENCE_ID
                    and self.original_comparison_sha256
                    == self.evidence.presented_comparison_sha256
                    and self.linked_block_audit_id is None
                )
            elif kind is AuthorityEvidenceObservationKind.CONFLICTING_REUSE:
                valid = (
                    valid_link
                    and domain is AuthorityEvidenceOriginalMatchDomain.EVIDENCE_ID
                    and self.original_comparison_sha256
                    != self.evidence.presented_comparison_sha256
                    and self.linked_block_audit_id is not None
                )
            else:
                valid = (
                    valid_link
                    and domain
                    is AuthorityEvidenceOriginalMatchDomain.PROVIDER_KEY_NONCE
                    and self.linked_block_audit_id is not None
                )
        if not valid:
            raise ValidationError(
                "observation_kind", "violates evidence observation matrix"
            )
        expected = compute_authority_evidence_observation_sha256(
            observation_id=self.observation_id,
            evidence=self.evidence,
            original_match_domain=domain,
            original_record_kind=record,
            original_receipt_id=self.original_receipt_id,
            original_observation_id=self.original_observation_id,
            original_comparison_sha256=self.original_comparison_sha256,
            observation_kind=kind,
            authority_time=self.authority_time,
            evidence_ordinal=ordinal,
            previous_sha256=self.previous_sha256,
            linked_block_audit_id=self.linked_block_audit_id,
            event_id=self.event_id,
        )
        _tool_sha(self.observation_sha256, "observation_sha256")
        if expected != self.observation_sha256:
            raise ValidationError(
                "observation_sha256", "does not match evidence observation"
            )


def compute_trusted_principal_binding_equality_sha256(
    *,
    lease_family_id: str,
    binding: AuthorityBinding,
    old_provider_id: str,
    old_provider_key_id: str,
    old_principal_binding_hmac_key_id: str,
    old_principal_binding_hmac_sha256: str,
    new_provider_id: str,
    new_provider_key_id: str,
    new_principal_binding_hmac_key_id: str,
    new_principal_binding_hmac_sha256: str,
    current_head: AuthorityHeadSnapshot,
) -> str:
    if not isinstance(binding, AuthorityBinding):
        raise ValidationError("binding", "must be AuthorityBinding")
    if not isinstance(current_head, AuthorityHeadSnapshot):
        raise ValidationError("current_head", "must be AuthorityHeadSnapshot")
    return _authority_digest(
        "harness.gateway.authority.principal-binding-equality.v1",
        lease_family_id=_tool_uuid(lease_family_id, "lease_family_id"),
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        old_provider_id=_tool_text(
            old_provider_id, "old_provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        old_provider_key_id=_tool_text(
            old_provider_key_id,
            "old_provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        old_principal_binding_hmac_key_id=_authority_token(
            old_principal_binding_hmac_key_id,
            "old_principal_binding_hmac_key_id",
            MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
        ),
        old_principal_binding_hmac_sha256=_tool_sha(
            old_principal_binding_hmac_sha256,
            "old_principal_binding_hmac_sha256",
        ),
        new_provider_id=_tool_text(
            new_provider_id, "new_provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        new_provider_key_id=_tool_text(
            new_provider_key_id,
            "new_provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        new_principal_binding_hmac_key_id=_authority_token(
            new_principal_binding_hmac_key_id,
            "new_principal_binding_hmac_key_id",
            MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
        ),
        new_principal_binding_hmac_sha256=_tool_sha(
            new_principal_binding_hmac_sha256,
            "new_principal_binding_hmac_sha256",
        ),
        current_head_sha256=current_head.head_sha256,
        current_head_transition_sha256=current_head.head_transition_sha256,
    )


def compute_principal_binding_observation_sha256(
    *,
    observation_id: str,
    lease_family_id: str,
    binding: AuthorityBinding,
    old_provider_id: str,
    old_provider_key_id: str,
    old_principal_binding_hmac_key_id: str,
    old_principal_binding_hmac_sha256: str,
    new_provider_id: str,
    new_provider_key_id: str,
    new_principal_binding_hmac_key_id: str,
    new_principal_binding_hmac_sha256: str,
    trusted_equality_evidence_sha256: str,
    current_head: AuthorityHeadSnapshot,
    authority_time: AuthorityTime,
    actor: str,
    trace_id: str,
    observation_ordinal: int,
    previous_sha256: str | None,
    event_id: str,
) -> str:
    if not isinstance(binding, AuthorityBinding):
        raise ValidationError("binding", "must be AuthorityBinding")
    if not isinstance(current_head, AuthorityHeadSnapshot):
        raise ValidationError("current_head", "must be AuthorityHeadSnapshot")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    current_head_json, current_head_sha = authority_head_snapshot_facts(current_head)
    if previous_sha256 is not None:
        _tool_sha(previous_sha256, "previous_sha256")
    return _authority_digest(
        "harness.gateway.authority.principal-binding-observation.v1",
        observation_id=_tool_uuid(observation_id, "observation_id"),
        lease_family_id=_tool_uuid(lease_family_id, "lease_family_id"),
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        old_provider_id=_tool_text(
            old_provider_id, "old_provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        old_provider_key_id=_tool_text(
            old_provider_key_id,
            "old_provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        old_principal_binding_hmac_key_id=_authority_token(
            old_principal_binding_hmac_key_id,
            "old_principal_binding_hmac_key_id",
            MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
        ),
        old_principal_binding_hmac_sha256=_tool_sha(
            old_principal_binding_hmac_sha256,
            "old_principal_binding_hmac_sha256",
        ),
        new_provider_id=_tool_text(
            new_provider_id, "new_provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        new_provider_key_id=_tool_text(
            new_provider_key_id,
            "new_provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        new_principal_binding_hmac_key_id=_authority_token(
            new_principal_binding_hmac_key_id,
            "new_principal_binding_hmac_key_id",
            MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
        ),
        new_principal_binding_hmac_sha256=_tool_sha(
            new_principal_binding_hmac_sha256,
            "new_principal_binding_hmac_sha256",
        ),
        trusted_equality_evidence_sha256=_tool_sha(
            trusted_equality_evidence_sha256,
            "trusted_equality_evidence_sha256",
        ),
        current_head_json=json.loads(current_head_json),
        current_head_sha256=current_head_sha,
        current_head_ordinal=current_head.head_ordinal,
        current_head_transition_id=current_head.head_transition_id,
        current_head_transition_sha256=current_head.head_transition_sha256,
        source_now=authority_time.source_now,
        authority_time_high_water_before=authority_time.authority_time_high_water_before,
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=authority_time.authority_time_high_water_after,
        authority_time_version=authority_time.authority_time_version,
        actor=_tool_text(actor, "actor", MAX_TOOL_ACTOR_BYTES),
        trace_id=_tool_text(trace_id, "trace_id", MAX_TOOL_TRACE_ID_BYTES),
        observation_ordinal=_tool_integer(
            observation_ordinal, "observation_ordinal", 0
        ),
        previous_sha256=previous_sha256,
        event_id=_tool_uuid(event_id, "event_id"),
    )


@dataclass(frozen=True, slots=True)
class PrincipalBindingRotationEvidence:
    """Provider-verified intent for one authority-neutral binding rotation.

    Storage owns the trusted clock, current-history reload, ordinal, event, and
    durable observation digest.  This value carries only the signed CAS target
    and equality claim that crossed the trusted provider boundary.
    """

    observation_id: str
    lease_family_id: str
    binding: AuthorityBinding
    old_provider_id: str
    old_provider_key_id: str
    old_principal_binding_hmac_key_id: str
    old_principal_binding_hmac_sha256: str
    new_provider_id: str
    new_provider_key_id: str
    new_principal_binding_hmac_key_id: str
    new_principal_binding_hmac_sha256: str
    expected_current_head: AuthorityHeadSnapshot
    trusted_equality_claim_sha256: str
    evidence_issued_at: str
    evidence_expires_at: str
    nonce_sha256: str
    presented_bytes_sha256: str

    def __post_init__(self) -> None:
        _tool_uuid(self.observation_id, "observation_id")
        _tool_uuid(self.lease_family_id, "lease_family_id")
        if not isinstance(self.binding, AuthorityBinding):
            raise ValidationError("binding", "must be AuthorityBinding")
        if not isinstance(self.expected_current_head, AuthorityHeadSnapshot):
            raise ValidationError(
                "expected_current_head", "must be AuthorityHeadSnapshot"
            )
        if (
            self.binding.principal_binding_hmac_key_id
            != self.new_principal_binding_hmac_key_id
            or self.binding.principal_binding_hmac_sha256
            != self.new_principal_binding_hmac_sha256
        ):
            raise ValidationError(
                "binding", "must carry the new principal HMAC projection"
            )
        expected = compute_trusted_principal_binding_equality_sha256(
            lease_family_id=self.lease_family_id,
            binding=self.binding,
            old_provider_id=self.old_provider_id,
            old_provider_key_id=self.old_provider_key_id,
            old_principal_binding_hmac_key_id=(
                self.old_principal_binding_hmac_key_id
            ),
            old_principal_binding_hmac_sha256=(
                self.old_principal_binding_hmac_sha256
            ),
            new_provider_id=self.new_provider_id,
            new_provider_key_id=self.new_provider_key_id,
            new_principal_binding_hmac_key_id=(
                self.new_principal_binding_hmac_key_id
            ),
            new_principal_binding_hmac_sha256=(
                self.new_principal_binding_hmac_sha256
            ),
            current_head=self.expected_current_head,
        )
        _tool_sha(
            self.trusted_equality_claim_sha256,
            "trusted_equality_claim_sha256",
        )
        if self.trusted_equality_claim_sha256 != expected:
            raise ValidationError(
                "trusted_equality_claim_sha256",
                "does not match the signed equality projection",
            )
        if (
            self.old_provider_id,
            self.old_provider_key_id,
            self.old_principal_binding_hmac_key_id,
            self.old_principal_binding_hmac_sha256,
        ) == (
            self.new_provider_id,
            self.new_provider_key_id,
            self.new_principal_binding_hmac_key_id,
            self.new_principal_binding_hmac_sha256,
        ):
            raise ValidationError("rotation", "must change a provider or HMAC fact")
        issued = _authority_datetime(self.evidence_issued_at, "evidence_issued_at")
        expires = _authority_datetime(
            self.evidence_expires_at, "evidence_expires_at"
        )
        if issued >= expires:
            raise ValidationError(
                "evidence_expires_at", "must follow evidence_issued_at"
            )
        _tool_sha(self.nonce_sha256, "nonce_sha256")
        _tool_sha(self.presented_bytes_sha256, "presented_bytes_sha256")


@dataclass(frozen=True, slots=True)
class PrincipalBindingObservation:
    observation_id: str
    lease_family_id: str
    binding: AuthorityBinding
    old_provider_id: str
    old_provider_key_id: str
    old_principal_binding_hmac_key_id: str
    old_principal_binding_hmac_sha256: str
    new_provider_id: str
    new_provider_key_id: str
    new_principal_binding_hmac_key_id: str
    new_principal_binding_hmac_sha256: str
    trusted_equality_evidence_sha256: str
    current_head: AuthorityHeadSnapshot
    authority_time: AuthorityTime
    actor: str
    trace_id: str
    observation_ordinal: int
    previous_sha256: str | None
    event_id: str
    observation_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.binding, AuthorityBinding):
            raise ValidationError("binding", "must be AuthorityBinding")
        if not isinstance(self.current_head, AuthorityHeadSnapshot):
            raise ValidationError("current_head", "must be AuthorityHeadSnapshot")
        ordinal = _tool_integer(
            self.observation_ordinal, "observation_ordinal", 0
        )
        if (self.previous_sha256 is None) != (ordinal == 0):
            raise ValidationError("previous_sha256", "must match observation ordinal")
        trusted = compute_trusted_principal_binding_equality_sha256(
            lease_family_id=self.lease_family_id,
            binding=self.binding,
            old_provider_id=self.old_provider_id,
            old_provider_key_id=self.old_provider_key_id,
            old_principal_binding_hmac_key_id=self.old_principal_binding_hmac_key_id,
            old_principal_binding_hmac_sha256=self.old_principal_binding_hmac_sha256,
            new_provider_id=self.new_provider_id,
            new_provider_key_id=self.new_provider_key_id,
            new_principal_binding_hmac_key_id=self.new_principal_binding_hmac_key_id,
            new_principal_binding_hmac_sha256=self.new_principal_binding_hmac_sha256,
            current_head=self.current_head,
        )
        _tool_sha(
            self.trusted_equality_evidence_sha256,
            "trusted_equality_evidence_sha256",
        )
        if trusted != self.trusted_equality_evidence_sha256:
            raise ValidationError(
                "trusted_equality_evidence_sha256", "does not match binding equality"
            )
        expected = compute_principal_binding_observation_sha256(
            observation_id=self.observation_id,
            lease_family_id=self.lease_family_id,
            binding=self.binding,
            old_provider_id=self.old_provider_id,
            old_provider_key_id=self.old_provider_key_id,
            old_principal_binding_hmac_key_id=self.old_principal_binding_hmac_key_id,
            old_principal_binding_hmac_sha256=self.old_principal_binding_hmac_sha256,
            new_provider_id=self.new_provider_id,
            new_provider_key_id=self.new_provider_key_id,
            new_principal_binding_hmac_key_id=self.new_principal_binding_hmac_key_id,
            new_principal_binding_hmac_sha256=self.new_principal_binding_hmac_sha256,
            trusted_equality_evidence_sha256=self.trusted_equality_evidence_sha256,
            current_head=self.current_head,
            authority_time=self.authority_time,
            actor=self.actor,
            trace_id=self.trace_id,
            observation_ordinal=ordinal,
            previous_sha256=self.previous_sha256,
            event_id=self.event_id,
        )
        _tool_sha(self.observation_sha256, "observation_sha256")
        if expected != self.observation_sha256:
            raise ValidationError(
                "observation_sha256", "does not match principal observation"
            )


def authority_identifier_sha256(
    identifier_kind: AuthorityIdentifierKind | str, identifier_text: str
) -> str:
    kind = _tool_enum(identifier_kind, AuthorityIdentifierKind, "identifier_kind")
    if kind in {
        AuthorityIdentifierKind.TOOL_INVOCATION,
        AuthorityIdentifierKind.AUTHORITY_RECEIPT,
    }:
        text = _tool_uuid(identifier_text, "identifier_text")
    else:
        maximum = {
            AuthorityIdentifierKind.PROJECT: MAX_PROJECT_ID_BYTES,
            AuthorityIdentifierKind.STABLE_PRINCIPAL_BINDING: MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES,
            AuthorityIdentifierKind.PROVIDER: MAX_AUTHORITY_PROVIDER_ID_BYTES,
            AuthorityIdentifierKind.PROVIDER_KEY: MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
            AuthorityIdentifierKind.UPSTREAM_SESSION: MAX_AUTHORITY_RECEIPT_REFERENCE_BYTES,
            AuthorityIdentifierKind.JSON_RPC: MAX_AUTHORITY_RECEIPT_REFERENCE_BYTES,
        }[kind]
        text = _tool_text(identifier_text, "identifier_text", maximum)
    return _authority_digest(
        "harness.gateway.identifier.v1",
        identifier_kind=kind.value,
        identifier_text=text,
    )


def authority_block_grants_sha256(
    grants: Iterable[TaskCapabilityGrant], *, missing: bool = False
) -> tuple[str, int]:
    values = tuple(grants)
    canonical = canonicalize_task_capability_grants(values)
    # This is one of the registry's explicit input-only raw-byte digests.
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return digest, len(values)


def authority_block_presented_receipt_sha256(receipt_envelope: object) -> str:
    canonical = canonicalize_tool_json(
        receipt_envelope,
        maximum_bytes=MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES,
        require_object=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_authority_block_binding_sha256(
    *,
    project_sha256: str,
    operation_task_sha256: str,
    stable_principal_binding_sha256: str,
    execution_target_sha256: str,
    workspace_root_sha256: str,
) -> str:
    return _authority_digest(
        "harness.gateway.authority.block-binding.v1",
        project_sha256=_tool_sha(project_sha256, "project_sha256"),
        operation_task_sha256=_tool_sha(
            operation_task_sha256, "operation_task_sha256"
        ),
        stable_principal_binding_sha256=_tool_sha(
            stable_principal_binding_sha256,
            "stable_principal_binding_sha256",
        ),
        execution_target_sha256=_tool_sha(
            execution_target_sha256, "execution_target_sha256"
        ),
        workspace_root_sha256=_tool_sha(
            workspace_root_sha256, "workspace_root_sha256"
        ),
    )


def authority_block_window_start(effective_authority_at: str) -> str:
    value = _authority_datetime(effective_authority_at, "effective_authority_at")
    floored = value.replace(second=0, microsecond=0)
    return floored.isoformat(timespec="microseconds").replace("+00:00", "Z")


def compute_authority_block_aggregation_key_sha256(
    *,
    record_kind: AuthorityBlockRecordKind | str,
    public_reason: ToolAuthorizationPublicReason | str,
    internal_reason: ToolAuthorizationInternalReason | str,
    binding_sha256: str,
    invocation_id_sha256: str | None,
    request_sha256: str | None,
    tool_binding_sha256: str | None,
    required_grants_sha256: str | None,
    required_grants_count: int | None,
    missing_grants_sha256: str | None,
    missing_grants_count: int | None,
    authority_action: AuthorityAction | str | None,
    provider_id_sha256: str | None,
    provider_key_id_sha256: str | None,
    expected_head_transition_sha256: str | None,
    receipt_id_sha256: str | None,
    presented_receipt_sha256: str | None,
    evidence_id_sha256: str | None,
    nonce_sha256: str | None,
    evidence_observation_sha256: str | None,
) -> str:
    def optional_sha(value: str | None, name: str) -> str | None:
        return None if value is None else _tool_sha(value, name)

    def optional_count(value: int | None, name: str) -> int | None:
        return (
            None
            if value is None
            else _tool_integer(value, name, 0, MAX_TASK_CAPABILITY_GRANTS)
        )

    return _authority_digest(
        "harness.gateway.authority.block-aggregation-key.v1",
        record_kind=_tool_enum(
            record_kind, AuthorityBlockRecordKind, "record_kind"
        ).value,
        public_reason=_tool_enum(
            public_reason, ToolAuthorizationPublicReason, "public_reason"
        ).value,
        internal_reason=_tool_enum(
            internal_reason, ToolAuthorizationInternalReason, "internal_reason"
        ).value,
        binding_sha256=_tool_sha(binding_sha256, "binding_sha256"),
        invocation_id_sha256=optional_sha(
            invocation_id_sha256, "invocation_id_sha256"
        ),
        request_sha256=optional_sha(request_sha256, "request_sha256"),
        tool_binding_sha256=optional_sha(
            tool_binding_sha256, "tool_binding_sha256"
        ),
        required_grants_sha256=optional_sha(
            required_grants_sha256, "required_grants_sha256"
        ),
        required_grants_count=optional_count(
            required_grants_count, "required_grants_count"
        ),
        missing_grants_sha256=optional_sha(
            missing_grants_sha256, "missing_grants_sha256"
        ),
        missing_grants_count=optional_count(
            missing_grants_count, "missing_grants_count"
        ),
        authority_action=(
            None
            if authority_action is None
            else _tool_enum(authority_action, AuthorityAction, "authority_action").value
        ),
        provider_id_sha256=optional_sha(
            provider_id_sha256, "provider_id_sha256"
        ),
        provider_key_id_sha256=optional_sha(
            provider_key_id_sha256, "provider_key_id_sha256"
        ),
        expected_head_transition_sha256=optional_sha(
            expected_head_transition_sha256,
            "expected_head_transition_sha256",
        ),
        receipt_id_sha256=optional_sha(receipt_id_sha256, "receipt_id_sha256"),
        presented_receipt_sha256=optional_sha(
            presented_receipt_sha256, "presented_receipt_sha256"
        ),
        evidence_id_sha256=optional_sha(
            evidence_id_sha256, "evidence_id_sha256"
        ),
        nonce_sha256=optional_sha(nonce_sha256, "nonce_sha256"),
        evidence_observation_sha256=optional_sha(
            evidence_observation_sha256, "evidence_observation_sha256"
        ),
    )


def compute_authority_block_audit_sha256(
    *,
    audit_id: str,
    record_kind: AuthorityBlockRecordKind | str,
    record_shape: AuthorityBlockRecordShape | str,
    window_start: str,
    aggregation_key_sha256: str,
    aggregation_ordinal: int,
    public_reason: ToolAuthorizationPublicReason | str,
    internal_reason: ToolAuthorizationInternalReason | str,
    project_sha256: str,
    operation_task_sha256: str,
    stable_principal_binding_sha256: str,
    execution_target_sha256: str,
    workspace_root_sha256: str,
    binding_sha256: str,
    authority_time: AuthorityTime,
    previous_sha256: str | None,
    occurrence_count: int,
    invocation_id_sha256: str | None,
    request_sha256: str | None,
    tool_binding_sha256: str | None,
    required_grants_sha256: str | None,
    required_grants_count: int | None,
    missing_grants_sha256: str | None,
    missing_grants_count: int | None,
    authority_action: AuthorityAction | str | None,
    provider_id_sha256: str | None,
    provider_key_id_sha256: str | None,
    expected_head_transition_sha256: str | None,
    receipt_id_sha256: str | None,
    presented_receipt_sha256: str | None,
    evidence_id_sha256: str | None,
    nonce_sha256: str | None,
    evidence_observation_sha256: str | None,
    created_at: str,
    event_id: str,
) -> str:
    def optional_sha(value: str | None, name: str) -> str | None:
        return None if value is None else _tool_sha(value, name)

    return _authority_digest(
        "harness.gateway.authority.block-audit.v1",
        audit_id=_tool_uuid(audit_id, "audit_id"),
        record_kind=_tool_enum(
            record_kind, AuthorityBlockRecordKind, "record_kind"
        ).value,
        record_shape=_tool_enum(
            record_shape, AuthorityBlockRecordShape, "record_shape"
        ).value,
        window_start=_tool_timestamp(window_start, "window_start"),
        aggregation_key_sha256=_tool_sha(
            aggregation_key_sha256, "aggregation_key_sha256"
        ),
        aggregation_ordinal=_tool_integer(
            aggregation_ordinal, "aggregation_ordinal", 0
        ),
        public_reason=_tool_enum(
            public_reason, ToolAuthorizationPublicReason, "public_reason"
        ).value,
        internal_reason=_tool_enum(
            internal_reason, ToolAuthorizationInternalReason, "internal_reason"
        ).value,
        project_sha256=_tool_sha(project_sha256, "project_sha256"),
        operation_task_sha256=_tool_sha(
            operation_task_sha256, "operation_task_sha256"
        ),
        stable_principal_binding_sha256=_tool_sha(
            stable_principal_binding_sha256,
            "stable_principal_binding_sha256",
        ),
        execution_target_sha256=_tool_sha(
            execution_target_sha256, "execution_target_sha256"
        ),
        workspace_root_sha256=_tool_sha(
            workspace_root_sha256, "workspace_root_sha256"
        ),
        binding_sha256=_tool_sha(binding_sha256, "binding_sha256"),
        source_now=authority_time.source_now,
        authority_time_high_water_before=authority_time.authority_time_high_water_before,
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=authority_time.authority_time_high_water_after,
        authority_time_version=authority_time.authority_time_version,
        previous_sha256=optional_sha(previous_sha256, "previous_sha256"),
        occurrence_count=_tool_integer(
            occurrence_count,
            "occurrence_count",
            1,
            MAX_AUTHORITY_BLOCK_DUPLICATES_PER_DELTA,
        ),
        invocation_id_sha256=optional_sha(
            invocation_id_sha256, "invocation_id_sha256"
        ),
        request_sha256=optional_sha(request_sha256, "request_sha256"),
        tool_binding_sha256=optional_sha(
            tool_binding_sha256, "tool_binding_sha256"
        ),
        required_grants_sha256=optional_sha(
            required_grants_sha256, "required_grants_sha256"
        ),
        required_grants_count=required_grants_count,
        missing_grants_sha256=optional_sha(
            missing_grants_sha256, "missing_grants_sha256"
        ),
        missing_grants_count=missing_grants_count,
        authority_action=(
            None
            if authority_action is None
            else _tool_enum(authority_action, AuthorityAction, "authority_action").value
        ),
        provider_id_sha256=optional_sha(
            provider_id_sha256, "provider_id_sha256"
        ),
        provider_key_id_sha256=optional_sha(
            provider_key_id_sha256, "provider_key_id_sha256"
        ),
        expected_head_transition_sha256=optional_sha(
            expected_head_transition_sha256,
            "expected_head_transition_sha256",
        ),
        receipt_id_sha256=optional_sha(receipt_id_sha256, "receipt_id_sha256"),
        presented_receipt_sha256=optional_sha(
            presented_receipt_sha256, "presented_receipt_sha256"
        ),
        evidence_id_sha256=optional_sha(
            evidence_id_sha256, "evidence_id_sha256"
        ),
        nonce_sha256=optional_sha(nonce_sha256, "nonce_sha256"),
        evidence_observation_sha256=optional_sha(
            evidence_observation_sha256, "evidence_observation_sha256"
        ),
        created_at=_tool_timestamp(created_at, "created_at"),
        event_id=_tool_uuid(event_id, "event_id"),
    )


@dataclass(frozen=True, slots=True)
class AuthorityBlockAudit:
    audit_id: str
    record_kind: AuthorityBlockRecordKind
    record_shape: AuthorityBlockRecordShape
    window_start: str
    aggregation_key_sha256: str
    aggregation_ordinal: int
    public_reason: ToolAuthorizationPublicReason
    internal_reason: ToolAuthorizationInternalReason
    project_sha256: str
    operation_task_sha256: str
    stable_principal_binding_sha256: str
    execution_target_sha256: str
    workspace_root_sha256: str
    binding_sha256: str
    authority_time: AuthorityTime
    previous_sha256: str | None
    occurrence_count: int
    invocation_id_sha256: str | None
    request_sha256: str | None
    tool_binding_sha256: str | None
    required_grants_sha256: str | None
    required_grants_count: int | None
    missing_grants_sha256: str | None
    missing_grants_count: int | None
    authority_action: AuthorityAction | None
    provider_id_sha256: str | None
    provider_key_id_sha256: str | None
    expected_head_transition_sha256: str | None
    receipt_id_sha256: str | None
    presented_receipt_sha256: str | None
    evidence_id_sha256: str | None
    nonce_sha256: str | None
    evidence_observation_sha256: str | None
    created_at: str
    event_id: str
    record_sha256: str

    def __post_init__(self) -> None:
        kind = _tool_enum(self.record_kind, AuthorityBlockRecordKind, "record_kind")
        shape = _tool_enum(self.record_shape, AuthorityBlockRecordShape, "record_shape")
        public = _tool_enum(
            self.public_reason, ToolAuthorizationPublicReason, "public_reason"
        )
        internal = _tool_enum(
            self.internal_reason, ToolAuthorizationInternalReason, "internal_reason"
        )
        object.__setattr__(self, "record_kind", kind)
        object.__setattr__(self, "record_shape", shape)
        object.__setattr__(self, "public_reason", public)
        object.__setattr__(self, "internal_reason", internal)
        if not isinstance(self.authority_time, AuthorityTime):
            raise ValidationError("authority_time", "must be AuthorityTime")
        if self.window_start != authority_block_window_start(
            self.authority_time.effective_authority_at
        ) or self.created_at != self.authority_time.effective_authority_at:
            raise ValidationError("window_start", "must match effective authority time")
        ordinal = _tool_integer(
            self.aggregation_ordinal, "aggregation_ordinal", 0
        )
        count = _tool_integer(
            self.occurrence_count,
            "occurrence_count",
            1,
            MAX_AUTHORITY_BLOCK_DUPLICATES_PER_DELTA,
        )
        if shape is AuthorityBlockRecordShape.FULL:
            shape_valid = ordinal == 0 and self.previous_sha256 is None and count == 1
        elif shape is AuthorityBlockRecordShape.DELTA:
            shape_valid = (
                1 <= ordinal <= MAX_AUTHORITY_BLOCK_DELTAS_PER_KEY_PER_WINDOW
                and self.previous_sha256 is not None
            )
        else:
            shape_valid = (
                1
                <= ordinal
                <= MAX_AUTHORITY_BLOCK_DELTAS_PER_KEY_PER_WINDOW + 1
                and self.previous_sha256 is not None
                and count == 1
            )
        if not shape_valid:
            raise ValidationError("record_shape", "violates aggregation chain shape")
        self._validate_record_matrix(kind, shape, public, internal)
        binding_digest = compute_authority_block_binding_sha256(
            project_sha256=self.project_sha256,
            operation_task_sha256=self.operation_task_sha256,
            stable_principal_binding_sha256=self.stable_principal_binding_sha256,
            execution_target_sha256=self.execution_target_sha256,
            workspace_root_sha256=self.workspace_root_sha256,
        )
        if binding_digest != self.binding_sha256:
            raise ValidationError("binding_sha256", "does not match digest components")
        aggregation = compute_authority_block_aggregation_key_sha256(
            record_kind=kind,
            public_reason=public,
            internal_reason=internal,
            binding_sha256=self.binding_sha256,
            invocation_id_sha256=self.invocation_id_sha256,
            request_sha256=self.request_sha256,
            tool_binding_sha256=self.tool_binding_sha256,
            required_grants_sha256=self.required_grants_sha256,
            required_grants_count=self.required_grants_count,
            missing_grants_sha256=self.missing_grants_sha256,
            missing_grants_count=self.missing_grants_count,
            authority_action=self.authority_action,
            provider_id_sha256=self.provider_id_sha256,
            provider_key_id_sha256=self.provider_key_id_sha256,
            expected_head_transition_sha256=self.expected_head_transition_sha256,
            receipt_id_sha256=self.receipt_id_sha256,
            presented_receipt_sha256=self.presented_receipt_sha256,
            evidence_id_sha256=self.evidence_id_sha256,
            nonce_sha256=self.nonce_sha256,
            evidence_observation_sha256=self.evidence_observation_sha256,
        )
        if aggregation != self.aggregation_key_sha256:
            raise ValidationError(
                "aggregation_key_sha256", "does not match typed denial identity"
            )
        expected = compute_authority_block_audit_sha256(
            audit_id=self.audit_id,
            record_kind=kind,
            record_shape=shape,
            window_start=self.window_start,
            aggregation_key_sha256=self.aggregation_key_sha256,
            aggregation_ordinal=ordinal,
            public_reason=public,
            internal_reason=internal,
            project_sha256=self.project_sha256,
            operation_task_sha256=self.operation_task_sha256,
            stable_principal_binding_sha256=self.stable_principal_binding_sha256,
            execution_target_sha256=self.execution_target_sha256,
            workspace_root_sha256=self.workspace_root_sha256,
            binding_sha256=self.binding_sha256,
            authority_time=self.authority_time,
            previous_sha256=self.previous_sha256,
            occurrence_count=count,
            invocation_id_sha256=self.invocation_id_sha256,
            request_sha256=self.request_sha256,
            tool_binding_sha256=self.tool_binding_sha256,
            required_grants_sha256=self.required_grants_sha256,
            required_grants_count=self.required_grants_count,
            missing_grants_sha256=self.missing_grants_sha256,
            missing_grants_count=self.missing_grants_count,
            authority_action=self.authority_action,
            provider_id_sha256=self.provider_id_sha256,
            provider_key_id_sha256=self.provider_key_id_sha256,
            expected_head_transition_sha256=self.expected_head_transition_sha256,
            receipt_id_sha256=self.receipt_id_sha256,
            presented_receipt_sha256=self.presented_receipt_sha256,
            evidence_id_sha256=self.evidence_id_sha256,
            nonce_sha256=self.nonce_sha256,
            evidence_observation_sha256=self.evidence_observation_sha256,
            created_at=self.created_at,
            event_id=self.event_id,
        )
        _tool_sha(self.record_sha256, "record_sha256")
        if expected != self.record_sha256:
            raise ValidationError("record_sha256", "does not match authority block")

    def _validate_record_matrix(
        self,
        kind: AuthorityBlockRecordKind,
        shape: AuthorityBlockRecordShape,
        public: ToolAuthorizationPublicReason,
        internal: ToolAuthorizationInternalReason,
    ) -> None:
        pair = (public, internal)
        tool_pairs = {
            (
                ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
                ToolAuthorizationInternalReason.GRANT_MISSING,
            ),
            (
                ToolAuthorizationPublicReason.OPERATION_UNAVAILABLE,
                ToolAuthorizationInternalReason.FUTURE_ACTIVATION,
            ),
            *{
                (ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE, reason)
                for reason in {
                    ToolAuthorizationInternalReason.MISSING_FAMILY_OR_HEAD,
                    ToolAuthorizationInternalReason.UNTRUSTED_CLOCK,
                    ToolAuthorizationInternalReason.AUDIT_FAILURE,
                    ToolAuthorizationInternalReason.QUOTA,
                }
            },
        }
        authority_pairs = {
            *{
                (ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE, reason)
                for reason in {
                    ToolAuthorizationInternalReason.EXPIRED,
                    ToolAuthorizationInternalReason.REVOKED,
                    ToolAuthorizationInternalReason.BINDING_MISMATCH,
                    ToolAuthorizationInternalReason.AMBIGUOUS_HEAD,
                    ToolAuthorizationInternalReason.QUOTA,
                    ToolAuthorizationInternalReason.EVIDENCE_REPLAY,
                }
            }
        }
        if kind is AuthorityBlockRecordKind.TOOL_AUTHORIZATION_DENIAL:
            mandatory = (
                self.invocation_id_sha256,
                self.request_sha256,
                self.tool_binding_sha256,
                self.required_grants_sha256,
                self.required_grants_count,
            )
            authority_fields = (
                self.authority_action,
                self.provider_id_sha256,
                self.provider_key_id_sha256,
                self.expected_head_transition_sha256,
                self.receipt_id_sha256,
                self.presented_receipt_sha256,
                self.evidence_id_sha256,
                self.nonce_sha256,
                self.evidence_observation_sha256,
            )
            missing_present = (
                self.missing_grants_sha256 is not None
                and self.missing_grants_count is not None
                and self.missing_grants_count > 0
            )
            valid = (
                pair in tool_pairs
                and all(value is not None for value in mandatory)
                and all(value is None for value in authority_fields)
                and (
                    missing_present
                    if public is ToolAuthorizationPublicReason.CAPABILITY_REQUIRED
                    else self.missing_grants_sha256 is None
                    and self.missing_grants_count is None
                )
            )
        else:
            mandatory = (
                self.authority_action,
                self.provider_id_sha256,
                self.provider_key_id_sha256,
                self.expected_head_transition_sha256,
                self.receipt_id_sha256,
                self.presented_receipt_sha256,
                self.evidence_id_sha256,
                self.nonce_sha256,
            )
            tool_fields = (
                self.invocation_id_sha256,
                self.request_sha256,
                self.tool_binding_sha256,
                self.required_grants_sha256,
                self.required_grants_count,
                self.missing_grants_sha256,
                self.missing_grants_count,
            )
            valid = (
                pair in authority_pairs
                and all(value is not None for value in mandatory)
                and all(value is None for value in tool_fields)
                and (
                    self.evidence_observation_sha256 is not None
                    if internal is ToolAuthorizationInternalReason.EVIDENCE_REPLAY
                    else True
                )
            )
        nonaggregating = internal in {
            ToolAuthorizationInternalReason.FUTURE_ACTIVATION,
            ToolAuthorizationInternalReason.EVIDENCE_REPLAY,
        }
        if nonaggregating and shape is not AuthorityBlockRecordShape.FULL:
            valid = False
        if not valid:
            raise ValidationError("record_kind", "violates denial record matrix")


# ---------------------------------------------------------------------------
# Replacement-E1 containment contracts
# ---------------------------------------------------------------------------

CONTAINMENT_REQUEST_SCHEMA_VERSION = 1
CONTAINMENT_ATTEMPT_SCHEMA_VERSION = 1


class ContainmentTriggerKind(str, Enum):
    KILL_SWITCH = "kill_switch"
    AUTHORITY_GRANT_LOSS = "authority_grant_loss"
    AUTHORITY_TIME_EXPIRED = "authority_time_expired"
    DISPATCH_CLAIM_EXPIRED = "dispatch_claim_expired"
    RESTART_ORPHAN = "restart_orphan"


class ContainmentSourceFactKind(str, Enum):
    KILL_SWITCH_STATE = "kill_switch_state"
    AUTHORITY_TRANSITION = "authority_transition"
    AUTHORITY_EXPIRY_OBSERVATION = "authority_expiry_observation"
    SELECTED_HEAD_EXPIRY_PROOF = "selected_head_expiry_proof"
    TOOL_TRANSITION = "tool_transition"
    RESTART_SCAN = "restart_scan"


class ContainmentAttemptState(str, Enum):
    ALREADY_TERMINAL = "already_terminal"
    CONFIRMED_STOPPED = "confirmed_stopped"
    OUTCOME_UNKNOWN = "outcome_unknown"


_CONTAINMENT_TRIGGER_SOURCES: dict[
    ContainmentTriggerKind, frozenset[ContainmentSourceFactKind]
] = {
    ContainmentTriggerKind.KILL_SWITCH: frozenset(
        {ContainmentSourceFactKind.KILL_SWITCH_STATE}
    ),
    ContainmentTriggerKind.AUTHORITY_GRANT_LOSS: frozenset(
        {ContainmentSourceFactKind.AUTHORITY_TRANSITION}
    ),
    ContainmentTriggerKind.AUTHORITY_TIME_EXPIRED: frozenset(
        {
            ContainmentSourceFactKind.AUTHORITY_EXPIRY_OBSERVATION,
            ContainmentSourceFactKind.SELECTED_HEAD_EXPIRY_PROOF,
        }
    ),
    ContainmentTriggerKind.DISPATCH_CLAIM_EXPIRED: frozenset(
        {ContainmentSourceFactKind.TOOL_TRANSITION}
    ),
    ContainmentTriggerKind.RESTART_ORPHAN: frozenset(
        {ContainmentSourceFactKind.RESTART_SCAN}
    ),
}


def compute_containment_head_evidence_sha256(
    *,
    current_head_kind: AuthorityHeadKind | str,
    current_head_ordinal: int,
    current_head_transition_id: str,
    current_head_transition_sha256: str,
    capability_lease_family_id: str,
    capability_lease_version_id: str,
    capability_lease_sha256: str,
    required_grants_sha256: str,
    required_grants_count: int,
    source_fact_kind: ContainmentSourceFactKind | str,
    source_fact_id: str,
    source_fact_sha256: str,
    authority_time_version: int,
) -> str:
    return _authority_digest(
        "harness.gateway.containment.head.v1",
        current_head_kind=_tool_enum(
            current_head_kind, AuthorityHeadKind, "current_head_kind"
        ).value,
        current_head_ordinal=_tool_integer(
            current_head_ordinal, "current_head_ordinal", 0
        ),
        current_head_transition_id=_tool_uuid(
            current_head_transition_id, "current_head_transition_id"
        ),
        current_head_transition_sha256=_tool_sha(
            current_head_transition_sha256, "current_head_transition_sha256"
        ),
        capability_lease_family_id=_tool_uuid(
            capability_lease_family_id, "capability_lease_family_id"
        ),
        capability_lease_version_id=_tool_uuid(
            capability_lease_version_id, "capability_lease_version_id"
        ),
        capability_lease_sha256=_tool_sha(
            capability_lease_sha256, "capability_lease_sha256"
        ),
        required_grants_sha256=_tool_sha(
            required_grants_sha256, "required_grants_sha256"
        ),
        required_grants_count=_tool_integer(
            required_grants_count, "required_grants_count", 1,
            MAX_TASK_CAPABILITY_GRANTS,
        ),
        source_fact_kind=_tool_enum(
            source_fact_kind, ContainmentSourceFactKind, "source_fact_kind"
        ).value,
        source_fact_id=_tool_uuid(source_fact_id, "source_fact_id"),
        source_fact_sha256=_tool_sha(source_fact_sha256, "source_fact_sha256"),
        authority_time_version=_tool_integer(
            authority_time_version, "authority_time_version", 1
        ),
    )


def compute_containment_trigger_sha256(
    *,
    trigger_kind: ContainmentTriggerKind | str,
    source_fact_kind: ContainmentSourceFactKind | str,
    source_fact_id: str,
    source_fact_sha256: str,
    operation_id: str,
    dispatch_claim_id: str,
    dispatch_claim_sha256: str,
    current_head_transition_id: str,
    current_head_transition_sha256: str,
    authority_time_version: int,
) -> str:
    trigger = _tool_enum(trigger_kind, ContainmentTriggerKind, "trigger_kind")
    source = _tool_enum(
        source_fact_kind, ContainmentSourceFactKind, "source_fact_kind"
    )
    if source not in _CONTAINMENT_TRIGGER_SOURCES[trigger]:
        raise ValidationError("source_fact_kind", "does not match trigger_kind")
    return _authority_digest(
        "harness.gateway.containment.trigger.v1",
        trigger_kind=trigger.value,
        source_fact_kind=source.value,
        source_fact_id=_tool_uuid(source_fact_id, "source_fact_id"),
        source_fact_sha256=_tool_sha(source_fact_sha256, "source_fact_sha256"),
        operation_id=_tool_uuid(operation_id, "operation_id"),
        dispatch_claim_id=_tool_uuid(dispatch_claim_id, "dispatch_claim_id"),
        dispatch_claim_sha256=_tool_sha(
            dispatch_claim_sha256, "dispatch_claim_sha256"
        ),
        current_head_transition_id=_tool_uuid(
            current_head_transition_id, "current_head_transition_id"
        ),
        current_head_transition_sha256=_tool_sha(
            current_head_transition_sha256, "current_head_transition_sha256"
        ),
        authority_time_version=_tool_integer(
            authority_time_version, "authority_time_version", 1
        ),
    )


def compute_containment_selected_head_expiry_proof_sha256(
    *,
    source_fact_id: str,
    operation_id: str,
    capability_lease_family_id: str,
    capability_lease_version_id: str,
    capability_lease_sha256: str,
    current_head_kind: AuthorityHeadKind | str,
    current_head_ordinal: int,
    current_head_transition_id: str,
    current_head_transition_sha256: str,
    authority_time: AuthorityTime,
) -> str:
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    return _authority_digest(
        "harness.gateway.containment.selected-head-expiry-proof.v1",
        source_fact_id=_tool_uuid(source_fact_id, "source_fact_id"),
        operation_id=_tool_uuid(operation_id, "operation_id"),
        capability_lease_family_id=_tool_uuid(
            capability_lease_family_id, "capability_lease_family_id"
        ),
        capability_lease_version_id=_tool_uuid(
            capability_lease_version_id, "capability_lease_version_id"
        ),
        capability_lease_sha256=_tool_sha(
            capability_lease_sha256, "capability_lease_sha256"
        ),
        current_head_kind=_tool_enum(
            current_head_kind, AuthorityHeadKind, "current_head_kind"
        ).value,
        current_head_ordinal=_tool_integer(
            current_head_ordinal, "current_head_ordinal", 0
        ),
        current_head_transition_id=_tool_uuid(
            current_head_transition_id, "current_head_transition_id"
        ),
        current_head_transition_sha256=_tool_sha(
            current_head_transition_sha256, "current_head_transition_sha256"
        ),
        source_now=authority_time.source_now,
        authority_time_high_water_before=(
            authority_time.authority_time_high_water_before
        ),
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=(
            authority_time.authority_time_high_water_after
        ),
        authority_time_version=authority_time.authority_time_version,
    )


def compute_containment_restart_scan_sha256(
    *,
    invocation_id: str,
    operation_state: ToolInvocationState | str,
    operation_state_version: int,
    operation_transition_id: str,
    operation_transition_sha256: str,
    dispatch_claim_id: str,
    dispatch_claim_sha256: str,
    dispatch_claim_expires_at: str,
    stable_principal_binding_id: str,
    principal_binding_hmac_key_id: str,
    principal_binding_hmac_sha256: str,
    capability_lease_family_id: str,
    capability_lease_version_id: str,
    capability_lease_sha256: str,
    current_head_transition_id: str,
    current_head_transition_sha256: str,
    source_now: str,
    authority_time_version: int,
) -> str:
    return _authority_digest(
        "harness.gateway.containment.restart-scan.v1",
        invocation_id=_tool_uuid(invocation_id, "invocation_id"),
        operation_state=_tool_enum(
            operation_state, ToolInvocationState, "operation_state"
        ).value,
        operation_state_version=_tool_integer(
            operation_state_version, "operation_state_version", 0
        ),
        operation_transition_id=_tool_uuid(
            operation_transition_id, "operation_transition_id"
        ),
        operation_transition_sha256=_tool_sha(
            operation_transition_sha256, "operation_transition_sha256"
        ),
        dispatch_claim_id=_tool_uuid(dispatch_claim_id, "dispatch_claim_id"),
        dispatch_claim_sha256=_tool_sha(
            dispatch_claim_sha256, "dispatch_claim_sha256"
        ),
        dispatch_claim_expires_at=_tool_timestamp(
            dispatch_claim_expires_at, "dispatch_claim_expires_at"
        ),
        stable_principal_binding_id=_tool_text(
            stable_principal_binding_id,
            "stable_principal_binding_id",
            MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES,
        ),
        principal_binding_hmac_key_id=_authority_token(
            principal_binding_hmac_key_id,
            "principal_binding_hmac_key_id",
            MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
        ),
        principal_binding_hmac_sha256=_tool_sha(
            principal_binding_hmac_sha256, "principal_binding_hmac_sha256"
        ),
        capability_lease_family_id=_tool_uuid(
            capability_lease_family_id, "capability_lease_family_id"
        ),
        capability_lease_version_id=_tool_uuid(
            capability_lease_version_id, "capability_lease_version_id"
        ),
        capability_lease_sha256=_tool_sha(
            capability_lease_sha256, "capability_lease_sha256"
        ),
        current_head_transition_id=_tool_uuid(
            current_head_transition_id, "current_head_transition_id"
        ),
        current_head_transition_sha256=_tool_sha(
            current_head_transition_sha256, "current_head_transition_sha256"
        ),
        source_now=_tool_timestamp(source_now, "source_now"),
        authority_time_version=_tool_integer(
            authority_time_version, "authority_time_version", 1
        ),
    )


def compute_containment_request_sha256(
    *,
    request_id: str,
    operation_id: str,
    operation_state: ToolInvocationState | str,
    operation_state_version: int,
    operation_transition_id: str,
    operation_transition_sha256: str,
    project_id: str,
    operation_task_id: str,
    operation_task_version: int,
    stable_principal_binding_id: str,
    principal_binding_hmac_key_id: str,
    principal_binding_hmac_sha256: str,
    execution_target_id: str,
    workspace_root_sha256: str,
    dispatch_claim_id: str,
    dispatch_claim_sha256: str,
    dispatch_claim_expires_at: str,
    capability_lease_family_id: str,
    capability_lease_version_id: str,
    capability_lease_sha256: str,
    current_head_kind: AuthorityHeadKind | str,
    current_head_ordinal: int,
    current_head_transition_id: str,
    current_head_transition_sha256: str,
    required_grants_sha256: str,
    required_grants_count: int,
    trigger_kind: ContainmentTriggerKind | str,
    source_fact_kind: ContainmentSourceFactKind | str,
    source_fact_id: str,
    source_fact_sha256: str,
    trigger_sha256: str,
    head_evidence_sha256: str,
    authority_time: AuthorityTime,
    requested_at: str,
) -> str:
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    trigger = _tool_enum(trigger_kind, ContainmentTriggerKind, "trigger_kind")
    source = _tool_enum(
        source_fact_kind, ContainmentSourceFactKind, "source_fact_kind"
    )
    if source not in _CONTAINMENT_TRIGGER_SOURCES[trigger]:
        raise ValidationError("source_fact_kind", "does not match trigger_kind")
    return _authority_digest(
        "harness.gateway.containment.request.v1",
        request_id=_tool_uuid(request_id, "request_id"),
        operation_kind="tool_invocation",
        operation_id=_tool_uuid(operation_id, "operation_id"),
        operation_state=_tool_enum(
            operation_state, ToolInvocationState, "operation_state"
        ).value,
        operation_state_version=_tool_integer(
            operation_state_version, "operation_state_version", 0
        ),
        operation_transition_id=_tool_uuid(
            operation_transition_id, "operation_transition_id"
        ),
        operation_transition_sha256=_tool_sha(
            operation_transition_sha256, "operation_transition_sha256"
        ),
        project_id=_tool_text(project_id, "project_id", MAX_PROJECT_ID_BYTES),
        operation_task_id=_tool_uuid(operation_task_id, "operation_task_id"),
        operation_task_version=_tool_integer(
            operation_task_version, "operation_task_version", 0
        ),
        stable_principal_binding_id=_tool_text(
            stable_principal_binding_id,
            "stable_principal_binding_id",
            MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES,
        ),
        principal_binding_hmac_key_id=_authority_token(
            principal_binding_hmac_key_id,
            "principal_binding_hmac_key_id",
            MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
        ),
        principal_binding_hmac_sha256=_tool_sha(
            principal_binding_hmac_sha256, "principal_binding_hmac_sha256"
        ),
        execution_target_id=_authority_token(
            execution_target_id, "execution_target_id", MAX_EXECUTION_TARGET_ID_BYTES
        ),
        workspace_root_sha256=_tool_sha(
            workspace_root_sha256, "workspace_root_sha256"
        ),
        dispatch_claim_id=_tool_uuid(dispatch_claim_id, "dispatch_claim_id"),
        dispatch_claim_sha256=_tool_sha(
            dispatch_claim_sha256, "dispatch_claim_sha256"
        ),
        dispatch_claim_expires_at=_tool_timestamp(
            dispatch_claim_expires_at, "dispatch_claim_expires_at"
        ),
        capability_lease_family_id=_tool_uuid(
            capability_lease_family_id, "capability_lease_family_id"
        ),
        capability_lease_version_id=_tool_uuid(
            capability_lease_version_id, "capability_lease_version_id"
        ),
        capability_lease_sha256=_tool_sha(
            capability_lease_sha256, "capability_lease_sha256"
        ),
        current_head_kind=_tool_enum(
            current_head_kind, AuthorityHeadKind, "current_head_kind"
        ).value,
        current_head_ordinal=_tool_integer(
            current_head_ordinal, "current_head_ordinal", 0
        ),
        current_head_transition_id=_tool_uuid(
            current_head_transition_id, "current_head_transition_id"
        ),
        current_head_transition_sha256=_tool_sha(
            current_head_transition_sha256, "current_head_transition_sha256"
        ),
        required_grants_sha256=_tool_sha(
            required_grants_sha256, "required_grants_sha256"
        ),
        required_grants_count=_tool_integer(
            required_grants_count, "required_grants_count", 1,
            MAX_TASK_CAPABILITY_GRANTS,
        ),
        trigger_kind=trigger.value,
        source_fact_kind=source.value,
        source_fact_id=_tool_uuid(source_fact_id, "source_fact_id"),
        source_fact_sha256=_tool_sha(source_fact_sha256, "source_fact_sha256"),
        trigger_sha256=_tool_sha(trigger_sha256, "trigger_sha256"),
        head_evidence_sha256=_tool_sha(
            head_evidence_sha256, "head_evidence_sha256"
        ),
        source_now=authority_time.source_now,
        authority_time_high_water_before=(
            authority_time.authority_time_high_water_before
        ),
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=(
            authority_time.authority_time_high_water_after
        ),
        authority_time_version=authority_time.authority_time_version,
        requested_at=_tool_timestamp(requested_at, "requested_at"),
    )


def compute_containment_outcome_sha256(
    *,
    attempt_id: str,
    request_id: str,
    request_sha256: str,
    operation_id: str,
    dispatch_claim_id: str,
    dispatch_claim_sha256: str,
    state: ContainmentAttemptState | str,
    attempted_at: str,
    backend_attempt_claim_sha256: str | None,
    terminal_transition_id: str | None,
    terminal_outcome_sha256: str | None,
) -> str:
    return _authority_digest(
        "harness.gateway.containment.outcome.v1",
        attempt_id=_tool_uuid(attempt_id, "attempt_id"),
        request_id=_tool_uuid(request_id, "request_id"),
        request_sha256=_tool_sha(request_sha256, "request_sha256"),
        operation_id=_tool_uuid(operation_id, "operation_id"),
        dispatch_claim_id=_tool_uuid(dispatch_claim_id, "dispatch_claim_id"),
        dispatch_claim_sha256=_tool_sha(
            dispatch_claim_sha256, "dispatch_claim_sha256"
        ),
        state=_tool_enum(state, ContainmentAttemptState, "state").value,
        attempted_at=_tool_timestamp(attempted_at, "attempted_at"),
        backend_attempt_claim_sha256=(
            None
            if backend_attempt_claim_sha256 is None
            else _tool_sha(
                backend_attempt_claim_sha256, "backend_attempt_claim_sha256"
            )
        ),
        terminal_transition_id=(
            None
            if terminal_transition_id is None
            else _tool_uuid(terminal_transition_id, "terminal_transition_id")
        ),
        terminal_outcome_sha256=(
            None
            if terminal_outcome_sha256 is None
            else _tool_sha(terminal_outcome_sha256, "terminal_outcome_sha256")
        ),
    )


def compute_containment_attempt_sha256(
    *,
    attempt_id: str,
    request_id: str,
    request_sha256: str,
    operation_id: str,
    dispatch_claim_id: str,
    dispatch_claim_sha256: str,
    attempt_ordinal: int,
    backend_attempt_claim_sha256: str | None,
    state: ContainmentAttemptState | str,
    attempted_at: str,
    terminal_transition_id: str | None,
    terminal_outcome_sha256: str | None,
    outcome_sha256: str,
) -> str:
    return _authority_digest(
        "harness.gateway.containment.attempt.v1",
        attempt_id=_tool_uuid(attempt_id, "attempt_id"),
        request_id=_tool_uuid(request_id, "request_id"),
        request_sha256=_tool_sha(request_sha256, "request_sha256"),
        operation_id=_tool_uuid(operation_id, "operation_id"),
        dispatch_claim_id=_tool_uuid(dispatch_claim_id, "dispatch_claim_id"),
        dispatch_claim_sha256=_tool_sha(
            dispatch_claim_sha256, "dispatch_claim_sha256"
        ),
        attempt_ordinal=_tool_integer(attempt_ordinal, "attempt_ordinal", 0, 0),
        backend_attempt_claim_sha256=(
            None
            if backend_attempt_claim_sha256 is None
            else _tool_sha(
                backend_attempt_claim_sha256, "backend_attempt_claim_sha256"
            )
        ),
        state=_tool_enum(state, ContainmentAttemptState, "state").value,
        attempted_at=_tool_timestamp(attempted_at, "attempted_at"),
        terminal_transition_id=(
            None
            if terminal_transition_id is None
            else _tool_uuid(terminal_transition_id, "terminal_transition_id")
        ),
        terminal_outcome_sha256=(
            None
            if terminal_outcome_sha256 is None
            else _tool_sha(terminal_outcome_sha256, "terminal_outcome_sha256")
        ),
        outcome_sha256=_tool_sha(outcome_sha256, "outcome_sha256"),
    )


@dataclass(frozen=True, slots=True)
class ContainmentRequest:
    request_id: str
    request_sequence: int
    operation_id: str
    operation_state: ToolInvocationState
    operation_state_version: int
    operation_transition_id: str
    operation_transition_sha256: str
    project_id: str
    operation_task_id: str
    operation_task_version: int
    stable_principal_binding_id: str
    principal_binding_hmac_key_id: str
    principal_binding_hmac_sha256: str
    execution_target_id: str
    workspace_root_sha256: str
    dispatch_claim_id: str
    dispatch_claim_sha256: str
    dispatch_claim_expires_at: str
    capability_lease_family_id: str
    capability_lease_version_id: str
    capability_lease_sha256: str
    current_head_kind: AuthorityHeadKind
    current_head_ordinal: int
    current_head_transition_id: str
    current_head_transition_sha256: str
    required_grants: tuple[TaskCapabilityGrant, ...]
    trigger_kind: ContainmentTriggerKind
    source_fact_kind: ContainmentSourceFactKind
    source_fact_id: str
    source_fact_sha256: str
    trigger_sha256: str
    head_evidence_sha256: str
    authority_time: AuthorityTime
    requested_at: str
    event_id: str
    event_sequence: int
    previous_request_sha256: str | None
    request_sha256: str
    request_schema_version: int = CONTAINMENT_REQUEST_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.request_schema_version != CONTAINMENT_REQUEST_SCHEMA_VERSION:
            raise ValidationError("request_schema_version", "must equal 1")
        state = _tool_enum(self.operation_state, ToolInvocationState, "operation_state")
        head_kind = _tool_enum(
            self.current_head_kind, AuthorityHeadKind, "current_head_kind"
        )
        trigger = _tool_enum(
            self.trigger_kind, ContainmentTriggerKind, "trigger_kind"
        )
        source = _tool_enum(
            self.source_fact_kind, ContainmentSourceFactKind, "source_fact_kind"
        )
        object.__setattr__(self, "operation_state", state)
        object.__setattr__(self, "current_head_kind", head_kind)
        object.__setattr__(self, "trigger_kind", trigger)
        object.__setattr__(self, "source_fact_kind", source)
        if trigger is ContainmentTriggerKind.KILL_SWITCH:
            raise ValidationError("trigger_kind", "kill_switch has no E1 producer")
        if source not in _CONTAINMENT_TRIGGER_SOURCES[trigger]:
            raise ValidationError("source_fact_kind", "does not match trigger_kind")
        if state in {
            ToolInvocationState.PREPARED,
            ToolInvocationState.REJECTED,
            ToolInvocationState.CANCELLED,
            ToolInvocationState.TIMED_OUT,
        }:
            raise ValidationError("operation_state", "has no dispatched execution")
        if not isinstance(self.authority_time, AuthorityTime):
            raise ValidationError("authority_time", "must be AuthorityTime")
        if self.requested_at != self.authority_time.effective_authority_at:
            raise ValidationError("requested_at", "must equal effective authority time")
        _tool_integer(self.request_sequence, "request_sequence", 1)
        _tool_integer(self.event_sequence, "event_sequence", 1)
        _tool_uuid(self.event_id, "event_id")
        if self.previous_request_sha256 is not None:
            _tool_sha(self.previous_request_sha256, "previous_request_sha256")
        grants = tuple(self.required_grants)
        _, _, grants_sha, grants_count = task_capability_grant_facts(
            grants, require_nonempty=True
        )
        object.__setattr__(self, "required_grants", grants)
        expected_head = compute_containment_head_evidence_sha256(
            current_head_kind=head_kind,
            current_head_ordinal=self.current_head_ordinal,
            current_head_transition_id=self.current_head_transition_id,
            current_head_transition_sha256=self.current_head_transition_sha256,
            capability_lease_family_id=self.capability_lease_family_id,
            capability_lease_version_id=self.capability_lease_version_id,
            capability_lease_sha256=self.capability_lease_sha256,
            required_grants_sha256=grants_sha,
            required_grants_count=grants_count,
            source_fact_kind=source,
            source_fact_id=self.source_fact_id,
            source_fact_sha256=self.source_fact_sha256,
            authority_time_version=self.authority_time.authority_time_version,
        )
        expected_trigger = compute_containment_trigger_sha256(
            trigger_kind=trigger,
            source_fact_kind=source,
            source_fact_id=self.source_fact_id,
            source_fact_sha256=self.source_fact_sha256,
            operation_id=self.operation_id,
            dispatch_claim_id=self.dispatch_claim_id,
            dispatch_claim_sha256=self.dispatch_claim_sha256,
            current_head_transition_id=self.current_head_transition_id,
            current_head_transition_sha256=self.current_head_transition_sha256,
            authority_time_version=self.authority_time.authority_time_version,
        )
        expected_request = compute_containment_request_sha256(
            request_id=self.request_id,
            operation_id=self.operation_id,
            operation_state=state,
            operation_state_version=self.operation_state_version,
            operation_transition_id=self.operation_transition_id,
            operation_transition_sha256=self.operation_transition_sha256,
            project_id=self.project_id,
            operation_task_id=self.operation_task_id,
            operation_task_version=self.operation_task_version,
            stable_principal_binding_id=self.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=self.principal_binding_hmac_sha256,
            execution_target_id=self.execution_target_id,
            workspace_root_sha256=self.workspace_root_sha256,
            dispatch_claim_id=self.dispatch_claim_id,
            dispatch_claim_sha256=self.dispatch_claim_sha256,
            dispatch_claim_expires_at=self.dispatch_claim_expires_at,
            capability_lease_family_id=self.capability_lease_family_id,
            capability_lease_version_id=self.capability_lease_version_id,
            capability_lease_sha256=self.capability_lease_sha256,
            current_head_kind=head_kind,
            current_head_ordinal=self.current_head_ordinal,
            current_head_transition_id=self.current_head_transition_id,
            current_head_transition_sha256=self.current_head_transition_sha256,
            required_grants_sha256=grants_sha,
            required_grants_count=grants_count,
            trigger_kind=trigger,
            source_fact_kind=source,
            source_fact_id=self.source_fact_id,
            source_fact_sha256=self.source_fact_sha256,
            trigger_sha256=self.trigger_sha256,
            head_evidence_sha256=self.head_evidence_sha256,
            authority_time=self.authority_time,
            requested_at=self.requested_at,
        )
        if expected_head != self.head_evidence_sha256:
            raise ValidationError("head_evidence_sha256", "does not match request")
        if expected_trigger != self.trigger_sha256:
            raise ValidationError("trigger_sha256", "does not match request")
        if expected_request != self.request_sha256:
            raise ValidationError("request_sha256", "does not match request")

    @property
    def required_grants_json(self) -> str:
        return task_capability_grant_facts(
            self.required_grants, require_nonempty=True
        )[1]

    @property
    def required_grants_sha256(self) -> str:
        return task_capability_grant_facts(
            self.required_grants, require_nonempty=True
        )[2]

    @property
    def required_grants_count(self) -> int:
        return len(self.required_grants)


@dataclass(frozen=True, slots=True)
class ContainmentAttempt:
    attempt_id: str
    request_id: str
    request_sha256: str
    operation_id: str
    dispatch_claim_id: str
    dispatch_claim_sha256: str
    backend_attempt_claim_sha256: str | None
    state: ContainmentAttemptState
    attempted_at: str
    terminal_transition_id: str | None
    terminal_outcome_sha256: str | None
    outcome_sha256: str
    attempt_sha256: str
    attempt_ordinal: int = 0
    attempt_schema_version: int = CONTAINMENT_ATTEMPT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.attempt_schema_version != CONTAINMENT_ATTEMPT_SCHEMA_VERSION:
            raise ValidationError("attempt_schema_version", "must equal 1")
        state = _tool_enum(self.state, ContainmentAttemptState, "state")
        object.__setattr__(self, "state", state)
        _tool_integer(self.attempt_ordinal, "attempt_ordinal", 0, 0)
        already_terminal = state is ContainmentAttemptState.ALREADY_TERMINAL
        if already_terminal != (self.backend_attempt_claim_sha256 is None):
            raise ValidationError("backend_attempt_claim_sha256", "violates state")
        if already_terminal != (
            self.terminal_transition_id is not None
            and self.terminal_outcome_sha256 is not None
        ):
            raise ValidationError("terminal_transition_id", "violates state")
        expected_outcome = compute_containment_outcome_sha256(
            attempt_id=self.attempt_id,
            request_id=self.request_id,
            request_sha256=self.request_sha256,
            operation_id=self.operation_id,
            dispatch_claim_id=self.dispatch_claim_id,
            dispatch_claim_sha256=self.dispatch_claim_sha256,
            state=state,
            attempted_at=self.attempted_at,
            backend_attempt_claim_sha256=self.backend_attempt_claim_sha256,
            terminal_transition_id=self.terminal_transition_id,
            terminal_outcome_sha256=self.terminal_outcome_sha256,
        )
        expected_attempt = compute_containment_attempt_sha256(
            attempt_id=self.attempt_id,
            request_id=self.request_id,
            request_sha256=self.request_sha256,
            operation_id=self.operation_id,
            dispatch_claim_id=self.dispatch_claim_id,
            dispatch_claim_sha256=self.dispatch_claim_sha256,
            attempt_ordinal=self.attempt_ordinal,
            backend_attempt_claim_sha256=self.backend_attempt_claim_sha256,
            state=state,
            attempted_at=self.attempted_at,
            terminal_transition_id=self.terminal_transition_id,
            terminal_outcome_sha256=self.terminal_outcome_sha256,
            outcome_sha256=self.outcome_sha256,
        )
        if expected_outcome != self.outcome_sha256:
            raise ValidationError("outcome_sha256", "does not match attempt")
        if expected_attempt != self.attempt_sha256:
            raise ValidationError("attempt_sha256", "does not match attempt")


# ---------------------------------------------------------------------------
# E4 Gateway-local authority, write receipt, and mutation-fence contracts
# ---------------------------------------------------------------------------

PROJECT_AUTHORITY_BINDING_SCHEMA_VERSION = 1
PROJECT_TASK_CREATE_GRANT_SCHEMA_VERSION = 1
PROJECT_TASK_CREATE_GRANT_REVOCATION_SCHEMA_VERSION = 1
GATEWAY_LOCAL_AUTHORIZATION_SCHEMA_VERSION = 1
GATEWAY_LOCAL_WRITE_SCHEMA_VERSION = 1
GATEWAY_LOCAL_WRITE_DENIAL_SCHEMA_VERSION = 1
GATEWAY_LOCAL_WRITE_RESULT_SCHEMA_VERSION = 1
GATEWAY_LOCAL_WRITE_RECEIPT_SCHEMA_VERSION = 1
MUTATION_FENCE_SCHEMA_VERSION = 1
MUTATION_RECONCILIATION_EVIDENCE_SCHEMA_VERSION = 1
MUTATION_RECONCILIATION_SCHEMA_VERSION = 1

MAX_PROJECT_TASK_CREATE_GRANT_SECONDS = 600
MAX_PROJECT_TASK_CREATE_GRANTS_PER_PROJECT = 100_000
MAX_GATEWAY_LOCAL_WRITE_ARGUMENT_BYTES = MAX_TOOL_ARGUMENT_BYTES
MAX_GATEWAY_LOCAL_WRITE_ARGUMENT_ITEMS = MAX_TOOL_ARGUMENT_VALUES
MAX_GATEWAY_LOCAL_AUTHORIZATIONS_PER_TASK = 100_000
MAX_GATEWAY_LOCAL_AUTHORIZATIONS_GLOBAL = 1_000_000
MAX_GATEWAY_LOCAL_WRITE_RECEIPTS_PER_PROJECT = 100_000
MAX_GATEWAY_LOCAL_WRITE_DENIALS_PER_PROJECT = 100_000
MUTATION_FENCE_TOOL_NAME = "coding_apply_patch"


class GatewayLocalOperationKind(str, Enum):
    TASK_GET = "task_get"
    EVENT_LIST = "event_list"
    TASK_TRANSITION = "task_transition"


class GatewayLocalAuthorizationDecision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


class GatewayLocalWriteKind(str, Enum):
    TASK_CREATE = "task_create"
    TASK_TRANSITION = "task_transition"


class GatewayLocalWriteResultKind(str, Enum):
    TASK_CREATED = "task_created"
    TASK_TRANSITIONED = "task_transitioned"


class GatewayLocalWriteDenialReason(str, Enum):
    CREATE_GRANT_REQUIRED = "grant_required"
    CREATE_GRANT_EXPIRED = "grant_expired"
    CREATE_GRANT_REVOKED = "grant_revoked"
    QUOTA = "quota"


_GATEWAY_LOCAL_WRAPPERS = {
    GatewayLocalOperationKind.TASK_GET: "harness_task_get",
    GatewayLocalOperationKind.EVENT_LIST: "harness_event_list",
    GatewayLocalOperationKind.TASK_TRANSITION: "harness_task_transition",
}


def compute_project_authority_binding_sha256(
    *,
    project_id: str,
    stable_principal_binding_id: str,
    principal_binding_hmac_key_id: str,
    principal_binding_hmac_sha256: str,
    execution_target_id: str,
    workspace_root_sha256: str,
) -> str:
    return _authority_digest(
        "harness.gateway.authority.project-binding.v1",
        project_id=_tool_text(project_id, "project_id", MAX_PROJECT_ID_BYTES),
        stable_principal_binding_id=_tool_text(
            stable_principal_binding_id,
            "stable_principal_binding_id",
            MAX_STABLE_PRINCIPAL_BINDING_ID_BYTES,
        ),
        principal_binding_hmac_key_id=_authority_token(
            principal_binding_hmac_key_id,
            "principal_binding_hmac_key_id",
            MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
        ),
        principal_binding_hmac_sha256=_tool_sha(
            principal_binding_hmac_sha256, "principal_binding_hmac_sha256"
        ),
        execution_target_id=_authority_token(
            execution_target_id,
            "execution_target_id",
            MAX_EXECUTION_TARGET_ID_BYTES,
        ),
        workspace_root_sha256=_tool_sha(
            workspace_root_sha256, "workspace_root_sha256"
        ),
    )


@dataclass(frozen=True, slots=True)
class ProjectAuthorityBinding:
    """Project-scoped authority binding with no implicit task identity."""

    project_id: str
    stable_principal_binding_id: str
    principal_binding_hmac_key_id: str
    principal_binding_hmac_sha256: str
    execution_target_id: str
    workspace_root_sha256: str
    binding_schema_version: int = PROJECT_AUTHORITY_BINDING_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.binding_schema_version != PROJECT_AUTHORITY_BINDING_SCHEMA_VERSION:
            raise ValidationError("binding_schema_version", "must equal 1")
        compute_project_authority_binding_sha256(
            project_id=self.project_id,
            stable_principal_binding_id=self.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=self.principal_binding_hmac_sha256,
            execution_target_id=self.execution_target_id,
            workspace_root_sha256=self.workspace_root_sha256,
        )

    @property
    def binding_sha256(self) -> str:
        return compute_project_authority_binding_sha256(
            project_id=self.project_id,
            stable_principal_binding_id=self.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=self.principal_binding_hmac_sha256,
            execution_target_id=self.execution_target_id,
            workspace_root_sha256=self.workspace_root_sha256,
        )

    @property
    def stable_family_key(self) -> tuple[str, str, str, str]:
        return (
            self.project_id,
            self.stable_principal_binding_id,
            self.execution_target_id,
            self.workspace_root_sha256,
        )


def compute_project_task_create_grant_evidence_id_sha256(
    *,
    provider_id: str,
    provider_key_id: str,
    binding: ProjectAuthorityBinding,
    create_invocation_id: str,
    create_request_sha256: str,
    grant_expires_at: str,
    evidence_issued_at: str,
    evidence_expires_at: str,
    nonce_sha256: str,
) -> str:
    if not isinstance(binding, ProjectAuthorityBinding):
        raise ValidationError("binding", "must be a ProjectAuthorityBinding")
    issued = _authority_datetime(evidence_issued_at, "evidence_issued_at")
    expires = _authority_datetime(evidence_expires_at, "evidence_expires_at")
    grant_expires = _authority_datetime(grant_expires_at, "grant_expires_at")
    if not issued < expires or not issued < grant_expires:
        raise ValidationError("evidence_expires_at", "has an invalid time window")
    return _authority_digest(
        "harness.gateway.authority.project-task-create-evidence.v1",
        provider_id=_tool_text(
            provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        provider_key_id=_tool_text(
            provider_key_id,
            "provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        project_binding_sha256=binding.binding_sha256,
        create_invocation_id=_tool_uuid(
            create_invocation_id, "create_invocation_id"
        ),
        create_request_sha256=_tool_sha(
            create_request_sha256, "create_request_sha256"
        ),
        grant_expires_at=_tool_timestamp(
            grant_expires_at, "grant_expires_at"
        ),
        evidence_issued_at=_tool_timestamp(
            evidence_issued_at, "evidence_issued_at"
        ),
        evidence_expires_at=_tool_timestamp(
            evidence_expires_at, "evidence_expires_at"
        ),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
    )


@dataclass(frozen=True, slots=True)
class ProjectTaskCreateGrantEvidence:
    provider_id: str
    provider_key_id: str
    binding: ProjectAuthorityBinding
    create_invocation_id: str
    create_request_sha256: str
    grant_expires_at: str
    evidence_issued_at: str
    evidence_expires_at: str
    evidence_id_sha256: str
    nonce_sha256: str

    def __post_init__(self) -> None:
        expected = compute_project_task_create_grant_evidence_id_sha256(
            provider_id=self.provider_id,
            provider_key_id=self.provider_key_id,
            binding=self.binding,
            create_invocation_id=self.create_invocation_id,
            create_request_sha256=self.create_request_sha256,
            grant_expires_at=self.grant_expires_at,
            evidence_issued_at=self.evidence_issued_at,
            evidence_expires_at=self.evidence_expires_at,
            nonce_sha256=self.nonce_sha256,
        )
        _tool_sha(self.evidence_id_sha256, "evidence_id_sha256")
        if self.evidence_id_sha256 != expected:
            raise ValidationError("evidence_id_sha256", "does not match evidence")


def compute_project_task_create_grant_revocation_evidence_id_sha256(
    *,
    provider_id: str,
    provider_key_id: str,
    grant_id: str,
    grant_sha256: str,
    binding: ProjectAuthorityBinding,
    evidence_issued_at: str,
    evidence_expires_at: str,
    nonce_sha256: str,
) -> str:
    if not isinstance(binding, ProjectAuthorityBinding):
        raise ValidationError("binding", "must be a ProjectAuthorityBinding")
    if not _authority_datetime(
        evidence_issued_at, "evidence_issued_at"
    ) < _authority_datetime(evidence_expires_at, "evidence_expires_at"):
        raise ValidationError("evidence_expires_at", "must follow issuance")
    return _authority_digest(
        "harness.gateway.authority.project-task-create-revocation-evidence.v1",
        provider_id=_tool_text(
            provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        provider_key_id=_tool_text(
            provider_key_id,
            "provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        grant_id=_tool_uuid(grant_id, "grant_id"),
        grant_sha256=_tool_sha(grant_sha256, "grant_sha256"),
        project_binding_sha256=binding.binding_sha256,
        evidence_issued_at=_tool_timestamp(
            evidence_issued_at, "evidence_issued_at"
        ),
        evidence_expires_at=_tool_timestamp(
            evidence_expires_at, "evidence_expires_at"
        ),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
    )


@dataclass(frozen=True, slots=True)
class ProjectTaskCreateGrantRevocationEvidence:
    provider_id: str
    provider_key_id: str
    grant_id: str
    grant_sha256: str
    binding: ProjectAuthorityBinding
    evidence_issued_at: str
    evidence_expires_at: str
    evidence_id_sha256: str
    nonce_sha256: str

    def __post_init__(self) -> None:
        expected = compute_project_task_create_grant_revocation_evidence_id_sha256(
            provider_id=self.provider_id,
            provider_key_id=self.provider_key_id,
            grant_id=self.grant_id,
            grant_sha256=self.grant_sha256,
            binding=self.binding,
            evidence_issued_at=self.evidence_issued_at,
            evidence_expires_at=self.evidence_expires_at,
            nonce_sha256=self.nonce_sha256,
        )
        _tool_sha(self.evidence_id_sha256, "evidence_id_sha256")
        if self.evidence_id_sha256 != expected:
            raise ValidationError("evidence_id_sha256", "does not match evidence")


def compute_project_task_create_grant_sha256(
    *,
    grant_id: str,
    binding: ProjectAuthorityBinding,
    create_invocation_id: str,
    create_request_sha256: str,
    provider_id: str,
    provider_key_id: str,
    evidence_id_sha256: str,
    nonce_sha256: str,
    authority_time: AuthorityTime,
    issued_at: str,
    not_before: str,
    expires_at: str,
) -> str:
    if not isinstance(binding, ProjectAuthorityBinding):
        raise ValidationError("binding", "must be a ProjectAuthorityBinding")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    issued = _authority_datetime(issued_at, "issued_at")
    starts = _authority_datetime(not_before, "not_before")
    expires = _authority_datetime(expires_at, "expires_at")
    effective = _authority_datetime(
        authority_time.effective_authority_at, "effective_authority_at"
    )
    if issued != starts or starts != effective or not starts < expires:
        raise ValidationError(
            "expires_at",
            "requires issued_at=not_before=effective_authority_at<expires_at",
        )
    if (expires - starts).total_seconds() > MAX_PROJECT_TASK_CREATE_GRANT_SECONDS:
        raise ValidationError("expires_at", "exceeds maximum create-grant lifetime")
    return _authority_digest(
        "harness.gateway.authority.project-task-create-grant.v1",
        grant_id=_tool_uuid(grant_id, "grant_id"),
        project_binding_sha256=binding.binding_sha256,
        project_id=binding.project_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        create_invocation_id=_tool_uuid(
            create_invocation_id, "create_invocation_id"
        ),
        create_request_sha256=_tool_sha(
            create_request_sha256, "create_request_sha256"
        ),
        provider_id=_tool_text(
            provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        provider_key_id=_tool_text(
            provider_key_id,
            "provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        evidence_id_sha256=_tool_sha(evidence_id_sha256, "evidence_id_sha256"),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
        source_now=authority_time.source_now,
        authority_time_high_water_before=(
            authority_time.authority_time_high_water_before
        ),
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=(
            authority_time.authority_time_high_water_after
        ),
        authority_time_version=authority_time.authority_time_version,
        issued_at=_tool_timestamp(issued_at, "issued_at"),
        not_before=_tool_timestamp(not_before, "not_before"),
        expires_at=_tool_timestamp(expires_at, "expires_at"),
    )


@dataclass(frozen=True, slots=True)
class ProjectTaskCreateGrant:
    """One-use project authority for one exact task-create request."""

    grant_id: str
    binding: ProjectAuthorityBinding
    create_invocation_id: str
    create_request_sha256: str
    provider_id: str
    provider_key_id: str
    evidence_id_sha256: str
    nonce_sha256: str
    authority_time: AuthorityTime
    issued_at: str
    not_before: str
    expires_at: str
    grant_sha256: str
    grant_schema_version: int = PROJECT_TASK_CREATE_GRANT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.grant_schema_version != PROJECT_TASK_CREATE_GRANT_SCHEMA_VERSION:
            raise ValidationError("grant_schema_version", "must equal 1")
        expected = compute_project_task_create_grant_sha256(
            grant_id=self.grant_id,
            binding=self.binding,
            create_invocation_id=self.create_invocation_id,
            create_request_sha256=self.create_request_sha256,
            provider_id=self.provider_id,
            provider_key_id=self.provider_key_id,
            evidence_id_sha256=self.evidence_id_sha256,
            nonce_sha256=self.nonce_sha256,
            authority_time=self.authority_time,
            issued_at=self.issued_at,
            not_before=self.not_before,
            expires_at=self.expires_at,
        )
        _tool_sha(self.grant_sha256, "grant_sha256")
        if self.grant_sha256 != expected:
            raise ValidationError("grant_sha256", "does not match create grant")

    def is_effective_at(
        self,
        effective_at: str,
        *,
        revocation: "ProjectTaskCreateGrantRevocation | None" = None,
    ) -> bool:
        now = _authority_datetime(effective_at, "effective_at")
        if revocation is not None:
            if not isinstance(revocation, ProjectTaskCreateGrantRevocation):
                raise ValidationError(
                    "revocation", "must be a ProjectTaskCreateGrantRevocation"
                )
            if (
                revocation.grant_id != self.grant_id
                or revocation.grant_sha256 != self.grant_sha256
            ):
                raise ValidationError("revocation", "does not bind this grant")
            if _authority_datetime(revocation.revoked_at, "revoked_at") <= now:
                return False
        return (
            _authority_datetime(self.not_before, "not_before")
            <= now
            < _authority_datetime(self.expires_at, "expires_at")
        )


def compute_project_task_create_grant_revocation_sha256(
    *,
    revocation_id: str,
    grant_id: str,
    grant_sha256: str,
    binding: ProjectAuthorityBinding,
    provider_id: str,
    provider_key_id: str,
    evidence_id_sha256: str,
    nonce_sha256: str,
    authority_time: AuthorityTime,
    revoked_at: str,
) -> str:
    if not isinstance(binding, ProjectAuthorityBinding):
        raise ValidationError("binding", "must be a ProjectAuthorityBinding")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    revoked = _tool_timestamp(revoked_at, "revoked_at")
    if revoked != authority_time.effective_authority_at:
        raise ValidationError("revoked_at", "must equal effective authority time")
    return _authority_digest(
        "harness.gateway.authority.project-task-create-grant-revocation.v1",
        revocation_id=_tool_uuid(revocation_id, "revocation_id"),
        grant_id=_tool_uuid(grant_id, "grant_id"),
        grant_sha256=_tool_sha(grant_sha256, "grant_sha256"),
        project_binding_sha256=binding.binding_sha256,
        project_id=binding.project_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        provider_id=_tool_text(
            provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        provider_key_id=_tool_text(
            provider_key_id,
            "provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        evidence_id_sha256=_tool_sha(evidence_id_sha256, "evidence_id_sha256"),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
        source_now=authority_time.source_now,
        authority_time_high_water_before=(
            authority_time.authority_time_high_water_before
        ),
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=(
            authority_time.authority_time_high_water_after
        ),
        authority_time_version=authority_time.authority_time_version,
        revoked_at=revoked,
    )


@dataclass(frozen=True, slots=True)
class ProjectTaskCreateGrantRevocation:
    revocation_id: str
    grant_id: str
    grant_sha256: str
    binding: ProjectAuthorityBinding
    provider_id: str
    provider_key_id: str
    evidence_id_sha256: str
    nonce_sha256: str
    authority_time: AuthorityTime
    revoked_at: str
    revocation_sha256: str
    revocation_schema_version: int = (
        PROJECT_TASK_CREATE_GRANT_REVOCATION_SCHEMA_VERSION
    )

    def __post_init__(self) -> None:
        if (
            self.revocation_schema_version
            != PROJECT_TASK_CREATE_GRANT_REVOCATION_SCHEMA_VERSION
        ):
            raise ValidationError("revocation_schema_version", "must equal 1")
        expected = compute_project_task_create_grant_revocation_sha256(
            revocation_id=self.revocation_id,
            grant_id=self.grant_id,
            grant_sha256=self.grant_sha256,
            binding=self.binding,
            provider_id=self.provider_id,
            provider_key_id=self.provider_key_id,
            evidence_id_sha256=self.evidence_id_sha256,
            nonce_sha256=self.nonce_sha256,
            authority_time=self.authority_time,
            revoked_at=self.revoked_at,
        )
        _tool_sha(self.revocation_sha256, "revocation_sha256")
        if self.revocation_sha256 != expected:
            raise ValidationError(
                "revocation_sha256", "does not match create-grant revocation"
            )


def _gateway_local_authorization_members(
    *,
    operation_id: str,
    operation_kind: GatewayLocalOperationKind | str,
    wrapper_name: str,
    request_sha256: str,
    binding: AuthorityBinding,
    operation_task_version: int,
    lease: TaskCapabilityLease | None,
    head: AuthorityHeadSnapshot | None,
    required_grants: Iterable[TaskCapabilityGrant],
    effective_grants: Iterable[TaskCapabilityGrant],
    missing_grants: Iterable[TaskCapabilityGrant],
    authority_time: AuthorityTime,
    decision: GatewayLocalAuthorizationDecision | str,
    public_reason: ToolAuthorizationPublicReason | str | None,
    internal_reason: ToolAuthorizationInternalReason | str | None,
) -> dict[str, object]:
    kind = _tool_enum(
        operation_kind, GatewayLocalOperationKind, "operation_kind"
    )
    if wrapper_name != _GATEWAY_LOCAL_WRAPPERS[kind]:
        raise ValidationError("wrapper_name", "does not match operation_kind")
    if not isinstance(binding, AuthorityBinding):
        raise ValidationError("binding", "must be an AuthorityBinding")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    if (lease is None) != (head is None):
        raise ValidationError("lease", "lease and head must be both present or absent")

    required, required_json, required_sha, required_count = (
        task_capability_grant_facts(required_grants, require_nonempty=True)
    )
    effective, effective_json, effective_sha, effective_count = (
        task_capability_grant_facts(effective_grants)
    )
    missing, missing_json, missing_sha, missing_count = (
        task_capability_grant_facts(missing_grants)
    )
    expected_missing = missing_task_capability_grants(effective, required)
    if missing != expected_missing:
        raise ValidationError("missing_grants", "must be the exact uncovered tuple")

    if lease is None:
        if effective:
            raise ValidationError(
                "effective_grants", "must be empty without a selected lease/head"
            )
        lease_members: dict[str, object] = {
            "capability_lease_family_id": None,
            "capability_lease_version_id": None,
            "capability_lease_version": None,
            "capability_lease_sha256": None,
            "current_head_kind": None,
            "current_head_ordinal": None,
            "current_head_transition_id": None,
            "current_head_transition_sha256": None,
        }
    else:
        if not isinstance(lease, TaskCapabilityLease):
            raise ValidationError("lease", "must be a TaskCapabilityLease")
        if not isinstance(head, AuthorityHeadSnapshot):
            raise ValidationError("head", "must be an AuthorityHeadSnapshot")
        if lease.binding.stable_family_key != binding.stable_family_key:
            raise ValidationError("lease", "does not match the authority family")
        if (
            head.selected_lease_version_id != lease.lease_version_id
            or head.selected_lease_sha256 != lease.lease_sha256
            or head.selected_lease_version != lease.lease_version
        ):
            raise ValidationError("head", "does not select the supplied lease")
        expected_effective = lease.effective_grants(
            head, authority_time.effective_authority_at
        )
        if effective != expected_effective:
            raise ValidationError(
                "effective_grants", "does not match lease/head/time effectiveness"
            )
        lease_members = {
            "capability_lease_family_id": lease.lease_family_id,
            "capability_lease_version_id": lease.lease_version_id,
            "capability_lease_version": lease.lease_version,
            "capability_lease_sha256": lease.lease_sha256,
            "current_head_kind": head.head_kind.value,
            "current_head_ordinal": head.head_ordinal,
            "current_head_transition_id": head.head_transition_id,
            "current_head_transition_sha256": head.head_transition_sha256,
        }

    decision_value = _tool_enum(
        decision, GatewayLocalAuthorizationDecision, "decision"
    )
    public = (
        None
        if public_reason is None
        else _tool_enum(
            public_reason, ToolAuthorizationPublicReason, "public_reason"
        )
    )
    internal = (
        None
        if internal_reason is None
        else _tool_enum(
            internal_reason, ToolAuthorizationInternalReason, "internal_reason"
        )
    )
    if decision_value is GatewayLocalAuthorizationDecision.ALLOW:
        if lease is None or missing or not task_capability_grants_cover(
            effective, required
        ):
            raise ValidationError("decision", "allow requires exact effective coverage")
        if public is not None or internal is not None:
            raise ValidationError("public_reason", "allow facts have no block reason")
    else:
        if not missing:
            raise ValidationError("decision", "deny requires an uncovered grant")
        if public is None or internal is None:
            raise ValidationError("public_reason", "deny requires both finite reasons")
        admissible_pairs = {
            (
                ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
                ToolAuthorizationInternalReason.GRANT_MISSING,
            ),
            (
                ToolAuthorizationPublicReason.OPERATION_UNAVAILABLE,
                ToolAuthorizationInternalReason.FUTURE_ACTIVATION,
            ),
            *(
                (
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    reason,
                )
                for reason in (
                    ToolAuthorizationInternalReason.MISSING_FAMILY_OR_HEAD,
                    ToolAuthorizationInternalReason.UNTRUSTED_CLOCK,
                    ToolAuthorizationInternalReason.AUDIT_FAILURE,
                    ToolAuthorizationInternalReason.QUOTA,
                )
            ),
        }
        if (public, internal) not in admissible_pairs:
            raise ValidationError(
                "public_reason", "does not use the closed authorization reason matrix"
            )

    members: dict[str, object] = {
        "operation_id": _tool_uuid(operation_id, "operation_id"),
        "operation_kind": kind.value,
        "wrapper_name": wrapper_name,
        "request_sha256": _tool_sha(request_sha256, "request_sha256"),
        "project_id": binding.project_id,
        "operation_task_id": binding.operation_task_id,
        "operation_task_version": _tool_integer(
            operation_task_version, "operation_task_version", 0
        ),
        "stable_principal_binding_id": binding.stable_principal_binding_id,
        "principal_binding_hmac_key_id": binding.principal_binding_hmac_key_id,
        "principal_binding_hmac_sha256": binding.principal_binding_hmac_sha256,
        "execution_target_id": binding.execution_target_id,
        "workspace_root_sha256": binding.workspace_root_sha256,
        **lease_members,
        "required_grants_json": json.loads(required_json),
        "required_grants_sha256": required_sha,
        "required_grants_count": required_count,
        "effective_grants_json": json.loads(effective_json),
        "effective_grants_sha256": effective_sha,
        "effective_grants_count": effective_count,
        "missing_grants_json": json.loads(missing_json),
        "missing_grants_sha256": missing_sha,
        "missing_grants_count": missing_count,
        "source_now": authority_time.source_now,
        "authority_time_high_water_before": (
            authority_time.authority_time_high_water_before
        ),
        "effective_authority_at": authority_time.effective_authority_at,
        "authority_time_high_water_after": (
            authority_time.authority_time_high_water_after
        ),
        "authority_time_version": authority_time.authority_time_version,
        "decision": decision_value.value,
        "public_reason": None if public is None else public.value,
        "internal_reason": None if internal is None else internal.value,
    }
    return members


def compute_gateway_local_authorization_fact_sha256(
    *,
    operation_id: str,
    operation_kind: GatewayLocalOperationKind | str,
    wrapper_name: str,
    request_sha256: str,
    binding: AuthorityBinding,
    operation_task_version: int,
    lease: TaskCapabilityLease | None,
    head: AuthorityHeadSnapshot | None,
    required_grants: Iterable[TaskCapabilityGrant],
    effective_grants: Iterable[TaskCapabilityGrant],
    missing_grants: Iterable[TaskCapabilityGrant],
    authority_time: AuthorityTime,
    decision: GatewayLocalAuthorizationDecision | str,
    public_reason: ToolAuthorizationPublicReason | str | None,
    internal_reason: ToolAuthorizationInternalReason | str | None,
) -> str:
    members = _gateway_local_authorization_members(
        operation_id=operation_id,
        operation_kind=operation_kind,
        wrapper_name=wrapper_name,
        request_sha256=request_sha256,
        binding=binding,
        operation_task_version=operation_task_version,
        lease=lease,
        head=head,
        required_grants=required_grants,
        effective_grants=effective_grants,
        missing_grants=missing_grants,
        authority_time=authority_time,
        decision=decision,
        public_reason=public_reason,
        internal_reason=internal_reason,
    )
    return _authority_digest(
        "harness.gateway.local-operation.authorization-fact.v1", **members
    )


@dataclass(frozen=True, slots=True)
class GatewayLocalAuthorizationFact:
    operation_id: str
    operation_kind: GatewayLocalOperationKind
    wrapper_name: str
    request_sha256: str
    binding: AuthorityBinding
    operation_task_version: int
    lease: TaskCapabilityLease | None
    head: AuthorityHeadSnapshot | None
    required_grants: tuple[TaskCapabilityGrant, ...]
    effective_grants: tuple[TaskCapabilityGrant, ...]
    missing_grants: tuple[TaskCapabilityGrant, ...]
    authority_time: AuthorityTime
    decision: GatewayLocalAuthorizationDecision
    public_reason: ToolAuthorizationPublicReason | None
    internal_reason: ToolAuthorizationInternalReason | None
    fact_sha256: str
    fact_schema_version: int = GATEWAY_LOCAL_AUTHORIZATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.fact_schema_version != GATEWAY_LOCAL_AUTHORIZATION_SCHEMA_VERSION:
            raise ValidationError("fact_schema_version", "must equal 1")
        kind = _tool_enum(
            self.operation_kind, GatewayLocalOperationKind, "operation_kind"
        )
        decision = _tool_enum(
            self.decision, GatewayLocalAuthorizationDecision, "decision"
        )
        object.__setattr__(self, "operation_kind", kind)
        object.__setattr__(self, "decision", decision)
        if self.public_reason is not None:
            object.__setattr__(
                self,
                "public_reason",
                _tool_enum(
                    self.public_reason,
                    ToolAuthorizationPublicReason,
                    "public_reason",
                ),
            )
        if self.internal_reason is not None:
            object.__setattr__(
                self,
                "internal_reason",
                _tool_enum(
                    self.internal_reason,
                    ToolAuthorizationInternalReason,
                    "internal_reason",
                ),
            )
        required = tuple(self.required_grants)
        effective = tuple(self.effective_grants)
        missing = tuple(self.missing_grants)
        object.__setattr__(self, "required_grants", required)
        object.__setattr__(self, "effective_grants", effective)
        object.__setattr__(self, "missing_grants", missing)
        expected = compute_gateway_local_authorization_fact_sha256(
            operation_id=self.operation_id,
            operation_kind=kind,
            wrapper_name=self.wrapper_name,
            request_sha256=self.request_sha256,
            binding=self.binding,
            operation_task_version=self.operation_task_version,
            lease=self.lease,
            head=self.head,
            required_grants=required,
            effective_grants=effective,
            missing_grants=missing,
            authority_time=self.authority_time,
            decision=decision,
            public_reason=self.public_reason,
            internal_reason=self.internal_reason,
        )
        _tool_sha(self.fact_sha256, "fact_sha256")
        if self.fact_sha256 != expected:
            raise ValidationError("fact_sha256", "does not match authorization fact")

    @property
    def allowed(self) -> bool:
        return self.decision is GatewayLocalAuthorizationDecision.ALLOW

    @property
    def required_grants_sha256(self) -> str:
        return task_capability_grant_facts(
            self.required_grants, require_nonempty=True
        )[2]

    @property
    def effective_grants_sha256(self) -> str:
        return task_capability_grant_facts(self.effective_grants)[2]

    @property
    def missing_grants_sha256(self) -> str:
        return task_capability_grant_facts(self.missing_grants)[2]


def _gateway_local_write_request_members(
    *,
    local_write_invocation_id: str,
    kind: GatewayLocalWriteKind | str,
    project_binding: ProjectAuthorityBinding | None,
    task_binding: AuthorityBinding | None,
    arguments_sha256: str,
    arguments_byte_count: int,
    arguments_item_count: int,
    expected_task_version: int | None,
    target_status: TaskStatus | str | None,
    parent_task_id: str | None,
    parent_expected_version: int | None,
) -> dict[str, object]:
    kind_value = _tool_enum(kind, GatewayLocalWriteKind, "kind")
    if (project_binding is None) == (task_binding is None):
        raise ValidationError(
            "binding", "exactly one project or task binding must be present"
        )
    if kind_value is GatewayLocalWriteKind.TASK_CREATE:
        if not isinstance(project_binding, ProjectAuthorityBinding):
            raise ValidationError(
                "project_binding", "task_create requires ProjectAuthorityBinding"
            )
        if task_binding is not None:
            raise ValidationError("task_binding", "must be absent for task_create")
        if expected_task_version is not None or target_status is not None:
            raise ValidationError(
                "expected_task_version", "task_create has no transition fields"
            )
        if (parent_task_id is None) != (parent_expected_version is None):
            raise ValidationError(
                "parent_task_id",
                "parent task ID and expected version must be both present or absent",
            )
        parent_id = (
            None
            if parent_task_id is None
            else _tool_uuid(parent_task_id, "parent_task_id")
        )
        parent_version = (
            None
            if parent_expected_version is None
            else _tool_integer(
                parent_expected_version, "parent_expected_version", 0
            )
        )
        binding_members: dict[str, object] = {
            "project_binding_sha256": project_binding.binding_sha256,
            "project_id": project_binding.project_id,
            "operation_task_id": None,
            "stable_principal_binding_id": (
                project_binding.stable_principal_binding_id
            ),
            "principal_binding_hmac_key_id": (
                project_binding.principal_binding_hmac_key_id
            ),
            "principal_binding_hmac_sha256": (
                project_binding.principal_binding_hmac_sha256
            ),
            "execution_target_id": project_binding.execution_target_id,
            "workspace_root_sha256": project_binding.workspace_root_sha256,
            "expected_task_version": None,
            "target_status": None,
            "parent_task_id": parent_id,
            "parent_expected_version": parent_version,
        }
    else:
        if not isinstance(task_binding, AuthorityBinding):
            raise ValidationError(
                "task_binding", "task_transition requires AuthorityBinding"
            )
        if project_binding is not None:
            raise ValidationError(
                "project_binding", "must be absent for task_transition"
            )
        if parent_task_id is not None or parent_expected_version is not None:
            raise ValidationError(
                "parent_task_id", "task_transition has no parent fields"
            )
        version = _tool_integer(
            expected_task_version, "expected_task_version", 0
        )
        status = _tool_enum(target_status, TaskStatus, "target_status")
        if status is TaskStatus.CREATED:
            raise ValidationError(
                "target_status", "task_transition cannot target created"
            )
        binding_members = {
            "project_binding_sha256": None,
            "project_id": task_binding.project_id,
            "operation_task_id": task_binding.operation_task_id,
            "stable_principal_binding_id": (
                task_binding.stable_principal_binding_id
            ),
            "principal_binding_hmac_key_id": (
                task_binding.principal_binding_hmac_key_id
            ),
            "principal_binding_hmac_sha256": (
                task_binding.principal_binding_hmac_sha256
            ),
            "execution_target_id": task_binding.execution_target_id,
            "workspace_root_sha256": task_binding.workspace_root_sha256,
            "expected_task_version": version,
            "target_status": status.value,
            "parent_task_id": None,
            "parent_expected_version": None,
        }
    return {
        "local_write_invocation_id": _tool_uuid(
            local_write_invocation_id, "local_write_invocation_id"
        ),
        "kind": kind_value.value,
        **binding_members,
        "arguments_sha256": _tool_sha(arguments_sha256, "arguments_sha256"),
        "arguments_byte_count": _tool_integer(
            arguments_byte_count,
            "arguments_byte_count",
            1,
            MAX_GATEWAY_LOCAL_WRITE_ARGUMENT_BYTES,
        ),
        "arguments_item_count": _tool_integer(
            arguments_item_count,
            "arguments_item_count",
            1,
            MAX_GATEWAY_LOCAL_WRITE_ARGUMENT_ITEMS,
        ),
    }


def compute_gateway_local_write_request_sha256(
    *,
    local_write_invocation_id: str,
    kind: GatewayLocalWriteKind | str,
    project_binding: ProjectAuthorityBinding | None,
    task_binding: AuthorityBinding | None,
    arguments_sha256: str,
    arguments_byte_count: int,
    arguments_item_count: int,
    expected_task_version: int | None,
    target_status: TaskStatus | str | None,
    parent_task_id: str | None,
    parent_expected_version: int | None,
) -> str:
    members = _gateway_local_write_request_members(
        local_write_invocation_id=local_write_invocation_id,
        kind=kind,
        project_binding=project_binding,
        task_binding=task_binding,
        arguments_sha256=arguments_sha256,
        arguments_byte_count=arguments_byte_count,
        arguments_item_count=arguments_item_count,
        expected_task_version=expected_task_version,
        target_status=target_status,
        parent_task_id=parent_task_id,
        parent_expected_version=parent_expected_version,
    )
    return _authority_digest(
        "harness.gateway.local-write.request.v1", **members
    )


@dataclass(frozen=True, slots=True)
class GatewayLocalWriteRequest:
    local_write_invocation_id: str
    kind: GatewayLocalWriteKind
    project_binding: ProjectAuthorityBinding | None
    task_binding: AuthorityBinding | None
    arguments_sha256: str
    arguments_byte_count: int
    arguments_item_count: int
    expected_task_version: int | None
    target_status: TaskStatus | None
    parent_task_id: str | None
    parent_expected_version: int | None
    request_sha256: str
    request_schema_version: int = GATEWAY_LOCAL_WRITE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.request_schema_version != GATEWAY_LOCAL_WRITE_SCHEMA_VERSION:
            raise ValidationError("request_schema_version", "must equal 1")
        kind = _tool_enum(self.kind, GatewayLocalWriteKind, "kind")
        object.__setattr__(self, "kind", kind)
        if self.target_status is not None:
            object.__setattr__(
                self,
                "target_status",
                _tool_enum(self.target_status, TaskStatus, "target_status"),
            )
        expected = compute_gateway_local_write_request_sha256(
            local_write_invocation_id=self.local_write_invocation_id,
            kind=kind,
            project_binding=self.project_binding,
            task_binding=self.task_binding,
            arguments_sha256=self.arguments_sha256,
            arguments_byte_count=self.arguments_byte_count,
            arguments_item_count=self.arguments_item_count,
            expected_task_version=self.expected_task_version,
            target_status=self.target_status,
            parent_task_id=self.parent_task_id,
            parent_expected_version=self.parent_expected_version,
        )
        _tool_sha(self.request_sha256, "request_sha256")
        if self.request_sha256 != expected:
            raise ValidationError("request_sha256", "does not match local write request")

    @property
    def create_request_sha256(self) -> str:
        if self.kind is not GatewayLocalWriteKind.TASK_CREATE:
            raise ValidationError("kind", "only task_create has a create request")
        return self.request_sha256


def compute_gateway_local_write_denial_sha256(
    *,
    denial_id: str,
    request: GatewayLocalWriteRequest,
    create_grant: ProjectTaskCreateGrant | None,
    create_grant_revocation: ProjectTaskCreateGrantRevocation | None,
    authority_time: AuthorityTime,
    reason: GatewayLocalWriteDenialReason | str,
    denied_at: str,
) -> str:
    if (
        not isinstance(request, GatewayLocalWriteRequest)
        or request.kind is not GatewayLocalWriteKind.TASK_CREATE
        or request.project_binding is None
    ):
        raise ValidationError("request", "must be one task-create request")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    if denied_at != authority_time.effective_authority_at:
        raise ValidationError("denied_at", "must equal effective authority time")
    reason_value = _tool_enum(
        reason, GatewayLocalWriteDenialReason, "reason"
    )
    grant_sha256: str | None = None
    revocation_sha256: str | None = None
    if reason_value in {
        GatewayLocalWriteDenialReason.CREATE_GRANT_REQUIRED,
        GatewayLocalWriteDenialReason.QUOTA,
    }:
        if create_grant is not None or create_grant_revocation is not None:
            raise ValidationError("create_grant", "must be absent for this denial")
    else:
        if not isinstance(create_grant, ProjectTaskCreateGrant):
            raise ValidationError("create_grant", "must identify the denied grant")
        if (
            create_grant.binding != request.project_binding
            or create_grant.create_invocation_id
            != request.local_write_invocation_id
            or create_grant.create_request_sha256 != request.request_sha256
        ):
            raise ValidationError("create_grant", "does not bind the request")
        grant_sha256 = create_grant.grant_sha256
        if reason_value is GatewayLocalWriteDenialReason.CREATE_GRANT_EXPIRED:
            if create_grant_revocation is not None or create_grant.is_effective_at(
                authority_time.effective_authority_at
            ):
                raise ValidationError("reason", "grant is not expired")
        else:
            if not isinstance(
                create_grant_revocation, ProjectTaskCreateGrantRevocation
            ):
                raise ValidationError(
                    "create_grant_revocation", "revoked denial requires revocation"
                )
            if (
                create_grant_revocation.grant_id != create_grant.grant_id
                or create_grant_revocation.grant_sha256
                != create_grant.grant_sha256
                or create_grant.is_effective_at(
                    authority_time.effective_authority_at,
                    revocation=create_grant_revocation,
                )
            ):
                raise ValidationError(
                    "create_grant_revocation", "does not revoke the grant"
                )
            revocation_sha256 = create_grant_revocation.revocation_sha256
    return _authority_digest(
        "harness.gateway.local-write.denial.v1",
        denial_id=_tool_uuid(denial_id, "denial_id"),
        local_write_invocation_id=request.local_write_invocation_id,
        request_sha256=request.request_sha256,
        project_binding_sha256=request.project_binding.binding_sha256,
        create_grant_sha256=grant_sha256,
        create_grant_revocation_sha256=revocation_sha256,
        source_now=authority_time.source_now,
        authority_time_high_water_before=(
            authority_time.authority_time_high_water_before
        ),
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=(
            authority_time.authority_time_high_water_after
        ),
        authority_time_version=authority_time.authority_time_version,
        reason=reason_value.value,
        denied_at=_tool_timestamp(denied_at, "denied_at"),
    )


@dataclass(frozen=True, slots=True)
class GatewayLocalWriteDenial:
    denial_id: str
    request: GatewayLocalWriteRequest
    create_grant: ProjectTaskCreateGrant | None
    create_grant_revocation: ProjectTaskCreateGrantRevocation | None
    authority_time: AuthorityTime
    reason: GatewayLocalWriteDenialReason
    denied_at: str
    denial_sha256: str
    denial_schema_version: int = GATEWAY_LOCAL_WRITE_DENIAL_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.denial_schema_version != GATEWAY_LOCAL_WRITE_DENIAL_SCHEMA_VERSION:
            raise ValidationError("denial_schema_version", "must equal 1")
        reason = _tool_enum(
            self.reason, GatewayLocalWriteDenialReason, "reason"
        )
        object.__setattr__(self, "reason", reason)
        expected = compute_gateway_local_write_denial_sha256(
            denial_id=self.denial_id,
            request=self.request,
            create_grant=self.create_grant,
            create_grant_revocation=self.create_grant_revocation,
            authority_time=self.authority_time,
            reason=reason,
            denied_at=self.denied_at,
        )
        _tool_sha(self.denial_sha256, "denial_sha256")
        if self.denial_sha256 != expected:
            raise ValidationError("denial_sha256", "does not match local denial")


def compute_gateway_local_write_result_sha256(
    *,
    kind: GatewayLocalWriteResultKind | str,
    task_event_id: str,
    task_event_sequence: int,
    task_id: str,
    task_status: TaskStatus | str,
    task_version: int,
) -> str:
    kind_value = _tool_enum(kind, GatewayLocalWriteResultKind, "kind")
    status = _tool_enum(task_status, TaskStatus, "task_status")
    version = _tool_integer(task_version, "task_version", 0)
    if kind_value is GatewayLocalWriteResultKind.TASK_CREATED:
        if status is not TaskStatus.CREATED or version != 0:
            raise ValidationError(
                "task_status", "task_created requires created at version zero"
            )
    elif status is TaskStatus.CREATED or version == 0:
        raise ValidationError(
            "task_status", "task_transitioned requires a non-created positive version"
        )
    return _authority_digest(
        "harness.gateway.local-write.result.v1",
        kind=kind_value.value,
        task_event_id=_tool_uuid(task_event_id, "task_event_id"),
        task_event_sequence=_tool_integer(
            task_event_sequence, "task_event_sequence", 1
        ),
        task_id=_tool_uuid(task_id, "task_id"),
        task_status=status.value,
        task_version=version,
    )


@dataclass(frozen=True, slots=True)
class GatewayLocalWriteResult:
    kind: GatewayLocalWriteResultKind
    task_event_id: str
    task_event_sequence: int
    task_id: str
    task_status: TaskStatus
    task_version: int
    result_sha256: str
    result_schema_version: int = GATEWAY_LOCAL_WRITE_RESULT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.result_schema_version != GATEWAY_LOCAL_WRITE_RESULT_SCHEMA_VERSION:
            raise ValidationError("result_schema_version", "must equal 1")
        kind = _tool_enum(self.kind, GatewayLocalWriteResultKind, "kind")
        status = _tool_enum(self.task_status, TaskStatus, "task_status")
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "task_status", status)
        expected = compute_gateway_local_write_result_sha256(
            kind=kind,
            task_event_id=self.task_event_id,
            task_event_sequence=self.task_event_sequence,
            task_id=self.task_id,
            task_status=status,
            task_version=self.task_version,
        )
        _tool_sha(self.result_sha256, "result_sha256")
        if self.result_sha256 != expected:
            raise ValidationError("result_sha256", "does not match local write result")


def compute_gateway_local_write_receipt_sha256(
    *,
    receipt_id: str,
    request: GatewayLocalWriteRequest,
    result: GatewayLocalWriteResult,
    authorization_fact: GatewayLocalAuthorizationFact | None,
    create_grant: ProjectTaskCreateGrant | None,
    authority_time: AuthorityTime,
    completed_at: str,
) -> str:
    if not isinstance(request, GatewayLocalWriteRequest):
        raise ValidationError("request", "must be a GatewayLocalWriteRequest")
    if not isinstance(result, GatewayLocalWriteResult):
        raise ValidationError("result", "must be a GatewayLocalWriteResult")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    if completed_at != authority_time.effective_authority_at:
        raise ValidationError(
            "completed_at", "must equal the receipt authority time"
        )
    if (authorization_fact is None) == (create_grant is None):
        raise ValidationError(
            "authority", "exactly one authorization fact or create grant is required"
        )
    if request.kind is GatewayLocalWriteKind.TASK_CREATE:
        if not isinstance(create_grant, ProjectTaskCreateGrant):
            raise ValidationError("create_grant", "task_create requires its grant")
        if authorization_fact is not None:
            raise ValidationError(
                "authorization_fact", "must be absent for task_create"
            )
        if request.project_binding != create_grant.binding:
            raise ValidationError("create_grant", "does not match project binding")
        if (
            request.local_write_invocation_id != create_grant.create_invocation_id
            or request.request_sha256 != create_grant.create_request_sha256
        ):
            raise ValidationError("create_grant", "does not bind the exact request")
        if result.kind is not GatewayLocalWriteResultKind.TASK_CREATED:
            raise ValidationError("result", "task_create requires task_created")
        if not create_grant.is_effective_at(
            authority_time.effective_authority_at
        ):
            raise ValidationError(
                "completed_at", "must fall inside the create-grant validity"
            )
        authorization_sha256 = None
        create_grant_id = create_grant.grant_id
        create_grant_sha256 = create_grant.grant_sha256
    else:
        if not isinstance(authorization_fact, GatewayLocalAuthorizationFact):
            raise ValidationError(
                "authorization_fact", "task_transition requires an allow fact"
            )
        if create_grant is not None:
            raise ValidationError("create_grant", "must be absent for task_transition")
        if (
            not authorization_fact.allowed
            or authorization_fact.operation_kind
            is not GatewayLocalOperationKind.TASK_TRANSITION
            or authorization_fact.operation_id
            != request.local_write_invocation_id
            or authorization_fact.request_sha256 != request.request_sha256
            or authorization_fact.binding != request.task_binding
        ):
            raise ValidationError(
                "authorization_fact", "does not authorize the exact transition"
            )
        if (
            result.kind is not GatewayLocalWriteResultKind.TASK_TRANSITIONED
            or result.task_id != authorization_fact.binding.operation_task_id
            or result.task_version != request.expected_task_version + 1
            or result.task_status is not request.target_status
        ):
            raise ValidationError("result", "does not match task transition binding")
        if authority_time != authorization_fact.authority_time:
            raise ValidationError(
                "authority_time", "must equal the transition authorization time"
            )
        authorization_sha256 = authorization_fact.fact_sha256
        create_grant_id = None
        create_grant_sha256 = None
    return _authority_digest(
        "harness.gateway.local-write.receipt.v1",
        receipt_id=_tool_uuid(receipt_id, "receipt_id"),
        local_write_invocation_id=request.local_write_invocation_id,
        local_write_kind=request.kind.value,
        request_sha256=request.request_sha256,
        result_kind=result.kind.value,
        result_sha256=result.result_sha256,
        task_event_id=result.task_event_id,
        task_event_sequence=result.task_event_sequence,
        authorization_fact_sha256=authorization_sha256,
        create_grant_id=create_grant_id,
        create_grant_sha256=create_grant_sha256,
        source_now=authority_time.source_now,
        authority_time_high_water_before=(
            authority_time.authority_time_high_water_before
        ),
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=(
            authority_time.authority_time_high_water_after
        ),
        authority_time_version=authority_time.authority_time_version,
        completed_at=_tool_timestamp(completed_at, "completed_at"),
    )


@dataclass(frozen=True, slots=True)
class GatewayLocalWriteReceipt:
    receipt_id: str
    request: GatewayLocalWriteRequest
    result: GatewayLocalWriteResult
    authorization_fact: GatewayLocalAuthorizationFact | None
    create_grant: ProjectTaskCreateGrant | None
    authority_time: AuthorityTime
    completed_at: str
    receipt_sha256: str
    receipt_schema_version: int = GATEWAY_LOCAL_WRITE_RECEIPT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.receipt_schema_version != GATEWAY_LOCAL_WRITE_RECEIPT_SCHEMA_VERSION:
            raise ValidationError("receipt_schema_version", "must equal 1")
        expected = compute_gateway_local_write_receipt_sha256(
            receipt_id=self.receipt_id,
            request=self.request,
            result=self.result,
            authorization_fact=self.authorization_fact,
            create_grant=self.create_grant,
            authority_time=self.authority_time,
            completed_at=self.completed_at,
        )
        _tool_sha(self.receipt_sha256, "receipt_sha256")
        if self.receipt_sha256 != expected:
            raise ValidationError("receipt_sha256", "does not match local write receipt")


def compute_mutation_fence_sha256(
    *,
    fence_id: str,
    invocation_id: str,
    request_sha256: str,
    binding: AuthorityBinding,
    operation_task_version: int,
    tool_binding_sha256: str,
    required_grants_sha256: str,
    required_grants_count: int,
    terminal_transition_id: str,
    terminal_transition_sha256: str,
    outcome_sha256: str,
    unknown_reason: ToolUnknownReason | str,
    opened_at: str,
) -> str:
    if not isinstance(binding, AuthorityBinding):
        raise ValidationError("binding", "must be an AuthorityBinding")
    reason = _tool_enum(unknown_reason, ToolUnknownReason, "unknown_reason")
    return _authority_digest(
        "harness.gateway.tool.mutation-fence.v1",
        fence_id=_tool_uuid(fence_id, "fence_id"),
        invocation_id=_tool_uuid(invocation_id, "invocation_id"),
        request_sha256=_tool_sha(request_sha256, "request_sha256"),
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        operation_task_version=_tool_integer(
            operation_task_version, "operation_task_version", 0
        ),
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        tool_name=MUTATION_FENCE_TOOL_NAME,
        tool_binding_sha256=_tool_sha(
            tool_binding_sha256, "tool_binding_sha256"
        ),
        required_grants_sha256=_tool_sha(
            required_grants_sha256, "required_grants_sha256"
        ),
        required_grants_count=_tool_integer(
            required_grants_count,
            "required_grants_count",
            1,
            MAX_TASK_CAPABILITY_GRANTS,
        ),
        terminal_state=ToolInvocationState.OUTCOME_UNKNOWN.value,
        terminal_transition_id=_tool_uuid(
            terminal_transition_id, "terminal_transition_id"
        ),
        terminal_transition_sha256=_tool_sha(
            terminal_transition_sha256, "terminal_transition_sha256"
        ),
        outcome_sha256=_tool_sha(outcome_sha256, "outcome_sha256"),
        unknown_reason=reason.value,
        opened_at=_tool_timestamp(opened_at, "opened_at"),
    )


@dataclass(frozen=True, slots=True)
class MutationFence:
    """Immutable fence created only for an ambiguous apply-patch outcome."""

    fence_id: str
    invocation_id: str
    request_sha256: str
    binding: AuthorityBinding
    operation_task_version: int
    tool_binding_sha256: str
    required_grants_sha256: str
    required_grants_count: int
    terminal_transition_id: str
    terminal_transition_sha256: str
    outcome_sha256: str
    unknown_reason: ToolUnknownReason
    opened_at: str
    fence_sha256: str
    fence_schema_version: int = MUTATION_FENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.fence_schema_version != MUTATION_FENCE_SCHEMA_VERSION:
            raise ValidationError("fence_schema_version", "must equal 1")
        reason = _tool_enum(self.unknown_reason, ToolUnknownReason, "unknown_reason")
        object.__setattr__(self, "unknown_reason", reason)
        expected = compute_mutation_fence_sha256(
            fence_id=self.fence_id,
            invocation_id=self.invocation_id,
            request_sha256=self.request_sha256,
            binding=self.binding,
            operation_task_version=self.operation_task_version,
            tool_binding_sha256=self.tool_binding_sha256,
            required_grants_sha256=self.required_grants_sha256,
            required_grants_count=self.required_grants_count,
            terminal_transition_id=self.terminal_transition_id,
            terminal_transition_sha256=self.terminal_transition_sha256,
            outcome_sha256=self.outcome_sha256,
            unknown_reason=reason,
            opened_at=self.opened_at,
        )
        _tool_sha(self.fence_sha256, "fence_sha256")
        if self.fence_sha256 != expected:
            raise ValidationError("fence_sha256", "does not match mutation fence")

    @property
    def tool_name(self) -> str:
        return MUTATION_FENCE_TOOL_NAME

    @property
    def terminal_state(self) -> ToolInvocationState:
        return ToolInvocationState.OUTCOME_UNKNOWN


def compute_mutation_reconciliation_sha256(
    *,
    reconciliation_id: str,
    fence: MutationFence,
    provider_id: str,
    provider_key_id: str,
    evidence_id_sha256: str,
    nonce_sha256: str,
    evidence_issued_at: str,
    evidence_expires_at: str,
    authority_time: AuthorityTime,
    reconciled_at: str,
) -> str:
    if not isinstance(fence, MutationFence):
        raise ValidationError("fence", "must be a MutationFence")
    if not isinstance(authority_time, AuthorityTime):
        raise ValidationError("authority_time", "must be AuthorityTime")
    issued = _authority_datetime(evidence_issued_at, "evidence_issued_at")
    expires = _authority_datetime(evidence_expires_at, "evidence_expires_at")
    reconciled = _authority_datetime(reconciled_at, "reconciled_at")
    effective = _authority_datetime(
        authority_time.effective_authority_at, "effective_authority_at"
    )
    if (
        reconciled != effective
        or reconciled < _authority_datetime(fence.opened_at, "opened_at")
        or not issued <= effective < expires
    ):
        raise ValidationError(
            "reconciled_at",
            "must use effective authority time inside the evidence window",
        )
    return _authority_digest(
        "harness.gateway.tool.mutation-reconciliation.v1",
        reconciliation_id=_tool_uuid(
            reconciliation_id, "reconciliation_id"
        ),
        fence_id=fence.fence_id,
        fence_sha256=fence.fence_sha256,
        invocation_id=fence.invocation_id,
        original_outcome_sha256=fence.outcome_sha256,
        provider_id=_tool_text(
            provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        provider_key_id=_tool_text(
            provider_key_id,
            "provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        evidence_id_sha256=_tool_sha(evidence_id_sha256, "evidence_id_sha256"),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
        evidence_issued_at=_tool_timestamp(
            evidence_issued_at, "evidence_issued_at"
        ),
        evidence_expires_at=_tool_timestamp(
            evidence_expires_at, "evidence_expires_at"
        ),
        source_now=authority_time.source_now,
        authority_time_high_water_before=(
            authority_time.authority_time_high_water_before
        ),
        effective_authority_at=authority_time.effective_authority_at,
        authority_time_high_water_after=(
            authority_time.authority_time_high_water_after
        ),
        authority_time_version=authority_time.authority_time_version,
        reconciled_at=_tool_timestamp(reconciled_at, "reconciled_at"),
    )


def compute_mutation_reconciliation_evidence_id_sha256(
    *,
    provider_id: str,
    provider_key_id: str,
    fence_id: str,
    fence_sha256: str,
    invocation_id: str,
    original_outcome_sha256: str,
    evidence_issued_at: str,
    evidence_expires_at: str,
    nonce_sha256: str,
) -> str:
    if not _authority_datetime(
        evidence_issued_at, "evidence_issued_at"
    ) < _authority_datetime(evidence_expires_at, "evidence_expires_at"):
        raise ValidationError("evidence_expires_at", "must follow issuance")
    return _authority_digest(
        "harness.gateway.tool.mutation-reconciliation-evidence.v1",
        provider_id=_tool_text(
            provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        ),
        provider_key_id=_tool_text(
            provider_key_id,
            "provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        ),
        fence_id=_tool_uuid(fence_id, "fence_id"),
        fence_sha256=_tool_sha(fence_sha256, "fence_sha256"),
        invocation_id=_tool_uuid(invocation_id, "invocation_id"),
        original_outcome_sha256=_tool_sha(
            original_outcome_sha256, "original_outcome_sha256"
        ),
        evidence_issued_at=_tool_timestamp(
            evidence_issued_at, "evidence_issued_at"
        ),
        evidence_expires_at=_tool_timestamp(
            evidence_expires_at, "evidence_expires_at"
        ),
        nonce_sha256=_tool_sha(nonce_sha256, "nonce_sha256"),
    )


@dataclass(frozen=True, slots=True)
class MutationReconciliationEvidence:
    provider_id: str
    provider_key_id: str
    fence_id: str
    fence_sha256: str
    invocation_id: str
    original_outcome_sha256: str
    evidence_issued_at: str
    evidence_expires_at: str
    evidence_id_sha256: str
    nonce_sha256: str
    evidence_schema_version: int = (
        MUTATION_RECONCILIATION_EVIDENCE_SCHEMA_VERSION
    )

    def __post_init__(self) -> None:
        if (
            self.evidence_schema_version
            != MUTATION_RECONCILIATION_EVIDENCE_SCHEMA_VERSION
        ):
            raise ValidationError("evidence_schema_version", "must equal 1")
        expected = compute_mutation_reconciliation_evidence_id_sha256(
            provider_id=self.provider_id,
            provider_key_id=self.provider_key_id,
            fence_id=self.fence_id,
            fence_sha256=self.fence_sha256,
            invocation_id=self.invocation_id,
            original_outcome_sha256=self.original_outcome_sha256,
            evidence_issued_at=self.evidence_issued_at,
            evidence_expires_at=self.evidence_expires_at,
            nonce_sha256=self.nonce_sha256,
        )
        _tool_sha(self.evidence_id_sha256, "evidence_id_sha256")
        if self.evidence_id_sha256 != expected:
            raise ValidationError(
                "evidence_id_sha256", "does not match reconciliation evidence"
            )


@dataclass(frozen=True, slots=True)
class MutationReconciliation:
    """Human reconciliation closes a fence without rewriting its outcome."""

    reconciliation_id: str
    fence: MutationFence
    provider_id: str
    provider_key_id: str
    evidence_id_sha256: str
    nonce_sha256: str
    evidence_issued_at: str
    evidence_expires_at: str
    authority_time: AuthorityTime
    reconciled_at: str
    reconciliation_sha256: str
    reconciliation_schema_version: int = MUTATION_RECONCILIATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if (
            self.reconciliation_schema_version
            != MUTATION_RECONCILIATION_SCHEMA_VERSION
        ):
            raise ValidationError("reconciliation_schema_version", "must equal 1")
        expected_evidence_id = (
            compute_mutation_reconciliation_evidence_id_sha256(
                provider_id=self.provider_id,
                provider_key_id=self.provider_key_id,
                fence_id=self.fence.fence_id,
                fence_sha256=self.fence.fence_sha256,
                invocation_id=self.fence.invocation_id,
                original_outcome_sha256=self.fence.outcome_sha256,
                evidence_issued_at=self.evidence_issued_at,
                evidence_expires_at=self.evidence_expires_at,
                nonce_sha256=self.nonce_sha256,
            )
        )
        _tool_sha(self.evidence_id_sha256, "evidence_id_sha256")
        if self.evidence_id_sha256 != expected_evidence_id:
            raise ValidationError(
                "evidence_id_sha256",
                "does not match mutation reconciliation evidence",
            )
        expected = compute_mutation_reconciliation_sha256(
            reconciliation_id=self.reconciliation_id,
            fence=self.fence,
            provider_id=self.provider_id,
            provider_key_id=self.provider_key_id,
            evidence_id_sha256=self.evidence_id_sha256,
            nonce_sha256=self.nonce_sha256,
            evidence_issued_at=self.evidence_issued_at,
            evidence_expires_at=self.evidence_expires_at,
            authority_time=self.authority_time,
            reconciled_at=self.reconciled_at,
        )
        _tool_sha(self.reconciliation_sha256, "reconciliation_sha256")
        if self.reconciliation_sha256 != expected:
            raise ValidationError(
                "reconciliation_sha256", "does not match mutation reconciliation"
            )

    @property
    def original_outcome_sha256(self) -> str:
        return self.fence.outcome_sha256


# ---------------------------------------------------------------------------
# E4 task-bound Coding Tools process-session contracts
# ---------------------------------------------------------------------------

TOOL_EXECUTION_SESSION_SCHEMA_VERSION = 1
TOOL_EXECUTION_SESSION_EVENT_SCHEMA_VERSION = 1
MAX_ACTIVE_SESSION_SECONDS = 600
SESSION_OWNER_LEASE_SECONDS = 30


class ToolExecutionSessionState(str, Enum):
    ACTIVE = "active"
    EXITED = "exited"
    KILLED = "killed"
    OUTCOME_UNKNOWN = "outcome_unknown"


class ToolExecutionSessionEventKind(str, Enum):
    STARTED = "started"
    OUTPUT_READ = "output_read"
    EXIT_OBSERVED = "exit_observed"
    KILL_CONFIRMED = "kill_confirmed"
    OUTCOME_UNKNOWN = "outcome_unknown"
    ACCESS_DENIED = "access_denied"


def compute_tool_execution_session_sha256(
    *,
    session_handle: object,
    root_invocation_id: object,
    operation_task_id: object,
    project_id: object,
    stable_principal_binding_id: object,
    principal_binding_hmac_key_id: object,
    principal_binding_hmac_sha256: object,
    execution_target_id: object,
    workspace_root_sha256: object,
    tool_binding_sha256: object,
    upstream_session_id_sha256: object,
    owner_instance_hmac_sha256: object,
    created_at: object,
    expires_at: object,
) -> str:
    value = {
        "created_at": _tool_timestamp(created_at, "created_at"),
        "execution_target_id": _tool_text(
            execution_target_id, "execution_target_id", 256
        ),
        "expires_at": _tool_timestamp(expires_at, "expires_at"),
        "operation_task_id": _tool_uuid(operation_task_id, "operation_task_id"),
        "owner_instance_hmac_sha256": _tool_sha(
            owner_instance_hmac_sha256, "owner_instance_hmac_sha256"
        ),
        "principal_binding_hmac_key_id": _tool_text(
            principal_binding_hmac_key_id,
            "principal_binding_hmac_key_id",
            MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
        ),
        "principal_binding_hmac_sha256": _tool_sha(
            principal_binding_hmac_sha256, "principal_binding_hmac_sha256"
        ),
        "project_id": _tool_text(project_id, "project_id", 256),
        "root_invocation_id": _tool_uuid(root_invocation_id, "root_invocation_id"),
        "schema_version": TOOL_EXECUTION_SESSION_SCHEMA_VERSION,
        "session_handle": _tool_uuid(session_handle, "session_handle"),
        "stable_principal_binding_id": _tool_text(
            stable_principal_binding_id,
            "stable_principal_binding_id",
            256,
        ),
        "tool_binding_sha256": _tool_sha(tool_binding_sha256, "tool_binding_sha256"),
        "upstream_session_id_sha256": _tool_sha(
            upstream_session_id_sha256, "upstream_session_id_sha256"
        ),
        "workspace_root_sha256": _tool_sha(
            workspace_root_sha256, "workspace_root_sha256"
        ),
    }
    return hashlib.sha256(
        b"harness-tool-execution-session-v1\x00"
        + canonicalize_tool_json(value, maximum_bytes=16_384).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class ToolExecutionSession:
    session_handle: str
    root_invocation_id: str
    operation_task_id: str
    project_id: str
    stable_principal_binding_id: str
    principal_binding_hmac_key_id: str
    principal_binding_hmac_sha256: str
    execution_target_id: str
    workspace_root_sha256: str
    tool_binding_sha256: str
    upstream_session_id_sha256: str
    owner_instance_hmac_sha256: str
    state: ToolExecutionSessionState
    state_version: int
    current_child_invocation_id: str | None
    created_at: str
    expires_at: str
    updated_at: str
    terminal_child_invocation_id: str | None
    exit_code: int | None
    terminal_result_sha256: str | None
    unknown_reason: ToolUnknownReason | None
    session_sha256: str
    session_schema_version: int = TOOL_EXECUTION_SESSION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.session_schema_version != TOOL_EXECUTION_SESSION_SCHEMA_VERSION:
            raise ValidationError("session_schema_version", "must equal 1")
        expected = compute_tool_execution_session_sha256(
            session_handle=self.session_handle,
            root_invocation_id=self.root_invocation_id,
            operation_task_id=self.operation_task_id,
            project_id=self.project_id,
            stable_principal_binding_id=self.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=self.principal_binding_hmac_sha256,
            execution_target_id=self.execution_target_id,
            workspace_root_sha256=self.workspace_root_sha256,
            tool_binding_sha256=self.tool_binding_sha256,
            upstream_session_id_sha256=self.upstream_session_id_sha256,
            owner_instance_hmac_sha256=self.owner_instance_hmac_sha256,
            created_at=self.created_at,
            expires_at=self.expires_at,
        )
        if self.session_sha256 != expected:
            raise ValidationError("session_sha256", "does not match session identity")
        _tool_integer(self.state_version, "state_version", minimum=0)
        if not isinstance(self.state, ToolExecutionSessionState):
            raise ValidationError("state", "must be ToolExecutionSessionState")
        updated = _tool_timestamp_datetime(self.updated_at, "updated_at")
        created = _tool_timestamp_datetime(self.created_at, "created_at")
        expires = _tool_timestamp_datetime(self.expires_at, "expires_at")
        if not created <= updated or not created < expires:
            raise ValidationError("updated_at", "session timestamps are inconsistent")
        for field_name, value in (
            ("current_child_invocation_id", self.current_child_invocation_id),
            ("terminal_child_invocation_id", self.terminal_child_invocation_id),
        ):
            if value is not None:
                _tool_uuid(value, field_name)
        if self.exit_code is not None:
            _tool_integer(self.exit_code, "exit_code", minimum=-2_147_483_648, maximum=2_147_483_647)
        if self.terminal_result_sha256 is not None:
            _tool_sha(self.terminal_result_sha256, "terminal_result_sha256")
        if self.unknown_reason is not None and not isinstance(
            self.unknown_reason, ToolUnknownReason
        ):
            raise ValidationError("unknown_reason", "must be ToolUnknownReason")
        if self.state is ToolExecutionSessionState.ACTIVE:
            if any(
                value is not None
                for value in (
                    self.terminal_child_invocation_id,
                    self.exit_code,
                    self.terminal_result_sha256,
                    self.unknown_reason,
                )
            ):
                raise ValidationError("state", "active session has terminal facts")
        else:
            if self.current_child_invocation_id is not None:
                raise ValidationError(
                    "state", "terminal session retains a child claim"
                )
            if self.state is ToolExecutionSessionState.EXITED:
                if (
                    self.terminal_child_invocation_id is None
                    or self.terminal_result_sha256 is None
                    or self.unknown_reason is not None
                ):
                    raise ValidationError("state", "exit facts are incomplete")
            elif self.state is ToolExecutionSessionState.KILLED:
                if (
                    self.terminal_child_invocation_id is None
                    or self.terminal_result_sha256 is None
                    or self.exit_code is not None
                    or self.unknown_reason is not None
                ):
                    raise ValidationError("state", "kill facts are incomplete")
            elif (
                self.terminal_result_sha256 is not None
                or self.exit_code is not None
                or self.unknown_reason is None
            ):
                raise ValidationError("state", "unknown facts are incomplete")


def compute_tool_execution_session_event_sha256(
    *,
    event_id: object,
    session_handle: object,
    event_kind: object,
    from_state: object,
    to_state: object,
    child_invocation_id: object,
    request_sha256: object,
    result_sha256: object,
    detail_code: object,
    occurred_at: object,
) -> str:
    def optional_uuid(value: object, field: str) -> str | None:
        return None if value is None else _tool_uuid(value, field)

    def optional_sha(value: object, field: str) -> str | None:
        return None if value is None else _tool_sha(value, field)

    kind = event_kind if isinstance(event_kind, ToolExecutionSessionEventKind) else ToolExecutionSessionEventKind(event_kind)
    old = from_state if isinstance(from_state, ToolExecutionSessionState) else ToolExecutionSessionState(from_state)
    new = to_state if isinstance(to_state, ToolExecutionSessionState) else ToolExecutionSessionState(to_state)
    value = {
        "child_invocation_id": optional_uuid(child_invocation_id, "child_invocation_id"),
        "detail_code": None if detail_code is None else _tool_text(detail_code, "detail_code", 128),
        "event_id": _tool_uuid(event_id, "event_id"),
        "event_kind": kind.value,
        "from_state": old.value,
        "occurred_at": _tool_timestamp(occurred_at, "occurred_at"),
        "request_sha256": optional_sha(request_sha256, "request_sha256"),
        "result_sha256": optional_sha(result_sha256, "result_sha256"),
        "schema_version": TOOL_EXECUTION_SESSION_EVENT_SCHEMA_VERSION,
        "session_handle": _tool_uuid(session_handle, "session_handle"),
        "to_state": new.value,
    }
    return hashlib.sha256(
        b"harness-tool-execution-session-event-v1\x00"
        + canonicalize_tool_json(value, maximum_bytes=16_384).encode("utf-8")
    ).hexdigest()
