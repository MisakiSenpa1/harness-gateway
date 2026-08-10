"""Stable public contracts for accepted V1/V2.0 and candidate V2.1."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import keyword
import os
import re
import unicodedata
from dataclasses import InitVar, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from functools import wraps
from pathlib import Path, PurePosixPath
from typing import Callable, TypeAlias, cast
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
