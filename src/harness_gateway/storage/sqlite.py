"""Private SQLite connection, migration, and repository implementation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Callable, Iterator
from uuid import uuid4

from harness_gateway.core.contracts import (
    EVENT_SCHEMA_VERSION,
    MAX_CONTEXT_EVENT_CANDIDATES,
    MAX_MEMORY_AUDIT_PAYLOAD_BYTES,
    MAX_MEMORY_SEARCH_CANDIDATES,
    ContextSnapshot,
    ContextSnapshotError,
    ContextSnapshotFailure,
    ExactMemorySelection,
    HarnessEvent,
    HealthReport,
    InvalidParentEventError,
    InvalidParentTaskError,
    MemoryCapabilityError,
    MemoryCapabilityFailure,
    MemoryContextBuildRequest,
    MemoryContextRevision,
    MemoryContextSnapshot,
    MemoryAccessError,
    MemoryAccessFailure,
    MemoryCorruptionError,
    MemoryCorruptionFailure,
    MemoryLookupRequest,
    MemoryNoChangeError,
    MemoryNotFoundError,
    MemoryOperationContext,
    MemoryOptimisticConflictError,
    MemoryProvenance,
    MemoryRecord,
    MemoryRevision,
    MemoryRevisionLookupRequest,
    MemoryRevisionNotFoundError,
    MemorySelection,
    MemoryScope,
    MemorySearchCandidateLimitError,
    MemorySearchHit,
    MemorySearchRequest,
    MemorySearchResult,
    MemorySearchStateError,
    MemorySearchStateFailure,
    MemoryServiceError,
    MemoryValidationCode,
    MemoryValidationError,
    LexicalMemorySelection,
    CreateMemoryRequest,
    MigrationChecksumError,
    MigrationError,
    OptimisticConflictError,
    StorageClosedError,
    StorageError,
    SkillDescriptor,
    SkillContextBuildRequest,
    SkillContextSnapshot,
    SkillFailureCode,
    SkillOperationContext,
    SkillPermission,
    SkillRegistryBuild,
    SkillRegistryEntry,
    SkillRegistryError,
    SkillRegistryRefreshRequest,
    SkillScope,
    SkillSnapshotLookupRequest,
    SkillSourceObservation,
    SkillVersionLookupRequest,
    TaskNotFoundError,
    TaskRecord,
    TaskStatus,
    UpdateMemoryRequest,
    ValidationError,
    memory_content_sha256,
    memory_revision_sha256,
    skill_registry_build_id,
    skill_registry_entry_sort_key,
    skill_source_binding_id,
    skill_source_observation_id,
    validate_skill_root_id,
    validate_skill_sha256,
)
from harness_gateway.core.events import canonicalize_event_payload
from harness_gateway.memory.search import (
    _build_memory_match_expression,
    derive_memory_search_tokens,
)


DEFAULT_BUSY_TIMEOUT_MS = 5000
MAX_DATABASE_PATH_BYTES = 4096
_MIGRATION_NAME_PATTERN = re.compile(r"^(?P<version>\d{4})_[a-z0-9_]+\.sql$")
_CREATE_SCHEMA_OBJECT_PATTERN = re.compile(
    r"^CREATE (?:(?:UNIQUE|VIRTUAL) )?(?:TABLE|INDEX|TRIGGER) "
    r"(?P<name>[a-z0-9_]+)\b",
    re.IGNORECASE,
)
_MIGRATION_PACKAGE = "harness_gateway.storage.migrations"
_MEMORY_MIGRATION_VERSION = 2
_MEMORY_MIGRATION_NAME = "0002_memory.sql"
_SKILL_MIGRATION_VERSION = 3
_SKILL_MIGRATION_NAME = "0003_skill_snapshots.sql"
_MEMORY_FTS_PROBE_TABLE = "memory_fts5_capability_probe"
_MEMORY_CREATED_EVENT = "memory.created"
_MEMORY_UPDATED_EVENT = "memory.updated"
_SKILL_REGISTRY_BUILT_EVENT = "skill.registry_built"

_MEMORY_REQUIRED_TABLE_COLUMNS = {
    "memory_records": (
        "memory_id",
        "project_root",
        "scope",
        "scope_task_id",
        "origin_task_id",
        "origin_event_id",
        "provenance_actor",
        "source_label",
        "created_at",
        "current_version",
    ),
    "memory_revisions": (
        "memory_id",
        "version",
        "title",
        "body",
        "content_sha256",
        "revision_sha256",
        "revision_created_at",
    ),
    "memory_revision_tags": (
        "memory_id",
        "version",
        "ordinal",
        "normalized_tag",
    ),
    "memory_search_documents": (
        "search_document_id",
        "memory_id",
        "current_version",
        "title_tokens",
        "body_tokens",
        "tag_tokens",
        "cjk_tokens",
        "content_sha256",
        "revision_sha256",
    ),
    "memory_search_fts": (
        "title_tokens",
        "body_tokens",
        "tag_tokens",
        "cjk_tokens",
    ),
}

_MEMORY_REQUIRED_INDEX_COLUMNS = {
    "ux_harness_events_event_task": ("event_id", "task_id"),
    "idx_memory_records_scope": (
        "project_root",
        "scope",
        "scope_task_id",
        "memory_id",
    ),
    "idx_memory_records_origin_task": ("origin_task_id", "memory_id"),
    "idx_memory_records_origin_event": ("origin_event_id",),
    "idx_memory_revisions_created_memory": (
        "revision_created_at",
        "memory_id",
    ),
    "idx_memory_revision_tags_lookup": (
        "normalized_tag",
        "memory_id",
        "version",
    ),
}

_MEMORY_REQUIRED_TRIGGER_NAMES = frozenset(
    {
        "memory_records_validate_identity_insert",
        "memory_records_prevent_delete",
        "memory_records_protect_identity",
        "memory_revisions_validate_insert",
        "memory_revisions_prevent_update",
        "memory_revisions_prevent_delete",
        "memory_revision_tags_prevent_update",
        "memory_revision_tags_prevent_delete",
        "memory_records_validate_current_version_update",
        "memory_search_documents_fts_insert",
        "memory_search_documents_fts_delete",
        "memory_search_documents_fts_update",
    }
)

_MEMORY_REQUIRED_TRIGGER_TABLES = {
    "memory_records_validate_identity_insert": "memory_records",
    "memory_records_prevent_delete": "memory_records",
    "memory_records_protect_identity": "memory_records",
    "memory_revisions_validate_insert": "memory_revisions",
    "memory_revisions_prevent_update": "memory_revisions",
    "memory_revisions_prevent_delete": "memory_revisions",
    "memory_revision_tags_prevent_update": "memory_revision_tags",
    "memory_revision_tags_prevent_delete": "memory_revision_tags",
    "memory_records_validate_current_version_update": "memory_records",
    "memory_search_documents_fts_insert": "memory_search_documents",
    "memory_search_documents_fts_delete": "memory_search_documents",
    "memory_search_documents_fts_update": "memory_search_documents",
}

_MEMORY_REQUIRED_FOREIGN_KEYS = {
    "memory_records": frozenset(
        {
            (
                "memory_revisions",
                (("memory_id", "memory_id"), ("current_version", "version")),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "harness_events",
                (("origin_event_id", "event_id"), ("origin_task_id", "task_id")),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "tasks",
                (("origin_task_id", "task_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "tasks",
                (("scope_task_id", "task_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "memory_revisions": frozenset(
        {
            (
                "memory_records",
                (("memory_id", "memory_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "memory_revision_tags": frozenset(
        {
            (
                "memory_revisions",
                (("memory_id", "memory_id"), ("version", "version")),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "memory_search_documents": frozenset(
        {
            (
                "memory_revisions",
                (("memory_id", "memory_id"), ("current_version", "version")),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "memory_records",
                (("memory_id", "memory_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
}

_SKILL_REQUIRED_TABLE_COLUMNS = {
    "skill_snapshots": (
        "snapshot_id",
        "metadata_schema_version",
        "name",
        "version",
        "description",
        "scope",
        "source_relative_path",
        "canonical_metadata_json",
        "source_content_sha256",
        "markdown_content",
        "permission_count",
        "created_at",
    ),
    "skill_snapshot_permissions": (
        "snapshot_id",
        "ordinal",
        "permission",
    ),
    "skill_configured_roots": (
        "configured_root_id",
        "configured_root_sha256",
        "scope",
    ),
    "skill_source_bindings": (
        "source_binding_id",
        "configured_root_id",
        "configured_root_sha256",
        "scope",
        "project_root",
        "source_relative_path",
        "name",
        "version",
        "snapshot_id",
    ),
    "skill_source_observations": (
        "observation_id",
        "source_binding_id",
        "configuration_sha256",
        "first_observed_task_id",
        "first_observed_at",
    ),
    "skill_registry_builds": (
        "build_id",
        "configuration_sha256",
        "project_root",
        "root_count",
        "entry_count",
        "created_at",
        "origin_task_id",
        "origin_event_id",
    ),
    "skill_registry_build_roots": (
        "build_id",
        "ordinal",
        "configured_root_id",
        "configured_root_sha256",
        "scope",
    ),
    "skill_registry_build_entries": (
        "build_id",
        "ordinal",
        "observation_id",
    ),
}

_SKILL_REQUIRED_INDEX_COLUMNS = {
    "ux_skill_snapshots_reference": (
        "snapshot_id",
        "scope",
        "source_relative_path",
        "name",
        "version",
    ),
    "idx_skill_snapshots_order": (
        "scope",
        "source_relative_path",
        "name",
        "version",
        "snapshot_id",
    ),
    "idx_skill_snapshots_name_version": ("name", "version", "snapshot_id"),
    "idx_skill_snapshot_permissions_permission": (
        "permission",
        "snapshot_id",
        "ordinal",
    ),
    "ux_skill_configured_roots_identity": (
        "configured_root_id",
        "scope",
        "configured_root_sha256",
    ),
    "ux_skill_source_bindings_repository_identity": (
        "configured_root_id",
        "project_root",
        "source_relative_path",
        "name",
        "version",
    ),
    "ux_skill_source_bindings_administrator_identity": (
        "configured_root_id",
        "source_relative_path",
        "name",
        "version",
    ),
    "idx_skill_source_bindings_repository_public_version": (
        "project_root",
        "source_relative_path",
        "name",
        "version",
    ),
    "idx_skill_source_bindings_administrator_public_version": (
        "source_relative_path",
        "name",
        "version",
    ),
    "idx_skill_source_bindings_snapshot_access": (
        "snapshot_id",
        "scope",
        "project_root",
        "source_binding_id",
    ),
    "idx_skill_source_bindings_root_configuration": (
        "configured_root_id",
        "scope",
        "configured_root_sha256",
        "source_binding_id",
    ),
    "ux_skill_source_observations_configuration_binding": (
        "configuration_sha256",
        "source_binding_id",
    ),
    "idx_skill_source_observations_binding": (
        "source_binding_id",
        "observation_id",
    ),
    "idx_skill_source_observations_first_task": (
        "first_observed_task_id",
        "observation_id",
    ),
    "idx_skill_registry_builds_project": ("project_root", "build_id"),
    "idx_skill_registry_builds_origin_task": ("origin_task_id", "build_id"),
    "idx_skill_registry_build_roots_root": (
        "configured_root_id",
        "build_id",
        "ordinal",
    ),
    "idx_skill_registry_entries_observation": (
        "observation_id",
        "build_id",
        "ordinal",
    ),
}

_SKILL_UNIQUE_INDEX_NAMES = frozenset(
    {
        "ux_skill_snapshots_reference",
        "ux_skill_configured_roots_identity",
        "ux_skill_source_bindings_repository_identity",
        "ux_skill_source_bindings_administrator_identity",
        "ux_skill_source_observations_configuration_binding",
    }
)
_SKILL_PARTIAL_INDEX_NAMES = frozenset(
    {
        "ux_skill_source_bindings_repository_identity",
        "ux_skill_source_bindings_administrator_identity",
        "idx_skill_source_bindings_repository_public_version",
        "idx_skill_source_bindings_administrator_public_version",
    }
)

_SKILL_REQUIRED_TRIGGER_TABLES = {
    **{
        f"{table_name}_prevent_{event}": table_name
        for table_name in _SKILL_REQUIRED_TABLE_COLUMNS
        for event in ("update", "delete")
    },
    "skill_snapshot_permissions_validate_insert": "skill_snapshot_permissions",
    "skill_configured_roots_validate_insert": "skill_configured_roots",
    "skill_source_bindings_validate_insert": "skill_source_bindings",
    "skill_source_observations_validate_insert": "skill_source_observations",
    "skill_registry_builds_validate_insert": "skill_registry_builds",
    "skill_registry_build_roots_validate_insert": "skill_registry_build_roots",
    "skill_registry_build_entries_validate_insert": "skill_registry_build_entries",
}
_SKILL_REQUIRED_TRIGGER_NAMES = frozenset(_SKILL_REQUIRED_TRIGGER_TABLES)

_SKILL_REQUIRED_FOREIGN_KEYS = {
    "skill_snapshots": frozenset(),
    "skill_snapshot_permissions": frozenset(
        {
            (
                "skill_snapshots",
                (("snapshot_id", "snapshot_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "skill_configured_roots": frozenset(),
    "skill_source_bindings": frozenset(
        {
            (
                "skill_configured_roots",
                (
                    ("configured_root_id", "configured_root_id"),
                    ("scope", "scope"),
                    ("configured_root_sha256", "configured_root_sha256"),
                ),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "skill_snapshots",
                (
                    ("snapshot_id", "snapshot_id"),
                    ("scope", "scope"),
                    ("source_relative_path", "source_relative_path"),
                    ("name", "name"),
                    ("version", "version"),
                ),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "skill_source_observations": frozenset(
        {
            (
                "skill_source_bindings",
                (("source_binding_id", "source_binding_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "tasks",
                (("first_observed_task_id", "task_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "skill_registry_builds": frozenset(
        {
            (
                "tasks",
                (("origin_task_id", "task_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "harness_events",
                (
                    ("origin_event_id", "event_id"),
                    ("origin_task_id", "task_id"),
                ),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "skill_registry_build_roots": frozenset(
        {
            (
                "skill_registry_builds",
                (("build_id", "build_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "skill_configured_roots",
                (
                    ("configured_root_id", "configured_root_id"),
                    ("scope", "scope"),
                    ("configured_root_sha256", "configured_root_sha256"),
                ),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "skill_registry_build_entries": frozenset(
        {
            (
                "skill_registry_builds",
                (("build_id", "build_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "skill_source_observations",
                (("observation_id", "observation_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
}

_SCHEMA_MIGRATIONS_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY CHECK (version > 0),
    name TEXT NOT NULL UNIQUE
        CHECK (length(CAST(name AS BLOB)) BETWEEN 1 AND 255),
    checksum TEXT NOT NULL
        CHECK (length(checksum) = 64),
    applied_at TEXT NOT NULL
        CHECK (length(CAST(applied_at AS BLOB)) BETWEEN 1 AND 32)
)
"""


@dataclass(frozen=True, slots=True)
class _Migration:
    version: int
    name: str
    sql: str
    checksum: str


@dataclass(frozen=True, slots=True)
class _StoredSkillObservation:
    observation: SkillSourceObservation
    source_binding_id: str
    configured_root_sha256: str
    descriptor: SkillDescriptor


def _utc_timestamp() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _canonical_schema_sql(value: str) -> str:
    canonical = value.strip()
    if canonical.endswith(";"):
        canonical = canonical[:-1].rstrip()
    return canonical


def _sql_statements(script: str) -> tuple[str, ...]:
    statements: list[str] = []
    buffer: list[str] = []
    for character in script:
        buffer.append(character)
        if character != ";":
            continue
        statement = "".join(buffer)
        if sqlite3.complete_statement(statement):
            statements.append(statement)
            buffer.clear()
    if "".join(buffer).strip():
        raise MigrationError("migration contains an incomplete SQL statement")
    return tuple(statements)


def _memory_schema_definitions(script: str) -> dict[str, str]:
    required_names = frozenset(_MEMORY_REQUIRED_TABLE_COLUMNS) | frozenset(
        _MEMORY_REQUIRED_INDEX_COLUMNS
    ) | _MEMORY_REQUIRED_TRIGGER_NAMES
    definitions: dict[str, str] = {}
    for statement in _sql_statements(script):
        canonical = _canonical_schema_sql(statement)
        match = _CREATE_SCHEMA_OBJECT_PATTERN.match(canonical)
        if match is None:
            continue
        name = match.group("name").lower()
        if name not in required_names:
            continue
        if name in definitions:
            raise MigrationError(f"memory migration defines {name} more than once")
        definitions[name] = canonical
    if frozenset(definitions) != required_names:
        raise MigrationError("memory migration does not define the exact schema objects")
    return definitions


def _skill_schema_definitions(script: str) -> dict[str, str]:
    required_names = frozenset(_SKILL_REQUIRED_TABLE_COLUMNS) | frozenset(
        _SKILL_REQUIRED_INDEX_COLUMNS
    ) | _SKILL_REQUIRED_TRIGGER_NAMES
    definitions: dict[str, str] = {}
    for statement in _sql_statements(script):
        canonical = _canonical_schema_sql(statement)
        match = _CREATE_SCHEMA_OBJECT_PATTERN.match(canonical)
        if match is None:
            continue
        name = match.group("name").lower()
        if name not in required_names:
            continue
        if name in definitions:
            raise MigrationError(f"skill migration defines {name} more than once")
        definitions[name] = canonical
    if frozenset(definitions) != required_names:
        raise MigrationError("skill migration does not define the exact schema objects")
    return definitions


def _canonical_skill_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


_SKILL_SEMVER_PATTERN = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


def _skill_semver_order_key(value: str) -> tuple[object, ...]:
    if len(value.encode("ascii")) > 64:
        raise ValueError("skill version is too long")
    match = _SKILL_SEMVER_PATTERN.fullmatch(value)
    if match is None:
        raise ValueError("skill version is not canonical SemVer")
    prerelease = match.group(4)
    identifiers: tuple[tuple[int, object], ...]
    if prerelease is None:
        identifiers = ()
        release_rank = 1
    else:
        parsed: list[tuple[int, object]] = []
        for identifier in prerelease.split("."):
            if identifier.isdigit():
                if len(identifier) > 1 and identifier.startswith("0"):
                    raise ValueError("numeric prerelease identifier has a leading zero")
                parsed.append((0, int(identifier)))
            else:
                parsed.append((1, identifier.encode("ascii")))
        identifiers = tuple(parsed)
        release_rank = 0
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
        release_rank,
        identifiers,
    )


def _skill_descriptor_order_key(
    scope: str,
    source_relative_path: str,
    name: str,
    version: str,
    snapshot_id: str,
) -> tuple[object, ...]:
    return (
        0 if scope == "repository" else 1,
        source_relative_path.encode("utf-8"),
        name.encode("utf-8"),
        _skill_semver_order_key(version),
        version.encode("ascii"),
        snapshot_id.encode("ascii"),
    )


def _normalize_path(value: object, field: str) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise ValidationError(field, "must be a filesystem path")
    raw_value = os.fspath(value)
    if not isinstance(raw_value, str):
        raise ValidationError(field, "must be a text filesystem path")
    if not raw_value.strip():
        raise ValidationError(field, "must not be empty")
    if "\x00" in raw_value:
        raise ValidationError(field, "must not contain NUL characters")
    try:
        normalized = Path(raw_value).resolve(strict=False)
        path_size = len(str(normalized).encode("utf-8"))
    except (OSError, RuntimeError, UnicodeEncodeError) as exc:
        raise ValidationError(field, "could not be normalized as UTF-8 text") from exc
    if path_size > MAX_DATABASE_PATH_BYTES:
        raise ValidationError(
            field,
            f"must be at most {MAX_DATABASE_PATH_BYTES} UTF-8 bytes after normalization",
        )
    return normalized


class SQLiteStorage:
    """Own one SQLite connection and task/event/context/memory repositories."""

    def __init__(
        self,
        database_path: str | os.PathLike[str],
        *,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
        migration_directory: str | os.PathLike[str] | None = None,
    ) -> None:
        if (
            isinstance(busy_timeout_ms, bool)
            or not isinstance(busy_timeout_ms, int)
            or busy_timeout_ms < 1
            or busy_timeout_ms > 60_000
        ):
            raise ValidationError(
                "busy_timeout_ms", "must be an integer from 1 to 60000"
            )
        self._database_path = _normalize_path(database_path, "database_path")
        self._busy_timeout_ms = busy_timeout_ms
        self._migration_directory = (
            _normalize_path(migration_directory, "migration_directory")
            if migration_directory is not None
            else None
        )
        self._connection: sqlite3.Connection | None = None
        self._journal_mode: str | None = None
        self._memory_search_ready = False
        self._skill_repository_ready = False
        self._memory_failure_injector: Callable[[str], None] | None = None
        self._skill_failure_injector: Callable[[str], None] | None = None

    @property
    def database_path(self) -> str:
        """Return the normalized database path without exposing a connection."""

        return str(self._database_path)

    def initialize(self) -> None:
        """Open, configure, verify, and idempotently migrate the database."""

        try:
            self._memory_search_ready = False
            self._skill_repository_ready = False
            if self._connection is None:
                self._database_path.parent.mkdir(parents=True, exist_ok=True)
                connection = sqlite3.connect(
                    str(self._database_path),
                    timeout=self._busy_timeout_ms / 1000,
                    isolation_level=None,
                )
                connection.row_factory = sqlite3.Row
                self._connection = connection
                self._configure_connection()
            self._ensure_schema_migrations_table()
            migrations = self._discover_migrations()
            memory_migration = next(
                (
                    migration
                    for migration in migrations
                    if migration.version == _MEMORY_MIGRATION_VERSION
                    and migration.name == _MEMORY_MIGRATION_NAME
                ),
                None,
            )
            memory_schema_definitions = (
                _memory_schema_definitions(memory_migration.sql)
                if memory_migration is not None
                else None
            )
            skill_migration = next(
                (
                    migration
                    for migration in migrations
                    if migration.version == _SKILL_MIGRATION_VERSION
                    and migration.name == _SKILL_MIGRATION_NAME
                ),
                None,
            )
            skill_schema_definitions = (
                _skill_schema_definitions(skill_migration.sql)
                if skill_migration is not None
                else None
            )
            if memory_migration is not None:
                self._probe_memory_fts5()
            memory_migration_applied, skill_migration_applied = (
                self._verify_and_apply_migrations(
                    migrations,
                    memory_schema_definitions,
                    skill_schema_definitions,
                )
            )
            if memory_schema_definitions is not None:
                if not memory_migration_applied:
                    with self._transaction() as transaction:
                        self._verify_memory_search_readiness(
                            transaction,
                            memory_schema_definitions,
                        )
                self._memory_search_ready = True
            if skill_schema_definitions is not None:
                if not skill_migration_applied:
                    with self._transaction() as transaction:
                        self._verify_skill_repository_readiness(
                            transaction,
                            skill_schema_definitions,
                        )
                self._skill_repository_ready = True
        except (MigrationError, MemoryServiceError, StorageError, ValidationError):
            self.close()
            raise
        except (OSError, sqlite3.Error) as exc:
            self.close()
            raise StorageError("database initialization failed") from exc

    def close(self) -> None:
        """Idempotently close the owned connection."""

        connection = self._connection
        self._connection = None
        self._journal_mode = None
        self._memory_search_ready = False
        self._skill_repository_ready = False
        if connection is not None:
            connection.close()

    def __enter__(self) -> SQLiteStorage:
        self.initialize()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def schema_version(self) -> int:
        connection = self._require_connection()
        try:
            row = connection.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations"
            ).fetchone()
        except sqlite3.Error as exc:
            raise StorageError("database schema version query failed") from exc
        if row is None:
            raise StorageError("database schema version query returned no row")
        return int(row["version"])

    def journal_mode(self) -> str:
        self._require_connection()
        if self._journal_mode is None:
            raise StorageError("database journal mode is unavailable")
        return self._journal_mode

    def health_report(self, application_version: str) -> HealthReport:
        connection = self._require_connection()
        try:
            row = connection.execute("SELECT 1 AS reachable").fetchone()
        except sqlite3.Error as exc:
            raise StorageError("database health query failed") from exc
        reachable = row is not None and int(row["reachable"]) == 1
        return HealthReport(
            application_version=application_version,
            database_schema_version=self.schema_version(),
            database_reachable=reachable,
            journal_mode=self.journal_mode(),
        )

    def create_task(
        self,
        task: TaskRecord,
        *,
        event_id: str,
        event_type: str,
        actor: str,
        trace_id: str,
        payload_json: str,
    ) -> TaskRecord:
        self._require_connection()
        try:
            with self._transaction() as transaction:
                if task.parent_task_id is not None:
                    parent = transaction.execute(
                        "SELECT 1 FROM tasks WHERE task_id = ?",
                        (task.parent_task_id,),
                    ).fetchone()
                    if parent is None:
                        raise InvalidParentTaskError(task.parent_task_id)
                transaction.execute(
                    """
                    INSERT INTO tasks (
                        task_id, workspace_root, title, objective, parent_task_id,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        task.task_id,
                        task.workspace_root,
                        task.title,
                        task.objective,
                        task.parent_task_id,
                        task.status.value,
                        task.version,
                        task.created_at,
                        task.updated_at,
                    ),
                )
                self._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=task.task_id,
                    event_type=event_type,
                    actor=actor,
                    trace_id=trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=task.created_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
        except InvalidParentTaskError:
            raise
        except sqlite3.Error as exc:
            raise StorageError("task creation transaction failed") from exc
        return task

    def get_task(self, task_id: str) -> TaskRecord:
        connection = self._require_connection()
        try:
            row = connection.execute(
                """
                SELECT task_id, workspace_root, title, objective, parent_task_id,
                       status, version, created_at, updated_at
                FROM tasks
                WHERE task_id = ?
                """,
                (task_id,),
            ).fetchone()
        except sqlite3.Error as exc:
            raise StorageError("task lookup failed") from exc
        if row is None:
            raise TaskNotFoundError(task_id)
        return self._task_from_row(row)

    def read_context_snapshot(self, task_id: str) -> ContextSnapshot:
        """Read one task and its bounded event prefix in one read transaction."""

        self._require_connection()
        try:
            with self._read_transaction() as transaction:
                task_row = transaction.execute(
                    """
                    SELECT task_id, workspace_root, title, objective, parent_task_id,
                           status, version, created_at, updated_at
                    FROM tasks
                    WHERE task_id = ?
                    """,
                    (task_id,),
                ).fetchone()
                if task_row is None:
                    raise TaskNotFoundError(task_id)
                try:
                    task = self._context_task_from_row(task_row)
                except StorageError as exc:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.MALFORMED_TASK,
                    ) from exc

                aggregate = transaction.execute(
                    """
                    SELECT COUNT(*) AS total_event_count,
                           COALESCE(MAX(sequence), 0) AS event_watermark
                    FROM harness_events
                    WHERE task_id = ?
                    """,
                    (task_id,),
                ).fetchone()
                if aggregate is None:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_TOTAL,
                    )
                try:
                    total_event_count = int(aggregate["total_event_count"])
                    event_watermark = int(aggregate["event_watermark"])
                except (IndexError, KeyError, TypeError, ValueError) as exc:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_TOTAL,
                    ) from exc

                event_rows = transaction.execute(
                    """
                    SELECT sequence, event_id, task_id, event_type, actor, trace_id,
                           parent_event_id, payload_json, occurred_at, schema_version
                    FROM harness_events
                    WHERE task_id = ?
                    ORDER BY sequence ASC
                    LIMIT ?
                    """,
                    (task_id, MAX_CONTEXT_EVENT_CANDIDATES + 1),
                ).fetchall()
                try:
                    events = tuple(
                        self._context_event_from_row(row) for row in event_rows
                    )
                except StorageError as exc:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.MALFORMED_EVENT,
                    ) from exc

                expected_rows = min(
                    total_event_count,
                    MAX_CONTEXT_EVENT_CANDIDATES + 1,
                )
                if total_event_count < 0 or len(events) != expected_rows:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_EVENT_ROWS,
                    )
                if total_event_count == 0:
                    if event_watermark != 0:
                        raise ContextSnapshotError(
                            task_id,
                            ContextSnapshotFailure.INCONSISTENT_WATERMARK,
                        )
                else:
                    previous_sequence = 0
                    for event in events:
                        if event.task_id != task_id:
                            raise ContextSnapshotError(
                                task_id,
                                ContextSnapshotFailure.INCONSISTENT_TASK_REFERENCE,
                            )
                        if event.sequence <= previous_sequence:
                            raise ContextSnapshotError(
                                task_id,
                                ContextSnapshotFailure.INCONSISTENT_EVENT_ORDER,
                            )
                        previous_sequence = event.sequence
                    if total_event_count <= MAX_CONTEXT_EVENT_CANDIDATES + 1:
                        if previous_sequence != event_watermark:
                            raise ContextSnapshotError(
                                task_id,
                                ContextSnapshotFailure.INCONSISTENT_WATERMARK,
                            )
                    elif previous_sequence >= event_watermark:
                        raise ContextSnapshotError(
                            task_id,
                            ContextSnapshotFailure.INCONSISTENT_WATERMARK,
                        )

                try:
                    return ContextSnapshot(
                        task=task,
                        event_watermark=event_watermark,
                        total_event_count=total_event_count,
                        events=events,
                    )
                except ValidationError as exc:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_EVENT_ROWS,
                    ) from exc
        except (ContextSnapshotError, TaskNotFoundError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("context snapshot query failed") from exc

    def read_memory_context_snapshot(
        self,
        request: MemoryContextBuildRequest,
    ) -> MemoryContextSnapshot:
        """Read task, events, and one explicit memory selection atomically."""

        self._require_memory_repository_ready()
        if not isinstance(request, MemoryContextBuildRequest):
            raise ValidationError(
                "request", "must be MemoryContextBuildRequest"
            )
        try:
            with self._read_transaction() as transaction:
                operation = request.operation
                self._validate_memory_operation_task(transaction, operation)
                context = self._read_context_snapshot_in_transaction(
                    transaction,
                    operation.operation_task_id,
                )

                selected, candidate_count = (
                    self._select_memory_context_in_transaction(
                        transaction,
                        operation,
                        request.selection,
                    )
                )

                return MemoryContextSnapshot(
                    operation=operation,
                    selection=request.selection,
                    context=context,
                    selected_revisions=selected,
                    lexical_candidate_count=candidate_count,
                )
        except (
            ContextSnapshotError,
            MemoryServiceError,
            StorageError,
            ValidationError,
        ):
            raise
        except sqlite3.Error as exc:
            raise StorageError("memory context snapshot query failed") from exc

    def read_skill_context_snapshot(
        self,
        request: SkillContextBuildRequest,
    ) -> SkillContextSnapshot:
        """Read task/events, optional memories, and exact skills atomically."""

        self._require_skill_repository_ready()
        if not isinstance(request, SkillContextBuildRequest):
            raise ValidationError(
                "request",
                "must be SkillContextBuildRequest",
            )
        if request.memory_selection is not None:
            self._require_memory_repository_ready()
        try:
            with self._read_transaction() as transaction:
                self._validate_skill_operation_task(
                    transaction,
                    request.operation,
                )
                context = self._read_context_snapshot_in_transaction(
                    transaction,
                    request.operation.operation_task_id,
                )
                memory_operation = MemoryOperationContext(
                    operation_task_id=request.operation.operation_task_id,
                    project_root=request.operation.project_root,
                    actor=request.operation.actor,
                    trace_id=request.operation.trace_id,
                )
                selected_memory, candidate_count = (
                    self._select_memory_context_in_transaction(
                        transaction,
                        memory_operation,
                        request.memory_selection,
                    )
                )
                build, _ = self._load_skill_registry_build_state(
                    transaction,
                    request.build_id,
                )
                if build.project_root != request.operation.project_root:
                    raise SkillRegistryError(
                        SkillFailureCode.SCOPE_ACCESS_DENIED,
                        "skill registry build belongs to another project",
                    )
                entries_by_observation = {
                    entry.source_observation_id: entry for entry in build.entries
                }
                selected_skills: list[SkillRegistryEntry] = []
                for reference in request.skill_references:
                    entry = entries_by_observation.get(
                        reference.source_observation_id
                    )
                    if entry is None:
                        raise SkillRegistryError(
                            SkillFailureCode.INVALID_EXACT_SELECTION,
                            "skill reference is not a member of the named build",
                        )
                    descriptor = entry.descriptor
                    if (
                        descriptor.scope not in request.enabled_skill_scopes
                        or entry.configured_root_id
                        != reference.configured_root_id
                        or descriptor.snapshot_id != reference.snapshot_id
                    ):
                        raise SkillRegistryError(
                            SkillFailureCode.INVALID_EXACT_SELECTION,
                            "skill reference does not match exact build membership",
                        )
                    if (
                        descriptor.source_content_sha256
                        != reference.source_content_sha256
                    ):
                        raise SkillRegistryError(
                            SkillFailureCode.SNAPSHOT_DIGEST_MISMATCH,
                            "skill reference source digest differs",
                        )
                    selected_skills.append(entry)
                return SkillContextSnapshot(
                    operation=request.operation,
                    memory_selection=request.memory_selection,
                    build_id=request.build_id,
                    enabled_skill_scopes=request.enabled_skill_scopes,
                    skill_references=request.skill_references,
                    context=context,
                    selected_memory_revisions=selected_memory,
                    lexical_memory_candidate_count=candidate_count,
                    registry_build=build,
                    selected_skill_entries=tuple(selected_skills),
                )
        except (
            ContextSnapshotError,
            MemoryServiceError,
            SkillRegistryError,
            StorageError,
            ValidationError,
        ):
            raise
        except sqlite3.Error as exc:
            raise StorageError("skill context snapshot query failed") from exc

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
    ) -> TaskRecord:
        self._require_connection()
        try:
            with self._transaction() as transaction:
                row = transaction.execute(
                    """
                    SELECT task_id, workspace_root, title, objective, parent_task_id,
                           status, version, created_at, updated_at
                    FROM tasks
                    WHERE task_id = ?
                    """,
                    (task_id,),
                ).fetchone()
                if row is None:
                    raise TaskNotFoundError(task_id)
                current = self._task_from_row(row)
                if current.version != expected_version:
                    raise OptimisticConflictError(
                        task_id, expected_version, current.version
                    )
                if current.status is not source_status:
                    raise StorageError(
                        "task status changed without a matching version increment"
                    )

                updated = replace(
                    current,
                    status=target_status,
                    version=current.version + 1,
                    updated_at=updated_at,
                )
                cursor = transaction.execute(
                    """
                    UPDATE tasks
                    SET status = ?, version = ?, updated_at = ?
                    WHERE task_id = ? AND version = ? AND status = ?
                    """,
                    (
                        updated.status.value,
                        updated.version,
                        updated.updated_at,
                        task_id,
                        expected_version,
                        source_status.value,
                    ),
                )
                if cursor.rowcount != 1:
                    raise StorageError("task transition did not update exactly one row")
                self._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=task_id,
                    event_type=event_type,
                    actor=actor,
                    trace_id=trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=updated_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                return updated
        except (OptimisticConflictError, StorageError, TaskNotFoundError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("task transition transaction failed") from exc

    def append_event(
        self,
        *,
        event_id: str,
        task_id: str,
        event_type: str,
        actor: str,
        trace_id: str,
        parent_event_id: str | None,
        payload_json: str,
        occurred_at: str,
        schema_version: int,
    ) -> HarnessEvent:
        self._require_connection()
        try:
            with self._transaction() as transaction:
                task = transaction.execute(
                    "SELECT 1 FROM tasks WHERE task_id = ?", (task_id,)
                ).fetchone()
                if task is None:
                    raise TaskNotFoundError(task_id)
                if parent_event_id is not None:
                    parent = transaction.execute(
                        "SELECT 1 FROM harness_events WHERE event_id = ?",
                        (parent_event_id,),
                    ).fetchone()
                    if parent is None:
                        raise InvalidParentEventError(parent_event_id)
                return self._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=task_id,
                    event_type=event_type,
                    actor=actor,
                    trace_id=trace_id,
                    parent_event_id=parent_event_id,
                    payload_json=payload_json,
                    occurred_at=occurred_at,
                    schema_version=schema_version,
                )
        except (InvalidParentEventError, TaskNotFoundError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("event append transaction failed") from exc

    def query_events(
        self,
        *,
        task_id: str | None,
        event_type: str | None,
        trace_id: str | None,
        after_sequence: int,
        limit: int,
    ) -> list[HarnessEvent]:
        connection = self._require_connection()
        clauses = ["sequence > ?"]
        parameters: list[object] = [after_sequence]
        if task_id is not None:
            clauses.append("task_id = ?")
            parameters.append(task_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            parameters.append(event_type)
        if trace_id is not None:
            clauses.append("trace_id = ?")
            parameters.append(trace_id)
        parameters.append(limit)
        query = f"""
            SELECT sequence, event_id, task_id, event_type, actor, trace_id,
                   parent_event_id, payload_json, occurred_at, schema_version
            FROM harness_events
            WHERE {' AND '.join(clauses)}
            ORDER BY sequence ASC
            LIMIT ?
        """
        try:
            rows = connection.execute(query, parameters).fetchall()
        except sqlite3.Error as exc:
            raise StorageError("event query failed") from exc
        return [self._event_from_row(row) for row in rows]

    def persist_skill_registry_build(
        self,
        request: SkillRegistryRefreshRequest,
        prepared_registry: object,
        source_revalidator: Callable[[], None],
        *,
        event_id_factory: Callable[[], object] | None = None,
        timestamp_factory: Callable[[], str] | None = None,
    ) -> SkillRegistryBuild:
        """Persist or verify one immutable build after one exact source recheck."""

        self._require_skill_repository_ready()
        if not isinstance(request, SkillRegistryRefreshRequest):
            raise ValidationError("request", "must be SkillRegistryRefreshRequest")
        try:
            from harness_gateway.skills.loader import PreparedSkillRegistry
        except ImportError as exc:  # pragma: no cover - packaging corruption
            raise StorageError("skill loader contracts are unavailable") from exc
        if not isinstance(prepared_registry, PreparedSkillRegistry):
            raise ValidationError(
                "prepared_registry",
                "must be PreparedSkillRegistry",
            )
        if not callable(source_revalidator):
            raise ValidationError("source_revalidator", "must be callable")
        if event_id_factory is not None and not callable(event_id_factory):
            raise ValidationError("event_id_factory", "must be callable")
        if timestamp_factory is not None and not callable(timestamp_factory):
            raise ValidationError("timestamp_factory", "must be callable")

        operation = request.operation
        if not 1 <= len(prepared_registry.roots) <= 32:
            raise SkillRegistryError(
                SkillFailureCode.INVALID_CONTRACT,
                "prepared skill root manifest is outside its bound",
            )
        if len(prepared_registry.sources) > 256:
            raise SkillRegistryError(
                SkillFailureCode.INVALID_CONTRACT,
                "prepared skill membership is outside its bound",
            )
        validate_skill_sha256(
            prepared_registry.configuration_sha256,
            "configuration_sha256",
        )
        for root in prepared_registry.roots:
            validate_skill_root_id(root.configured_root_id)
            validate_skill_sha256(
                root.configured_root_sha256,
                "configured_root_sha256",
            )
            if not isinstance(root.scope, SkillScope):
                raise SkillRegistryError(
                    SkillFailureCode.INVALID_CONTRACT,
                    "prepared skill root has an invalid scope",
                )
        root_manifest = tuple(
            (
                root.configured_root_id,
                root.configured_root_sha256,
                root.scope,
            )
            for root in prepared_registry.roots
        )
        expected_root_order = tuple(
            sorted(
                root_manifest,
                key=lambda item: (
                    0 if item[2] is SkillScope.REPOSITORY else 1,
                    item[0].encode("utf-8"),
                ),
            )
        )
        if root_manifest != expected_root_order or len(
            {item[0] for item in root_manifest}
        ) != len(root_manifest):
            raise SkillRegistryError(
                SkillFailureCode.INVALID_CONTRACT,
                "prepared skill root manifest is not canonical",
            )
        expected_configuration_sha256 = hashlib.sha256(
            _canonical_skill_json(
                {
                    "roots": [
                        {
                            "configured_root_id": item[0],
                            "configured_root_sha256": item[1],
                            "scope": item[2].value,
                        }
                        for item in root_manifest
                    ],
                    "schema_version": 1,
                }
            ).encode("utf-8")
        ).hexdigest()
        if (
            prepared_registry.configuration_sha256
            != expected_configuration_sha256
        ):
            raise SkillRegistryError(
                SkillFailureCode.BUILD_DIGEST_MISMATCH,
                "prepared skill configuration digest differs from its roots",
            )
        roots_by_id = {item[0]: item for item in root_manifest}

        prepared_sources: list[
            tuple[object, str, str, SkillRegistryEntry]
        ] = []
        prepared_public_identities: dict[
            tuple[SkillScope, str, str, str], SkillDescriptor
        ] = {}
        for source in prepared_registry.sources:
            descriptor = source.descriptor
            if not isinstance(descriptor, SkillDescriptor):
                raise SkillRegistryError(
                    SkillFailureCode.INVALID_CONTRACT,
                    "prepared skill source has no valid descriptor",
                )
            root = roots_by_id.get(source.configured_root_id)
            if root is None or root != (
                source.configured_root_id,
                source.configured_root_sha256,
                descriptor.scope,
            ):
                raise SkillRegistryError(
                    SkillFailureCode.INVALID_CONTRACT,
                    "prepared skill source root identity differs",
                )
            project_root = (
                operation.project_root
                if descriptor.scope is SkillScope.REPOSITORY
                else None
            )
            binding_id = skill_source_binding_id(
                configured_root_id=source.configured_root_id,
                scope=descriptor.scope,
                project_root=project_root,
                source_relative_path=descriptor.source_relative_path,
                name=descriptor.name,
                version=descriptor.version,
            )
            observation_id = skill_source_observation_id(
                configuration_sha256=prepared_registry.configuration_sha256,
                source_binding_id=binding_id,
            )
            entry = SkillRegistryEntry(
                descriptor=descriptor,
                configured_root_id=source.configured_root_id,
                source_observation_id=observation_id,
            )
            public_identity = (
                descriptor.scope,
                descriptor.source_relative_path,
                descriptor.name,
                descriptor.version,
            )
            previous_descriptor = prepared_public_identities.setdefault(
                public_identity,
                descriptor,
            )
            if previous_descriptor is not descriptor:
                code = (
                    SkillFailureCode.DUPLICATE_IDENTITY
                    if previous_descriptor == descriptor
                    else SkillFailureCode.SAME_VERSION_DIFFERENT_CONTENT
                )
                raise SkillRegistryError(
                    code,
                    "prepared skill build contains a conflicting public identity",
                )
            prepared_sources.append((source, binding_id, observation_id, entry))
        entries = tuple(item[3] for item in prepared_sources)
        entry_keys = tuple(skill_registry_entry_sort_key(entry) for entry in entries)
        if entry_keys != tuple(sorted(entry_keys)) or len(set(entry_keys)) != len(
            entry_keys
        ):
            raise SkillRegistryError(
                SkillFailureCode.DUPLICATE_IDENTITY,
                "prepared skill entries are not uniquely ordered",
            )
        if len({entry.source_observation_id for entry in entries}) != len(entries) or len(
            {entry.descriptor.snapshot_id for entry in entries}
        ) != len(entries):
            raise SkillRegistryError(
                SkillFailureCode.DUPLICATE_IDENTITY,
                "prepared skill membership repeats an immutable identity",
            )
        build_id = skill_registry_build_id(
            configuration_sha256=prepared_registry.configuration_sha256,
            project_root=operation.project_root,
            observation_ids=tuple(entry.source_observation_id for entry in entries),
        )

        try:
            with self._transaction() as transaction:
                source_revalidator()
                self._inject_skill_failure("skill.revalidate")
                self._validate_skill_operation_task(transaction, operation)
                self._inject_skill_failure("skill.operation_task")

                existing_build_row = transaction.execute(
                    "SELECT 1 FROM skill_registry_builds WHERE build_id = ?",
                    (build_id,),
                ).fetchone()
                if existing_build_row is not None:
                    existing, stored_roots = self._load_skill_registry_build_state(
                        transaction,
                        build_id,
                    )
                    if (
                        existing.configuration_sha256
                        != prepared_registry.configuration_sha256
                        or existing.project_root != operation.project_root
                        or existing.entries != entries
                        or stored_roots != root_manifest
                    ):
                        raise SkillRegistryError(
                            SkillFailureCode.BUILD_CORRUPTION,
                            "persisted skill build differs from its identity",
                        )
                    return existing

                missing_snapshots: set[str] = set()
                missing_roots: set[str] = set()
                missing_bindings: set[str] = set()
                missing_observations: set[str] = set()

                for root_id, root_digest, root_scope in root_manifest:
                    root_row = transaction.execute(
                        """
                        SELECT configured_root_sha256, scope
                        FROM skill_configured_roots
                        WHERE configured_root_id = ?
                        """,
                        (root_id,),
                    ).fetchone()
                    if root_row is None:
                        missing_roots.add(root_id)
                    elif (
                        self._require_skill_row_text(
                            root_row,
                            "configured_root_sha256",
                        ),
                        self._require_skill_row_text(root_row, "scope"),
                    ) != (root_digest, root_scope.value):
                        raise SkillRegistryError(
                            SkillFailureCode.ROOT_ID_REUSED,
                            "configured skill root ID has another immutable identity",
                        )

                for source, binding_id, observation_id, entry in prepared_sources:
                    descriptor = entry.descriptor
                    snapshot_row = transaction.execute(
                        "SELECT 1 FROM skill_snapshots WHERE snapshot_id = ?",
                        (descriptor.snapshot_id,),
                    ).fetchone()
                    if snapshot_row is None:
                        missing_snapshots.add(descriptor.snapshot_id)
                    elif self._load_skill_descriptor(
                        transaction,
                        descriptor.snapshot_id,
                    ) != descriptor:
                        raise SkillRegistryError(
                            SkillFailureCode.SNAPSHOT_CORRUPTION,
                            "persisted skill snapshot differs from its identity",
                        )

                    root_id = source.configured_root_id
                    root_row = transaction.execute(
                        """
                        SELECT configured_root_sha256, scope
                        FROM skill_configured_roots
                        WHERE configured_root_id = ?
                        """,
                        (root_id,),
                    ).fetchone()
                    expected_root = (
                        source.configured_root_sha256,
                        descriptor.scope.value,
                    )
                    if root_row is None:
                        missing_roots.add(root_id)
                    elif (
                        self._require_skill_row_text(
                            root_row,
                            "configured_root_sha256",
                        ),
                        self._require_skill_row_text(root_row, "scope"),
                    ) != expected_root:
                        raise SkillRegistryError(
                            SkillFailureCode.ROOT_ID_REUSED,
                            "configured skill root ID has another immutable identity",
                        )

                    project_root = (
                        operation.project_root
                        if descriptor.scope is SkillScope.REPOSITORY
                        else None
                    )
                    binding_row = transaction.execute(
                        """
                        SELECT configured_root_id, configured_root_sha256, scope,
                               project_root, source_relative_path, name, version,
                               snapshot_id
                        FROM skill_source_bindings
                        WHERE source_binding_id = ?
                        """,
                        (binding_id,),
                    ).fetchone()
                    expected_binding = (
                        source.configured_root_id,
                        source.configured_root_sha256,
                        descriptor.scope.value,
                        project_root,
                        descriptor.source_relative_path,
                        descriptor.name,
                        descriptor.version,
                        descriptor.snapshot_id,
                    )
                    if binding_row is None:
                        conflicting = self._find_skill_public_version_snapshot(
                            transaction,
                            descriptor.scope,
                            project_root,
                            descriptor.source_relative_path,
                            descriptor.name,
                            descriptor.version,
                        )
                        if conflicting is not None and conflicting != descriptor.snapshot_id:
                            raise SkillRegistryError(
                                SkillFailureCode.SAME_VERSION_DIFFERENT_CONTENT,
                                "skill source version already has different content",
                            )
                        missing_bindings.add(binding_id)
                    else:
                        actual_binding = (
                            self._require_skill_row_text(
                                binding_row,
                                "configured_root_id",
                            ),
                            self._require_skill_row_text(
                                binding_row, "configured_root_sha256"
                            ),
                            self._require_skill_row_text(binding_row, "scope"),
                            self._require_skill_optional_row_text(
                                binding_row,
                                "project_root",
                            ),
                            self._require_skill_row_text(
                                binding_row, "source_relative_path"
                            ),
                            self._require_skill_row_text(binding_row, "name"),
                            self._require_skill_row_text(binding_row, "version"),
                            self._require_skill_row_text(
                                binding_row,
                                "snapshot_id",
                            ),
                        )
                        if actual_binding != expected_binding:
                            code = (
                                SkillFailureCode.SAME_VERSION_DIFFERENT_CONTENT
                                if actual_binding[0:7] == expected_binding[0:7]
                                else SkillFailureCode.OBSERVATION_CORRUPTION
                            )
                            raise SkillRegistryError(
                                code,
                                "persisted skill source binding differs",
                            )

                    observation_row = transaction.execute(
                        """
                        SELECT 1
                        FROM skill_source_observations
                        WHERE observation_id = ?
                        """,
                        (observation_id,),
                    ).fetchone()
                    if observation_row is None:
                        conflicting_observation = transaction.execute(
                            """
                            SELECT observation_id
                            FROM skill_source_observations
                            WHERE configuration_sha256 = ?
                              AND source_binding_id = ?
                            """,
                            (prepared_registry.configuration_sha256, binding_id),
                        ).fetchone()
                        if conflicting_observation is not None:
                            raise SkillRegistryError(
                                SkillFailureCode.OBSERVATION_CORRUPTION,
                                "skill observation identity differs from its digest",
                            )
                        missing_observations.add(observation_id)
                    else:
                        stored = self._load_skill_observation(
                            transaction,
                            observation_id,
                        )
                        if (
                            stored.source_binding_id != binding_id
                            or stored.observation.snapshot_id != descriptor.snapshot_id
                            or stored.observation.configuration_sha256
                            != prepared_registry.configuration_sha256
                            or stored.observation.configured_root_id
                            != source.configured_root_id
                            or stored.observation.scope is not descriptor.scope
                            or stored.observation.project_root != project_root
                            or stored.observation.source_relative_path
                            != descriptor.source_relative_path
                            or stored.descriptor != descriptor
                        ):
                            raise SkillRegistryError(
                                SkillFailureCode.OBSERVATION_CORRUPTION,
                                "persisted skill observation differs from its identity",
                            )
                self._inject_skill_failure("skill.preflight")

                event_factory = uuid4 if event_id_factory is None else event_id_factory
                clock = _utc_timestamp if timestamp_factory is None else timestamp_factory
                event_id = str(event_factory())
                created_at = clock()
                build = SkillRegistryBuild(
                    build_id=build_id,
                    configuration_sha256=prepared_registry.configuration_sha256,
                    project_root=operation.project_root,
                    created_at=created_at,
                    origin_task_id=operation.operation_task_id,
                    origin_event_id=event_id,
                    entries=entries,
                )

                inserted_snapshots: set[str] = set()
                for source, _, _, entry in prepared_sources:
                    descriptor = entry.descriptor
                    if (
                        descriptor.snapshot_id not in missing_snapshots
                        or descriptor.snapshot_id in inserted_snapshots
                    ):
                        continue
                    transaction.execute(
                        """
                        INSERT INTO skill_snapshots (
                            snapshot_id, metadata_schema_version, name, version,
                            description, scope, source_relative_path,
                            canonical_metadata_json, source_content_sha256,
                            markdown_content, permission_count, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            descriptor.snapshot_id,
                            descriptor.metadata_schema_version,
                            descriptor.name,
                            descriptor.version,
                            descriptor.description,
                            descriptor.scope.value,
                            descriptor.source_relative_path,
                            descriptor.canonical_metadata_json,
                            descriptor.source_content_sha256,
                            descriptor.markdown_content,
                            len(descriptor.permissions),
                            created_at,
                        ),
                    )
                    transaction.executemany(
                        """
                        INSERT INTO skill_snapshot_permissions (
                            snapshot_id, ordinal, permission
                        ) VALUES (?, ?, ?)
                        """,
                        tuple(
                            (
                                descriptor.snapshot_id,
                                ordinal,
                                permission.value,
                            )
                            for ordinal, permission in enumerate(
                                descriptor.permissions
                            )
                        ),
                    )
                    inserted_snapshots.add(descriptor.snapshot_id)
                self._inject_skill_failure("skill.snapshots")

                repository_count = sum(
                    entry.descriptor.scope is SkillScope.REPOSITORY
                    for entry in entries
                )
                payload_json = canonicalize_event_payload(
                    {
                        "administrator_entry_count": len(entries)
                        - repository_count,
                        "build_id": build.build_id,
                        "configuration_sha256": build.configuration_sha256,
                        "entry_count": len(entries),
                        "repository_entry_count": repository_count,
                        "schema_version": 1,
                    }
                )
                if len(payload_json.encode("utf-8")) > 2048:
                    raise SkillRegistryError(
                        SkillFailureCode.INVALID_CONTRACT,
                        "skill registry audit payload exceeds its bound",
                    )
                self._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=operation.operation_task_id,
                    event_type=_SKILL_REGISTRY_BUILT_EVENT,
                    actor=operation.actor,
                    trace_id=operation.trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=created_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                self._inject_skill_failure("skill.event")

                transaction.execute(
                    """
                    INSERT INTO skill_registry_builds (
                        build_id, configuration_sha256, project_root,
                        root_count, entry_count, created_at,
                        origin_task_id, origin_event_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        build.build_id,
                        build.configuration_sha256,
                        build.project_root,
                        len(root_manifest),
                        len(entries),
                        build.created_at,
                        build.origin_task_id,
                        build.origin_event_id,
                    ),
                )
                self._inject_skill_failure("skill.build")

                for ordinal, (root_id, root_digest, scope) in enumerate(
                    root_manifest
                ):
                    if root_id in missing_roots:
                        transaction.execute(
                            """
                            INSERT INTO skill_configured_roots (
                                configured_root_id, configured_root_sha256, scope
                            ) VALUES (?, ?, ?)
                            """,
                            (root_id, root_digest, scope.value),
                        )
                    transaction.execute(
                        """
                        INSERT INTO skill_registry_build_roots (
                            build_id, ordinal, configured_root_id,
                            configured_root_sha256, scope
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            build.build_id,
                            ordinal,
                            root_id,
                            root_digest,
                            scope.value,
                        ),
                    )
                self._inject_skill_failure("skill.roots")

                inserted_bindings: set[str] = set()
                inserted_observations: set[str] = set()
                for source, binding_id, observation_id, entry in prepared_sources:
                    descriptor = entry.descriptor
                    project_root = (
                        operation.project_root
                        if descriptor.scope is SkillScope.REPOSITORY
                        else None
                    )
                    if (
                        binding_id in missing_bindings
                        and binding_id not in inserted_bindings
                    ):
                        transaction.execute(
                            """
                            INSERT INTO skill_source_bindings (
                                source_binding_id, configured_root_id,
                                configured_root_sha256, scope, project_root,
                                source_relative_path, name, version, snapshot_id
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                binding_id,
                                source.configured_root_id,
                                source.configured_root_sha256,
                                descriptor.scope.value,
                                project_root,
                                descriptor.source_relative_path,
                                descriptor.name,
                                descriptor.version,
                                descriptor.snapshot_id,
                            ),
                        )
                        inserted_bindings.add(binding_id)
                    if (
                        observation_id in missing_observations
                        and observation_id not in inserted_observations
                    ):
                        transaction.execute(
                            """
                            INSERT INTO skill_source_observations (
                                observation_id, source_binding_id,
                                configuration_sha256, first_observed_task_id,
                                first_observed_at
                            ) VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                observation_id,
                                binding_id,
                                prepared_registry.configuration_sha256,
                                operation.operation_task_id,
                                created_at,
                            ),
                        )
                        inserted_observations.add(observation_id)
                self._inject_skill_failure("skill.observations")

                transaction.executemany(
                    """
                    INSERT INTO skill_registry_build_entries (
                        build_id, ordinal, observation_id
                    ) VALUES (?, ?, ?)
                    """,
                    tuple(
                        (build.build_id, ordinal, entry.source_observation_id)
                        for ordinal, entry in enumerate(entries)
                    ),
                )
                self._inject_skill_failure("skill.entries")
                persisted = self._verify_skill_build_precommit_state(
                    transaction,
                    build,
                    root_manifest,
                )
                self._inject_skill_failure("skill.precommit")
                return persisted
        except (SkillRegistryError, StorageError, ValidationError):
            raise
        except (TypeError, ValueError) as exc:
            raise SkillRegistryError(
                SkillFailureCode.BUILD_CORRUPTION,
                "persisted skill repository row is corrupt",
            ) from exc
        except sqlite3.Error as exc:
            raise StorageError("skill registry persistence transaction failed") from exc

    def read_skill_registry_build(
        self,
        operation: SkillOperationContext,
        build_id: str,
    ) -> SkillRegistryBuild:
        """Read one exact immutable build without consulting live sources."""

        self._require_skill_repository_ready()
        if not isinstance(operation, SkillOperationContext):
            raise ValidationError("operation", "must be SkillOperationContext")
        try:
            with self._read_transaction() as transaction:
                self._validate_skill_operation_task(transaction, operation)
                build, _ = self._load_skill_registry_build_state(
                    transaction,
                    build_id,
                )
                if build.project_root != operation.project_root:
                    raise SkillRegistryError(
                        SkillFailureCode.SCOPE_ACCESS_DENIED,
                        "skill registry build belongs to another project",
                    )
                return build
        except (SkillRegistryError, StorageError, ValidationError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("skill registry build lookup failed") from exc

    def read_skill_snapshot(
        self,
        request: SkillSnapshotLookupRequest,
    ) -> SkillDescriptor:
        """Read one exact observed snapshot with persisted scope enforcement."""

        self._require_skill_repository_ready()
        if not isinstance(request, SkillSnapshotLookupRequest):
            raise ValidationError("request", "must be SkillSnapshotLookupRequest")
        try:
            with self._read_transaction() as transaction:
                self._validate_skill_operation_task(transaction, request.operation)
                row = transaction.execute(
                    """
                    SELECT 1
                    FROM skill_source_observations
                    WHERE observation_id = ?
                    """,
                    (request.source_observation_id,),
                ).fetchone()
                if row is None:
                    raise SkillRegistryError(
                        SkillFailureCode.SNAPSHOT_NOT_FOUND,
                        "exact skill snapshot observation was not found",
                    )
                stored = self._load_skill_observation(
                    transaction,
                    request.source_observation_id,
                )
                observation = stored.observation
                if (
                    observation.configured_root_id != request.configured_root_id
                    or observation.snapshot_id != request.snapshot_id
                ):
                    raise SkillRegistryError(
                        SkillFailureCode.SNAPSHOT_NOT_FOUND,
                        "exact skill snapshot reference was not found",
                    )
                if (
                    observation.scope is SkillScope.REPOSITORY
                    and observation.project_root != request.operation.project_root
                ):
                    raise SkillRegistryError(
                        SkillFailureCode.SCOPE_ACCESS_DENIED,
                        "repository skill snapshot belongs to another project",
                    )
                if (
                    stored.descriptor.source_content_sha256
                    != request.source_content_sha256
                ):
                    raise SkillRegistryError(
                        SkillFailureCode.SNAPSHOT_DIGEST_MISMATCH,
                        "exact skill snapshot source digest differs",
                    )
                return stored.descriptor
        except (SkillRegistryError, StorageError, ValidationError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("skill snapshot lookup failed") from exc

    def read_skill_version(
        self,
        request: SkillVersionLookupRequest,
    ) -> SkillDescriptor:
        """Resolve one exact version inside one explicitly named build."""

        self._require_skill_repository_ready()
        if not isinstance(request, SkillVersionLookupRequest):
            raise ValidationError("request", "must be SkillVersionLookupRequest")
        try:
            with self._read_transaction() as transaction:
                self._validate_skill_operation_task(transaction, request.operation)
                build, _ = self._load_skill_registry_build_state(
                    transaction,
                    request.build_id,
                )
                if build.project_root != request.operation.project_root:
                    raise SkillRegistryError(
                        SkillFailureCode.SCOPE_ACCESS_DENIED,
                        "skill registry build belongs to another project",
                    )
                matches = tuple(
                    entry.descriptor
                    for entry in build.entries
                    if entry.descriptor.scope is request.scope
                    and entry.configured_root_id == request.configured_root_id
                    and entry.descriptor.source_relative_path
                    == request.source_relative_path
                    and entry.descriptor.name == request.name
                    and entry.descriptor.version == request.version
                )
                if len(matches) != 1:
                    raise SkillRegistryError(
                        SkillFailureCode.EXACT_VERSION_NOT_FOUND,
                        "exact skill version was not found in the named build",
                    )
                return matches[0]
        except (SkillRegistryError, StorageError, ValidationError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("skill version lookup failed") from exc

    def _create_memory_record(
        self,
        *,
        request: CreateMemoryRequest,
        record: MemoryRecord,
        revision: MemoryRevision,
        search_tokens: tuple[str, str, str, str],
        event_id: str,
        payload_json: str,
    ) -> MemoryRecord:
        """Persist identity, revision, projection, and audit event atomically."""

        self._require_memory_repository_ready()
        self._validate_prepared_memory_create(
            request=request,
            record=record,
            revision=revision,
            search_tokens=search_tokens,
            payload_json=payload_json,
        )
        try:
            with self._transaction() as transaction:
                self._validate_memory_operation_task(
                    transaction,
                    request.operation,
                )
                self._inject_memory_failure("create.operation_task")
                if request.origin_event_id is not None:
                    origin_event = transaction.execute(
                        """
                        SELECT 1
                        FROM harness_events
                        WHERE event_id = ? AND task_id = ?
                        """,
                        (
                            request.origin_event_id,
                            request.operation.operation_task_id,
                        ),
                    ).fetchone()
                    if origin_event is None:
                        raise MemoryAccessError(
                            MemoryAccessFailure.ORIGIN_EVENT_MISMATCH
                        )
                transaction.execute(
                    """
                    INSERT INTO memory_records (
                        memory_id, project_root, scope, scope_task_id,
                        origin_task_id, origin_event_id, provenance_actor,
                        source_label, created_at, current_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.memory_id,
                        record.project_root,
                        record.scope.value,
                        record.scope_task_id,
                        record.provenance.origin_task_id,
                        record.provenance.origin_event_id,
                        record.provenance.actor,
                        record.provenance.source_label,
                        record.created_at,
                        record.current_version,
                    ),
                )
                self._inject_memory_failure("create.identity")
                transaction.execute(
                    """
                    INSERT INTO memory_revisions (
                        memory_id, version, title, body, content_sha256,
                        revision_sha256, revision_created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        revision.memory_id,
                        revision.version,
                        revision.title,
                        revision.body,
                        revision.content_sha256,
                        revision.revision_sha256,
                        revision.revision_created_at,
                    ),
                )
                self._inject_memory_failure("create.revision")
                transaction.executemany(
                    """
                    INSERT INTO memory_revision_tags (
                        memory_id, version, ordinal, normalized_tag
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (
                        (revision.memory_id, revision.version, ordinal, tag)
                        for ordinal, tag in enumerate(revision.tags)
                    ),
                )
                self._inject_memory_failure("create.tags")
                try:
                    transaction.execute(
                        """
                        INSERT INTO memory_search_documents (
                            memory_id, current_version, title_tokens,
                            body_tokens, tag_tokens, cjk_tokens,
                            content_sha256, revision_sha256
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            revision.memory_id,
                            revision.version,
                            *search_tokens,
                            revision.content_sha256,
                            revision.revision_sha256,
                        ),
                    )
                except sqlite3.Error as exc:
                    raise MemorySearchStateError(
                        MemorySearchStateFailure.FTS_CORRUPT
                    ) from exc
                self._inject_memory_failure("create.projection")
                self._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=request.operation.operation_task_id,
                    event_type=_MEMORY_CREATED_EVENT,
                    actor=request.operation.actor,
                    trace_id=request.operation.trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=revision.revision_created_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                self._inject_memory_failure("create.event")
                self._verify_memory_identity_precommit(
                    transaction,
                    memory_id=record.memory_id,
                    expected_version=revision.version,
                    expected_tags=revision.tags,
                    expected_content_sha256=revision.content_sha256,
                    expected_revision_sha256=revision.revision_sha256,
                )
                self._inject_memory_failure("create.precommit")
                persisted = self._read_memory_record_in_transaction(
                    transaction,
                    request.operation,
                    record.memory_id,
                )
                if persisted != record:
                    raise MemorySearchStateError(
                        MemorySearchStateFailure.FTS_STATE_INCONSISTENT
                    )
                return persisted
        except (
            MemoryServiceError,
            StorageError,
            ValidationError,
        ):
            raise
        except sqlite3.Error as exc:
            raise StorageError("memory creation transaction failed") from exc

    def read_memory_record(self, request: MemoryLookupRequest) -> MemoryRecord:
        self._require_memory_repository_ready()
        try:
            with self._read_transaction() as transaction:
                return self._read_memory_record_in_transaction(
                    transaction,
                    request.operation,
                    request.memory_id,
                )
        except (MemoryServiceError, StorageError, ValidationError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("memory lookup failed") from exc

    def read_memory_revision(
        self,
        request: MemoryRevisionLookupRequest,
    ) -> MemoryRevision:
        self._require_memory_repository_ready()
        try:
            with self._read_transaction() as transaction:
                self._validate_memory_operation_task(
                    transaction,
                    request.operation,
                )
                self._load_authorized_memory_identity(
                    transaction,
                    request.operation,
                    request.memory_id,
                )
                return self._load_memory_revision(
                    transaction,
                    request.memory_id,
                    request.version,
                    missing_error=MemoryRevisionNotFoundError(
                        request.memory_id,
                        request.version,
                    ),
                )
        except (MemoryServiceError, StorageError, ValidationError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("memory revision lookup failed") from exc

    def _update_memory_record(
        self,
        *,
        request: UpdateMemoryRequest,
        content_sha256: str,
        revision_sha256: str,
        search_tokens: tuple[str, str, str, str],
        event_id_factory: Callable[[], str],
        timestamp_factory: Callable[[], str],
        audit_payload_factory: Callable[[MemoryRecord, MemoryRevision], str],
    ) -> MemoryRecord:
        """Append one revision and move the current pointer exactly once."""

        self._require_memory_repository_ready()
        self._validate_prepared_memory_update(
            request=request,
            content_sha256=content_sha256,
            revision_sha256=revision_sha256,
            search_tokens=search_tokens,
        )
        if not all(
            callable(factory)
            for factory in (
                event_id_factory,
                timestamp_factory,
                audit_payload_factory,
            )
        ):
            raise StorageError("memory update factories must be callable")
        try:
            with self._transaction() as transaction:
                self._validate_memory_operation_task(
                    transaction,
                    request.operation,
                )
                identity = self._load_authorized_memory_identity(
                    transaction,
                    request.operation,
                    request.memory_id,
                )
                actual_version = self._require_row_integer(
                    identity,
                    "current_version",
                )
                if actual_version != request.expected_version:
                    raise MemoryOptimisticConflictError(
                        request.memory_id,
                        request.expected_version,
                        actual_version,
                    )
                current_revision = self._load_memory_revision(
                    transaction,
                    request.memory_id,
                    actual_version,
                )
                self._verify_current_memory_projection(
                    transaction,
                    current_revision,
                )
                self._inject_memory_failure("update.current")
                if content_sha256 == current_revision.content_sha256:
                    raise MemoryNoChangeError(
                        request.memory_id,
                        request.expected_version,
                    )
                event_id = event_id_factory()
                revision_created_at = timestamp_factory()
                revision = MemoryRevision(
                    memory_id=request.memory_id,
                    version=request.expected_version + 1,
                    title=request.title,
                    body=request.body,
                    tags=request.tags,
                    content_sha256=content_sha256,
                    revision_sha256=revision_sha256,
                    revision_created_at=revision_created_at,
                )
                if (
                    revision.revision_created_at
                    < current_revision.revision_created_at
                ):
                    raise MemoryValidationError(
                        MemoryValidationCode.CLOCK_REGRESSION,
                        "revision_created_at",
                    )
                current_record = self._memory_record_from_identity(
                    identity,
                    current_revision,
                )
                payload_json = audit_payload_factory(
                    current_record,
                    revision,
                )
                self._validate_memory_audit_payload(
                    payload_json,
                    record=current_record,
                    revision=revision,
                    old_version=request.expected_version,
                )
                transaction.execute(
                    """
                    INSERT INTO memory_revisions (
                        memory_id, version, title, body, content_sha256,
                        revision_sha256, revision_created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        revision.memory_id,
                        revision.version,
                        revision.title,
                        revision.body,
                        revision.content_sha256,
                        revision.revision_sha256,
                        revision.revision_created_at,
                    ),
                )
                self._inject_memory_failure("update.revision")
                transaction.executemany(
                    """
                    INSERT INTO memory_revision_tags (
                        memory_id, version, ordinal, normalized_tag
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (
                        (revision.memory_id, revision.version, ordinal, tag)
                        for ordinal, tag in enumerate(revision.tags)
                    ),
                )
                self._inject_memory_failure("update.tags")
                try:
                    projection_cursor = transaction.execute(
                        """
                        UPDATE memory_search_documents
                        SET current_version = ?, title_tokens = ?,
                            body_tokens = ?, tag_tokens = ?, cjk_tokens = ?,
                            content_sha256 = ?, revision_sha256 = ?
                        WHERE memory_id = ? AND current_version = ?
                          AND content_sha256 = ? AND revision_sha256 = ?
                        """,
                        (
                            revision.version,
                            *search_tokens,
                            revision.content_sha256,
                            revision.revision_sha256,
                            request.memory_id,
                            request.expected_version,
                            current_revision.content_sha256,
                            current_revision.revision_sha256,
                        ),
                    )
                except sqlite3.Error as exc:
                    raise MemorySearchStateError(
                        MemorySearchStateFailure.FTS_CORRUPT
                    ) from exc
                if projection_cursor.rowcount != 1:
                    raise MemorySearchStateError(
                        MemorySearchStateFailure.FTS_STATE_INCONSISTENT
                    )
                self._inject_memory_failure("update.projection")
                pointer_cursor = transaction.execute(
                    """
                    UPDATE memory_records
                    SET current_version = ?
                    WHERE memory_id = ? AND current_version = ?
                    """,
                    (
                        revision.version,
                        request.memory_id,
                        request.expected_version,
                    ),
                )
                if pointer_cursor.rowcount != 1:
                    raise MemoryOptimisticConflictError(
                        request.memory_id,
                        request.expected_version,
                        actual_version,
                    )
                self._inject_memory_failure("update.pointer")
                self._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=request.operation.operation_task_id,
                    event_type=_MEMORY_UPDATED_EVENT,
                    actor=request.operation.actor,
                    trace_id=request.operation.trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=revision.revision_created_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                self._inject_memory_failure("update.event")
                self._verify_memory_identity_precommit(
                    transaction,
                    memory_id=request.memory_id,
                    expected_version=revision.version,
                    expected_tags=revision.tags,
                    expected_content_sha256=revision.content_sha256,
                    expected_revision_sha256=revision.revision_sha256,
                )
                self._inject_memory_failure("update.precommit")
                return self._read_memory_record_in_transaction(
                    transaction,
                    request.operation,
                    request.memory_id,
                )
        except (MemoryServiceError, StorageError, ValidationError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("memory update transaction failed") from exc

    def search_memory_records(
        self,
        request: MemorySearchRequest,
    ) -> MemorySearchResult:
        """Run one bounded quoted-AND FTS query in deterministic order."""

        self._require_memory_repository_ready()
        try:
            with self._read_transaction() as transaction:
                self._validate_memory_operation_task(
                    transaction,
                    request.operation,
                )
                rows = self._search_memory_rows_in_transaction(
                    transaction,
                    operation=request.operation,
                    query=request.query,
                    enabled_scopes=request.enabled_scopes,
                    task_scope_id=request.task_scope_id,
                    required_tags=request.required_tags,
                )
                hits: list[MemorySearchHit] = []
                for index, row in enumerate(rows):
                    revision = self._memory_revision_from_search_row(
                        transaction,
                        row,
                    )
                    self._verify_search_row_projection(row, revision)
                    if index < request.result_limit:
                        hits.append(self._memory_search_hit_from_row(row, revision))
                return MemorySearchResult(
                    normalized_query=request.query,
                    enabled_scopes=request.enabled_scopes,
                    candidate_count=len(rows),
                    hits=tuple(hits),
                )
        except (MemoryServiceError, StorageError, ValidationError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("memory search failed") from exc

    @classmethod
    def _read_context_snapshot_in_transaction(
        cls,
        connection: sqlite3.Connection,
        task_id: str,
    ) -> ContextSnapshot:
        """Rehydrate the accepted bounded task/event snapshot in an open read."""

        task_row = connection.execute(
            """
            SELECT task_id, workspace_root, title, objective, parent_task_id,
                   status, version, created_at, updated_at
            FROM tasks
            WHERE task_id = ?
            """,
            (task_id,),
        ).fetchone()
        if task_row is None:
            raise ContextSnapshotError(
                task_id,
                ContextSnapshotFailure.MALFORMED_TASK,
            )
        try:
            task = cls._context_task_from_row(task_row)
        except StorageError as exc:
            raise ContextSnapshotError(
                task_id,
                ContextSnapshotFailure.MALFORMED_TASK,
            ) from exc

        aggregate = connection.execute(
            """
            SELECT COUNT(*) AS total_event_count,
                   COALESCE(MAX(sequence), 0) AS event_watermark
            FROM harness_events
            WHERE task_id = ?
            """,
            (task_id,),
        ).fetchone()
        if aggregate is None:
            raise ContextSnapshotError(
                task_id,
                ContextSnapshotFailure.INCONSISTENT_TOTAL,
            )
        try:
            total_event_count = int(aggregate["total_event_count"])
            event_watermark = int(aggregate["event_watermark"])
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise ContextSnapshotError(
                task_id,
                ContextSnapshotFailure.INCONSISTENT_TOTAL,
            ) from exc

        event_rows = connection.execute(
            """
            SELECT sequence, event_id, task_id, event_type, actor, trace_id,
                   parent_event_id, payload_json, occurred_at, schema_version
            FROM harness_events
            WHERE task_id = ?
            ORDER BY sequence ASC
            LIMIT ?
            """,
            (task_id, MAX_CONTEXT_EVENT_CANDIDATES + 1),
        ).fetchall()
        try:
            events = tuple(cls._context_event_from_row(row) for row in event_rows)
        except StorageError as exc:
            raise ContextSnapshotError(
                task_id,
                ContextSnapshotFailure.MALFORMED_EVENT,
            ) from exc

        expected_rows = min(
            total_event_count,
            MAX_CONTEXT_EVENT_CANDIDATES + 1,
        )
        if total_event_count < 0 or len(events) != expected_rows:
            raise ContextSnapshotError(
                task_id,
                ContextSnapshotFailure.INCONSISTENT_EVENT_ROWS,
            )
        if total_event_count == 0:
            if event_watermark != 0:
                raise ContextSnapshotError(
                    task_id,
                    ContextSnapshotFailure.INCONSISTENT_WATERMARK,
                )
        else:
            previous_sequence = 0
            for event in events:
                if event.task_id != task_id:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_TASK_REFERENCE,
                    )
                if event.sequence <= previous_sequence:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_EVENT_ORDER,
                    )
                previous_sequence = event.sequence
            if total_event_count <= MAX_CONTEXT_EVENT_CANDIDATES + 1:
                if previous_sequence != event_watermark:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_WATERMARK,
                    )
            elif previous_sequence >= event_watermark:
                raise ContextSnapshotError(
                    task_id,
                    ContextSnapshotFailure.INCONSISTENT_WATERMARK,
                )
        try:
            return ContextSnapshot(
                task=task,
                event_watermark=event_watermark,
                total_event_count=total_event_count,
                events=events,
            )
        except ValidationError as exc:
            raise ContextSnapshotError(
                task_id,
                ContextSnapshotFailure.INCONSISTENT_EVENT_ROWS,
            ) from exc

    @staticmethod
    def _order_memory_context_revisions(
        revisions: list[MemoryContextRevision],
    ) -> list[MemoryContextRevision]:
        ordered: list[MemoryContextRevision] = []
        for scope in (MemoryScope.TASK, MemoryScope.PROJECT):
            group = sorted(
                (revision for revision in revisions if revision.scope is scope),
                key=lambda revision: revision.memory_id,
            )
            group.sort(
                key=lambda revision: revision.revision.revision_created_at,
                reverse=True,
            )
            ordered.extend(group)
        return ordered

    def _select_memory_context_in_transaction(
        self,
        transaction: sqlite3.Connection,
        operation: MemoryOperationContext,
        selection: MemorySelection | None,
    ) -> tuple[tuple[MemoryContextRevision, ...], int | None]:
        """Resolve one optional memory selection inside an existing read."""

        if selection is None:
            return (), None
        selected: list[MemoryContextRevision] = []
        candidate_count: int | None = None
        if isinstance(selection, ExactMemorySelection):
            for reference in selection.references:
                identity = self._load_authorized_memory_identity(
                    transaction,
                    operation,
                    reference.memory_id,
                )
                current_version = self._require_row_integer(
                    identity,
                    "current_version",
                )
                current_revision = self._load_memory_revision(
                    transaction,
                    reference.memory_id,
                    current_version,
                )
                self._verify_current_memory_projection(
                    transaction,
                    current_revision,
                )
                revision = self._load_memory_revision(
                    transaction,
                    reference.memory_id,
                    reference.version,
                    missing_error=MemoryRevisionNotFoundError(
                        reference.memory_id,
                        reference.version,
                    ),
                )
                if revision.revision_sha256 != reference.revision_sha256:
                    raise MemoryCorruptionError(
                        MemoryCorruptionFailure.DIGEST_MISMATCH
                    )
                current_record = self._memory_record_from_identity(
                    identity,
                    current_revision,
                )
                selected.append(
                    MemoryContextRevision(
                        project_root=current_record.project_root,
                        scope=current_record.scope,
                        scope_task_id=current_record.scope_task_id,
                        provenance=current_record.provenance,
                        revision=revision,
                    )
                )
            selected = self._order_memory_context_revisions(selected)
        elif isinstance(selection, LexicalMemorySelection):
            rows = self._search_memory_rows_in_transaction(
                transaction,
                operation=operation,
                query=selection.query,
                enabled_scopes=selection.enabled_scopes,
                task_scope_id=selection.task_scope_id,
                required_tags=selection.required_tags,
            )
            candidate_count = len(rows)
            for index, row in enumerate(rows):
                revision = self._memory_revision_from_search_row(
                    transaction,
                    row,
                )
                self._verify_search_row_projection(row, revision)
                hit = self._memory_search_hit_from_row(row, revision)
                if index < selection.result_limit:
                    selected.append(
                        MemoryContextRevision(
                            project_root=self._require_row_text(
                                row,
                                "project_root",
                            ),
                            scope=hit.scope,
                            scope_task_id=hit.scope_task_id,
                            provenance=hit.provenance,
                            revision=revision,
                        )
                    )
        else:
            raise ValidationError(
                "selection",
                "must be ExactMemorySelection, LexicalMemorySelection, or None",
            )
        return tuple(selected), candidate_count

    def _search_memory_rows_in_transaction(
        self,
        connection: sqlite3.Connection,
        *,
        operation: MemoryOperationContext,
        query: str,
        enabled_scopes: tuple[MemoryScope, ...],
        task_scope_id: str | None,
        required_tags: tuple[str, ...],
    ) -> list[sqlite3.Row]:
        """Return at most 1,000 authorized rows or fail all-or-nothing."""

        self._verify_memory_search_objects_present(connection)
        match_expression = _build_memory_match_expression(query)
        scope_clauses: list[str] = []
        parameters: list[object] = [
            match_expression,
            operation.project_root,
        ]
        if MemoryScope.TASK in enabled_scopes:
            scope_clauses.append(
                "(record.scope = 'task' AND record.scope_task_id = ?)"
            )
            parameters.append(task_scope_id)
        if MemoryScope.PROJECT in enabled_scopes:
            scope_clauses.append("record.scope = 'project'")
        tag_clauses: list[str] = []
        for tag in required_tags:
            tag_clauses.append(
                """
                EXISTS (
                    SELECT 1
                    FROM memory_revision_tags AS required_tag
                    WHERE required_tag.memory_id = record.memory_id
                      AND required_tag.version = record.current_version
                      AND required_tag.normalized_tag = ?
                )
                """
            )
            parameters.append(tag)
        tag_sql = " AND " + " AND ".join(tag_clauses) if tag_clauses else ""
        parameters.append(MAX_MEMORY_SEARCH_CANDIDATES + 1)
        try:
            rows = connection.execute(
                f"""
                SELECT record.memory_id, record.project_root,
                       record.scope, record.scope_task_id,
                       record.origin_task_id, record.origin_event_id,
                       record.provenance_actor, record.source_label,
                       record.created_at, record.current_version,
                       revision.title, revision.body,
                       revision.content_sha256,
                       revision.revision_sha256,
                       revision.revision_created_at,
                       document.search_document_id,
                       document.current_version AS document_version,
                       document.title_tokens, document.body_tokens,
                       document.tag_tokens, document.cjk_tokens,
                       document.content_sha256 AS document_content_sha256,
                       document.revision_sha256 AS document_revision_sha256
                FROM memory_search_fts
                JOIN memory_search_documents AS document
                  ON document.search_document_id = memory_search_fts.rowid
                JOIN memory_records AS record
                  ON record.memory_id = document.memory_id
                JOIN memory_revisions AS revision
                  ON revision.memory_id = record.memory_id
                 AND revision.version = record.current_version
                WHERE memory_search_fts MATCH ?
                  AND record.project_root = ?
                  AND ({' OR '.join(scope_clauses)})
                  {tag_sql}
                ORDER BY CASE record.scope
                             WHEN 'task' THEN 0 ELSE 1 END ASC,
                         revision.revision_created_at DESC,
                         record.memory_id COLLATE BINARY ASC
                LIMIT ?
                """,
                parameters,
            ).fetchall()
        except sqlite3.Error as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_CORRUPT
            ) from exc
        if len(rows) > MAX_MEMORY_SEARCH_CANDIDATES:
            raise MemorySearchCandidateLimitError()
        return rows

    @staticmethod
    def _canonical_memory_audit_payload(
        record: MemoryRecord,
        revision: MemoryRevision,
        *,
        old_version: int,
    ) -> str:
        return canonicalize_event_payload(
            {
                "content_sha256": revision.content_sha256,
                "memory_id": record.memory_id,
                "new_version": revision.version,
                "old_version": old_version,
                "revision_sha256": revision.revision_sha256,
                "scope": record.scope.value,
                "scope_task_id": record.scope_task_id,
            }
        )

    @classmethod
    def _validate_memory_audit_payload(
        cls,
        payload_json: object,
        *,
        record: MemoryRecord,
        revision: MemoryRevision,
        old_version: int,
    ) -> None:
        expected = cls._canonical_memory_audit_payload(
            record,
            revision,
            old_version=old_version,
        )
        if (
            payload_json != expected
            or len(expected.encode("utf-8")) > MAX_MEMORY_AUDIT_PAYLOAD_BYTES
        ):
            raise StorageError("prepared memory audit payload is inconsistent")

    @classmethod
    def _validate_prepared_memory_create(
        cls,
        *,
        request: CreateMemoryRequest,
        record: MemoryRecord,
        revision: MemoryRevision,
        search_tokens: tuple[str, str, str, str],
        payload_json: str,
    ) -> None:
        content_sha256 = memory_content_sha256(
            request.title,
            request.body,
            request.tags,
        )
        expected_revision = MemoryRevision(
            memory_id=record.memory_id,
            version=1,
            title=request.title,
            body=request.body,
            tags=request.tags,
            content_sha256=content_sha256,
            revision_sha256=memory_revision_sha256(
                record.memory_id,
                1,
                content_sha256,
            ),
            revision_created_at=record.created_at,
        )
        expected_provenance = MemoryProvenance(
            origin_task_id=request.operation.operation_task_id,
            origin_event_id=request.origin_event_id,
            actor=request.operation.actor,
            source_label=request.source_label,
            created_at=record.created_at,
        )
        expected_record = MemoryRecord(
            memory_id=record.memory_id,
            project_root=request.operation.project_root,
            scope=request.scope,
            scope_task_id=request.scope_task_id,
            provenance=expected_provenance,
            current_version=1,
            current_title=request.title,
            current_body=request.body,
            current_tags=request.tags,
            current_content_sha256=expected_revision.content_sha256,
            current_revision_sha256=expected_revision.revision_sha256,
            _updated_at=record.created_at,
        )
        if (
            revision != expected_revision
            or record != expected_record
            or search_tokens
            != derive_memory_search_tokens(
                request.title,
                request.body,
                request.tags,
            )
        ):
            raise StorageError("prepared memory create values are inconsistent")
        cls._validate_memory_audit_payload(
            payload_json,
            record=expected_record,
            revision=expected_revision,
            old_version=0,
        )

    @staticmethod
    def _validate_prepared_memory_update(
        *,
        request: UpdateMemoryRequest,
        content_sha256: str,
        revision_sha256: str,
        search_tokens: tuple[str, str, str, str],
    ) -> None:
        expected_content = memory_content_sha256(
            request.title,
            request.body,
            request.tags,
        )
        expected_revision = memory_revision_sha256(
            request.memory_id,
            request.expected_version + 1,
            expected_content,
        )
        expected_tokens = derive_memory_search_tokens(
            request.title,
            request.body,
            request.tags,
        )
        if (
            content_sha256 != expected_content
            or revision_sha256 != expected_revision
            or search_tokens != expected_tokens
        ):
            raise StorageError("prepared memory update values are inconsistent")

    def _require_skill_repository_ready(self) -> sqlite3.Connection:
        connection = self._require_connection()
        if not self._skill_repository_ready:
            raise StorageError("skill repository is not initialized")
        return connection

    def _inject_skill_failure(self, step: str) -> None:
        injector = self._skill_failure_injector
        if injector is not None:
            injector(step)

    @staticmethod
    def _require_skill_row_text(row: sqlite3.Row, field: str) -> str:
        try:
            value = row[field]
        except (IndexError, KeyError) as exc:
            raise ValueError("skill row is missing required text") from exc
        if not isinstance(value, str):
            raise ValueError("skill row text has an invalid type")
        return value

    @staticmethod
    def _require_skill_optional_row_text(
        row: sqlite3.Row,
        field: str,
    ) -> str | None:
        try:
            value = row[field]
        except (IndexError, KeyError) as exc:
            raise ValueError("skill row is missing optional text") from exc
        if value is not None and not isinstance(value, str):
            raise ValueError("skill row optional text has an invalid type")
        return value

    @staticmethod
    def _require_skill_row_integer(row: sqlite3.Row, field: str) -> int:
        try:
            value = row[field]
        except (IndexError, KeyError) as exc:
            raise ValueError("skill row is missing required integer") from exc
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("skill row integer has an invalid type")
        return value

    @staticmethod
    def _validate_persisted_skill_timestamp(value: str) -> None:
        if (
            len(value.encode("utf-8")) != 27
            or re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:"
                r"[0-9]{2}:[0-9]{2}\.[0-9]{6}Z",
                value,
            )
            is None
        ):
            raise ValueError("persisted skill timestamp is not canonical")
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")

    def _validate_skill_operation_task(
        self,
        connection: sqlite3.Connection,
        operation: SkillOperationContext,
    ) -> None:
        if not isinstance(operation, SkillOperationContext):
            raise ValidationError("operation", "must be SkillOperationContext")
        row = connection.execute(
            "SELECT workspace_root FROM tasks WHERE task_id = ?",
            (operation.operation_task_id,),
        ).fetchone()
        if row is None:
            raise SkillRegistryError(
                SkillFailureCode.INVALID_CONTRACT,
                "skill operation task and project identity do not match",
            )
        try:
            workspace_root = self._require_skill_row_text(row, "workspace_root")
        except ValueError as exc:
            raise StorageError("skill operation task row is corrupt") from exc
        if workspace_root != operation.project_root:
            raise SkillRegistryError(
                SkillFailureCode.INVALID_CONTRACT,
                "skill operation task and project identity do not match",
            )

    @classmethod
    def _skill_descriptor_from_storage_row(
        cls,
        row: sqlite3.Row,
        ordinal_permissions: tuple[tuple[int, str], ...],
    ) -> SkillDescriptor:
        try:
            permission_count = cls._require_skill_row_integer(
                row,
                "permission_count",
            )
            if (
                len(ordinal_permissions) != permission_count
                or tuple(item[0] for item in ordinal_permissions)
                != tuple(range(permission_count))
            ):
                raise ValueError("skill permission ordinals are not contiguous")
            permissions = tuple(
                SkillPermission(permission) for _, permission in ordinal_permissions
            )
            descriptor = SkillDescriptor(
                snapshot_id=cls._require_skill_row_text(row, "snapshot_id"),
                metadata_schema_version=cls._require_skill_row_integer(
                    row,
                    "metadata_schema_version",
                ),
                name=cls._require_skill_row_text(row, "snapshot_name"),
                version=cls._require_skill_row_text(row, "snapshot_version"),
                description=cls._require_skill_row_text(row, "description"),
                scope=SkillScope(
                    cls._require_skill_row_text(row, "snapshot_scope")
                ),
                source_relative_path=cls._require_skill_row_text(
                    row,
                    "snapshot_source_relative_path",
                ),
                permissions=permissions,
                source_content_sha256=cls._require_skill_row_text(
                    row,
                    "source_content_sha256",
                ),
                markdown_content=cls._require_skill_row_text(
                    row,
                    "markdown_content",
                ),
            )
            if cls._require_skill_row_text(
                row,
                "canonical_metadata_json",
            ) != descriptor.canonical_metadata_json:
                raise ValueError("persisted canonical skill metadata differs")
            cls._validate_persisted_skill_timestamp(
                cls._require_skill_row_text(row, "snapshot_created_at")
            )
            return descriptor
        except SkillRegistryError:
            raise
        except (TypeError, ValueError, ValidationError) as exc:
            raise SkillRegistryError(
                SkillFailureCode.SNAPSHOT_CORRUPTION,
                "persisted skill snapshot is corrupt",
            ) from exc

    def _load_skill_descriptor(
        self,
        connection: sqlite3.Connection,
        snapshot_id: str,
    ) -> SkillDescriptor:
        row = connection.execute(
            """
            SELECT snapshot_id, metadata_schema_version,
                   name AS snapshot_name, version AS snapshot_version,
                   description, scope AS snapshot_scope,
                   source_relative_path AS snapshot_source_relative_path,
                   canonical_metadata_json, source_content_sha256,
                   markdown_content, permission_count,
                   created_at AS snapshot_created_at
            FROM skill_snapshots
            WHERE snapshot_id = ?
            """,
            (snapshot_id,),
        ).fetchone()
        if row is None:
            raise SkillRegistryError(
                SkillFailureCode.SNAPSHOT_NOT_FOUND,
                "exact persisted skill snapshot was not found",
            )
        permission_rows = connection.execute(
            """
            SELECT ordinal, permission
            FROM skill_snapshot_permissions
            WHERE snapshot_id = ?
            ORDER BY ordinal
            LIMIT 33
            """,
            (snapshot_id,),
        ).fetchall()
        if len(permission_rows) > 32:
            raise SkillRegistryError(
                SkillFailureCode.SNAPSHOT_CORRUPTION,
                "persisted skill permission count exceeds its bound",
            )
        try:
            permissions = tuple(
                (
                    self._require_skill_row_integer(permission_row, "ordinal"),
                    self._require_skill_row_text(permission_row, "permission"),
                )
                for permission_row in permission_rows
            )
        except (TypeError, ValueError) as exc:
            raise SkillRegistryError(
                SkillFailureCode.SNAPSHOT_CORRUPTION,
                "persisted skill permissions are corrupt",
            ) from exc
        return self._skill_descriptor_from_storage_row(row, permissions)

    def _load_skill_observation(
        self,
        connection: sqlite3.Connection,
        observation_id: str,
    ) -> _StoredSkillObservation:
        row = connection.execute(
            """
            SELECT observation.observation_id,
                   observation.source_binding_id,
                   observation.configuration_sha256,
                   observation.first_observed_task_id,
                   observation.first_observed_at,
                   binding.configured_root_id,
                   binding.configured_root_sha256,
                   binding.scope,
                   binding.project_root,
                   binding.source_relative_path,
                   binding.name,
                   binding.version,
                   binding.snapshot_id,
                   task.workspace_root AS first_task_workspace_root
            FROM skill_source_observations AS observation
            JOIN skill_source_bindings AS binding
              ON binding.source_binding_id = observation.source_binding_id
            JOIN tasks AS task
              ON task.task_id = observation.first_observed_task_id
            WHERE observation.observation_id = ?
            """,
            (observation_id,),
        ).fetchone()
        if row is None:
            raise SkillRegistryError(
                SkillFailureCode.OBSERVATION_CORRUPTION,
                "persisted skill observation is missing",
            )
        reachable = connection.execute(
            """
            SELECT 1
            FROM skill_registry_build_entries
            WHERE observation_id = ?
            LIMIT 1
            """,
            (observation_id,),
        ).fetchone()
        if reachable is None:
            raise SkillRegistryError(
                SkillFailureCode.OBSERVATION_CORRUPTION,
                "persisted skill observation is unreachable",
            )
        try:
            binding_id = self._require_skill_row_text(row, "source_binding_id")
            configured_root_id = self._require_skill_row_text(
                row,
                "configured_root_id",
            )
            configured_root_digest = self._require_skill_row_text(
                row,
                "configured_root_sha256",
            )
            scope = SkillScope(self._require_skill_row_text(row, "scope"))
            project_root = self._require_skill_optional_row_text(
                row,
                "project_root",
            )
            source_relative_path = self._require_skill_row_text(
                row,
                "source_relative_path",
            )
            name = self._require_skill_row_text(row, "name")
            version = self._require_skill_row_text(row, "version")
            snapshot_id = self._require_skill_row_text(row, "snapshot_id")
            configuration_sha256 = self._require_skill_row_text(
                row,
                "configuration_sha256",
            )
            first_task_id = self._require_skill_row_text(
                row,
                "first_observed_task_id",
            )
            first_observed_at = self._require_skill_row_text(
                row,
                "first_observed_at",
            )
            self._validate_persisted_skill_timestamp(first_observed_at)
            if scope is SkillScope.REPOSITORY and self._require_skill_row_text(
                row,
                "first_task_workspace_root",
            ) != project_root:
                raise ValueError("repository observation task project differs")
            expected_binding_id = skill_source_binding_id(
                configured_root_id=configured_root_id,
                scope=scope,
                project_root=project_root,
                source_relative_path=source_relative_path,
                name=name,
                version=version,
            )
            if binding_id != expected_binding_id:
                raise ValueError("persisted source binding digest differs")
            expected_observation_id = skill_source_observation_id(
                configuration_sha256=configuration_sha256,
                source_binding_id=binding_id,
            )
            if observation_id != expected_observation_id:
                raise ValueError("persisted source observation digest differs")
            root_row = connection.execute(
                """
                SELECT configured_root_sha256, scope
                FROM skill_configured_roots
                WHERE configured_root_id = ?
                """,
                (configured_root_id,),
            ).fetchone()
            if root_row is None or (
                self._require_skill_row_text(
                    root_row,
                    "configured_root_sha256",
                ),
                self._require_skill_row_text(root_row, "scope"),
            ) != (configured_root_digest, scope.value):
                raise ValueError("persisted observation root identity differs")
            descriptor = self._load_skill_descriptor(connection, snapshot_id)
            if (
                descriptor.scope is not scope
                or descriptor.source_relative_path != source_relative_path
                or descriptor.name != name
                or descriptor.version != version
            ):
                raise ValueError("persisted observation descriptor differs")
            observation = SkillSourceObservation(
                source_observation_id=observation_id,
                snapshot_id=snapshot_id,
                configuration_sha256=configuration_sha256,
                configured_root_id=configured_root_id,
                scope=scope,
                project_root=project_root,
                source_relative_path=source_relative_path,
                first_observed_task_id=first_task_id,
                first_observed_at=first_observed_at,
            )
            return _StoredSkillObservation(
                observation=observation,
                source_binding_id=binding_id,
                configured_root_sha256=configured_root_digest,
                descriptor=descriptor,
            )
        except SkillRegistryError:
            raise
        except (TypeError, ValueError, ValidationError) as exc:
            raise SkillRegistryError(
                SkillFailureCode.OBSERVATION_CORRUPTION,
                "persisted skill observation is corrupt",
            ) from exc

    def _load_skill_registry_build_state(
        self,
        connection: sqlite3.Connection,
        build_id: str,
    ) -> tuple[
        SkillRegistryBuild,
        tuple[tuple[str, str, SkillScope], ...],
    ]:
        build_row = connection.execute(
            """
            SELECT build.build_id, build.configuration_sha256,
                   build.project_root, build.root_count, build.entry_count,
                   build.created_at, build.origin_task_id,
                   build.origin_event_id,
                   task.workspace_root AS origin_task_workspace_root,
                   event.task_id AS event_task_id,
                   event.event_type, event.payload_json,
                   event.occurred_at AS event_occurred_at,
                   event.schema_version AS event_schema_version
            FROM skill_registry_builds AS build
            JOIN tasks AS task
              ON task.task_id = build.origin_task_id
            JOIN harness_events AS event
              ON event.event_id = build.origin_event_id
             AND event.task_id = build.origin_task_id
            WHERE build.build_id = ?
            """,
            (build_id,),
        ).fetchone()
        if build_row is None:
            raise SkillRegistryError(
                SkillFailureCode.BUILD_NOT_FOUND,
                "exact skill registry build was not found",
            )
        root_rows = connection.execute(
            """
            SELECT root.ordinal, root.configured_root_id,
                   root.configured_root_sha256, root.scope,
                   reservation.configured_root_sha256 AS reserved_sha256,
                   reservation.scope AS reserved_scope
            FROM skill_registry_build_roots AS root
            JOIN skill_configured_roots AS reservation
              ON reservation.configured_root_id = root.configured_root_id
            WHERE root.build_id = ?
            ORDER BY root.ordinal
            LIMIT 33
            """,
            (build_id,),
        ).fetchall()
        entry_rows = connection.execute(
            """
            SELECT entry.ordinal, observation.observation_id,
                   observation.source_binding_id,
                   observation.configuration_sha256,
                   observation.first_observed_task_id,
                   observation.first_observed_at,
                   binding.configured_root_id,
                   binding.configured_root_sha256,
                   binding.scope AS binding_scope,
                   binding.project_root,
                   binding.source_relative_path,
                   binding.name AS binding_name,
                   binding.version AS binding_version,
                   binding.snapshot_id AS binding_snapshot_id,
                   snapshot.snapshot_id,
                   snapshot.metadata_schema_version,
                   snapshot.name AS snapshot_name,
                   snapshot.version AS snapshot_version,
                   snapshot.description,
                   snapshot.scope AS snapshot_scope,
                   snapshot.source_relative_path AS snapshot_source_relative_path,
                   snapshot.canonical_metadata_json,
                   snapshot.source_content_sha256,
                   snapshot.markdown_content,
                   snapshot.permission_count,
                   snapshot.created_at AS snapshot_created_at,
                   first_task.workspace_root AS first_task_workspace_root,
                   reservation.configured_root_sha256 AS reserved_sha256,
                   reservation.scope AS reserved_scope
            FROM skill_registry_build_entries AS entry
            JOIN skill_source_observations AS observation
              ON observation.observation_id = entry.observation_id
            JOIN skill_source_bindings AS binding
              ON binding.source_binding_id = observation.source_binding_id
            JOIN skill_snapshots AS snapshot
              ON snapshot.snapshot_id = binding.snapshot_id
            JOIN tasks AS first_task
              ON first_task.task_id = observation.first_observed_task_id
            JOIN skill_configured_roots AS reservation
              ON reservation.configured_root_id = binding.configured_root_id
            WHERE entry.build_id = ?
            ORDER BY entry.ordinal
            LIMIT 257
            """,
            (build_id,),
        ).fetchall()
        try:
            root_count = self._require_skill_row_integer(build_row, "root_count")
            entry_count = self._require_skill_row_integer(build_row, "entry_count")
            if len(root_rows) != root_count or len(root_rows) > 32:
                raise ValueError("skill build root count differs")
            if len(entry_rows) != entry_count or len(entry_rows) > 256:
                raise ValueError("skill build entry count differs")

            root_manifest: list[tuple[str, str, SkillScope]] = []
            for expected_ordinal, row in enumerate(root_rows):
                if self._require_skill_row_integer(row, "ordinal") != expected_ordinal:
                    raise ValueError("skill build root ordinals are not contiguous")
                root_id = self._require_skill_row_text(row, "configured_root_id")
                root_digest = self._require_skill_row_text(
                    row,
                    "configured_root_sha256",
                )
                scope = SkillScope(self._require_skill_row_text(row, "scope"))
                if (
                    self._require_skill_row_text(row, "reserved_sha256"),
                    self._require_skill_row_text(row, "reserved_scope"),
                ) != (root_digest, scope.value):
                    raise ValueError("skill build root reservation differs")
                root_manifest.append((root_id, root_digest, scope))
            canonical_roots = tuple(
                sorted(
                    root_manifest,
                    key=lambda item: (
                        0 if item[2] is SkillScope.REPOSITORY else 1,
                        item[0].encode("utf-8"),
                    ),
                )
            )
            if tuple(root_manifest) != canonical_roots or len(
                {item[0] for item in root_manifest}
            ) != len(root_manifest):
                raise ValueError("skill build root manifest is not canonical")
            root_identity_set = {
                (item[0], item[1], item[2]) for item in root_manifest
            }
            configuration_sha256 = self._require_skill_row_text(
                build_row,
                "configuration_sha256",
            )
            expected_configuration = hashlib.sha256(
                _canonical_skill_json(
                    {
                        "roots": [
                            {
                                "configured_root_id": item[0],
                                "configured_root_sha256": item[1],
                                "scope": item[2].value,
                            }
                            for item in root_manifest
                        ],
                        "schema_version": 1,
                    }
                ).encode("utf-8")
            ).hexdigest()
            if configuration_sha256 != expected_configuration:
                raise ValueError("skill build configuration digest differs")

            permission_map: dict[str, list[tuple[int, str]]] = {}
            snapshot_ids = tuple(
                self._require_skill_row_text(row, "snapshot_id")
                for row in entry_rows
            )
            if snapshot_ids:
                placeholders = ",".join("?" for _ in snapshot_ids)
                permission_rows = connection.execute(
                    f"""
                    SELECT snapshot_id, ordinal, permission
                    FROM skill_snapshot_permissions
                    WHERE snapshot_id IN ({placeholders})
                    ORDER BY snapshot_id COLLATE BINARY, ordinal
                    LIMIT 8193
                    """,
                    snapshot_ids,
                ).fetchall()
                if len(permission_rows) > 8192:
                    raise ValueError("skill build permission rows exceed their bound")
                for permission_row in permission_rows:
                    permission_map.setdefault(
                        self._require_skill_row_text(
                            permission_row,
                            "snapshot_id",
                        ),
                        [],
                    ).append(
                        (
                            self._require_skill_row_integer(
                                permission_row,
                                "ordinal",
                            ),
                            self._require_skill_row_text(
                                permission_row,
                                "permission",
                            ),
                        )
                    )

            entries: list[SkillRegistryEntry] = []
            repository_count = 0
            observation_times: list[str] = []
            for expected_ordinal, row in enumerate(entry_rows):
                if self._require_skill_row_integer(row, "ordinal") != expected_ordinal:
                    raise ValueError("skill build entry ordinals are not contiguous")
                snapshot_id = self._require_skill_row_text(row, "snapshot_id")
                descriptor = self._skill_descriptor_from_storage_row(
                    row,
                    tuple(permission_map.pop(snapshot_id, [])),
                )
                binding_id = self._require_skill_row_text(row, "source_binding_id")
                root_id = self._require_skill_row_text(row, "configured_root_id")
                root_digest = self._require_skill_row_text(
                    row,
                    "configured_root_sha256",
                )
                scope = SkillScope(
                    self._require_skill_row_text(row, "binding_scope")
                )
                project_root = self._require_skill_optional_row_text(
                    row,
                    "project_root",
                )
                source_path = self._require_skill_row_text(
                    row,
                    "source_relative_path",
                )
                name = self._require_skill_row_text(row, "binding_name")
                version = self._require_skill_row_text(row, "binding_version")
                if (
                    self._require_skill_row_text(row, "binding_snapshot_id")
                    != snapshot_id
                    or descriptor.scope is not scope
                    or descriptor.source_relative_path != source_path
                    or descriptor.name != name
                    or descriptor.version != version
                    or (
                        self._require_skill_row_text(row, "reserved_sha256"),
                        self._require_skill_row_text(row, "reserved_scope"),
                    )
                    != (root_digest, scope.value)
                ):
                    raise ValueError("skill build binding descriptor differs")
                if (root_id, root_digest, scope) not in root_identity_set:
                    raise ValueError("skill build entry root is not a member")
                expected_binding_id = skill_source_binding_id(
                    configured_root_id=root_id,
                    scope=scope,
                    project_root=project_root,
                    source_relative_path=source_path,
                    name=name,
                    version=version,
                )
                if binding_id != expected_binding_id:
                    raise ValueError("skill build binding digest differs")
                observation_id = self._require_skill_row_text(
                    row,
                    "observation_id",
                )
                observation_configuration = self._require_skill_row_text(
                    row,
                    "configuration_sha256",
                )
                if observation_configuration != configuration_sha256 or (
                    observation_id
                    != skill_source_observation_id(
                        configuration_sha256=observation_configuration,
                        source_binding_id=binding_id,
                    )
                ):
                    raise ValueError("skill build observation digest differs")
                first_task_id = self._require_skill_row_text(
                    row,
                    "first_observed_task_id",
                )
                first_observed_at = self._require_skill_row_text(
                    row,
                    "first_observed_at",
                )
                self._validate_persisted_skill_timestamp(first_observed_at)
                snapshot_created_at = self._require_skill_row_text(
                    row,
                    "snapshot_created_at",
                )
                if snapshot_created_at > first_observed_at:
                    raise ValueError("skill snapshot was created after observation")
                observation_times.append(first_observed_at)
                if scope is SkillScope.REPOSITORY:
                    repository_count += 1
                    if self._require_skill_row_text(
                        row,
                        "first_task_workspace_root",
                    ) != project_root:
                        raise ValueError("skill observation project differs")
                SkillSourceObservation(
                    source_observation_id=observation_id,
                    snapshot_id=snapshot_id,
                    configuration_sha256=observation_configuration,
                    configured_root_id=root_id,
                    scope=scope,
                    project_root=project_root,
                    source_relative_path=source_path,
                    first_observed_task_id=first_task_id,
                    first_observed_at=first_observed_at,
                )
                entries.append(
                    SkillRegistryEntry(
                        descriptor=descriptor,
                        configured_root_id=root_id,
                        source_observation_id=observation_id,
                    )
                )
            if permission_map:
                raise ValueError("skill build permissions reference no entry")

            project_root = self._require_skill_row_text(build_row, "project_root")
            if self._require_skill_row_text(
                build_row,
                "origin_task_workspace_root",
            ) != project_root:
                raise ValueError("skill build task project differs")
            if (
                self._require_skill_row_text(build_row, "event_task_id")
                != self._require_skill_row_text(build_row, "origin_task_id")
                or self._require_skill_row_text(build_row, "event_type")
                != _SKILL_REGISTRY_BUILT_EVENT
            ):
                raise ValueError("skill build audit event differs")
            created_at = self._require_skill_row_text(build_row, "created_at")
            self._validate_persisted_skill_timestamp(created_at)
            event_occurred_at = self._require_skill_row_text(
                build_row,
                "event_occurred_at",
            )
            self._validate_persisted_skill_timestamp(event_occurred_at)
            if event_occurred_at != created_at or self._require_skill_row_integer(
                build_row,
                "event_schema_version",
            ) != EVENT_SCHEMA_VERSION:
                raise ValueError("skill build audit timestamp or schema differs")
            if any(observed_at > created_at for observed_at in observation_times):
                raise ValueError("skill observation was created after its build")
            build = SkillRegistryBuild(
                build_id=self._require_skill_row_text(build_row, "build_id"),
                configuration_sha256=configuration_sha256,
                project_root=project_root,
                created_at=created_at,
                origin_task_id=self._require_skill_row_text(
                    build_row,
                    "origin_task_id",
                ),
                origin_event_id=self._require_skill_row_text(
                    build_row,
                    "origin_event_id",
                ),
                entries=tuple(entries),
            )
            expected_payload = canonicalize_event_payload(
                {
                    "administrator_entry_count": entry_count - repository_count,
                    "build_id": build.build_id,
                    "configuration_sha256": build.configuration_sha256,
                    "entry_count": entry_count,
                    "repository_entry_count": repository_count,
                    "schema_version": 1,
                }
            )
            if (
                self._require_skill_row_text(build_row, "payload_json")
                != expected_payload
            ):
                raise SkillRegistryError(
                    SkillFailureCode.AUDIT_CORRUPTION,
                    "persisted skill build audit payload differs",
                )
            return build, tuple(root_manifest)
        except SkillRegistryError:
            raise
        except (TypeError, ValueError, ValidationError) as exc:
            raise SkillRegistryError(
                SkillFailureCode.BUILD_CORRUPTION,
                "persisted skill registry build is corrupt",
            ) from exc

    def _verify_skill_build_precommit_state(
        self,
        connection: sqlite3.Connection,
        expected_build: SkillRegistryBuild,
        expected_roots: tuple[tuple[str, str, SkillScope], ...],
    ) -> SkillRegistryBuild:
        """Reconstruct and verify only the bounded build being committed."""

        persisted, persisted_roots = self._load_skill_registry_build_state(
            connection,
            expected_build.build_id,
        )
        if persisted != expected_build or persisted_roots != expected_roots:
            raise SkillRegistryError(
                SkillFailureCode.BUILD_CORRUPTION,
                "persisted skill build failed exact precommit verification",
            )
        return persisted

    @staticmethod
    def _find_skill_public_version_snapshot(
        connection: sqlite3.Connection,
        scope: SkillScope,
        project_root: str | None,
        source_relative_path: str,
        name: str,
        version: str,
    ) -> str | None:
        if scope is SkillScope.REPOSITORY:
            rows = connection.execute(
                """
                SELECT DISTINCT snapshot_id
                FROM skill_source_bindings
                WHERE scope = 'repository'
                  AND project_root = ?
                  AND source_relative_path = ?
                  AND name = ?
                  AND version = ?
                LIMIT 2
                """,
                (project_root, source_relative_path, name, version),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT DISTINCT snapshot_id
                FROM skill_source_bindings
                WHERE scope = 'administrator'
                  AND source_relative_path = ?
                  AND name = ?
                  AND version = ?
                LIMIT 2
                """,
                (source_relative_path, name, version),
            ).fetchall()
        if not rows:
            return None
        if len(rows) != 1 or not isinstance(rows[0]["snapshot_id"], str):
            raise SkillRegistryError(
                SkillFailureCode.OBSERVATION_CORRUPTION,
                "persisted public skill version identity is corrupt",
            )
        return str(rows[0]["snapshot_id"])

    def _require_memory_repository_ready(self) -> sqlite3.Connection:
        connection = self._require_connection()
        if not self._memory_search_ready:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_MISSING
            )
        return connection

    def _inject_memory_failure(self, step: str) -> None:
        injector = self._memory_failure_injector
        if injector is not None:
            injector(step)

    @staticmethod
    def _require_row_text(row: sqlite3.Row, field: str) -> str:
        value = row[field]
        if not isinstance(value, str):
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            )
        return value

    @staticmethod
    def _require_optional_row_text(row: sqlite3.Row, field: str) -> str | None:
        try:
            value = row[field]
        except (IndexError, KeyError) as exc:
            raise StorageError("database row is missing a required field") from exc
        if value is not None and not isinstance(value, str):
            raise StorageError("database row optional text field has an invalid type")
        return value

    @staticmethod
    def _require_row_integer(row: sqlite3.Row, field: str) -> int:
        value = row[field]
        if isinstance(value, bool) or not isinstance(value, int):
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            )
        return value

    @classmethod
    def _validate_memory_operation_task(
        cls,
        connection: sqlite3.Connection,
        operation: MemoryOperationContext,
    ) -> None:
        row = connection.execute(
            "SELECT workspace_root FROM tasks WHERE task_id = ?",
            (operation.operation_task_id,),
        ).fetchone()
        if row is None:
            raise MemoryAccessError(
                MemoryAccessFailure.OPERATION_TASK_MISSING
            )
        workspace_root = row["workspace_root"]
        if not isinstance(workspace_root, str) or (
            workspace_root != operation.project_root
        ):
            raise MemoryAccessError(
                MemoryAccessFailure.TASK_PROJECT_MISMATCH
            )

    @classmethod
    def _load_authorized_memory_identity(
        cls,
        connection: sqlite3.Connection,
        operation: MemoryOperationContext,
        memory_id: str,
    ) -> sqlite3.Row:
        row = connection.execute(
            """
            SELECT memory_id, project_root, scope, scope_task_id,
                   origin_task_id, origin_event_id, provenance_actor,
                   source_label, created_at, current_version
            FROM memory_records
            WHERE memory_id = ?
            """,
            (memory_id,),
        ).fetchone()
        if row is None:
            raise MemoryNotFoundError(memory_id)
        project_root = cls._require_row_text(row, "project_root")
        if project_root != operation.project_root:
            raise MemoryNotFoundError(memory_id)
        scope_value = cls._require_row_text(row, "scope")
        scope_task_id = row["scope_task_id"]
        if scope_value == MemoryScope.PROJECT.value:
            if scope_task_id is not None:
                raise MemoryCorruptionError(
                    MemoryCorruptionFailure.CORRUPT_REVISION
                )
        elif scope_value == MemoryScope.TASK.value:
            if not isinstance(scope_task_id, str):
                raise MemoryCorruptionError(
                    MemoryCorruptionFailure.CORRUPT_REVISION
                )
            if scope_task_id != operation.operation_task_id:
                raise MemoryAccessError(
                    MemoryAccessFailure.OPERATION_TASK_MISMATCH
                )
        else:
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            )
        return row

    @classmethod
    def _load_memory_revision(
        cls,
        connection: sqlite3.Connection,
        memory_id: str,
        version: int,
        *,
        missing_error: MemoryServiceError | None = None,
    ) -> MemoryRevision:
        row = connection.execute(
            """
            SELECT memory_id, version, title, body, content_sha256,
                   revision_sha256, revision_created_at
            FROM memory_revisions
            WHERE memory_id = ? AND version = ?
            """,
            (memory_id, version),
        ).fetchone()
        if row is None:
            if missing_error is not None:
                raise missing_error
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            )
        tag_rows = connection.execute(
            """
            SELECT ordinal, normalized_tag
            FROM memory_revision_tags
            WHERE memory_id = ? AND version = ?
            ORDER BY ordinal
            LIMIT 34
            """,
            (memory_id, version),
        ).fetchall()
        try:
            ordinals = tuple(
                cls._require_row_integer(tag_row, "ordinal")
                for tag_row in tag_rows
            )
            tags = tuple(
                cls._require_row_text(tag_row, "normalized_tag")
                for tag_row in tag_rows
            )
            if ordinals != tuple(range(len(tag_rows))):
                raise MemoryCorruptionError(
                    MemoryCorruptionFailure.CORRUPT_REVISION
                )
            return MemoryRevision(
                memory_id=cls._require_row_text(row, "memory_id"),
                version=cls._require_row_integer(row, "version"),
                title=cls._require_row_text(row, "title"),
                body=cls._require_row_text(row, "body"),
                tags=tags,
                content_sha256=cls._require_row_text(row, "content_sha256"),
                revision_sha256=cls._require_row_text(row, "revision_sha256"),
                revision_created_at=cls._require_row_text(
                    row,
                    "revision_created_at",
                ),
            )
        except MemoryCorruptionError:
            raise
        except (MemoryServiceError, ValidationError, IndexError, KeyError) as exc:
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            ) from exc

    @classmethod
    def _memory_record_from_identity(
        cls,
        identity: sqlite3.Row,
        revision: MemoryRevision,
    ) -> MemoryRecord:
        try:
            origin_event_id = identity["origin_event_id"]
            scope_task_id = identity["scope_task_id"]
            if origin_event_id is not None and not isinstance(
                origin_event_id,
                str,
            ):
                raise TypeError("origin event ID is not text")
            if scope_task_id is not None and not isinstance(scope_task_id, str):
                raise TypeError("scope task ID is not text")
            provenance = MemoryProvenance(
                origin_task_id=cls._require_row_text(
                    identity,
                    "origin_task_id",
                ),
                origin_event_id=origin_event_id,
                actor=cls._require_row_text(identity, "provenance_actor"),
                source_label=cls._require_row_text(identity, "source_label"),
                created_at=cls._require_row_text(identity, "created_at"),
            )
            return MemoryRecord(
                memory_id=cls._require_row_text(identity, "memory_id"),
                project_root=cls._require_row_text(identity, "project_root"),
                scope=MemoryScope(cls._require_row_text(identity, "scope")),
                scope_task_id=scope_task_id,
                provenance=provenance,
                current_version=revision.version,
                current_title=revision.title,
                current_body=revision.body,
                current_tags=revision.tags,
                current_content_sha256=revision.content_sha256,
                current_revision_sha256=revision.revision_sha256,
                _updated_at=revision.revision_created_at,
            )
        except MemoryCorruptionError:
            raise
        except (
            MemoryServiceError,
            ValidationError,
            IndexError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            ) from exc

    @classmethod
    def _read_memory_record_in_transaction(
        cls,
        connection: sqlite3.Connection,
        operation: MemoryOperationContext,
        memory_id: str,
    ) -> MemoryRecord:
        cls._validate_memory_operation_task(connection, operation)
        identity = cls._load_authorized_memory_identity(
            connection,
            operation,
            memory_id,
        )
        current_version = cls._require_row_integer(identity, "current_version")
        revision = cls._load_memory_revision(
            connection,
            memory_id,
            current_version,
        )
        return cls._memory_record_from_identity(identity, revision)

    @classmethod
    def _verify_current_memory_projection(
        cls,
        connection: sqlite3.Connection,
        revision: MemoryRevision,
    ) -> None:
        rows = connection.execute(
            """
            SELECT search_document_id, memory_id, current_version,
                   title_tokens, body_tokens, tag_tokens, cjk_tokens,
                   content_sha256, revision_sha256
            FROM memory_search_documents
            WHERE memory_id = ?
            LIMIT 2
            """,
            (revision.memory_id,),
        ).fetchall()
        if len(rows) != 1:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_INCONSISTENT
            )
        row = rows[0]
        try:
            tokens = tuple(
                cls._require_row_text(row, field)
                for field in (
                    "title_tokens",
                    "body_tokens",
                    "tag_tokens",
                    "cjk_tokens",
                )
            )
            if (
                cls._require_row_integer(row, "search_document_id") < 1
                or cls._require_row_text(row, "memory_id") != revision.memory_id
                or cls._require_row_integer(row, "current_version")
                != revision.version
                or cls._require_row_text(row, "content_sha256")
                != revision.content_sha256
                or cls._require_row_text(row, "revision_sha256")
                != revision.revision_sha256
                or tokens
                != derive_memory_search_tokens(
                    revision.title,
                    revision.body,
                    revision.tags,
                )
            ):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_INCONSISTENT
                )
        except MemorySearchStateError:
            raise
        except (MemoryServiceError, ValidationError, IndexError, KeyError) as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_INCONSISTENT
            ) from exc

    @staticmethod
    def _verify_memory_search_objects_present(
        connection: sqlite3.Connection,
    ) -> None:
        try:
            rows = connection.execute(
                """
                SELECT name
                FROM sqlite_schema
                WHERE type = 'table'
                  AND name IN ('memory_search_documents', 'memory_search_fts')
                """
            ).fetchall()
        except sqlite3.Error as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_CORRUPT
            ) from exc
        names = {
            row["name"] for row in rows if isinstance(row["name"], str)
        }
        if names != {"memory_search_documents", "memory_search_fts"}:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_MISSING
            )

    @classmethod
    def _memory_revision_from_search_row(
        cls,
        connection: sqlite3.Connection,
        row: sqlite3.Row,
    ) -> MemoryRevision:
        memory_id = cls._require_row_text(row, "memory_id")
        version = cls._require_row_integer(row, "current_version")
        tag_rows = connection.execute(
            """
            SELECT ordinal, normalized_tag
            FROM memory_revision_tags
            WHERE memory_id = ? AND version = ?
            ORDER BY ordinal
            LIMIT 34
            """,
            (memory_id, version),
        ).fetchall()
        try:
            ordinals = tuple(
                cls._require_row_integer(tag_row, "ordinal")
                for tag_row in tag_rows
            )
            tags = tuple(
                cls._require_row_text(tag_row, "normalized_tag")
                for tag_row in tag_rows
            )
            if ordinals != tuple(range(len(tags))):
                raise MemoryCorruptionError(
                    MemoryCorruptionFailure.CORRUPT_REVISION
                )
            return MemoryRevision(
                memory_id=memory_id,
                version=version,
                title=cls._require_row_text(row, "title"),
                body=cls._require_row_text(row, "body"),
                tags=tags,
                content_sha256=cls._require_row_text(
                    row,
                    "content_sha256",
                ),
                revision_sha256=cls._require_row_text(
                    row,
                    "revision_sha256",
                ),
                revision_created_at=cls._require_row_text(
                    row,
                    "revision_created_at",
                ),
            )
        except MemoryCorruptionError:
            raise
        except (MemoryServiceError, ValidationError, IndexError, KeyError) as exc:
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            ) from exc

    @classmethod
    def _verify_search_row_projection(
        cls,
        row: sqlite3.Row,
        revision: MemoryRevision,
    ) -> None:
        try:
            actual_tokens = tuple(
                cls._require_row_text(row, field)
                for field in (
                    "title_tokens",
                    "body_tokens",
                    "tag_tokens",
                    "cjk_tokens",
                )
            )
            if (
                cls._require_row_integer(row, "search_document_id") < 1
                or cls._require_row_integer(row, "document_version")
                != revision.version
                or cls._require_row_text(row, "document_content_sha256")
                != revision.content_sha256
                or cls._require_row_text(row, "document_revision_sha256")
                != revision.revision_sha256
                or actual_tokens
                != derive_memory_search_tokens(
                    revision.title,
                    revision.body,
                    revision.tags,
                )
            ):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_INCONSISTENT
                )
        except MemorySearchStateError:
            raise
        except (MemoryServiceError, ValidationError, IndexError, KeyError) as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_INCONSISTENT
            ) from exc

    @classmethod
    def _memory_search_hit_from_row(
        cls,
        row: sqlite3.Row,
        revision: MemoryRevision,
    ) -> MemorySearchHit:
        try:
            origin_event_id = row["origin_event_id"]
            scope_task_id = row["scope_task_id"]
            if origin_event_id is not None and not isinstance(
                origin_event_id,
                str,
            ):
                raise TypeError("origin event ID is not text")
            if scope_task_id is not None and not isinstance(scope_task_id, str):
                raise TypeError("scope task ID is not text")
            provenance = MemoryProvenance(
                origin_task_id=cls._require_row_text(row, "origin_task_id"),
                origin_event_id=origin_event_id,
                actor=cls._require_row_text(row, "provenance_actor"),
                source_label=cls._require_row_text(row, "source_label"),
                created_at=cls._require_row_text(row, "created_at"),
            )
            return MemorySearchHit(
                memory_id=revision.memory_id,
                scope=MemoryScope(cls._require_row_text(row, "scope")),
                scope_task_id=scope_task_id,
                provenance=provenance,
                current_version=revision.version,
                title=revision.title,
                tags=revision.tags,
                content_sha256=revision.content_sha256,
                revision_sha256=revision.revision_sha256,
                updated_at=revision.revision_created_at,
            )
        except MemoryCorruptionError:
            raise
        except (
            MemoryServiceError,
            ValidationError,
            IndexError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            ) from exc

    def _configure_connection(self) -> None:
        connection = self._require_connection()
        connection.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
        connection.execute("PRAGMA foreign_keys = ON")
        foreign_keys = connection.execute("PRAGMA foreign_keys").fetchone()
        if foreign_keys is None or int(foreign_keys[0]) != 1:
            raise StorageError("SQLite foreign-key enforcement is unavailable")

        try:
            journal_row = connection.execute("PRAGMA journal_mode = WAL").fetchone()
        except sqlite3.Error:
            journal_row = None
        journal_mode = str(journal_row[0]).lower() if journal_row else ""
        if journal_mode != "wal":
            fallback_row = connection.execute(
                "PRAGMA journal_mode = DELETE"
            ).fetchone()
            journal_mode = str(fallback_row[0]).lower() if fallback_row else ""
            if journal_mode != "delete":
                raise StorageError(
                    "SQLite supports neither WAL nor deterministic DELETE fallback"
                )
        self._journal_mode = journal_mode

    def _probe_memory_fts5(self) -> None:
        """Probe mandatory FTS5 and MATCH support before migration 0002."""

        connection = self._require_connection()
        try:
            connection.execute(
                f"DROP TABLE IF EXISTS temp.{_MEMORY_FTS_PROBE_TABLE}"
            )
            connection.execute(
                f"""
                CREATE VIRTUAL TABLE temp.{_MEMORY_FTS_PROBE_TABLE} USING fts5(
                    probe_text,
                    tokenize='unicode61 remove_diacritics 0'
                )
                """
            )
            connection.execute(
                f"INSERT INTO temp.{_MEMORY_FTS_PROBE_TABLE}(probe_text) VALUES (?)",
                ("harness gateway memory capability",),
            )
            row = connection.execute(
                f"""
                SELECT rowid
                FROM temp.{_MEMORY_FTS_PROBE_TABLE}
                WHERE {_MEMORY_FTS_PROBE_TABLE} MATCH ?
                LIMIT 1
                """,
                ('"capability"',),
            ).fetchone()
            if row is None:
                raise MemoryCapabilityError(
                    MemoryCapabilityFailure.FTS5_UNAVAILABLE
                )
            connection.execute(f"DROP TABLE temp.{_MEMORY_FTS_PROBE_TABLE}")
        except MemoryCapabilityError:
            raise
        except sqlite3.Error as exc:
            raise MemoryCapabilityError(
                MemoryCapabilityFailure.FTS5_UNAVAILABLE
            ) from exc

    def _verify_skill_repository_readiness(
        self,
        connection: sqlite3.Connection,
        expected_definitions: dict[str, str],
    ) -> None:
        """Fail closed unless the complete immutable skill repository is valid."""

        self._verify_skill_schema_objects(connection, expected_definitions)
        self._verify_skill_relational_state(connection)

    @staticmethod
    def _verify_skill_schema_objects(
        connection: sqlite3.Connection,
        expected_definitions: dict[str, str],
    ) -> None:
        required_names = frozenset(_SKILL_REQUIRED_TABLE_COLUMNS) | frozenset(
            _SKILL_REQUIRED_INDEX_COLUMNS
        ) | _SKILL_REQUIRED_TRIGGER_NAMES
        if frozenset(expected_definitions) != required_names:
            raise StorageError("skill repository schema definition set is invalid")
        placeholders = ",".join("?" for _ in required_names)
        try:
            rows = connection.execute(
                f"""
                SELECT name, type, tbl_name, sql
                FROM sqlite_schema
                WHERE name IN ({placeholders})
                """,
                tuple(sorted(required_names)),
            ).fetchall()
        except sqlite3.Error as exc:
            raise StorageError("skill repository schema query failed") from exc

        objects: dict[str, sqlite3.Row] = {}
        for row in rows:
            name = row["name"]
            if not isinstance(name, str) or name in objects:
                raise StorageError("skill repository schema object set is invalid")
            objects[name] = row
        if frozenset(objects) != required_names:
            raise StorageError("skill repository schema object is missing")

        for name, row in objects.items():
            definition = row["sql"]
            if (
                not isinstance(definition, str)
                or _canonical_schema_sql(definition) != expected_definitions[name]
            ):
                raise StorageError("skill repository schema object differs")

        owned_tables = tuple(_SKILL_REQUIRED_TABLE_COLUMNS)
        owned_placeholders = ",".join("?" for _ in owned_tables)
        try:
            owned_rows = connection.execute(
                f"""
                SELECT name, type, tbl_name, sql
                FROM sqlite_schema
                WHERE name GLOB 'skill_*'
                   OR tbl_name IN ({owned_placeholders})
                """,
                owned_tables,
            ).fetchall()
        except sqlite3.Error as exc:
            raise StorageError("skill repository owned-object query failed") from exc
        for row in owned_rows:
            name = row["name"]
            definition = row["sql"]
            if not isinstance(name, str):
                raise StorageError("skill repository owned-object name is invalid")
            if definition is not None and name not in required_names:
                raise StorageError("skill repository has an unexpected schema object")

        try:
            for table_name, expected_columns in _SKILL_REQUIRED_TABLE_COLUMNS.items():
                row = objects[table_name]
                if row["type"] != "table" or row["tbl_name"] != table_name:
                    raise StorageError("skill repository table definition is invalid")
                column_rows = connection.execute(
                    f'PRAGMA table_info("{table_name}")'
                ).fetchall()
                columns = tuple(column_row["name"] for column_row in column_rows)
                if columns != expected_columns:
                    raise StorageError("skill repository table columns differ")

            for index_name, expected_columns in _SKILL_REQUIRED_INDEX_COLUMNS.items():
                row = objects[index_name]
                if row["type"] != "index":
                    raise StorageError("skill repository index definition is invalid")
                column_rows = connection.execute(
                    f'PRAGMA index_info("{index_name}")'
                ).fetchall()
                columns = tuple(column_row["name"] for column_row in column_rows)
                if columns != expected_columns:
                    raise StorageError("skill repository index columns differ")
                index_rows = connection.execute(
                    f'PRAGMA index_list("{row["tbl_name"]}")'
                ).fetchall()
                matching = [item for item in index_rows if item["name"] == index_name]
                expected_flags = (
                    1 if index_name in _SKILL_UNIQUE_INDEX_NAMES else 0,
                    1 if index_name in _SKILL_PARTIAL_INDEX_NAMES else 0,
                )
                if len(matching) != 1 or (
                    int(matching[0]["unique"]), int(matching[0]["partial"])
                ) != expected_flags:
                    raise StorageError("skill repository index flags differ")

            for trigger_name, expected_table in _SKILL_REQUIRED_TRIGGER_TABLES.items():
                row = objects[trigger_name]
                if row["type"] != "trigger" or row["tbl_name"] != expected_table:
                    raise StorageError("skill repository trigger definition is invalid")

            for table_name, expected_keys in _SKILL_REQUIRED_FOREIGN_KEYS.items():
                foreign_key_rows = connection.execute(
                    f'PRAGMA foreign_key_list("{table_name}")'
                ).fetchall()
                groups: dict[int, list[sqlite3.Row]] = {}
                for row in foreign_key_rows:
                    identifier = row["id"]
                    if isinstance(identifier, bool) or not isinstance(identifier, int):
                        raise TypeError("foreign-key identifier is not an integer")
                    groups.setdefault(identifier, []).append(row)
                actual_keys = set()
                for group_rows in groups.values():
                    ordered = sorted(group_rows, key=lambda item: int(item["seq"]))
                    first = ordered[0]
                    table = first["table"]
                    on_update = first["on_update"]
                    on_delete = first["on_delete"]
                    if not all(
                        item["table"] == table
                        and item["on_update"] == on_update
                        and item["on_delete"] == on_delete
                        for item in ordered
                    ):
                        raise TypeError("foreign-key group is inconsistent")
                    column_pairs = tuple(
                        (item["from"], item["to"]) for item in ordered
                    )
                    if not isinstance(table, str) or not all(
                        isinstance(value, str)
                        for pair in column_pairs
                        for value in pair
                    ):
                        raise TypeError("foreign-key field is not text")
                    actual_keys.add(
                        (table, column_pairs, str(on_update), str(on_delete))
                    )
                if frozenset(actual_keys) != expected_keys:
                    raise StorageError("skill repository foreign keys differ")
        except StorageError:
            raise
        except (IndexError, KeyError, TypeError, ValueError, sqlite3.Error) as exc:
            raise StorageError("skill repository schema inspection failed") from exc

    @staticmethod
    def _verify_skill_relational_state(connection: sqlite3.Connection) -> None:
        def require_text(row: sqlite3.Row, field: str) -> str:
            value = row[field]
            if not isinstance(value, str):
                raise TypeError(f"{field} is not text")
            return value

        def require_optional_text(row: sqlite3.Row, field: str) -> str | None:
            value = row[field]
            if value is not None and not isinstance(value, str):
                raise TypeError(f"{field} is not optional text")
            return value

        def require_integer(row: sqlite3.Row, field: str) -> int:
            value = row[field]
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{field} is not an integer")
            return value

        def require_timestamp(value: str) -> None:
            if (
                len(value.encode("utf-8")) != 27
                or re.fullmatch(
                    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:"
                    r"[0-9]{2}:[0-9]{2}\.[0-9]{6}Z",
                    value,
                )
                is None
            ):
                raise ValueError("timestamp is not canonical UTC text")
            datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")

        try:
            foreign_key_failure = connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchone()
            if foreign_key_failure is not None:
                raise StorageError("skill repository foreign-key state is invalid")
            integrity_row = connection.execute("PRAGMA integrity_check").fetchone()
            if integrity_row is None or integrity_row[0] != "ok":
                raise StorageError("skill repository integrity check failed")

            task_rows = connection.execute(
                "SELECT task_id, workspace_root FROM tasks ORDER BY task_id COLLATE BINARY"
            ).fetchall()
            event_rows = connection.execute(
                """
                SELECT event_id, task_id, event_type, payload_json,
                       occurred_at, schema_version
                FROM harness_events
                ORDER BY event_id COLLATE BINARY
                """
            ).fetchall()
            snapshot_rows = connection.execute(
                """
                SELECT snapshot_id, metadata_schema_version, name, version,
                       description, scope, source_relative_path,
                       canonical_metadata_json, source_content_sha256,
                       markdown_content, permission_count, created_at
                FROM skill_snapshots
                ORDER BY snapshot_id COLLATE BINARY
                """
            ).fetchall()
            permission_rows = connection.execute(
                """
                SELECT snapshot_id, ordinal, permission
                FROM skill_snapshot_permissions
                ORDER BY snapshot_id COLLATE BINARY, ordinal
                """
            ).fetchall()
            root_rows = connection.execute(
                """
                SELECT configured_root_id, configured_root_sha256, scope
                FROM skill_configured_roots
                ORDER BY configured_root_id COLLATE BINARY
                """
            ).fetchall()
            binding_rows = connection.execute(
                """
                SELECT source_binding_id, configured_root_id,
                       configured_root_sha256, scope, project_root,
                       source_relative_path, name, version, snapshot_id
                FROM skill_source_bindings
                ORDER BY source_binding_id COLLATE BINARY
                """
            ).fetchall()
            observation_rows = connection.execute(
                """
                SELECT observation_id, source_binding_id, configuration_sha256,
                       first_observed_task_id, first_observed_at
                FROM skill_source_observations
                ORDER BY observation_id COLLATE BINARY
                """
            ).fetchall()
            build_rows = connection.execute(
                """
                SELECT build_id, configuration_sha256, project_root, root_count,
                       entry_count, created_at, origin_task_id, origin_event_id
                FROM skill_registry_builds
                ORDER BY build_id COLLATE BINARY
                """
            ).fetchall()
            build_root_rows = connection.execute(
                """
                SELECT build_id, ordinal, configured_root_id,
                       configured_root_sha256, scope
                FROM skill_registry_build_roots
                ORDER BY build_id COLLATE BINARY, ordinal
                """
            ).fetchall()
            entry_rows = connection.execute(
                """
                SELECT build_id, ordinal, observation_id
                FROM skill_registry_build_entries
                ORDER BY build_id COLLATE BINARY, ordinal
                """
            ).fetchall()
        except StorageError:
            raise
        except sqlite3.Error as exc:
            raise StorageError("skill repository state query failed") from exc

        try:
            tasks: dict[str, str] = {}
            for row in task_rows:
                task_id = require_text(row, "task_id")
                if task_id in tasks:
                    raise ValueError("duplicate task identity")
                tasks[task_id] = require_text(row, "workspace_root")

            events: dict[str, tuple[str, str, str, str, int]] = {}
            for row in event_rows:
                event_id = require_text(row, "event_id")
                if event_id in events:
                    raise ValueError("duplicate event identity")
                events[event_id] = (
                    require_text(row, "task_id"),
                    require_text(row, "event_type"),
                    require_text(row, "payload_json"),
                    require_text(row, "occurred_at"),
                    require_integer(row, "schema_version"),
                )

            permissions_by_snapshot: dict[str, list[tuple[int, str]]] = {}
            for row in permission_rows:
                permissions_by_snapshot.setdefault(
                    require_text(row, "snapshot_id"), []
                ).append(
                    (
                        require_integer(row, "ordinal"),
                        require_text(row, "permission"),
                    )
                )

            permission_order = (
                "workspace.read",
                "workspace.write",
                "command.execute",
                "git.read",
                "git.write",
                "network.access",
            )
            permission_rank = {value: index for index, value in enumerate(permission_order)}
            snapshots: dict[str, tuple[str, str, str, str, str]] = {}
            snapshot_times: dict[str, str] = {}
            for row in snapshot_rows:
                snapshot_id = require_text(row, "snapshot_id")
                if snapshot_id in snapshots:
                    raise ValueError("duplicate skill snapshot")
                metadata_schema_version = require_integer(
                    row, "metadata_schema_version"
                )
                if metadata_schema_version != 1:
                    raise ValueError("unsupported skill metadata schema")
                name = require_text(row, "name")
                version = require_text(row, "version")
                description = require_text(row, "description")
                scope = require_text(row, "scope")
                source_relative_path = require_text(row, "source_relative_path")
                markdown_content = require_text(row, "markdown_content")
                source_content_sha256 = require_text(row, "source_content_sha256")
                created_at = require_text(row, "created_at")
                require_timestamp(created_at)
                if scope not in {"repository", "administrator"}:
                    raise ValueError("invalid skill scope")
                if re.fullmatch(
                    r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*", name
                ) is None:
                    raise ValueError("invalid skill name")
                _skill_semver_order_key(version)
                if (
                    source_relative_path.startswith("/")
                    or "\\" in source_relative_path
                    or any(
                        component in {"", ".", ".."}
                        for component in source_relative_path.split("/")
                    )
                ):
                    raise ValueError("invalid skill source path")
                if "\x00" in markdown_content or "\ufeff" in markdown_content:
                    raise ValueError("invalid skill markdown")
                if not markdown_content.strip():
                    raise ValueError("blank skill markdown")

                ordinal_permissions = permissions_by_snapshot.pop(snapshot_id, [])
                permission_count = require_integer(row, "permission_count")
                if tuple(item[0] for item in ordinal_permissions) != tuple(
                    range(len(ordinal_permissions))
                ) or permission_count != len(ordinal_permissions):
                    raise ValueError("skill permission ordinals are not contiguous")
                permissions = tuple(item[1] for item in ordinal_permissions)
                if any(permission not in permission_rank for permission in permissions):
                    raise ValueError("invalid skill permission")
                if tuple(permission_rank[item] for item in permissions) != tuple(
                    sorted(permission_rank[item] for item in permissions)
                ) or len(frozenset(permissions)) != len(permissions):
                    raise ValueError("skill permissions are not canonical")

                metadata = {
                    "description": description,
                    "name": name,
                    "permissions": list(permissions),
                    "schema_version": 1,
                    "version": version,
                }
                canonical_metadata = _canonical_skill_json(metadata)
                if require_text(row, "canonical_metadata_json") != canonical_metadata:
                    raise ValueError("canonical skill metadata differs")
                permission_source = (
                    "permissions: []\n"
                    if not permissions
                    else "permissions:\n"
                    + "".join(f"  - {permission}\n" for permission in permissions)
                )
                normalized_source = (
                    "---\n"
                    "schema-version: 1\n"
                    f"name: {name}\n"
                    f"version: {version}\n"
                    f"description: {description}\n"
                    f"{permission_source}"
                    "---\n"
                    f"{markdown_content}"
                )
                if len(normalized_source.encode("utf-8")) > 65_536:
                    raise ValueError("skill source exceeds the persisted limit")
                expected_source_digest = hashlib.sha256(
                    normalized_source.encode("utf-8")
                ).hexdigest()
                if source_content_sha256 != expected_source_digest:
                    raise ValueError("skill source digest differs")
                expected_snapshot_id = hashlib.sha256(
                    _canonical_skill_json(
                        {
                            "markdown_content": markdown_content,
                            "metadata": metadata,
                            "scope": scope,
                            "source_relative_path": source_relative_path,
                        }
                    ).encode("utf-8")
                ).hexdigest()
                if snapshot_id != expected_snapshot_id:
                    raise ValueError("skill snapshot digest differs")
                SkillDescriptor(
                    snapshot_id=snapshot_id,
                    metadata_schema_version=metadata_schema_version,
                    name=name,
                    version=version,
                    description=description,
                    scope=SkillScope(scope),
                    source_relative_path=source_relative_path,
                    permissions=tuple(
                        SkillPermission(permission) for permission in permissions
                    ),
                    source_content_sha256=source_content_sha256,
                    markdown_content=markdown_content,
                )
                snapshots[snapshot_id] = (
                    scope,
                    source_relative_path,
                    name,
                    version,
                    source_content_sha256,
                )
                snapshot_times[snapshot_id] = created_at
            if permissions_by_snapshot:
                raise ValueError("skill permission references no snapshot")

            roots: dict[str, tuple[str, str]] = {}
            root_id_pattern = re.compile(
                r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*"
            )
            digest_pattern = re.compile(r"[0-9a-f]{64}")
            for row in root_rows:
                root_id = require_text(row, "configured_root_id")
                root_digest = require_text(row, "configured_root_sha256")
                scope = require_text(row, "scope")
                if (
                    root_id in roots
                    or root_id_pattern.fullmatch(root_id) is None
                    or digest_pattern.fullmatch(root_digest) is None
                    or scope not in {"repository", "administrator"}
                ):
                    raise ValueError("invalid configured skill root")
                roots[root_id] = (scope, root_digest)

            bindings: dict[str, tuple[str, str | None, str, str, str, str, str]] = {}
            public_versions: dict[tuple[object, ...], str] = {}
            for row in binding_rows:
                binding_id = require_text(row, "source_binding_id")
                root_id = require_text(row, "configured_root_id")
                root_digest = require_text(row, "configured_root_sha256")
                scope = require_text(row, "scope")
                project_root = require_optional_text(row, "project_root")
                source_relative_path = require_text(row, "source_relative_path")
                name = require_text(row, "name")
                version = require_text(row, "version")
                snapshot_id = require_text(row, "snapshot_id")
                if binding_id in bindings or roots.get(root_id) != (scope, root_digest):
                    raise ValueError("invalid skill binding root")
                snapshot = snapshots.get(snapshot_id)
                if snapshot is None or snapshot[0:4] != (
                    scope,
                    source_relative_path,
                    name,
                    version,
                ):
                    raise ValueError("invalid skill binding snapshot")
                if (scope == "repository") != (project_root is not None):
                    raise ValueError("invalid skill binding project scope")
                expected_binding_id = skill_source_binding_id(
                    configured_root_id=root_id,
                    scope=SkillScope(scope),
                    project_root=project_root,
                    source_relative_path=source_relative_path,
                    name=name,
                    version=version,
                )
                if binding_id != expected_binding_id:
                    raise ValueError("skill binding digest differs")
                public_key = (
                    scope,
                    project_root if scope == "repository" else None,
                    source_relative_path,
                    name,
                    version,
                )
                previous_snapshot = public_versions.setdefault(public_key, snapshot_id)
                if previous_snapshot != snapshot_id:
                    raise ValueError("skill public version content differs")
                bindings[binding_id] = (
                    root_id,
                    project_root,
                    scope,
                    source_relative_path,
                    name,
                    version,
                    snapshot_id,
                )

            observations: dict[str, tuple[str, str]] = {}
            observation_bindings: dict[str, str] = {}
            observation_times: dict[str, str] = {}
            for row in observation_rows:
                observation_id = require_text(row, "observation_id")
                binding_id = require_text(row, "source_binding_id")
                configuration_sha256 = require_text(row, "configuration_sha256")
                first_task_id = require_text(row, "first_observed_task_id")
                first_observed_at = require_text(row, "first_observed_at")
                require_timestamp(first_observed_at)
                binding = bindings.get(binding_id)
                if (
                    observation_id in observations
                    or binding is None
                    or first_task_id not in tasks
                    or digest_pattern.fullmatch(configuration_sha256) is None
                ):
                    raise ValueError("invalid skill observation")
                if binding[2] == "repository" and tasks[first_task_id] != binding[1]:
                    raise ValueError("skill observation task project differs")
                expected_observation_id = skill_source_observation_id(
                    configuration_sha256=configuration_sha256,
                    source_binding_id=binding_id,
                )
                if observation_id != expected_observation_id:
                    raise ValueError("skill observation digest differs")
                observations[observation_id] = (
                    binding_id,
                    configuration_sha256,
                )
                observation_bindings[observation_id] = binding_id
                observation_times[observation_id] = first_observed_at

            roots_by_build: dict[str, list[tuple[int, str, str, str]]] = {}
            for row in build_root_rows:
                roots_by_build.setdefault(require_text(row, "build_id"), []).append(
                    (
                        require_integer(row, "ordinal"),
                        require_text(row, "configured_root_id"),
                        require_text(row, "configured_root_sha256"),
                        require_text(row, "scope"),
                    )
                )
            entries_by_build: dict[str, list[tuple[int, str]]] = {}
            for row in entry_rows:
                entries_by_build.setdefault(require_text(row, "build_id"), []).append(
                    (
                        require_integer(row, "ordinal"),
                        require_text(row, "observation_id"),
                    )
                )

            build_ids: set[str] = set()
            reachable_roots: set[str] = set()
            reachable_observations: set[str] = set()
            for row in build_rows:
                build_id = require_text(row, "build_id")
                configuration_sha256 = require_text(row, "configuration_sha256")
                project_root = require_text(row, "project_root")
                root_count = require_integer(row, "root_count")
                entry_count = require_integer(row, "entry_count")
                created_at = require_text(row, "created_at")
                origin_task_id = require_text(row, "origin_task_id")
                origin_event_id = require_text(row, "origin_event_id")
                require_timestamp(created_at)
                if build_id in build_ids or tasks.get(origin_task_id) != project_root:
                    raise ValueError("invalid skill build task identity")
                build_ids.add(build_id)
                event = events.get(origin_event_id)
                if event is None or event[0:2] != (
                    origin_task_id,
                    "skill.registry_built",
                ):
                    raise ValueError("invalid skill build event identity")
                require_timestamp(event[3])
                if event[3] != created_at or event[4] != EVENT_SCHEMA_VERSION:
                    raise ValueError("skill build event timestamp or schema differs")

                build_roots = roots_by_build.pop(build_id, [])
                if (
                    len(build_roots) != root_count
                    or tuple(item[0] for item in build_roots) != tuple(range(root_count))
                ):
                    raise ValueError("skill build roots are not contiguous")
                if tuple(
                    (0 if item[3] == "repository" else 1, item[1].encode("utf-8"))
                    for item in build_roots
                ) != tuple(
                    sorted(
                        (
                            0 if item[3] == "repository" else 1,
                            item[1].encode("utf-8"),
                        )
                        for item in build_roots
                    )
                ):
                    raise ValueError("skill build roots are not canonical")
                for _, root_id, root_digest, scope in build_roots:
                    if roots.get(root_id) != (scope, root_digest):
                        raise ValueError("skill build root identity differs")
                    reachable_roots.add(root_id)
                build_root_ids = {item[1] for item in build_roots}
                expected_configuration_digest = hashlib.sha256(
                    _canonical_skill_json(
                        {
                            "roots": [
                                {
                                    "configured_root_id": item[1],
                                    "configured_root_sha256": item[2],
                                    "scope": item[3],
                                }
                                for item in build_roots
                            ],
                            "schema_version": 1,
                        }
                    ).encode("utf-8")
                ).hexdigest()
                if configuration_sha256 != expected_configuration_digest:
                    raise ValueError("skill configuration digest differs")

                build_entries = entries_by_build.pop(build_id, [])
                if (
                    len(build_entries) != entry_count
                    or tuple(item[0] for item in build_entries)
                    != tuple(range(entry_count))
                ):
                    raise ValueError("skill build entries are not contiguous")
                observation_ids = tuple(item[1] for item in build_entries)
                if len(frozenset(observation_ids)) != len(observation_ids):
                    raise ValueError("duplicate skill build observation")
                entry_keys: list[tuple[object, ...]] = []
                entry_snapshot_ids: list[str] = []
                repository_count = 0
                for observation_id in observation_ids:
                    observation = observations.get(observation_id)
                    if observation is None or observation[1] != configuration_sha256:
                        raise ValueError("skill build observation identity differs")
                    binding = bindings[observation[0]]
                    if binding[0] not in build_root_ids:
                        raise ValueError("skill build entry root is not a member")
                    if binding[2] == "repository":
                        if binding[1] != project_root:
                            raise ValueError("skill build repository project differs")
                        repository_count += 1
                    elif binding[1] is not None:
                        raise ValueError("administrator skill binding has a project")
                    snapshot_id = binding[6]
                    if snapshot_times[snapshot_id] > observation_times[observation_id]:
                        raise ValueError("skill snapshot was created after observation")
                    if observation_times[observation_id] > created_at:
                        raise ValueError("skill observation was created after its build")
                    entry_snapshot_ids.append(snapshot_id)
                    entry_keys.append(
                        _skill_descriptor_order_key(
                            binding[2],
                            binding[3],
                            binding[4],
                            binding[5],
                            snapshot_id,
                        )
                    )
                    reachable_observations.add(observation_id)
                if len(frozenset(entry_snapshot_ids)) != len(entry_snapshot_ids):
                    raise ValueError("duplicate skill build snapshot")
                if tuple(entry_keys) != tuple(sorted(entry_keys)) or len(
                    frozenset(entry_keys)
                ) != len(entry_keys):
                    raise ValueError("skill build entries are not canonical")
                expected_build_id = skill_registry_build_id(
                    configuration_sha256=configuration_sha256,
                    project_root=project_root,
                    observation_ids=observation_ids,
                )
                if build_id != expected_build_id:
                    raise ValueError("skill build digest differs")
                expected_payload = _canonical_skill_json(
                    {
                        "administrator_entry_count": entry_count - repository_count,
                        "build_id": build_id,
                        "configuration_sha256": configuration_sha256,
                        "entry_count": entry_count,
                        "repository_entry_count": repository_count,
                        "schema_version": 1,
                    }
                )
                if event[2] != expected_payload or len(event[2].encode("utf-8")) > 2048:
                    raise ValueError("skill build audit payload differs")

            if roots_by_build or entries_by_build:
                raise ValueError("skill build child references no build")
            if reachable_roots != set(roots):
                raise ValueError("unreachable configured skill root")
            if reachable_observations != set(observations):
                raise ValueError("unreachable skill observation")
            reachable_bindings = {
                observation_bindings[observation_id]
                for observation_id in reachable_observations
            }
            if reachable_bindings != set(bindings):
                raise ValueError("unreachable skill source binding")
            reachable_snapshots = {
                bindings[binding_id][6] for binding_id in reachable_bindings
            }
            if reachable_snapshots != set(snapshots):
                raise ValueError("unreachable skill snapshot")
        except StorageError:
            raise
        except (
            IndexError,
            KeyError,
            TypeError,
            UnicodeError,
            ValueError,
        ) as exc:
            raise StorageError("skill repository persisted state is corrupt") from exc

    def _verify_memory_search_readiness(
        self,
        connection: sqlite3.Connection,
        expected_definitions: dict[str, str],
    ) -> None:
        """Fail closed unless schema-2 projection and FTS state are trustworthy."""

        self._verify_memory_schema_objects(connection, expected_definitions)
        self._verify_memory_relational_state(connection)
        self._run_memory_fts_integrity_check(connection)
        self._run_memory_fts_match_smoke_test(connection)

    @staticmethod
    def _verify_memory_schema_objects(
        connection: sqlite3.Connection,
        expected_definitions: dict[str, str],
    ) -> None:
        required_names = frozenset(_MEMORY_REQUIRED_TABLE_COLUMNS) | frozenset(
            _MEMORY_REQUIRED_INDEX_COLUMNS
        ) | _MEMORY_REQUIRED_TRIGGER_NAMES
        if frozenset(expected_definitions) != required_names:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_MISSING
            )
        placeholders = ",".join("?" for _ in required_names)
        try:
            rows = connection.execute(
                f"""
                SELECT name, type, tbl_name, sql
                FROM sqlite_schema
                WHERE name IN ({placeholders})
                """,
                tuple(sorted(required_names)),
            ).fetchall()
        except sqlite3.Error as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_CORRUPT
            ) from exc

        objects: dict[str, sqlite3.Row] = {}
        for row in rows:
            try:
                name = row["name"]
            except (IndexError, KeyError) as exc:
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                ) from exc
            if not isinstance(name, str) or name in objects:
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )
            objects[name] = row
        if frozenset(objects) != required_names:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_MISSING
            )
        for name, row in objects.items():
            definition = row["sql"]
            if (
                not isinstance(definition, str)
                or _canonical_schema_sql(definition) != expected_definitions[name]
            ):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )

        owned_tables = tuple(_MEMORY_REQUIRED_TABLE_COLUMNS)
        owned_placeholders = ",".join("?" for _ in owned_tables)
        try:
            owned_rows = connection.execute(
                f"""
                SELECT name, type, sql
                FROM sqlite_schema
                WHERE type IN ('index', 'trigger')
                  AND (
                      tbl_name IN ({owned_placeholders})
                      OR tbl_name GLOB 'memory_search_fts_*'
                  )
                """,
                owned_tables,
            ).fetchall()
        except sqlite3.Error as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_CORRUPT
            ) from exc
        allowed_owned_objects = frozenset(_MEMORY_REQUIRED_INDEX_COLUMNS) | (
            _MEMORY_REQUIRED_TRIGGER_NAMES
        )
        for row in owned_rows:
            name = row["name"]
            if not isinstance(name, str):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )
            if row["sql"] is not None and name not in allowed_owned_objects:
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )

        for table_name, expected_columns in _MEMORY_REQUIRED_TABLE_COLUMNS.items():
            row = objects[table_name]
            if row["type"] != "table" or not isinstance(row["sql"], str):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )
            try:
                column_rows = connection.execute(
                    f'PRAGMA table_info("{table_name}")'
                ).fetchall()
            except sqlite3.Error as exc:
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_CORRUPT
                ) from exc
            columns = tuple(
                column_row["name"]
                for column_row in column_rows
                if isinstance(column_row["name"], str)
            )
            if columns != expected_columns or len(columns) != len(column_rows):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )

        for index_name, expected_columns in _MEMORY_REQUIRED_INDEX_COLUMNS.items():
            row = objects[index_name]
            if row["type"] != "index" or not isinstance(row["sql"], str):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )
            try:
                column_rows = connection.execute(
                    f'PRAGMA index_info("{index_name}")'
                ).fetchall()
            except sqlite3.Error as exc:
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_CORRUPT
                ) from exc
            columns = tuple(
                column_row["name"]
                for column_row in column_rows
                if isinstance(column_row["name"], str)
            )
            if columns != expected_columns or len(columns) != len(column_rows):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )

        index_expectations = {
            "ux_harness_events_event_task": (1, 0),
            "idx_memory_records_scope": (0, 0),
            "idx_memory_records_origin_task": (0, 0),
            "idx_memory_records_origin_event": (0, 1),
            "idx_memory_revisions_created_memory": (0, 0),
            "idx_memory_revision_tags_lookup": (0, 0),
        }
        index_tables = {
            "ux_harness_events_event_task": "harness_events",
            "idx_memory_records_scope": "memory_records",
            "idx_memory_records_origin_task": "memory_records",
            "idx_memory_records_origin_event": "memory_records",
            "idx_memory_revisions_created_memory": "memory_revisions",
            "idx_memory_revision_tags_lookup": "memory_revision_tags",
        }
        try:
            for index_name, expected in index_expectations.items():
                index_rows = connection.execute(
                    f'PRAGMA index_list("{index_tables[index_name]}")'
                ).fetchall()
                matching = [row for row in index_rows if row["name"] == index_name]
                if len(matching) != 1 or (
                    int(matching[0]["unique"]), int(matching[0]["partial"])
                ) != expected:
                    raise MemorySearchStateError(
                        MemorySearchStateFailure.FTS_STATE_MISSING
                    )
        except MemorySearchStateError:
            raise
        except (IndexError, KeyError, TypeError, ValueError, sqlite3.Error) as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_MISSING
            ) from exc

        for trigger_name, expected_table in _MEMORY_REQUIRED_TRIGGER_TABLES.items():
            row = objects[trigger_name]
            if (
                row["type"] != "trigger"
                or row["tbl_name"] != expected_table
                or not isinstance(row["sql"], str)
            ):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )

        for table_name, expected_keys in _MEMORY_REQUIRED_FOREIGN_KEYS.items():
            try:
                foreign_key_rows = connection.execute(
                    f'PRAGMA foreign_key_list("{table_name}")'
                ).fetchall()
                groups: dict[int, list[sqlite3.Row]] = {}
                for row in foreign_key_rows:
                    identifier = row["id"]
                    if isinstance(identifier, bool) or not isinstance(identifier, int):
                        raise TypeError("foreign-key identifier is not an integer")
                    groups.setdefault(identifier, []).append(row)
                actual_keys = set()
                for group_rows in groups.values():
                    ordered = sorted(group_rows, key=lambda item: int(item["seq"]))
                    first = ordered[0]
                    table = first["table"]
                    on_update = first["on_update"]
                    on_delete = first["on_delete"]
                    if not all(
                        row["table"] == table
                        and row["on_update"] == on_update
                        and row["on_delete"] == on_delete
                        for row in ordered
                    ):
                        raise TypeError("foreign-key group is inconsistent")
                    column_pairs = tuple(
                        (row["from"], row["to"]) for row in ordered
                    )
                    if not isinstance(table, str) or not all(
                        isinstance(value, str)
                        for pair in column_pairs
                        for value in pair
                    ):
                        raise TypeError("foreign-key field is not text")
                    actual_keys.add(
                        (table, column_pairs, str(on_update), str(on_delete))
                    )
            except (IndexError, KeyError, TypeError, ValueError, sqlite3.Error) as exc:
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                ) from exc
            if frozenset(actual_keys) != expected_keys:
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )

    @staticmethod
    def _verify_memory_relational_state(connection: sqlite3.Connection) -> None:
        def require_text(row: sqlite3.Row, field: str) -> str:
            value = row[field]
            if not isinstance(value, str):
                raise TypeError(f"{field} is not text")
            return value

        def require_integer(row: sqlite3.Row, field: str) -> int:
            value = row[field]
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{field} is not an integer")
            return value

        try:
            if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_INCONSISTENT
                )

            invalid_identity = connection.execute(
                """
                SELECT 1
                FROM memory_records AS record
                LEFT JOIN tasks AS origin_task
                  ON origin_task.task_id = record.origin_task_id
                LEFT JOIN tasks AS scope_task
                  ON scope_task.task_id = record.scope_task_id
                LEFT JOIN harness_events AS origin_event
                  ON origin_event.event_id = record.origin_event_id
                 AND origin_event.task_id = record.origin_task_id
                WHERE origin_task.task_id IS NULL
                   OR origin_task.workspace_root != record.project_root
                   OR (
                       record.scope = 'task'
                       AND (
                           scope_task.task_id IS NULL
                           OR scope_task.workspace_root != record.project_root
                       )
                   )
                   OR (
                       record.origin_event_id IS NOT NULL
                       AND origin_event.event_id IS NULL
                   )
                LIMIT 1
                """
            ).fetchone()
            if invalid_identity is not None:
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_INCONSISTENT
                )

            revision_rows = connection.execute(
                """
                SELECT memory_id, version, title, body, content_sha256,
                       revision_sha256, revision_created_at
                FROM memory_revisions
                ORDER BY memory_id COLLATE BINARY, version
                """
            ).fetchall()
            tag_rows = connection.execute(
                """
                SELECT memory_id, version, ordinal, normalized_tag
                FROM memory_revision_tags
                ORDER BY memory_id COLLATE BINARY, version, ordinal
                """
            ).fetchall()
            record_rows = connection.execute(
                """
                SELECT memory_id, project_root, scope, scope_task_id,
                       origin_task_id, origin_event_id, provenance_actor,
                       source_label, created_at, current_version
                FROM memory_records
                ORDER BY memory_id COLLATE BINARY
                """
            ).fetchall()
            document_rows = connection.execute(
                """
                SELECT search_document_id, memory_id, current_version,
                       title_tokens, body_tokens, tag_tokens, cjk_tokens,
                       content_sha256, revision_sha256
                FROM memory_search_documents
                ORDER BY memory_id COLLATE BINARY
                """
            ).fetchall()
        except MemorySearchStateError:
            raise
        except sqlite3.Error as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_CORRUPT
            ) from exc

        tags_by_revision: dict[tuple[str, int], list[tuple[int, str]]] = {}
        try:
            for row in tag_rows:
                identity = (
                    require_text(row, "memory_id"),
                    require_integer(row, "version"),
                )
                tags_by_revision.setdefault(identity, []).append(
                    (
                        require_integer(row, "ordinal"),
                        require_text(row, "normalized_tag"),
                    )
                )
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            ) from exc

        revisions: dict[tuple[str, int], MemoryRevision] = {}
        try:
            for row in revision_rows:
                memory_id = require_text(row, "memory_id")
                version = require_integer(row, "version")
                identity = (memory_id, version)
                if identity in revisions:
                    raise TypeError("duplicate memory revision")
                ordinal_tags = tags_by_revision.pop(identity, [])
                if tuple(ordinal for ordinal, _ in ordinal_tags) != tuple(
                    range(len(ordinal_tags))
                ):
                    raise TypeError("memory tag ordinals are not contiguous")
                revisions[identity] = MemoryRevision(
                    memory_id=memory_id,
                    version=version,
                    title=require_text(row, "title"),
                    body=require_text(row, "body"),
                    tags=tuple(tag for _, tag in ordinal_tags),
                    content_sha256=require_text(row, "content_sha256"),
                    revision_sha256=require_text(row, "revision_sha256"),
                    revision_created_at=require_text(
                        row,
                        "revision_created_at",
                    ),
                )
            if tags_by_revision:
                raise TypeError("memory tags reference no revision")
        except MemoryCorruptionError:
            raise
        except (
            MemoryServiceError,
            ValidationError,
            IndexError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            raise MemoryCorruptionError(
                MemoryCorruptionFailure.CORRUPT_REVISION
            ) from exc

        records: dict[str, MemoryRecord] = {}
        record_versions: dict[str, int] = {}
        try:
            for row in record_rows:
                memory_id = require_text(row, "memory_id")
                current_version = require_integer(row, "current_version")
                current_revision = revisions.get((memory_id, current_version))
                if current_revision is None or memory_id in records:
                    raise TypeError("memory pointer does not name one revision")
                origin_event_value = row["origin_event_id"]
                scope_task_value = row["scope_task_id"]
                if origin_event_value is not None and not isinstance(
                    origin_event_value,
                    str,
                ):
                    raise TypeError("origin event ID is not text")
                if scope_task_value is not None and not isinstance(
                    scope_task_value,
                    str,
                ):
                    raise TypeError("scope task ID is not text")
                provenance = MemoryProvenance(
                    origin_task_id=require_text(row, "origin_task_id"),
                    origin_event_id=origin_event_value,
                    actor=require_text(row, "provenance_actor"),
                    source_label=require_text(row, "source_label"),
                    created_at=require_text(row, "created_at"),
                )
                record = MemoryRecord(
                    memory_id=memory_id,
                    project_root=require_text(row, "project_root"),
                    scope=MemoryScope(require_text(row, "scope")),
                    scope_task_id=scope_task_value,
                    provenance=provenance,
                    current_version=current_version,
                    current_title=current_revision.title,
                    current_body=current_revision.body,
                    current_tags=current_revision.tags,
                    current_content_sha256=current_revision.content_sha256,
                    current_revision_sha256=current_revision.revision_sha256,
                    _updated_at=current_revision.revision_created_at,
                )
                records[memory_id] = record
                record_versions[memory_id] = current_version
        except MemoryCorruptionError:
            raise
        except (
            MemoryServiceError,
            ValidationError,
            IndexError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_INCONSISTENT
            ) from exc

        revisions_by_memory: dict[str, list[MemoryRevision]] = {}
        for revision in revisions.values():
            revisions_by_memory.setdefault(revision.memory_id, []).append(revision)
        if frozenset(revisions_by_memory) != frozenset(records):
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_INCONSISTENT
            )
        for memory_id, memory_revisions in revisions_by_memory.items():
            ordered = sorted(memory_revisions, key=lambda revision: revision.version)
            current_version = record_versions[memory_id]
            if tuple(revision.version for revision in ordered) != tuple(
                range(1, current_version + 1)
            ):
                raise MemorySearchStateError(
                    MemorySearchStateFailure.FTS_STATE_INCONSISTENT
                )
            if any(
                later.revision_created_at < earlier.revision_created_at
                for earlier, later in zip(ordered, ordered[1:])
            ):
                raise MemoryCorruptionError(
                    MemoryCorruptionFailure.CORRUPT_REVISION
                )
            if ordered[0].revision_created_at < records[memory_id].created_at:
                raise MemoryCorruptionError(
                    MemoryCorruptionFailure.CORRUPT_REVISION
                )

        documents: dict[str, sqlite3.Row] = {}
        try:
            for row in document_rows:
                search_document_id = require_integer(row, "search_document_id")
                memory_id = require_text(row, "memory_id")
                if search_document_id < 1 or memory_id in documents:
                    raise TypeError("invalid current search document identity")
                documents[memory_id] = row
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_INCONSISTENT
            ) from exc
        if frozenset(documents) != frozenset(records):
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_INCONSISTENT
            )

        try:
            for memory_id, record in records.items():
                row = documents[memory_id]
                current_version = require_integer(row, "current_version")
                if current_version != record.current_version:
                    raise TypeError("search projection version drift")
                if (
                    require_text(row, "content_sha256")
                    != record.current_content_sha256
                    or require_text(row, "revision_sha256")
                    != record.current_revision_sha256
                ):
                    raise TypeError("search projection digest drift")
                expected_tokens = derive_memory_search_tokens(
                    record.current_title,
                    record.current_body,
                    record.current_tags,
                )
                actual_tokens = tuple(
                    require_text(row, field)
                    for field in (
                        "title_tokens",
                        "body_tokens",
                        "tag_tokens",
                        "cjk_tokens",
                    )
                )
                if actual_tokens != expected_tokens:
                    raise TypeError("search projection token drift")
        except (
            MemoryServiceError,
            ValidationError,
            IndexError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_INCONSISTENT
            ) from exc

    @staticmethod
    def _verify_memory_identity_precommit(
        connection: sqlite3.Connection,
        *,
        memory_id: str,
        expected_version: int,
        expected_tags: tuple[str, ...],
        expected_content_sha256: str,
        expected_revision_sha256: str,
    ) -> None:
        """Verify one completed identity/revision/projection write before commit."""

        try:
            rows = connection.execute(
                """
                SELECT revision.title, revision.body,
                       revision.content_sha256, revision.revision_sha256,
                       revision.revision_created_at,
                       document.current_version AS document_version,
                       document.content_sha256 AS document_content_sha256,
                       document.revision_sha256 AS document_revision_sha256
                FROM memory_records AS record
                JOIN memory_revisions AS revision
                  ON revision.memory_id = record.memory_id
                 AND revision.version = record.current_version
                JOIN memory_search_documents AS document
                  ON document.memory_id = record.memory_id
                WHERE record.memory_id = ?
                  AND record.current_version = ?
                LIMIT 2
                """,
                (memory_id, expected_version),
            ).fetchall()
            tag_rows = connection.execute(
                """
                SELECT ordinal, normalized_tag
                FROM memory_revision_tags
                WHERE memory_id = ? AND version = ?
                ORDER BY ordinal
                LIMIT 34
                """,
                (memory_id, expected_version),
            ).fetchall()
        except sqlite3.Error as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_CORRUPT
            ) from exc

        try:
            if len(rows) != 1 or len(tag_rows) != len(expected_tags):
                raise TypeError("memory write state is incomplete")
            row = rows[0]
            stored_tags = tuple(
                tag_row["normalized_tag"] for tag_row in tag_rows
            )
            ordinals = tuple(tag_row["ordinal"] for tag_row in tag_rows)
            if (
                not all(isinstance(tag, str) for tag in stored_tags)
                or any(
                    isinstance(ordinal, bool) or not isinstance(ordinal, int)
                    for ordinal in ordinals
                )
                or ordinals != tuple(range(len(tag_rows)))
                or stored_tags != expected_tags
                or row["content_sha256"] != expected_content_sha256
                or row["revision_sha256"] != expected_revision_sha256
                or row["document_version"] != expected_version
                or row["document_content_sha256"] != expected_content_sha256
                or row["document_revision_sha256"] != expected_revision_sha256
            ):
                raise TypeError("memory write state does not match expected values")
            MemoryRevision(
                memory_id=memory_id,
                version=expected_version,
                title=row["title"],
                body=row["body"],
                tags=stored_tags,
                content_sha256=row["content_sha256"],
                revision_sha256=row["revision_sha256"],
                revision_created_at=row["revision_created_at"],
            )
        except (
            MemoryServiceError,
            ValidationError,
            IndexError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_STATE_INCONSISTENT
            ) from exc

    @staticmethod
    def _run_memory_fts_integrity_check(connection: sqlite3.Connection) -> None:
        """Run the official external-content equality check with rank one."""

        try:
            connection.execute(
                """
                INSERT INTO memory_search_fts(memory_search_fts, rank)
                VALUES ('integrity-check', 1)
                """
            )
        except sqlite3.Error as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_INTEGRITY_FAILED
            ) from exc

    @staticmethod
    def _run_memory_fts_match_smoke_test(connection: sqlite3.Connection) -> None:
        """Exercise bounded MATCH separately from external-content integrity."""

        try:
            row = connection.execute(
                """
                SELECT rowid
                FROM memory_search_fts
                WHERE memory_search_fts MATCH ?
                  AND rowid = 0
                LIMIT 1
                """,
                ('"harness_gateway_memory_fts5_smoke_token"',),
            ).fetchone()
        except sqlite3.Error as exc:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_CORRUPT
            ) from exc
        if row is not None:
            raise MemorySearchStateError(
                MemorySearchStateFailure.FTS_CORRUPT
            )

    def _ensure_schema_migrations_table(self) -> None:
        try:
            with self._transaction() as transaction:
                transaction.execute(_SCHEMA_MIGRATIONS_SQL)
        except sqlite3.Error as exc:
            raise MigrationError("schema_migrations initialization failed") from exc

    def _verify_and_apply_migrations(
        self,
        migrations: list[_Migration],
        memory_schema_definitions: dict[str, str] | None,
        skill_schema_definitions: dict[str, str] | None,
    ) -> tuple[bool, bool]:
        discovered = {migration.version: migration for migration in migrations}
        memory_migration_applied = False
        skill_migration_applied = False
        try:
            with self._transaction() as transaction:
                applied_rows = transaction.execute(
                    """
                    SELECT version, name, checksum
                    FROM schema_migrations
                    ORDER BY version ASC
                    """
                ).fetchall()
                applied_versions: set[int] = set()
                for row in applied_rows:
                    version = int(row["version"])
                    recorded_name = str(row["name"])
                    recorded_checksum = str(row["checksum"])
                    migration = discovered.get(version)
                    if migration is None:
                        raise MigrationChecksumError(
                            version, recorded_name, "is missing from migration sources"
                        )
                    if migration.name != recorded_name:
                        raise MigrationChecksumError(
                            version,
                            recorded_name,
                            f"has discovered name {migration.name}",
                        )
                    if migration.checksum != recorded_checksum:
                        raise MigrationChecksumError(
                            version,
                            recorded_name,
                            "checksum differs from the applied record",
                        )
                    applied_versions.add(version)

                if (
                    _SKILL_MIGRATION_VERSION in discovered
                    and _SKILL_MIGRATION_VERSION not in applied_versions
                    and _MEMORY_MIGRATION_VERSION in applied_versions
                ):
                    if memory_schema_definitions is None:
                        raise MigrationError(
                            "memory migration schema definitions are unavailable"
                        )
                    self._verify_memory_search_readiness(
                        transaction,
                        memory_schema_definitions,
                    )
                    memory_migration_applied = True

                highest_applied = max(applied_versions, default=0)
                for migration in migrations:
                    if migration.version in applied_versions:
                        continue
                    if migration.version < highest_applied:
                        raise MigrationError(
                            f"migration {migration.name} was added out of order"
                        )
                    self._execute_sql_script(transaction, migration.sql)
                    transaction.execute(
                        """
                        INSERT INTO schema_migrations (
                            version, name, checksum, applied_at
                        ) VALUES (?, ?, ?, ?)
                        """,
                        (
                            migration.version,
                            migration.name,
                            migration.checksum,
                            _utc_timestamp(),
                        ),
                    )
                    if (
                        migration.version == _MEMORY_MIGRATION_VERSION
                        and migration.name == _MEMORY_MIGRATION_NAME
                    ):
                        if memory_schema_definitions is None:
                            raise MigrationError(
                                "memory migration schema definitions are unavailable"
                            )
                        self._verify_memory_search_readiness(
                            transaction,
                            memory_schema_definitions,
                        )
                        memory_migration_applied = True
                    if (
                        migration.version == _SKILL_MIGRATION_VERSION
                        and migration.name == _SKILL_MIGRATION_NAME
                    ):
                        if skill_schema_definitions is None:
                            raise MigrationError(
                                "skill migration schema definitions are unavailable"
                            )
                        self._verify_skill_repository_readiness(
                            transaction,
                            skill_schema_definitions,
                        )
                        skill_migration_applied = True
        except MigrationError:
            raise
        except sqlite3.Error as exc:
            raise MigrationError("migration application failed") from exc
        return memory_migration_applied, skill_migration_applied

    def _discover_migrations(self) -> list[_Migration]:
        try:
            root = (
                self._migration_directory
                if self._migration_directory is not None
                else resources.files(_MIGRATION_PACKAGE)
            )
            entries = sorted(root.iterdir(), key=lambda entry: entry.name)
        except (FileNotFoundError, ModuleNotFoundError, OSError) as exc:
            raise MigrationError("migration discovery failed") from exc

        migrations: list[_Migration] = []
        seen_versions: set[int] = set()
        for entry in entries:
            if not entry.is_file() or entry.name == "__init__.py":
                continue
            match = _MIGRATION_NAME_PATTERN.fullmatch(entry.name)
            if match is None:
                if entry.name.endswith(".sql"):
                    raise MigrationError(
                        f"invalid ordered migration filename: {entry.name}"
                    )
                continue
            version = int(match.group("version"))
            if version < 1 or version in seen_versions:
                raise MigrationError(
                    f"duplicate or invalid migration version: {entry.name}"
                )
            try:
                raw_sql = entry.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise MigrationError(
                    f"migration is not readable UTF-8: {entry.name}"
                ) from exc
            normalized_sql = raw_sql.replace("\r\n", "\n").replace("\r", "\n")
            checksum = hashlib.sha256(normalized_sql.encode("utf-8")).hexdigest()
            migrations.append(
                _Migration(
                    version=version,
                    name=entry.name,
                    sql=normalized_sql,
                    checksum=checksum,
                )
            )
            seen_versions.add(version)
        if not migrations:
            raise MigrationError("no ordered migrations were discovered")
        ordered = sorted(migrations, key=lambda migration: migration.version)
        expected_versions = tuple(range(1, len(ordered) + 1))
        actual_versions = tuple(migration.version for migration in ordered)
        if actual_versions != expected_versions:
            raise MigrationError("migration versions must be exactly contiguous from 1")
        if len(ordered) >= _SKILL_MIGRATION_VERSION and (
            ordered[_SKILL_MIGRATION_VERSION - 1].name != _SKILL_MIGRATION_NAME
        ):
            raise MigrationError(
                f"migration version {_SKILL_MIGRATION_VERSION:04d} must be "
                f"named {_SKILL_MIGRATION_NAME}"
            )
        return ordered

    @staticmethod
    def _execute_sql_script(connection: sqlite3.Connection, script: str) -> None:
        for statement in _sql_statements(script):
            connection.execute(statement)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._require_connection()
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield connection
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        else:
            try:
                connection.commit()
            except BaseException:
                if connection.in_transaction:
                    connection.rollback()
                raise

    @contextmanager
    def _read_transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._require_connection()
        connection.execute("BEGIN")
        try:
            yield connection
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        else:
            try:
                connection.commit()
            except BaseException:
                if connection.in_transaction:
                    connection.rollback()
                raise

    @staticmethod
    def _insert_event(
        connection: sqlite3.Connection,
        *,
        event_id: str,
        task_id: str,
        event_type: str,
        actor: str,
        trace_id: str,
        parent_event_id: str | None,
        payload_json: str,
        occurred_at: str,
        schema_version: int,
    ) -> HarnessEvent:
        cursor = connection.execute(
            """
            INSERT INTO harness_events (
                event_id, task_id, event_type, actor, trace_id,
                parent_event_id, payload_json, occurred_at, schema_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                task_id,
                event_type,
                actor,
                trace_id,
                parent_event_id,
                payload_json,
                occurred_at,
                schema_version,
            ),
        )
        if cursor.lastrowid is None:
            raise StorageError("event insert returned no database sequence")
        return HarnessEvent(
            event_id=event_id,
            sequence=int(cursor.lastrowid),
            task_id=task_id,
            event_type=event_type,
            actor=actor,
            trace_id=trace_id,
            parent_event_id=parent_event_id,
            payload_json=payload_json,
            occurred_at=occurred_at,
            schema_version=schema_version,
        )

    @staticmethod
    def _task_from_row(row: sqlite3.Row) -> TaskRecord:
        try:
            return TaskRecord(
                task_id=str(row["task_id"]),
                workspace_root=str(row["workspace_root"]),
                title=str(row["title"]),
                objective=str(row["objective"]),
                parent_task_id=(
                    str(row["parent_task_id"])
                    if row["parent_task_id"] is not None
                    else None
                ),
                status=TaskStatus(str(row["status"])),
                version=int(row["version"]),
                created_at=str(row["created_at"]),
                updated_at=str(row["updated_at"]),
            )
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise StorageError("persisted task row violates the contract") from exc

    @classmethod
    def _context_task_from_row(cls, row: sqlite3.Row) -> TaskRecord:
        try:
            text_fields = (
                "task_id",
                "workspace_root",
                "title",
                "objective",
                "status",
                "created_at",
                "updated_at",
            )
            if any(not isinstance(row[field], str) for field in text_fields):
                raise TypeError("task text field is not text")
            if row["parent_task_id"] is not None and not isinstance(
                row["parent_task_id"], str
            ):
                raise TypeError("parent task ID is not text")
            if isinstance(row["version"], bool) or not isinstance(
                row["version"], int
            ):
                raise TypeError("task version is not an integer")
        except (IndexError, KeyError, TypeError) as exc:
            raise StorageError("persisted task row violates the contract") from exc
        return cls._task_from_row(row)

    @staticmethod
    def _event_from_row(row: sqlite3.Row) -> HarnessEvent:
        try:
            return HarnessEvent(
                event_id=str(row["event_id"]),
                sequence=int(row["sequence"]),
                task_id=str(row["task_id"]),
                event_type=str(row["event_type"]),
                actor=str(row["actor"]),
                trace_id=str(row["trace_id"]),
                parent_event_id=(
                    str(row["parent_event_id"])
                    if row["parent_event_id"] is not None
                    else None
                ),
                payload_json=str(row["payload_json"]),
                occurred_at=str(row["occurred_at"]),
                schema_version=int(row["schema_version"]),
            )
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise StorageError("persisted event row violates the contract") from exc

    @classmethod
    def _context_event_from_row(cls, row: sqlite3.Row) -> HarnessEvent:
        try:
            text_fields = (
                "event_id",
                "task_id",
                "event_type",
                "actor",
                "trace_id",
                "payload_json",
                "occurred_at",
            )
            if any(not isinstance(row[field], str) for field in text_fields):
                raise TypeError("event text field is not text")
            if row["parent_event_id"] is not None and not isinstance(
                row["parent_event_id"], str
            ):
                raise TypeError("parent event ID is not text")
            integer_fields = ("sequence", "schema_version")
            if any(
                isinstance(row[field], bool) or not isinstance(row[field], int)
                for field in integer_fields
            ):
                raise TypeError("event integer field is not an integer")
        except (IndexError, KeyError, TypeError) as exc:
            raise StorageError("persisted event row violates the contract") from exc
        return cls._event_from_row(row)

    def _require_connection(self) -> sqlite3.Connection:
        if self._connection is None:
            raise StorageClosedError("SQLite storage is not initialized")
        return self._connection
