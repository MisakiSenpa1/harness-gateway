"""Private SQLite connection, migration, and repository implementation."""

from __future__ import annotations

import hashlib
import json
import keyword
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Callable, Iterator
from uuid import UUID, uuid4

from harness_gateway.core.contracts import (
    CODE_GRAPH_SCHEMA_VERSION,
    CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
    CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15,
    CODE_PARSER_STATUS_PARSED,
    CODE_PARSER_STATUS_SNAPSHOT_ONLY,
    MAX_EDGES_PER_BUILD,
    MAX_GRAPH_OMISSIONS_PER_BUILD,
    MAX_CODE_FILES,
    MAX_LOOKUP_BYTES,
    MAX_LOOKUP_ITEMS,
    MAX_PAGE_SIZE,
    MAX_SYMBOLS_PER_BUILD,
    MAX_SYMBOLS_PER_FILE,
    CodeContextPacket,
    CodeContextRequest,
    CodeEdge,
    CodeEdgeListRequest,
    CodeEdgeListResult,
    CodeFileFact,
    CodeFileListRequest,
    CodeFileListResult,
    CodeFailureCode,
    CodeGraphBuild,
    CodeGraphBuildRequest,
    CodeGraphBuildResult,
    CodeGraphLookupRequest,
    CodeGraphOmission,
    CodeOmissionListRequest,
    CodeOmissionListResult,
    CodeSnapshotBuild,
    CodeSnapshotCreateRequest,
    CodeSnapshotCreateResult,
    CodeSnapshotError,
    CodeSnapshotListRequest,
    CodeSnapshotListResult,
    CodeSnapshotLookupRequest,
    CodeSourceFile,
    CodeSymbol,
    CodeSymbolListRequest,
    CodeSymbolListResult,
    ImpactAnalysisRequest,
    ImpactResult,
    NodeRef,
    code_build_sha256,
    code_edge_id,
    code_edge_list_result_sha256,
    code_file_id,
    code_file_list_result_sha256,
    code_file_sha256,
    code_snapshot_list_result_sha256,
    code_graph_children_sha256,
    code_graph_sha256,
    code_omission_id,
    code_omission_list_result_sha256,
    code_symbol_id,
    code_symbol_list_result_sha256,
    _decode_code_cursor,
    _encode_code_cursor,
    _MAX_CODE_SQLITE_INTEGER,
    _code_graph_validate_qualified_name,
    CONTEXT_PACKET_SCHEMA_VERSION,
    EVENT_SCHEMA_VERSION,
    MAX_CONTEXT_EVENT_CANDIDATES,
    RECOVERY_MANIFEST_SCHEMA_VERSION,
    MAX_RECOVERY_EVENT_PREFIX,
    MAX_RECOVERY_PAGE_SIZE,
    MAX_RECOVERY_TASK_CANDIDATES,
    MAX_RECOVERY_TASK_SNAPSHOT_BYTES,
    RecoveryCaptureRequest,
    RecoveryError,
    RecoveryFailureCode,
    RecoveryManifest,
    RecoveryManifestCursor,
    RecoveryManifestListRequest,
    RecoveryManifestListResult,
    RecoveryManifestSummary,
    RecoveryOperationContext,
    RecoveryReference,
    RecoverySnapshot,
    RecoveryTaskCursor,
    RecoverableTaskListRequest,
    RecoverableTaskListResult,
    RecoverableTaskSummary,
    ContextContentType,
    ContextError,
    ContextPacket,
    ContextItem,
    ContextOmission,
    ContextOmissionReason,
    ContextProvenance,
    ContextSourceKind,
    RecoverContextRequest,
    recovery_manifest_sha256_from_parts,
    canonicalize_context_json,
    parse_context_packet,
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
    TERMINAL_TASK_STATUSES,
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
from harness_gateway.core.events import canonicalize_event_payload, utc_timestamp
from harness_gateway.core.code_graph import (
    PreparedCodeGraph,
    prepare_code_graph,
    validate_code_graph_preparse,
    validate_code_graph_parser_boundary,
    validate_code_graph_runtime,
)
from harness_gateway.core.code_impact import prepare_code_impact
from harness_gateway.core.code_context import prepare_code_context
from harness_gateway.core.context_sources import (
    event_context_item,
    memory_context_item,
    skill_context_item,
    task_context_item,
)
from harness_gateway.core.tasks import TASK_TRANSITIONS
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
_CODE_CREATE_SCHEMA_OBJECT_PATTERN = re.compile(
    r"^CREATE (?:(?:UNIQUE|VIRTUAL) )?(?:TABLE|INDEX|TRIGGER|VIEW) "
    r"(?P<name>[a-z0-9_]+)\b",
    re.IGNORECASE,
)
_MIGRATION_PACKAGE = "harness_gateway.storage.migrations"
_MEMORY_MIGRATION_VERSION = 2
_MEMORY_MIGRATION_NAME = "0002_memory.sql"
_SKILL_MIGRATION_VERSION = 3
_SKILL_MIGRATION_NAME = "0003_skill_snapshots.sql"
_RECOVERY_MIGRATION_VERSION = 4
_RECOVERY_MIGRATION_NAME = "0004_recovery.sql"
_CODE_MIGRATION_VERSION = 5
_CODE_MIGRATION_NAME = "0005_code_snapshots.sql"
_CODE_GRAPH_MIGRATION_VERSION = 6
_CODE_GRAPH_MIGRATION_NAME = "0006_code_graph.sql"
_MEMORY_FTS_PROBE_TABLE = "memory_fts5_capability_probe"
_MEMORY_CREATED_EVENT = "memory.created"
_MEMORY_UPDATED_EVENT = "memory.updated"
_SKILL_REGISTRY_BUILT_EVENT = "skill.registry_built"
_RECOVERY_MANIFEST_CREATED_EVENT = "recovery.manifest_created"
_CODE_SNAPSHOT_BUILT_EVENT = "code.snapshot_built"
_CODE_GRAPH_BUILT_EVENT = "code.graph_built"

_RECOVERY_REQUIRED_TABLE_NAMES = frozenset(
    {
        "recovery_task_snapshots",
        "recovery_manifests",
        "recovery_manifest_references",
        "recovery_manifest_omissions",
    }
)
_RECOVERY_REQUIRED_INDEX_NAMES = frozenset(
    {
        "idx_tasks_recovery_order",
        "ux_harness_events_recovery_identity",
        "idx_recovery_manifests_task_sequence",
        "idx_recovery_manifests_snapshot",
        "idx_recovery_manifest_references_source",
        "idx_recovery_manifest_omissions_anchor",
    }
)
_RECOVERY_REQUIRED_TRIGGER_NAMES = frozenset(
    {
        "recovery_task_snapshots_validate_insert",
        "recovery_task_snapshots_prevent_update",
        "recovery_task_snapshots_prevent_delete",
        "recovery_manifests_validate_insert",
        "recovery_manifests_prevent_update",
        "recovery_manifests_prevent_delete",
        "recovery_manifest_references_validate_insert",
        "recovery_manifest_references_prevent_update",
        "recovery_manifest_references_prevent_delete",
        "recovery_manifest_omissions_validate_insert",
        "recovery_manifest_omissions_prevent_update",
        "recovery_manifest_omissions_prevent_delete",
    }
)
_RECOVERY_REQUIRED_TABLE_COLUMNS = {
    "recovery_task_snapshots": (
        "task_id",
        "task_version",
        "canonical_task_json",
        "content_sha256",
        "first_captured_at",
    ),
    "recovery_manifests": (
        "manifest_id",
        "manifest_schema_version",
        "task_id",
        "task_version",
        "workspace_root_sha256",
        "event_count",
        "event_watermark",
        "packet_schema_version",
        "reference_count",
        "omission_count",
        "expected_packet_sha256",
        "created_at",
        "created_event_id",
        "created_event_sequence",
        "manifest_sha256",
    ),
    "recovery_manifest_references": (
        "manifest_id",
        "ordinal",
        "source_kind",
        "source_id",
        "source_version",
        "content_sha256",
    ),
    "recovery_manifest_omissions": (
        "manifest_id",
        "ordinal",
        "source_kind",
        "reason",
        "omitted_item_count",
        "first_omitted_source_id",
        "first_omitted_source_version",
        "first_omitted_position",
    ),
}
_RECOVERY_REQUIRED_INDEX_COLUMNS = {
    "idx_tasks_recovery_order": (
        "workspace_root",
        "created_at",
        "task_id",
    ),
    "ux_harness_events_recovery_identity": (
        "sequence",
        "event_id",
        "task_id",
    ),
    "idx_recovery_manifests_task_sequence": (
        "task_id",
        "created_event_sequence",
        "manifest_id",
    ),
    "idx_recovery_manifests_snapshot": (
        "task_id",
        "task_version",
        "manifest_id",
    ),
    "idx_recovery_manifest_references_source": (
        "source_kind",
        "source_id",
        "source_version",
        "manifest_id",
        "ordinal",
    ),
    "idx_recovery_manifest_omissions_anchor": (
        "source_kind",
        "first_omitted_source_id",
        "first_omitted_source_version",
        "manifest_id",
        "ordinal",
    ),
}
_RECOVERY_REQUIRED_INDEX_TABLES = {
    "idx_tasks_recovery_order": "tasks",
    "ux_harness_events_recovery_identity": "harness_events",
    "idx_recovery_manifests_task_sequence": "recovery_manifests",
    "idx_recovery_manifests_snapshot": "recovery_manifests",
    "idx_recovery_manifest_references_source": "recovery_manifest_references",
    "idx_recovery_manifest_omissions_anchor": "recovery_manifest_omissions",
}
_RECOVERY_UNIQUE_INDEX_NAMES = frozenset(
    {"ux_harness_events_recovery_identity"}
)
_RECOVERY_PARTIAL_INDEX_NAMES = frozenset({"idx_tasks_recovery_order"})
_RECOVERY_REQUIRED_TRIGGER_TABLES = {
    "recovery_task_snapshots_validate_insert": "recovery_task_snapshots",
    "recovery_task_snapshots_prevent_update": "recovery_task_snapshots",
    "recovery_task_snapshots_prevent_delete": "recovery_task_snapshots",
    "recovery_manifests_validate_insert": "recovery_manifests",
    "recovery_manifests_prevent_update": "recovery_manifests",
    "recovery_manifests_prevent_delete": "recovery_manifests",
    "recovery_manifest_references_validate_insert": "recovery_manifest_references",
    "recovery_manifest_references_prevent_update": "recovery_manifest_references",
    "recovery_manifest_references_prevent_delete": "recovery_manifest_references",
    "recovery_manifest_omissions_validate_insert": "recovery_manifest_omissions",
    "recovery_manifest_omissions_prevent_update": "recovery_manifest_omissions",
    "recovery_manifest_omissions_prevent_delete": "recovery_manifest_omissions",
}
_RECOVERY_REQUIRED_FOREIGN_KEYS = {
    "recovery_task_snapshots": frozenset(
        {
            ("tasks", (("task_id", "task_id"),), "RESTRICT", "RESTRICT"),
        }
    ),
    "recovery_manifests": frozenset(
        {
            ("tasks", (("task_id", "task_id"),), "RESTRICT", "RESTRICT"),
            (
                "recovery_task_snapshots",
                (("task_id", "task_id"), ("task_version", "task_version")),
                "RESTRICT",
                "RESTRICT",
            ),
            (
                "harness_events",
                (
                    ("created_event_sequence", "sequence"),
                    ("created_event_id", "event_id"),
                    ("task_id", "task_id"),
                ),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "recovery_manifest_references": frozenset(
        {
            (
                "recovery_manifests",
                (("manifest_id", "manifest_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
    "recovery_manifest_omissions": frozenset(
        {
            (
                "recovery_manifests",
                (("manifest_id", "manifest_id"),),
                "RESTRICT",
                "RESTRICT",
            ),
        }
    ),
}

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

_CODE_REQUIRED_TABLE_COLUMNS = {
    "code_snapshot_builds": (
        "build_id", "project_id", "operation_task_id", "workspace_root_sha256",
        "capture_provenance", "parser_profile_id", "manifest_sha256", "file_count",
        "total_bytes", "build_sha256", "created_at", "audit_event_id", "actor",
        "trace_id", "audit_payload_json", "audit_payload_sha256",
    ),
    "code_snapshot_files": (
        "build_id", "file_ordinal", "file_id", "path_posix", "language",
        "source_provenance_sha256", "byte_length", "content_sha256", "file_sha256",
        "parser_status",
    ),
    "code_snapshot_audit_links": (
        "build_id", "event_id", "task_id", "build_sha256", "actor", "trace_id",
        "audit_payload_json", "audit_payload_sha256",
    ),
}
_CODE_REQUIRED_INDEX_COLUMNS = {
    "idx_code_snapshot_builds_scope_order": (
        "operation_task_id", "project_id", "workspace_root_sha256", "created_at", "build_id",
    ),
    "idx_code_snapshot_files_build_order": ("build_id", "file_ordinal", "file_id"),
    "idx_code_snapshot_files_build_path": ("build_id", "path_posix"),
    "ux_code_snapshot_builds_build_digest": ("build_sha256",),
    "ux_code_snapshot_builds_audit_event": ("audit_event_id",),
    "ux_code_snapshot_files_build_file_id": ("build_id", "file_id"),
    "ux_code_snapshot_files_build_path": ("build_id", "path_posix"),
    "ux_code_snapshot_audit_links_event_id": ("event_id",),
}
_CODE_REQUIRED_TRIGGER_NAMES = frozenset(
    {
        "trg_code_snapshot_builds_no_update",
        "trg_code_snapshot_builds_no_delete",
        "trg_code_snapshot_files_no_update",
        "trg_code_snapshot_files_no_delete",
        "trg_code_snapshot_audit_links_no_update",
        "trg_code_snapshot_audit_links_no_delete",
        "trg_code_snapshot_builds_task_guard",
        "trg_code_snapshot_audit_links_exact_guard",
    }
)
_CODE_REQUIRED_TRIGGER_TABLES = {
    "trg_code_snapshot_builds_no_update": "code_snapshot_builds",
    "trg_code_snapshot_builds_no_delete": "code_snapshot_builds",
    "trg_code_snapshot_files_no_update": "code_snapshot_files",
    "trg_code_snapshot_files_no_delete": "code_snapshot_files",
    "trg_code_snapshot_audit_links_no_update": "code_snapshot_audit_links",
    "trg_code_snapshot_audit_links_no_delete": "code_snapshot_audit_links",
    "trg_code_snapshot_builds_task_guard": "code_snapshot_builds",
    "trg_code_snapshot_audit_links_exact_guard": "code_snapshot_audit_links",
}
_CODE_REQUIRED_INDEX_TABLES = {
    **{name: "code_snapshot_builds" for name in (
        "idx_code_snapshot_builds_scope_order",
        "ux_code_snapshot_builds_build_digest",
        "ux_code_snapshot_builds_audit_event",
    )},
    **{name: "code_snapshot_files" for name in (
        "idx_code_snapshot_files_build_order",
        "idx_code_snapshot_files_build_path",
        "ux_code_snapshot_files_build_file_id",
        "ux_code_snapshot_files_build_path",
    )},
    "ux_code_snapshot_audit_links_event_id": "code_snapshot_audit_links",
}
# SQLite creates one unnamed autoindex for each composite/single-column
# primary key in this migration.  Compare the origin and columns rather than
# trusting the generated name so an amended UNIQUE constraint cannot silently
# widen the frozen V3.0 inventory.
_CODE_REQUIRED_AUTOINDEX_SIGNATURES = {
    "code_snapshot_builds": frozenset({
        ("pk", ("build_id",)),
    }),
    "code_snapshot_files": frozenset({
        ("pk", ("build_id", "file_ordinal")),
    }),
    "code_snapshot_audit_links": frozenset({
        ("pk", ("build_id",)),
    }),
}
_CODE_UNIQUE_INDEX_NAMES = frozenset(
    {
        "ux_code_snapshot_builds_build_digest",
        "ux_code_snapshot_builds_audit_event",
        "ux_code_snapshot_files_build_file_id",
        "ux_code_snapshot_files_build_path",
        "ux_code_snapshot_audit_links_event_id",
    }
)
_CODE_REQUIRED_FOREIGN_KEYS = {
    "code_snapshot_builds": frozenset(
        {
            ("tasks", (("operation_task_id", "task_id"),), "RESTRICT", "RESTRICT"),
            ("harness_events", (("audit_event_id", "event_id"),), "RESTRICT", "RESTRICT"),
        }
    ),
    "code_snapshot_files": frozenset(
        {
            ("code_snapshot_builds", (("build_id", "build_id"),), "RESTRICT", "RESTRICT"),
        }
    ),
    "code_snapshot_audit_links": frozenset(
        {
            ("code_snapshot_builds", (("build_id", "build_id"),), "RESTRICT", "RESTRICT"),
            ("harness_events", (("event_id", "event_id"),), "RESTRICT", "RESTRICT"),
            ("tasks", (("task_id", "task_id"),), "RESTRICT", "RESTRICT"),
        }
    ),
}

_CODE_GRAPH_REQUIRED_TABLE_COLUMNS = {
    "code_graph_builds": (
        "graph_build_id", "snapshot_build_id", "operation_task_id",
        "parser_profile_id", "parser_runtime_id", "parser_status",
        "symbol_count", "edge_count", "omission_count", "symbol_sha256",
        "edge_sha256", "omission_sha256", "graph_sha256", "created_at",
        "audit_event_id", "actor", "trace_id", "audit_payload_json",
        "audit_payload_sha256",
    ),
    "code_graph_symbols": (
        "graph_build_id", "symbol_id", "file_id", "kind", "qualified_name",
        "parent_symbol_id", "start_line", "start_col_utf8", "end_line",
        "end_col_utf8", "symbol_sha256",
    ),
    "code_graph_edges": (
        "graph_build_id", "edge_id", "kind", "source_node_kind",
        "source_node_id", "destination_node_kind", "destination_node_id",
        "source_file_id", "start_line", "start_col_utf8", "end_line",
        "end_col_utf8", "certainty", "edge_sha256",
    ),
    "code_graph_omissions": (
        "graph_build_id", "omission_id", "file_id", "omission_ordinal",
        "reason", "start_line", "start_col_utf8", "end_line", "end_col_utf8",
        "target_sha256", "omission_sha256",
    ),
}
_CODE_GRAPH_REQUIRED_INDEX_COLUMNS: dict[str, tuple[object, ...]] = {
    "idx_code_graph_builds_scope_order": (
        "operation_task_id", "snapshot_build_id", "created_at", "graph_build_id",
    ),
    "idx_code_graph_symbols_graph_order": (
        "graph_build_id", "file_id", "start_line", "start_col_utf8", "end_line",
        "end_col_utf8", "kind", "qualified_name", "symbol_id",
    ),
    "idx_code_graph_edges_graph_order": (
        "graph_build_id", "source_file_id", "start_line", "start_col_utf8",
        "end_line", "end_col_utf8", "kind", "source_node_kind", "source_node_id",
        "destination_node_kind", "destination_node_id", "edge_id",
    ),
    "idx_code_graph_omissions_graph_order": (
        "graph_build_id", "file_id", None, None, None, None, None, "reason", None,
        None, "omission_ordinal", "omission_id",
    ),
    "ux_code_graph_builds_snapshot": ("snapshot_build_id",),
    "ux_code_graph_builds_digest": ("graph_sha256",),
    "ux_code_graph_builds_audit_event": ("audit_event_id",),
    "ux_code_graph_symbols_id": ("graph_build_id", "symbol_id"),
    "ux_code_graph_edges_id": ("graph_build_id", "edge_id"),
    "ux_code_graph_omissions_id": ("graph_build_id", "omission_id"),
    "ux_code_graph_omissions_ordinal": ("graph_build_id", "file_id", "omission_ordinal"),
}
_CODE_GRAPH_REQUIRED_TRIGGER_NAMES = frozenset(
    {
        "trg_code_graph_builds_no_update",
        "trg_code_graph_builds_no_delete",
        "trg_code_graph_symbols_no_update",
        "trg_code_graph_symbols_no_delete",
        "trg_code_graph_edges_no_update",
        "trg_code_graph_edges_no_delete",
        "trg_code_graph_omissions_no_update",
        "trg_code_graph_omissions_no_delete",
        "trg_code_graph_builds_task_guard",
        "trg_code_graph_endpoint_guard",
        "trg_code_graph_child_guard",
        "trg_code_graph_omission_guard",
    }
)
_CODE_GRAPH_REQUIRED_TRIGGER_TABLES = {
    "trg_code_graph_builds_no_update": "code_graph_builds",
    "trg_code_graph_builds_no_delete": "code_graph_builds",
    "trg_code_graph_symbols_no_update": "code_graph_symbols",
    "trg_code_graph_symbols_no_delete": "code_graph_symbols",
    "trg_code_graph_edges_no_update": "code_graph_edges",
    "trg_code_graph_edges_no_delete": "code_graph_edges",
    "trg_code_graph_omissions_no_update": "code_graph_omissions",
    "trg_code_graph_omissions_no_delete": "code_graph_omissions",
    "trg_code_graph_builds_task_guard": "code_graph_builds",
    "trg_code_graph_endpoint_guard": "code_graph_edges",
    "trg_code_graph_child_guard": "code_graph_symbols",
    "trg_code_graph_omission_guard": "code_graph_omissions",
}
_CODE_GRAPH_REQUIRED_INDEX_TABLES = {
    **{
        name: "code_graph_builds"
        for name in (
            "idx_code_graph_builds_scope_order",
            "ux_code_graph_builds_snapshot",
            "ux_code_graph_builds_digest",
            "ux_code_graph_builds_audit_event",
        )
    },
    **{
        name: "code_graph_symbols"
        for name in ("idx_code_graph_symbols_graph_order", "ux_code_graph_symbols_id")
    },
    **{
        name: "code_graph_edges"
        for name in ("idx_code_graph_edges_graph_order", "ux_code_graph_edges_id")
    },
    **{
        name: "code_graph_omissions"
        for name in (
            "idx_code_graph_omissions_graph_order",
            "ux_code_graph_omissions_id",
            "ux_code_graph_omissions_ordinal",
        )
    },
}
_CODE_GRAPH_REQUIRED_AUTOINDEX_SIGNATURES = {
    "code_graph_builds": frozenset({("pk", ("graph_build_id",))}),
    "code_graph_symbols": frozenset({("pk", ("graph_build_id", "symbol_id"))}),
    "code_graph_edges": frozenset({("pk", ("graph_build_id", "edge_id"))}),
    "code_graph_omissions": frozenset({("pk", ("graph_build_id", "omission_id"))}),
}
_CODE_GRAPH_UNIQUE_INDEX_NAMES = frozenset(
    {
        "ux_code_graph_builds_snapshot",
        "ux_code_graph_builds_digest",
        "ux_code_graph_builds_audit_event",
        "ux_code_graph_symbols_id",
        "ux_code_graph_edges_id",
        "ux_code_graph_omissions_id",
        "ux_code_graph_omissions_ordinal",
    }
)
_CODE_GRAPH_REQUIRED_FOREIGN_KEYS = {
    "code_graph_builds": frozenset(
        {
            ("code_snapshot_builds", (("snapshot_build_id", "build_id"),), "RESTRICT", "RESTRICT"),
            ("tasks", (("operation_task_id", "task_id"),), "RESTRICT", "RESTRICT"),
            ("harness_events", (("audit_event_id", "event_id"),), "RESTRICT", "RESTRICT"),
        }
    ),
    "code_graph_symbols": frozenset(
        {
            ("code_graph_builds", (("graph_build_id", "graph_build_id"),), "RESTRICT", "RESTRICT"),
        }
    ),
    "code_graph_edges": frozenset(
        {
            ("code_graph_builds", (("graph_build_id", "graph_build_id"),), "RESTRICT", "RESTRICT"),
        }
    ),
    "code_graph_omissions": frozenset(
        {
            ("code_graph_builds", (("graph_build_id", "graph_build_id"),), "RESTRICT", "RESTRICT"),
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


def _harness_sha256_utf8(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _reject_json_constant(_token: str) -> None:
    raise ValueError("non-finite JSON constants are not accepted")


def _harness_canonical_json(value: object) -> str | None:
    """Return compact sorted-key JSON text, or NULL for an invalid value."""

    if not isinstance(value, str):
        return None
    try:
        parsed = json.loads(
            value,
            parse_constant=_reject_json_constant,
        )
        return json.dumps(
            parsed,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError, json.JSONDecodeError, UnicodeEncodeError):
        return None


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


def _recovery_schema_definitions(script: str) -> dict[str, str]:
    """Extract the exact schema-4 recovery object definitions from 0004."""

    required_names = (
        _RECOVERY_REQUIRED_TABLE_NAMES
        | _RECOVERY_REQUIRED_INDEX_NAMES
        | _RECOVERY_REQUIRED_TRIGGER_NAMES
    )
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
            raise MigrationError(f"recovery migration defines {name} more than once")
        definitions[name] = canonical
    if frozenset(definitions) != required_names:
        raise MigrationError("recovery migration does not define the exact schema objects")
    return definitions


def _code_schema_definitions(script: str) -> dict[str, str]:
    required_names = (
        frozenset(_CODE_REQUIRED_TABLE_COLUMNS)
        | frozenset(_CODE_REQUIRED_INDEX_COLUMNS)
        | _CODE_REQUIRED_TRIGGER_NAMES
    )
    definitions: dict[str, str] = {}
    for statement in _sql_statements(script):
        canonical = _canonical_schema_sql(statement)
        if not canonical.upper().startswith("CREATE "):
            raise MigrationError("code migration contains a non-CREATE statement")
        match = _CODE_CREATE_SCHEMA_OBJECT_PATTERN.match(canonical)
        if match is None:
            raise MigrationError("code migration contains an unsupported CREATE statement")
        name = match.group("name").lower()
        if name not in required_names:
            raise MigrationError(f"code migration defines unexpected schema object: {name}")
        if name in definitions:
            raise MigrationError(f"code migration defines {name} more than once")
        definitions[name] = canonical
    if frozenset(definitions) != required_names:
        raise MigrationError("code migration does not define the exact schema objects")
    return definitions


def _code_graph_schema_definitions(script: str) -> dict[str, str]:
    required_names = (
        frozenset(_CODE_GRAPH_REQUIRED_TABLE_COLUMNS)
        | frozenset(_CODE_GRAPH_REQUIRED_INDEX_COLUMNS)
        | _CODE_GRAPH_REQUIRED_TRIGGER_NAMES
    )
    definitions: dict[str, str] = {}
    for statement in _sql_statements(script):
        canonical = _canonical_schema_sql(statement)
        if not canonical.upper().startswith("CREATE "):
            raise MigrationError("code graph migration contains a non-CREATE statement")
        match = _CODE_CREATE_SCHEMA_OBJECT_PATTERN.match(canonical)
        if match is None:
            raise MigrationError("code graph migration contains an unsupported CREATE statement")
        name = match.group("name").lower()
        if name not in required_names:
            raise MigrationError(f"code graph migration defines unexpected schema object: {name}")
        if name in definitions:
            raise MigrationError(f"code graph migration defines {name} more than once")
        definitions[name] = canonical
    if frozenset(definitions) != required_names:
        raise MigrationError("code graph migration does not define the exact schema objects")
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
        self._code_snapshot_ready = False
        self._code_graph_ready = False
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
            self._code_snapshot_ready = False
            self._code_graph_ready = False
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
            recovery_migration = next(
                (
                    migration
                    for migration in migrations
                    if migration.version == _RECOVERY_MIGRATION_VERSION
                    and migration.name == _RECOVERY_MIGRATION_NAME
                ),
                None,
            )
            recovery_schema_definitions = (
                _recovery_schema_definitions(recovery_migration.sql)
                if recovery_migration is not None
                else None
            )
            code_migration = next(
                (
                    migration
                    for migration in migrations
                    if migration.version == _CODE_MIGRATION_VERSION
                    and migration.name == _CODE_MIGRATION_NAME
                ),
                None,
            )
            code_schema_definitions = (
                _code_schema_definitions(code_migration.sql)
                if code_migration is not None
                else None
            )
            code_graph_migration = next(
                (
                    migration
                    for migration in migrations
                    if migration.version == _CODE_GRAPH_MIGRATION_VERSION
                    and migration.name == _CODE_GRAPH_MIGRATION_NAME
                ),
                None,
            )
            code_graph_schema_definitions = (
                _code_graph_schema_definitions(code_graph_migration.sql)
                if code_graph_migration is not None
                else None
            )
            code_graph_upgrade_data_version: int | None = None
            if (
                code_schema_definitions is not None
                and code_graph_schema_definitions is not None
            ):
                applied_version_rows = self._require_connection().execute(
                    "SELECT version FROM schema_migrations ORDER BY version ASC"
                ).fetchall()
                if any(type(row["version"]) is not int for row in applied_version_rows):
                    raise MigrationError("applied migration version type is invalid")
                applied_versions = {row["version"] for row in applied_version_rows}
                if (
                    _CODE_MIGRATION_VERSION in applied_versions
                    and _CODE_GRAPH_MIGRATION_VERSION not in applied_versions
                ):
                    # Validate all schema-5 history before acquiring the schema-6
                    # write lock.  PRAGMA data_version is checked again after
                    # BEGIN IMMEDIATE so a concurrent commit cannot invalidate
                    # this preflight window.
                    with self._read_transaction() as transaction:
                        self._verify_code_schema_readiness(
                            transaction,
                            code_schema_definitions,
                        )
                        if transaction.execute(
                            "SELECT 1 FROM harness_events WHERE event_type = ? LIMIT 1",
                            (_CODE_GRAPH_BUILT_EVENT,),
                        ).fetchone() is not None:
                            raise MigrationError(
                                "code graph events exist before schema 6"
                            )
                        data_version_row = transaction.execute(
                            "PRAGMA data_version"
                        ).fetchone()
                        if (
                            data_version_row is None
                            or type(data_version_row[0]) is not int
                        ):
                            raise MigrationError(
                                "code graph migration preflight version is invalid"
                            )
                        code_graph_upgrade_data_version = data_version_row[0]
            if memory_migration is not None:
                self._probe_memory_fts5()
            memory_migration_applied, skill_migration_applied, code_migration_applied, code_graph_migration_applied = (
                self._verify_and_apply_migrations(
                    migrations,
                    memory_schema_definitions,
                    skill_schema_definitions,
                    recovery_schema_definitions,
                    code_schema_definitions,
                    code_graph_schema_definitions,
                    code_graph_upgrade_data_version,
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
            if recovery_schema_definitions is not None:
                with self._read_transaction() as transaction:
                    self._verify_recovery_schema_readiness(
                        transaction,
                        recovery_schema_definitions,
                    )
                    self._verify_recovery_history_readiness(transaction)
            if code_schema_definitions is not None:
                with self._read_transaction() as transaction:
                    self._verify_code_schema_readiness(
                        transaction,
                        code_schema_definitions,
                        code_graph_schema_definitions,
                    )
                self._code_snapshot_ready = True
            if code_graph_schema_definitions is not None:
                self._code_graph_ready = True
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
        self._code_snapshot_ready = False
        self._code_graph_ready = False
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
        if event_type in {_CODE_SNAPSHOT_BUILT_EVENT, _CODE_GRAPH_BUILT_EVENT}:
            raise StorageError("code audit events are storage-owned")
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
        try:
            connection.create_function(
                "harness_sha256_utf8",
                1,
                _harness_sha256_utf8,
                deterministic=True,
            )
            connection.create_function(
                "harness_canonical_json",
                1,
                _harness_canonical_json,
                deterministic=True,
            )
            probe = connection.execute(
                "SELECT harness_sha256_utf8(?) AS digest", ("harness",)
            ).fetchone()
            if probe is None or probe["digest"] != hashlib.sha256(b"harness").hexdigest():
                raise StorageError("deterministic SHA-256 SQLite function is unavailable")
            canonical_probe = connection.execute(
                "SELECT harness_canonical_json(?) AS payload",
                ('{"b":2,"a":1}',),
            ).fetchone()
            if canonical_probe is None or canonical_probe["payload"] != '{"a":1,"b":2}':
                raise StorageError("deterministic canonical JSON SQLite function is unavailable")
        except (sqlite3.Error, TypeError) as exc:
            raise StorageError("deterministic SHA-256 SQLite function is unavailable") from exc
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

    def _verify_recovery_schema_readiness(
        self,
        connection: sqlite3.Connection,
        expected_definitions: dict[str, str],
    ) -> None:
        """Verify the exact additive schema-4 object inventory."""

        required_names = (
            _RECOVERY_REQUIRED_TABLE_NAMES
            | _RECOVERY_REQUIRED_INDEX_NAMES
            | _RECOVERY_REQUIRED_TRIGGER_NAMES
        )
        if frozenset(expected_definitions) != required_names:
            raise MigrationError("recovery schema definition set is invalid")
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
            raise MigrationError("recovery schema object query failed") from exc
        objects: dict[str, sqlite3.Row] = {}
        for row in rows:
            name = row["name"]
            if not isinstance(name, str) or name in objects:
                raise MigrationError("recovery schema object set is invalid")
            objects[name] = row
        if frozenset(objects) != required_names:
            raise MigrationError("recovery schema object set is incomplete")
        for name, row in objects.items():
            definition = row["sql"]
            if (
                not isinstance(definition, str)
                or _canonical_schema_sql(definition) != expected_definitions[name]
            ):
                raise MigrationError("recovery schema object differs")

        recovery_tables = tuple(sorted(_RECOVERY_REQUIRED_TABLE_NAMES))
        table_placeholders = ",".join("?" for _ in recovery_tables)
        try:
            owned_rows = connection.execute(
                f"""
                SELECT name, type, tbl_name, sql
                FROM sqlite_schema
                WHERE (type = 'table' AND name GLOB 'recovery_*')
                   OR (type IN ('index', 'trigger')
                       AND tbl_name IN ({table_placeholders}))
                """,
                recovery_tables,
            ).fetchall()
        except sqlite3.Error as exc:
            raise MigrationError("recovery owned-object query failed") from exc
        for row in owned_rows:
            name = row["name"]
            object_type = row["type"]
            if not isinstance(name, str):
                raise MigrationError("recovery owned-object name is invalid")
            if object_type == "index" and name.startswith("sqlite_autoindex_"):
                continue
            if name not in required_names:
                raise MigrationError("recovery schema has an unexpected object")

        try:
            namespace_rows = connection.execute(
                """
                SELECT name, type
                FROM sqlite_schema
                WHERE lower(name) LIKE '%recovery%'
                   OR lower(tbl_name) LIKE '%recovery%'
                """
            ).fetchall()
        except sqlite3.Error as exc:
            raise MigrationError("recovery namespace query failed") from exc
        for row in namespace_rows:
            name = row["name"]
            if not isinstance(name, str):
                raise MigrationError("recovery namespace object name is invalid")
            if name.startswith("sqlite_autoindex_"):
                continue
            if name not in required_names:
                raise MigrationError("recovery namespace has an unexpected object")

        try:
            for table_name, expected_columns in _RECOVERY_REQUIRED_TABLE_COLUMNS.items():
                row = objects[table_name]
                if row["type"] != "table" or row["tbl_name"] != table_name:
                    raise MigrationError("recovery table definition is invalid")
                column_rows = connection.execute(
                    f'PRAGMA table_info("{table_name}")'
                ).fetchall()
                columns = tuple(column_row["name"] for column_row in column_rows)
                if columns != expected_columns:
                    raise MigrationError("recovery table columns differ")

            for index_name, expected_columns in _RECOVERY_REQUIRED_INDEX_COLUMNS.items():
                table_name = _RECOVERY_REQUIRED_INDEX_TABLES[index_name]
                index_rows = connection.execute(
                    f'PRAGMA index_list("{table_name}")'
                ).fetchall()
                matches = [row for row in index_rows if row["name"] == index_name]
                if len(matches) != 1:
                    raise MigrationError("recovery index is missing or duplicated")
                index_row = matches[0]
                if bool(index_row["unique"]) != (
                    index_name in _RECOVERY_UNIQUE_INDEX_NAMES
                ) or bool(index_row["partial"]) != (
                    index_name in _RECOVERY_PARTIAL_INDEX_NAMES
                ):
                    raise MigrationError("recovery index flags differ")
                info_rows = connection.execute(
                    f'PRAGMA index_info("{index_name}")'
                ).fetchall()
                columns = tuple(
                    row["name"]
                    for row in sorted(info_rows, key=lambda item: int(item["seqno"]))
                )
                if columns != expected_columns:
                    raise MigrationError("recovery index columns differ")

            for trigger_name, table_name in _RECOVERY_REQUIRED_TRIGGER_TABLES.items():
                row = objects[trigger_name]
                if row["type"] != "trigger" or row["tbl_name"] != table_name:
                    raise MigrationError("recovery trigger table differs")

            for table_name, expected_keys in _RECOVERY_REQUIRED_FOREIGN_KEYS.items():
                fk_rows = connection.execute(
                    f'PRAGMA foreign_key_list("{table_name}")'
                ).fetchall()
                grouped: dict[int, list[sqlite3.Row]] = {}
                for row in fk_rows:
                    grouped.setdefault(int(row["id"]), []).append(row)
                actual_keys = set()
                for rows_for_key in grouped.values():
                    ordered_rows = sorted(
                        rows_for_key,
                        key=lambda item: int(item["seq"]),
                    )
                    actual_keys.add(
                        (
                            str(ordered_rows[0]["table"]),
                            tuple(
                                (
                                    str(item["from"]),
                                    str(item["to"]),
                                )
                                for item in ordered_rows
                            ),
                            str(ordered_rows[0]["on_update"]).upper(),
                            str(ordered_rows[0]["on_delete"]).upper(),
                        )
                    )
                if frozenset(actual_keys) != expected_keys:
                    raise MigrationError("recovery foreign-key definitions differ")
        except MigrationError:
            raise
        except (KeyError, TypeError, ValueError, sqlite3.Error) as exc:
            raise MigrationError("recovery schema detail verification failed") from exc

        try:
            foreign_key_errors = connection.execute("PRAGMA foreign_key_check").fetchall()
        except sqlite3.Error as exc:
            raise MigrationError("recovery foreign-key readiness failed") from exc
        if foreign_key_errors:
            raise MigrationError("recovery foreign-key check failed")

    def _verify_recovery_history_readiness(self, connection: sqlite3.Connection) -> None:
        """Validate existing recovery rows during initialization/reopen only."""

        try:
            snapshot_rows = connection.execute(
                "SELECT * FROM recovery_task_snapshots ORDER BY task_id, task_version"
            ).fetchall()
            for snapshot_row in snapshot_rows:
                task_id = str(snapshot_row["task_id"])
                task_version = int(snapshot_row["task_version"])
                self._recovery_task_item_from_snapshot_row(
                    snapshot_row,
                    task_id=task_id,
                    task_version=task_version,
                )
                task_row = self._recovery_task_row(connection, task_id)
                if str(snapshot_row["first_captured_at"]) < str(task_row["created_at"]):
                    raise MigrationError("recovery task snapshot precedes task creation")
                manifest_link = connection.execute(
                    """
                    SELECT 1
                    FROM recovery_manifests
                    WHERE task_id = ? AND task_version = ?
                    LIMIT 1
                    """,
                    (task_id, task_version),
                ).fetchone()
                if manifest_link is None:
                    raise MigrationError("recovery task snapshot has no manifest")
            rows = connection.execute(
                "SELECT * FROM recovery_manifests ORDER BY created_event_sequence"
            ).fetchall()
            for row in rows:
                manifest = self._recovery_manifest_from_rows(connection, row)
                task_row = self._recovery_task_row(connection, manifest.task_id)
                current_task = self._task_from_row(task_row)
                snapshot_row = connection.execute(
                    "SELECT * FROM recovery_task_snapshots WHERE task_id = ? AND task_version = ?",
                    (manifest.task_id, manifest.task_version),
                ).fetchone()
                if snapshot_row is None:
                    raise MigrationError("recovery task snapshot is missing")
                snapshot_task, _ = self._recovery_task_item_from_snapshot_row(
                    snapshot_row,
                    task_id=manifest.task_id,
                    task_version=manifest.task_version,
                )
                self._validate_recovery_current_task(snapshot_task, current_task)
                self._verify_recovery_audit(connection, manifest)
                horizon = self._verify_recovery_event_horizon(
                    connection,
                    manifest,
                    failure_code=RecoveryFailureCode.EVENT_HORIZON_MISMATCH,
                )
                event_by_identity = {(event.event_id, event.sequence): event for event in horizon}
                operation = RecoveryOperationContext(
                    operation_task_id=manifest.task_id,
                    project_root=current_task.workspace_root,
                    actor="recovery-readiness",
                    trace_id="recovery-readiness",
                )
                snapshot_item = self._recovery_task_item_from_snapshot_row(
                    snapshot_row,
                    task_id=manifest.task_id,
                    task_version=manifest.task_version,
                )[1]
                items: list[ContextItem] = []
                for reference in manifest.references:
                    if reference.source_kind is ContextSourceKind.TASK:
                        item = snapshot_item
                    elif reference.source_kind is ContextSourceKind.EVENT:
                        event = event_by_identity.get((reference.source_id, reference.source_version))
                        if event is None:
                            raise MigrationError("recovery event reference is unreachable")
                        item = event_context_item(event, manifest.task_id)
                    elif reference.source_kind is ContextSourceKind.MEMORY:
                        item = self._recovery_memory_item(connection, operation, reference)
                    else:
                        item = self._recovery_skill_item(connection, operation, reference)
                    if item.provenance.content_sha256 != reference.content_sha256:
                        raise MigrationError("recovery reference digest differs")
                    items.append(item)
                for omission in manifest.omissions:
                    if omission.source_kind is ContextSourceKind.MEMORY:
                        self._recovery_memory_item(
                            connection,
                            operation,
                            RecoveryReference(0, ContextSourceKind.MEMORY, omission.first_omitted_source_id, omission.first_omitted_source_version, "0" * 64),
                            omission=True,
                        )
                    elif omission.source_kind is ContextSourceKind.SKILL:
                        self._recovery_skill_item(
                            connection,
                            operation,
                            RecoveryReference(0, ContextSourceKind.SKILL, omission.first_omitted_source_id, omission.first_omitted_source_version, "0" * 64),
                            omission=True,
                        )
                factory = {
                    1: ContextPacket.create,
                    2: ContextPacket.create_memory_context,
                    3: ContextPacket.create_skill_context,
                }[manifest.packet_schema_version]
                packet = factory(
                    task_id=manifest.task_id,
                    task_version=manifest.task_version,
                    event_watermark=manifest.event_watermark,
                    items=tuple(items),
                    omissions=manifest.omissions,
                )
                if packet.packet_sha256 != manifest.expected_packet_sha256:
                    raise MigrationError("recovery packet digest differs")
        except MigrationError:
            raise
        except RecoveryError as exc:
            raise MigrationError(f"recovery history is corrupt: {exc.code.value}") from exc
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise MigrationError("recovery history validation failed") from exc

    def _verify_code_schema_readiness(
        self,
        connection: sqlite3.Connection,
        expected_definitions: dict[str, str],
        graph_definitions: dict[str, str] | None = None,
        *,
        verify_persisted_rows: bool = True,
    ) -> None:
        """Verify the exact additive V3.0/V3.1 schema and immutable facts."""

        snapshot_required_names = (
            frozenset(_CODE_REQUIRED_TABLE_COLUMNS)
            | frozenset(_CODE_REQUIRED_INDEX_COLUMNS)
            | _CODE_REQUIRED_TRIGGER_NAMES
        )
        if frozenset(expected_definitions) != snapshot_required_names:
            raise MigrationError("code schema definition set is invalid")
        graph_required_names = frozenset()
        if graph_definitions is not None:
            graph_required_names = (
                frozenset(_CODE_GRAPH_REQUIRED_TABLE_COLUMNS)
                | frozenset(_CODE_GRAPH_REQUIRED_INDEX_COLUMNS)
                | _CODE_GRAPH_REQUIRED_TRIGGER_NAMES
            )
            if frozenset(graph_definitions) != graph_required_names:
                raise MigrationError("code graph schema definition set is invalid")
        required_names = snapshot_required_names | graph_required_names
        all_definitions = dict(expected_definitions)
        if graph_definitions is not None:
            all_definitions.update(graph_definitions)
        table_columns = dict(_CODE_REQUIRED_TABLE_COLUMNS)
        index_columns: dict[str, tuple[object, ...]] = dict(_CODE_REQUIRED_INDEX_COLUMNS)
        trigger_tables = dict(_CODE_REQUIRED_TRIGGER_TABLES)
        index_tables = dict(_CODE_REQUIRED_INDEX_TABLES)
        autoindex_signatures = dict(_CODE_REQUIRED_AUTOINDEX_SIGNATURES)
        foreign_keys = dict(_CODE_REQUIRED_FOREIGN_KEYS)
        unique_index_names = set(_CODE_UNIQUE_INDEX_NAMES)
        if graph_definitions is not None:
            table_columns.update(_CODE_GRAPH_REQUIRED_TABLE_COLUMNS)
            index_columns.update(_CODE_GRAPH_REQUIRED_INDEX_COLUMNS)
            trigger_tables.update(_CODE_GRAPH_REQUIRED_TRIGGER_TABLES)
            index_tables.update(_CODE_GRAPH_REQUIRED_INDEX_TABLES)
            autoindex_signatures.update(_CODE_GRAPH_REQUIRED_AUTOINDEX_SIGNATURES)
            foreign_keys.update(_CODE_GRAPH_REQUIRED_FOREIGN_KEYS)
            unique_index_names.update(_CODE_GRAPH_UNIQUE_INDEX_NAMES)
        placeholders = ",".join("?" for _ in required_names)
        try:
            rows = connection.execute(
                f"SELECT name, type, tbl_name, sql FROM sqlite_schema WHERE name IN ({placeholders})",
                tuple(sorted(required_names)),
            ).fetchall()
        except sqlite3.Error as exc:
            raise MigrationError("code schema object query failed") from exc
        objects: dict[str, sqlite3.Row] = {}
        for row in rows:
            name = row["name"]
            if not isinstance(name, str) or name in objects:
                raise MigrationError("code schema object set is invalid")
            objects[name] = row
        if frozenset(objects) != required_names:
            raise MigrationError("code schema object set is incomplete")
        for name, row in objects.items():
            definition = row["sql"]
            if not isinstance(definition, str) or _canonical_schema_sql(definition) != all_definitions[name]:
                raise MigrationError("code schema object differs")

        try:
            owned_rows = connection.execute(
                f"""
                SELECT name, type, tbl_name, sql
                FROM sqlite_schema
                WHERE (type IN ('table', 'index', 'trigger', 'view') AND name GLOB 'code_*')
                   OR (type IN ('index', 'trigger', 'view') AND tbl_name GLOB 'code_*')
                """,
            ).fetchall()
        except sqlite3.Error as exc:
            raise MigrationError("code owned-object query failed") from exc
        for row in owned_rows:
            name = row["name"]
            if not isinstance(name, str):
                raise MigrationError("code owned object name is invalid")
            if name.startswith("sqlite_autoindex_"):
                continue
            if name not in required_names:
                raise MigrationError("code schema has an unexpected object")

        try:
            for table_name, expected_columns in table_columns.items():
                row = objects[table_name]
                if row["type"] != "table" or row["tbl_name"] != table_name:
                    raise MigrationError("code table definition is invalid")
                columns = tuple(item["name"] for item in connection.execute(f'PRAGMA table_info("{table_name}")').fetchall())
                if columns != expected_columns:
                    raise MigrationError("code table columns differ")
            for index_name, expected_columns in index_columns.items():
                table_name = index_tables[index_name]
                matches = [item for item in connection.execute(f'PRAGMA index_list("{table_name}")').fetchall() if item["name"] == index_name]
                if len(matches) != 1 or bool(matches[0]["unique"]) != (index_name in unique_index_names):
                    raise MigrationError("code index flags differ")
                info_rows = connection.execute(f'PRAGMA index_xinfo("{index_name}")').fetchall()
                columns = tuple(
                    item["name"]
                    for item in sorted(
                        (item for item in info_rows if int(item["key"]) == 1),
                        key=lambda item: int(item["seqno"]),
                    )
                )
                if columns != expected_columns:
                    raise MigrationError("code index columns differ")
            for table_name, expected_signatures in autoindex_signatures.items():
                actual_signatures: list[tuple[str, tuple[str, ...]]] = []
                for index in connection.execute(f'PRAGMA index_list("{table_name}")').fetchall():
                    origin = str(index["origin"]).lower()
                    if origin not in {"pk", "u"}:
                        continue
                    info_rows = connection.execute(
                        f'PRAGMA index_info("{index["name"]}")'
                    ).fetchall()
                    columns = tuple(
                        str(item["name"])
                        for item in sorted(info_rows, key=lambda item: int(item["seqno"]))
                    )
                    actual_signatures.append((origin, columns))
                if sorted(actual_signatures) != sorted(expected_signatures):
                    raise MigrationError("code autoindex inventory differs")
            for trigger_name, table_name in trigger_tables.items():
                row = objects[trigger_name]
                if row["type"] != "trigger" or row["tbl_name"] != table_name:
                    raise MigrationError("code trigger table differs")
            for table_name, expected_keys in foreign_keys.items():
                groups: dict[int, list[sqlite3.Row]] = {}
                for row in connection.execute(f'PRAGMA foreign_key_list("{table_name}")').fetchall():
                    groups.setdefault(int(row["id"]), []).append(row)
                actual_keys = set()
                for grouped_rows in groups.values():
                    ordered_rows = sorted(grouped_rows, key=lambda item: int(item["seq"]))
                    first = ordered_rows[0]
                    actual_keys.add(
                        (
                            str(first["table"]),
                            tuple((str(item["from"]), str(item["to"])) for item in ordered_rows),
                            str(first["on_update"]).upper(),
                            str(first["on_delete"]).upper(),
                        )
                    )
                if frozenset(actual_keys) != expected_keys:
                    raise MigrationError("code foreign-key definitions differ")
            probe = connection.execute("SELECT harness_sha256_utf8(?) AS digest", ("code",)).fetchone()
            if probe is None or probe["digest"] != hashlib.sha256(b"code").hexdigest():
                raise MigrationError("code SHA-256 function is unavailable")
            canonical_probe = connection.execute(
                "SELECT harness_canonical_json(?) AS payload",
                ('{"z":0,"a":1}',),
            ).fetchone()
            if canonical_probe is None or canonical_probe["payload"] != '{"a":1,"z":0}':
                raise MigrationError("code canonical JSON function is unavailable")
            if verify_persisted_rows:
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise MigrationError("code foreign-key check failed")
            elif graph_definitions is not None:
                # Schema-5 history and its global FK state were preflighted
                # before BEGIN IMMEDIATE and protected by data_version.  During
                # the atomic schema-6 transaction inspect only the newly added,
                # still-empty graph tables rather than rescanning all history.
                for table_name in _CODE_GRAPH_REQUIRED_TABLE_COLUMNS:
                    if connection.execute(
                        f'PRAGMA foreign_key_check("{table_name}")'
                    ).fetchall():
                        raise MigrationError("code graph foreign-key check failed")
            if verify_persisted_rows:
                self._verify_code_persisted_rows(
                    connection,
                    graph_schema_present=graph_definitions is not None,
                )
        except MigrationError:
            raise
        except (KeyError, IndexError, TypeError, ValueError, sqlite3.Error) as exc:
            raise MigrationError("code schema readiness inspection failed") from exc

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
        recovery_schema_definitions: dict[str, str] | None,
        code_schema_definitions: dict[str, str] | None,
        code_graph_schema_definitions: dict[str, str] | None,
        code_graph_upgrade_data_version: int | None,
    ) -> tuple[bool, bool, bool, bool]:
        discovered = {migration.version: migration for migration in migrations}
        memory_migration_applied = False
        skill_migration_applied = False
        code_migration_applied = False
        code_graph_migration_applied = False
        try:
            with self._transaction() as transaction:
                if code_graph_upgrade_data_version is not None:
                    data_version_row = transaction.execute(
                        "PRAGMA data_version"
                    ).fetchone()
                    if (
                        data_version_row is None
                        or type(data_version_row[0]) is not int
                        or data_version_row[0] != code_graph_upgrade_data_version
                    ):
                        raise MigrationError(
                            "database changed during code graph migration preflight"
                        )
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
                    _MEMORY_MIGRATION_VERSION in applied_versions
                    and memory_schema_definitions is not None
                ):
                    self._verify_memory_search_readiness(
                        transaction,
                        memory_schema_definitions,
                    )
                    memory_migration_applied = True
                if (
                    _SKILL_MIGRATION_VERSION in applied_versions
                    and skill_schema_definitions is not None
                ):
                    self._verify_skill_repository_readiness(
                        transaction,
                        skill_schema_definitions,
                    )
                    skill_migration_applied = True
                if (
                    _CODE_MIGRATION_VERSION in applied_versions
                    and code_schema_definitions is not None
                ):
                    # Full V3 readiness can scan every immutable build and must
                    # run after this checksum transaction releases its write lock.
                    code_migration_applied = False
                if (
                    _CODE_GRAPH_MIGRATION_VERSION in applied_versions
                    and code_graph_schema_definitions is not None
                ):
                    # As for schema 5, inspect all historical graph rows only
                    # after this checksum transaction releases its write lock.
                    code_graph_migration_applied = False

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
                    if (
                        migration.version == _CODE_MIGRATION_VERSION
                        and migration.name == _CODE_MIGRATION_NAME
                    ):
                        if code_schema_definitions is None:
                            raise MigrationError(
                                "code migration schema definitions are unavailable"
                            )
                        self._verify_code_schema_readiness(
                            transaction,
                            code_schema_definitions,
                        )
                        code_migration_applied = True
                    if (
                        migration.version == _CODE_GRAPH_MIGRATION_VERSION
                        and migration.name == _CODE_GRAPH_MIGRATION_NAME
                    ):
                        if (
                            code_schema_definitions is None
                            or code_graph_schema_definitions is None
                        ):
                            raise MigrationError(
                                "code graph migration schema definitions are unavailable"
                            )
                        self._verify_code_schema_readiness(
                            transaction,
                            code_schema_definitions,
                            code_graph_schema_definitions,
                            verify_persisted_rows=False,
                        )
                        code_graph_migration_applied = True
                if (
                    _RECOVERY_MIGRATION_VERSION in discovered
                    and recovery_schema_definitions is not None
                    and _RECOVERY_MIGRATION_VERSION
                    in {
                        int(row["version"])
                        for row in transaction.execute(
                            "SELECT version FROM schema_migrations"
                        ).fetchall()
                    }
                ):
                    self._verify_recovery_schema_readiness(
                        transaction,
                        recovery_schema_definitions,
                    )
                    self._verify_recovery_history_readiness(transaction)
        except MigrationError:
            raise
        except sqlite3.Error as exc:
            raise MigrationError("migration application failed") from exc
        return (
            memory_migration_applied,
            skill_migration_applied,
            code_migration_applied,
            code_graph_migration_applied,
        )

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
        if len(ordered) >= _RECOVERY_MIGRATION_VERSION and (
            ordered[_RECOVERY_MIGRATION_VERSION - 1].name != _RECOVERY_MIGRATION_NAME
        ):
            raise MigrationError(
                f"migration version {_RECOVERY_MIGRATION_VERSION:04d} must be "
                f"named {_RECOVERY_MIGRATION_NAME}"
            )
        if len(ordered) >= _CODE_MIGRATION_VERSION and (
            ordered[_CODE_MIGRATION_VERSION - 1].name != _CODE_MIGRATION_NAME
        ):
            raise MigrationError(
                f"migration version {_CODE_MIGRATION_VERSION:04d} must be "
                f"named {_CODE_MIGRATION_NAME}"
            )
        if len(ordered) >= _CODE_GRAPH_MIGRATION_VERSION and (
            ordered[_CODE_GRAPH_MIGRATION_VERSION - 1].name != _CODE_GRAPH_MIGRATION_NAME
        ):
            raise MigrationError(
                f"migration version {_CODE_GRAPH_MIGRATION_VERSION:04d} must be "
                f"named {_CODE_GRAPH_MIGRATION_NAME}"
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

    # ------------------------------------------------------------------
    # V3.0 bounded code snapshot repository
    # ------------------------------------------------------------------

    def _require_code_snapshot_ready(self) -> sqlite3.Connection:
        connection = self._require_connection()
        if not self._code_snapshot_ready:
            raise StorageError("code snapshot repository is not initialized")
        return connection

    @staticmethod
    def _code_root_digest(workspace_root: str) -> str:
        return hashlib.sha256(workspace_root.encode("utf-8")).hexdigest()

    def _code_load_operation_task(
        self,
        connection: sqlite3.Connection,
        operation_task_id: str,
    ) -> TaskRecord:
        row = connection.execute(
            """
            SELECT task_id, workspace_root, title, objective, parent_task_id,
                   status, version, created_at, updated_at
            FROM tasks WHERE task_id = ?
            """,
            (operation_task_id,),
        ).fetchone()
        if row is None:
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "operation task is absent")
        # Code snapshot scope must fail closed on SQLite storage-class drift.
        # Do not let ``str()``/``int()`` in the generic row adapter turn a
        # malformed REAL/BLOB row into an apparently valid task contract.
        return self._context_task_from_row(row)

    @classmethod
    def _code_file_from_row(cls, row: sqlite3.Row) -> CodeFileFact:
        try:
            text_fields = (
                "build_id",
                "file_id",
                "path_posix",
                "language",
                "content_sha256",
                "file_sha256",
                "parser_status",
            )
            if any(type(row[field]) is not str for field in text_fields):
                raise TypeError("code file text field has an invalid SQLite type")
            source_provenance_sha256 = row["source_provenance_sha256"]
            if source_provenance_sha256 is not None and type(source_provenance_sha256) is not str:
                raise TypeError("source provenance digest is not text")
            if type(row["file_ordinal"]) is not int or type(row["byte_length"]) is not int:
                raise TypeError("code file integer field has an invalid SQLite type")
            return CodeFileFact(
                snapshot_build_id=row["build_id"],
                file_ordinal=row["file_ordinal"],
                file_id=row["file_id"],
                path_posix=row["path_posix"],
                language=row["language"],
                source_provenance_sha256=source_provenance_sha256,
                byte_length=row["byte_length"],
                content_sha256=row["content_sha256"],
                file_sha256=row["file_sha256"],
                parser_status=row["parser_status"],
            )
        except (IndexError, KeyError, TypeError, ValueError, ValidationError) as exc:
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                "persisted code file fact is invalid",
            ) from exc

    @classmethod
    def _code_build_from_row(cls, row: sqlite3.Row) -> CodeSnapshotBuild:
        try:
            text_fields = (
                "build_id",
                "project_id",
                "operation_task_id",
                "workspace_root_sha256",
                "capture_provenance",
                "parser_profile_id",
                "manifest_sha256",
                "build_sha256",
                "created_at",
                "audit_event_id",
                "actor",
                "trace_id",
                "audit_payload_json",
                "audit_payload_sha256",
            )
            if any(type(row[field]) is not str for field in text_fields):
                raise TypeError("code build text field has an invalid SQLite type")
            if type(row["file_count"]) is not int or type(row["total_bytes"]) is not int:
                raise TypeError("code build integer field has an invalid SQLite type")
            return CodeSnapshotBuild(
                build_id=row["build_id"],
                project_id=row["project_id"],
                operation_task_id=row["operation_task_id"],
                workspace_root_sha256=row["workspace_root_sha256"],
                capture_provenance=row["capture_provenance"],
                parser_profile_id=row["parser_profile_id"],
                manifest_sha256=row["manifest_sha256"],
                file_count=row["file_count"],
                total_bytes=row["total_bytes"],
                created_at=row["created_at"],
                audit_event_id=row["audit_event_id"],
                actor=row["actor"],
                trace_id=row["trace_id"],
                audit_payload_json=row["audit_payload_json"],
                audit_payload_sha256=row["audit_payload_sha256"],
                build_sha256=row["build_sha256"],
            )
        except (IndexError, KeyError, TypeError, ValueError, ValidationError) as exc:
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                "persisted code snapshot build is invalid",
            ) from exc

    @staticmethod
    def _code_file_digest_from_fact(
        fact: CodeFileFact,
        parser_profile_id: str,
    ) -> str:
        value = {
            "byte_length": fact.byte_length,
            "content_sha256": fact.content_sha256,
            "file_schema_version": 1,
            "language": fact.language,
            "parser_profile_id": parser_profile_id,
            "path_posix": fact.path_posix,
            "source_provenance_sha256": fact.source_provenance_sha256,
        }
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @staticmethod
    def _code_manifest_sha_from_build_files(
        build: CodeSnapshotBuild,
        files: tuple[CodeFileFact, ...],
    ) -> str:
        encoded = json.dumps(
            {
                "capture_provenance": build.capture_provenance,
                "files": [
                    {
                        "byte_length": item.byte_length,
                        "content_sha256": item.content_sha256,
                        "language": item.language,
                        "path_posix": item.path_posix,
                        "source_provenance_sha256": item.source_provenance_sha256,
                    }
                    for item in files
                ],
                "parser_profile_id": build.parser_profile_id,
                "project_id": build.project_id,
                "snapshot_schema_version": 1,
                "workspace_root_sha256": build.workspace_root_sha256,
            },
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @staticmethod
    def _code_build_value(build: CodeSnapshotBuild) -> dict[str, object]:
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

    @staticmethod
    def _code_file_value(fact: CodeFileFact) -> dict[str, object]:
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

    @staticmethod
    def _code_result_byte_count(
        values: tuple[dict[str, object], ...],
        next_cursor: str | None,
        returned_count: int,
        result_sha256: str,
    ) -> int:
        return len(
            json.dumps(
                {
                    "items": list(values),
                    "next_cursor": next_cursor,
                    "returned_count": returned_count,
                    "result_sha256": result_sha256,
                },
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )

    @staticmethod
    def _code_audit_payload(
        *,
        build_id: str,
        build_sha256: str,
        project_id: str,
        operation_task_id: str,
        parent_event_id: str | None,
        actor: str,
        trace_id: str,
        manifest_sha256: str,
        file_count: int,
        total_bytes: int,
    ) -> str:
        return canonicalize_event_payload(
            {
                "actor": actor,
                "build_id": build_id,
                "build_sha256": build_sha256,
                "event_kind": _CODE_SNAPSHOT_BUILT_EVENT,
                "file_count": file_count,
                "manifest_sha256": manifest_sha256,
                "parent_event_id": parent_event_id,
                "project_id": project_id,
                "schema_version": 1,
                "task_id": operation_task_id,
                "total_bytes": total_bytes,
                "trace_id": trace_id,
            }
        )

    def _code_validate_operation_task(
        self,
        connection: sqlite3.Connection,
        operation_task_id: str,
        workspace_root_sha256: str,
        *,
        require_nonterminal: bool,
    ) -> TaskRecord:
        task = self._code_load_operation_task(connection, operation_task_id)
        if self._code_root_digest(task.workspace_root) != workspace_root_sha256:
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "workspace root does not match task")
        if require_nonterminal and task.status in TERMINAL_TASK_STATUSES:
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "operation task is terminal")
        return task

    @classmethod
    def _code_expected_file_fact(
        cls,
        *,
        source_file: CodeSourceFile,
        build_id: str,
        manifest_sha256: str,
        parser_profile_id: str,
        ordinal: int,
    ) -> CodeFileFact:
        provenance_sha = (
            hashlib.sha256(source_file.source_provenance.encode("utf-8")).hexdigest()
            if source_file.source_provenance is not None
            else None
        )
        return CodeFileFact(
            snapshot_build_id=build_id,
            file_ordinal=ordinal,
            file_id=code_file_id(manifest_sha256, source_file.path_posix),
            path_posix=source_file.path_posix,
            language=source_file.language,
            source_provenance_sha256=provenance_sha,
            byte_length=source_file.byte_length,
            content_sha256=source_file.content_sha256,
            file_sha256=code_file_sha256(source_file, parser_profile_id),
            parser_status=CODE_PARSER_STATUS_SNAPSHOT_ONLY,
        )

    def _code_existing_build_for_prepared_snapshot(
        self,
        connection: sqlite3.Connection,
        *,
        build_sha256: str,
        project_id: str,
        operation_task_id: str,
        workspace_root_sha256: str,
        capture_provenance: str,
        parser_profile_id: str,
        manifest_sha256: str,
        total_bytes: int,
        actor: str,
        trace_id: str,
        prepared_files: tuple[CodeFileFact, ...],
    ) -> CodeSnapshotBuild | None:
        """Verify an existing identity outside a V3.0 write transaction."""

        row = connection.execute(
            "SELECT * FROM code_snapshot_builds WHERE build_sha256 = ?",
            (build_sha256,),
        ).fetchone()
        if row is None:
            return None
        existing = self._code_build_from_row(row)
        existing_files = self._verify_code_build_rows(connection, existing)
        expected_existing_files = tuple(
            replace(fact, snapshot_build_id=existing.build_id)
            for fact in prepared_files
        )
        if (
            existing.project_id != project_id
            or existing.operation_task_id != operation_task_id
            or existing.workspace_root_sha256 != workspace_root_sha256
            or existing.capture_provenance != capture_provenance
            or existing.parser_profile_id != parser_profile_id
            or existing.manifest_sha256 != manifest_sha256
            or existing.file_count != len(prepared_files)
            or existing.total_bytes != total_bytes
            or existing.actor != actor
            or existing.trace_id != trace_id
            or existing.build_sha256 != build_sha256
            or existing_files != expected_existing_files
        ):
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                "existing code build identity differs",
            )
        return existing

    def _verify_code_build_rows(
        self,
        connection: sqlite3.Connection,
        build: CodeSnapshotBuild,
    ) -> tuple[CodeFileFact, ...]:
        try:
            file_rows = connection.execute(
                "SELECT * FROM code_snapshot_files WHERE build_id = ? ORDER BY file_ordinal ASC, file_id ASC",
                (build.build_id,),
            ).fetchall()
            files = tuple(self._code_file_from_row(row) for row in file_rows)
            path_bytes = tuple(item.path_posix.encode("utf-8") for item in files)
            if (
                len(files) != build.file_count
                or tuple(item.file_ordinal for item in files) != tuple(range(len(files)))
                or path_bytes != tuple(sorted(path_bytes))
                or len(set(path_bytes)) != len(path_bytes)
                or sum(item.byte_length for item in files) != build.total_bytes
                or any(item.snapshot_build_id != build.build_id for item in files)
                or any(self._code_file_digest_from_fact(item, build.parser_profile_id) != item.file_sha256 for item in files)
                or any(item.file_id != code_file_id(build.manifest_sha256, item.path_posix) for item in files)
                or self._code_manifest_sha_from_build_files(build, files) != build.manifest_sha256
            ):
                raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "code file facts differ")
            expected_build_sha = code_build_sha256(
                operation_task_id=build.operation_task_id,
                manifest_sha256=build.manifest_sha256,
                ordered_file_sha256=tuple(item.file_sha256 for item in files),
                file_count=build.file_count,
                total_bytes=build.total_bytes,
            )
            if build.build_sha256 != expected_build_sha:
                raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "code build digest differs")
            event_row = connection.execute(
                """
                SELECT sequence, event_id, task_id, event_type, actor, trace_id,
                       parent_event_id, payload_json, occurred_at, schema_version
                FROM harness_events WHERE event_id = ?
                """,
                (build.audit_event_id,),
            ).fetchone()
            if event_row is None:
                raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "code audit event is absent")
            # The generic event adapter intentionally normalizes values for
            # legacy callers. V3.0 persistence verification must instead
            # reject any SQLite storage-class drift (REAL/BLOB/etc.).
            event = self._context_event_from_row(event_row)
            expected_payload = self._code_audit_payload(
                build_id=build.build_id,
                build_sha256=build.build_sha256,
                project_id=build.project_id,
                operation_task_id=build.operation_task_id,
                parent_event_id=event.parent_event_id,
                actor=build.actor,
                trace_id=build.trace_id,
                manifest_sha256=build.manifest_sha256,
                file_count=build.file_count,
                total_bytes=build.total_bytes,
            )
            parent_row = connection.execute(
                """
                SELECT event_id FROM harness_events
                WHERE task_id = ? AND sequence < ?
                ORDER BY sequence DESC LIMIT 1
                """,
                (build.operation_task_id, event.sequence),
            ).fetchone()
            if parent_row is not None and type(parent_row["event_id"]) is not str:
                raise CodeSnapshotError(
                    CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                    "code parent event identity has an invalid SQLite type",
                )
            expected_parent = parent_row["event_id"] if parent_row is not None else None
            if (
                event.task_id != build.operation_task_id
                or event.event_type != _CODE_SNAPSHOT_BUILT_EVENT
                or event.schema_version != EVENT_SCHEMA_VERSION
                or event.actor != build.actor
                or event.trace_id != build.trace_id
                or event.parent_event_id != expected_parent
                or event.occurred_at != build.created_at
                or event.payload_json != build.audit_payload_json
                or event.payload_json != expected_payload
                or hashlib.sha256(event.payload_json.encode("utf-8")).hexdigest() != build.audit_payload_sha256
            ):
                raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "code audit event differs")
            link = connection.execute(
                "SELECT * FROM code_snapshot_audit_links WHERE build_id = ?",
                (build.build_id,),
            ).fetchone()
            link_fields = (
                "build_id",
                "event_id",
                "task_id",
                "build_sha256",
                "actor",
                "trace_id",
                "audit_payload_json",
                "audit_payload_sha256",
            )
            if link is None or any(type(link[field]) is not str for field in link_fields) or any(
                link[field] != expected
                for field, expected in (
                    ("build_id", build.build_id),
                    ("event_id", build.audit_event_id),
                    ("task_id", build.operation_task_id),
                    ("build_sha256", build.build_sha256),
                    ("actor", build.actor),
                    ("trace_id", build.trace_id),
                    ("audit_payload_json", build.audit_payload_json),
                    ("audit_payload_sha256", build.audit_payload_sha256),
                )
            ):
                raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "code audit link differs")
            return files
        except CodeSnapshotError:
            raise
        except (sqlite3.Error, IndexError, KeyError, TypeError, ValueError, ValidationError) as exc:
            raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "code build verification failed") from exc

    @staticmethod
    def _code_precommit_fk_check(
        connection: sqlite3.Connection,
        build: CodeSnapshotBuild,
    ) -> None:
        """Check only the newly materialized build's bounded FK reachability."""

        build_task = connection.execute(
            """
            SELECT 1
            FROM code_snapshot_builds AS build
            JOIN tasks AS task ON task.task_id = build.operation_task_id
            WHERE build.build_id = ?
            """,
            (build.build_id,),
        ).fetchone()
        build_event = connection.execute(
            """
            SELECT 1
            FROM code_snapshot_builds AS build
            JOIN harness_events AS event ON event.event_id = build.audit_event_id
            WHERE build.build_id = ?
            """,
            (build.build_id,),
        ).fetchone()
        link = connection.execute(
            """
            SELECT 1
            FROM code_snapshot_audit_links AS link
            JOIN code_snapshot_builds AS build ON build.build_id = link.build_id
            JOIN harness_events AS event ON event.event_id = link.event_id
            JOIN tasks AS task ON task.task_id = link.task_id
            WHERE link.build_id = ?
            """,
            (build.build_id,),
        ).fetchone()
        child_count = connection.execute(
            "SELECT count(*) AS count FROM code_snapshot_files WHERE build_id = ?",
            (build.build_id,),
        ).fetchone()
        if (
            build_task is None
            or build_event is None
            or link is None
            or child_count is None
            or type(child_count["count"]) is not int
            or child_count["count"] != build.file_count
        ):
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                "code snapshot foreign-key reachability failed",
            )

    def _verify_code_persisted_rows(
        self,
        connection: sqlite3.Connection,
        *,
        graph_schema_present: bool = False,
    ) -> None:
        try:
            rows = connection.execute(
                "SELECT * FROM code_snapshot_builds ORDER BY created_at ASC, build_id ASC"
            ).fetchall()
            for row in rows:
                build = self._code_build_from_row(row)
                self._code_validate_operation_task(
                    connection,
                    build.operation_task_id,
                    build.workspace_root_sha256,
                    require_nonterminal=False,
                )
                self._verify_code_build_rows(connection, build)
            event_rows = connection.execute(
                """
                SELECT event_id
                FROM harness_events
                WHERE event_type = ?
                ORDER BY sequence ASC
                """,
                (_CODE_SNAPSHOT_BUILT_EVENT,),
            ).fetchall()
            for event_row in event_rows:
                event_id = event_row["event_id"]
                if type(event_id) is not str:
                    raise CodeSnapshotError(
                        CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                        "code audit event identity is invalid",
                    )
                link_rows = connection.execute(
                    """
                    SELECT build_id
                    FROM code_snapshot_audit_links
                    WHERE event_id = ?
                    """,
                    (event_id,),
                ).fetchall()
                if len(link_rows) != 1 or type(link_rows[0]["build_id"]) is not str:
                    raise CodeSnapshotError(
                        CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                        "code audit event is not linked exactly once",
                    )
                build_row = connection.execute(
                    "SELECT * FROM code_snapshot_builds WHERE build_id = ?",
                    (link_rows[0]["build_id"],),
                ).fetchone()
                if build_row is None:
                    raise CodeSnapshotError(
                        CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                        "code audit link build is absent",
                    )
                build = self._code_build_from_row(build_row)
                if build.audit_event_id != event_id:
                    raise CodeSnapshotError(
                        CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                        "code audit event differs from its build",
                    )
                self._verify_code_build_rows(connection, build)
            if graph_schema_present:
                graph_rows = connection.execute(
                    "SELECT * FROM code_graph_builds ORDER BY created_at ASC, graph_build_id ASC"
                ).fetchall()
                for row in graph_rows:
                    graph = self._code_graph_from_row(row)
                    self._code_load_operation_task(connection, graph.operation_task_id)
                    self._verify_code_graph_rows(connection, graph)
                graph_event_rows = connection.execute(
                    """
                    SELECT event_id FROM harness_events
                    WHERE event_type = ? ORDER BY sequence ASC
                    """,
                    (_CODE_GRAPH_BUILT_EVENT,),
                ).fetchall()
                for event_row in graph_event_rows:
                    event_id = event_row["event_id"]
                    if type(event_id) is not str:
                        raise CodeSnapshotError(
                            CodeFailureCode.GRAPH_CORRUPTION,
                            "code graph audit event identity is invalid",
                        )
                    linked = connection.execute(
                        "SELECT * FROM code_graph_builds WHERE audit_event_id = ?",
                        (event_id,),
                    ).fetchall()
                    if len(linked) != 1:
                        raise CodeSnapshotError(
                            CodeFailureCode.GRAPH_CORRUPTION,
                            "code graph audit event is not linked exactly once",
                        )
                    graph = self._code_graph_from_row(linked[0])
                    self._verify_code_graph_rows(connection, graph)
        except CodeSnapshotError as exc:
            kind = "code graph" if exc.code is CodeFailureCode.GRAPH_CORRUPTION else "code snapshot"
            raise MigrationError(f"{kind} history is corrupt: {exc.code}") from exc
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise MigrationError("code snapshot history validation failed") from exc

    def create_code_snapshot(
        self,
        request: CodeSnapshotCreateRequest,
    ) -> CodeSnapshotCreateResult:
        """Persist one explicit bounded source manifest.

        The public V3.0 boundary accepts exactly the typed request contract.
        Deterministic fault-injection factories live on the private helper so
        callers cannot smuggle an unbounded construction/dict seam into the
        storage API.
        """

        return self._create_code_snapshot(
            request,
        )

    def _create_code_snapshot(
        self,
        request: CodeSnapshotCreateRequest,
        *,
        build_id_factory: Callable[[], object] | None = None,
        event_id_factory: Callable[[], object] | None = None,
        timestamp_factory: Callable[[], str] | None = None,
    ) -> CodeSnapshotCreateResult:
        """Persist one explicit bounded source manifest without persisting source bytes."""

        self._require_code_snapshot_ready()
        if not isinstance(request, CodeSnapshotCreateRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SNAPSHOT, "request is invalid")
        if build_id_factory is not None and not callable(build_id_factory):
            raise ValidationError("build_id_factory", "must be callable")
        if event_id_factory is not None and not callable(event_id_factory):
            raise ValidationError("event_id_factory", "must be callable")
        if timestamp_factory is not None and not callable(timestamp_factory):
            raise ValidationError("timestamp_factory", "must be callable")
        snapshot = request.snapshot
        build_id = str((uuid4 if build_id_factory is None else build_id_factory)())
        event_id = str((uuid4 if event_id_factory is None else event_id_factory)())
        created_at = (utc_timestamp if timestamp_factory is None else timestamp_factory)()
        try:
            # Materialize only immutable metadata before acquiring a write lock.
            # CodeSourceFile.source_bytes never appear in provisional_files.
            project_id = snapshot.project_id
            operation_task_id = snapshot.operation_task_id
            workspace_root_sha256 = snapshot.workspace_root_sha256
            capture_provenance = snapshot.capture_provenance
            parser_profile_id = snapshot.parser_profile_id
            manifest_sha256 = snapshot.snapshot_sha256
            actor = request.actor
            trace_id = request.trace_id
            provisional_files = tuple(
                self._code_expected_file_fact(
                    source_file=source_file,
                    build_id=build_id,
                    manifest_sha256=manifest_sha256,
                    parser_profile_id=parser_profile_id,
                    ordinal=ordinal,
                )
                for ordinal, source_file in enumerate(snapshot.files)
            )
            file_count = len(provisional_files)
            total_bytes = sum(item.byte_length for item in provisional_files)
            build_sha256 = code_build_sha256(
                operation_task_id=operation_task_id,
                manifest_sha256=manifest_sha256,
                ordered_file_sha256=tuple(item.file_sha256 for item in provisional_files),
                file_count=file_count,
                total_bytes=total_bytes,
            )
            # Validate generated identity/timestamp values before the lock without
            # retaining the caller's source snapshot across the transaction.
            provisional_payload_json = self._code_audit_payload(
                build_id=build_id,
                build_sha256=build_sha256,
                project_id=project_id,
                operation_task_id=operation_task_id,
                parent_event_id=None,
                actor=actor,
                trace_id=trace_id,
                manifest_sha256=manifest_sha256,
                file_count=file_count,
                total_bytes=total_bytes,
            )
            CodeSnapshotBuild(
                build_id=build_id,
                project_id=project_id,
                operation_task_id=operation_task_id,
                workspace_root_sha256=workspace_root_sha256,
                capture_provenance=capture_provenance,
                parser_profile_id=parser_profile_id,
                manifest_sha256=manifest_sha256,
                file_count=file_count,
                total_bytes=total_bytes,
                created_at=created_at,
                audit_event_id=event_id,
                actor=actor,
                trace_id=trace_id,
                audit_payload_json=provisional_payload_json,
                audit_payload_sha256=hashlib.sha256(provisional_payload_json.encode("utf-8")).hexdigest(),
                build_sha256=build_sha256,
            )
        except CodeSnapshotError:
            raise
        except (ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.INVALID_SNAPSHOT, "prepared snapshot is invalid") from exc

        # Deliberately drop all direct references to CodeSourceSnapshot and its
        # source bytes before a BEGIN IMMEDIATE transaction is opened.
        del snapshot
        del request

        try:
            # A preflight read performs complete historic verification without a
            # write lock. The short write transaction must repeat the complete
            # identity/file/event/link verification before returning an existing
            # result; checking only build IDs leaves an append-child TOCTOU gap.
            for _attempt in range(2):
                with self._read_transaction() as transaction:
                    self._code_validate_operation_task(
                        transaction,
                        operation_task_id,
                        workspace_root_sha256,
                        require_nonterminal=True,
                    )
                    existing = self._code_existing_build_for_prepared_snapshot(
                        transaction,
                        build_sha256=build_sha256,
                        project_id=project_id,
                        operation_task_id=operation_task_id,
                        workspace_root_sha256=workspace_root_sha256,
                        capture_provenance=capture_provenance,
                        parser_profile_id=parser_profile_id,
                        manifest_sha256=manifest_sha256,
                        total_bytes=total_bytes,
                        actor=actor,
                        trace_id=trace_id,
                        prepared_files=provisional_files,
                    )
                if existing is not None:
                    with self._transaction() as transaction:
                        self._code_validate_operation_task(
                            transaction,
                            operation_task_id,
                            workspace_root_sha256,
                            require_nonterminal=True,
                        )
                        stable_existing = self._code_existing_build_for_prepared_snapshot(
                            transaction,
                            build_sha256=build_sha256,
                            project_id=project_id,
                            operation_task_id=operation_task_id,
                            workspace_root_sha256=workspace_root_sha256,
                            capture_provenance=capture_provenance,
                            parser_profile_id=parser_profile_id,
                            manifest_sha256=manifest_sha256,
                            total_bytes=total_bytes,
                            actor=actor,
                            trace_id=trace_id,
                            prepared_files=provisional_files,
                        )
                        if stable_existing is not None:
                            return CodeSnapshotCreateResult(stable_existing, False)
                    continue

                retry_idempotent_read = False
                with self._transaction() as transaction:
                    self._code_validate_operation_task(
                        transaction,
                        operation_task_id,
                        workspace_root_sha256,
                        require_nonterminal=True,
                    )
                    collision = transaction.execute(
                        "SELECT build_id FROM code_snapshot_builds WHERE build_sha256 = ?",
                        (build_sha256,),
                    ).fetchone()
                    if collision is not None:
                        retry_idempotent_read = True
                    else:
                        parent_row = transaction.execute(
                            """
                            SELECT event_id FROM harness_events
                            WHERE task_id = ? ORDER BY sequence DESC LIMIT 1
                            """,
                            (operation_task_id,),
                        ).fetchone()
                        if parent_row is not None and type(parent_row["event_id"]) is not str:
                            raise CodeSnapshotError(
                                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                                "code parent event identity has an invalid SQLite type",
                            )
                        parent_event_id = parent_row["event_id"] if parent_row is not None else None
                        payload_json = self._code_audit_payload(
                            build_id=build_id,
                            build_sha256=build_sha256,
                            project_id=project_id,
                            operation_task_id=operation_task_id,
                            parent_event_id=parent_event_id,
                            actor=actor,
                            trace_id=trace_id,
                            manifest_sha256=manifest_sha256,
                            file_count=file_count,
                            total_bytes=total_bytes,
                        )
                        payload_sha256 = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
                        build = CodeSnapshotBuild(
                            build_id=build_id,
                            project_id=project_id,
                            operation_task_id=operation_task_id,
                            workspace_root_sha256=workspace_root_sha256,
                            capture_provenance=capture_provenance,
                            parser_profile_id=parser_profile_id,
                            manifest_sha256=manifest_sha256,
                            file_count=file_count,
                            total_bytes=total_bytes,
                            created_at=created_at,
                            audit_event_id=event_id,
                            actor=actor,
                            trace_id=trace_id,
                            audit_payload_json=payload_json,
                            audit_payload_sha256=payload_sha256,
                            build_sha256=build_sha256,
                        )
                        self._insert_event(
                            transaction,
                            event_id=event_id,
                            task_id=build.operation_task_id,
                            event_type=_CODE_SNAPSHOT_BUILT_EVENT,
                            actor=build.actor,
                            trace_id=build.trace_id,
                            parent_event_id=parent_event_id,
                            payload_json=payload_json,
                            occurred_at=build.created_at,
                            schema_version=EVENT_SCHEMA_VERSION,
                        )
                        transaction.execute(
                            """
                            INSERT INTO code_snapshot_builds(
                                build_id, project_id, operation_task_id, workspace_root_sha256,
                                capture_provenance, parser_profile_id, manifest_sha256, file_count,
                                total_bytes, build_sha256, created_at, audit_event_id, actor, trace_id,
                                audit_payload_json, audit_payload_sha256
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                build.build_id, build.project_id, build.operation_task_id,
                                build.workspace_root_sha256, build.capture_provenance,
                                build.parser_profile_id, build.manifest_sha256, build.file_count,
                                build.total_bytes, build.build_sha256, build.created_at,
                                build.audit_event_id, build.actor, build.trace_id,
                                build.audit_payload_json, build.audit_payload_sha256,
                            ),
                        )
                        transaction.executemany(
                            """
                            INSERT INTO code_snapshot_files(
                                build_id, file_ordinal, file_id, path_posix, language,
                                source_provenance_sha256, byte_length, content_sha256, file_sha256,
                                parser_status
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            tuple(
                                (
                                    fact.snapshot_build_id, fact.file_ordinal, fact.file_id,
                                    fact.path_posix, fact.language, fact.source_provenance_sha256,
                                    fact.byte_length, fact.content_sha256, fact.file_sha256,
                                    fact.parser_status,
                                )
                                for fact in provisional_files
                            ),
                        )
                        transaction.execute(
                            """
                            INSERT INTO code_snapshot_audit_links(
                                build_id, event_id, task_id, build_sha256, actor, trace_id,
                                audit_payload_json, audit_payload_sha256
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                build.build_id, build.audit_event_id, build.operation_task_id,
                                build.build_sha256, build.actor, build.trace_id,
                                build.audit_payload_json, build.audit_payload_sha256,
                            ),
                        )
                        self._verify_code_build_rows(transaction, build)
                        self._code_precommit_fk_check(transaction, build)
                        return CodeSnapshotCreateResult(build, True)
                if retry_idempotent_read:
                    continue
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                "code snapshot identity changed during creation",
            )
        except CodeSnapshotError:
            raise
        except sqlite3.IntegrityError as exc:
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                "code snapshot transaction identity failed",
            ) from exc
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                "code snapshot transaction failed",
            ) from exc

    @staticmethod
    def _code_cursor_fields(value: dict[str, object], expected: frozenset[str]) -> None:
        if frozenset(value) != expected:
            raise CodeSnapshotError(CodeFailureCode.CURSOR_SCOPE_MISMATCH, "cursor fields differ")

    @staticmethod
    def _code_cursor_is_uuid(value: object) -> bool:
        if not isinstance(value, str):
            return False
        try:
            return str(UUID(value)) == value
        except (TypeError, ValueError, AttributeError):
            return False

    @staticmethod
    def _code_cursor_is_sha256(value: object) -> bool:
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    @staticmethod
    def _code_cursor_is_timestamp(value: object) -> bool:
        if not isinstance(value, str) or re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", value
        ) is None:
            return False
        try:
            parsed = datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError:
            return False
        return (
            parsed.utcoffset() == timezone.utc.utcoffset(parsed)
            and parsed.isoformat(timespec="microseconds").replace("+00:00", "Z") == value
        )

    def list_code_snapshots(
        self,
        request: CodeSnapshotListRequest,
    ) -> CodeSnapshotListResult:
        self._require_code_snapshot_ready()
        if not isinstance(request, CodeSnapshotListRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "snapshot list request is invalid")
        try:
            with self._read_transaction() as transaction:
                self._code_validate_operation_task(
                    transaction,
                    request.operation_task_id,
                    request.workspace_root_sha256,
                    require_nonterminal=False,
                )
                after_created_at: str | None = None
                after_build_id: str | None = None
                if request.cursor is not None:
                    cursor = _decode_code_cursor(request.cursor)
                    self._code_cursor_fields(
                        cursor,
                        frozenset(
                            {
                                "kind", "operation_task_id", "project_id",
                                "workspace_root_sha256", "after_created_at",
                                "after_build_id", "anchor_build_sha256",
                            }
                        ),
                    )
                    if (
                        cursor["kind"] != "snapshot"
                        or cursor["operation_task_id"] != request.operation_task_id
                        or cursor["project_id"] != request.project_id
                        or cursor["workspace_root_sha256"] != request.workspace_root_sha256
                        or not self._code_cursor_is_timestamp(cursor["after_created_at"])
                        or not self._code_cursor_is_uuid(cursor["after_build_id"])
                        or not self._code_cursor_is_sha256(cursor["anchor_build_sha256"])
                    ):
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_SCOPE_MISMATCH, "snapshot cursor scope differs")
                    anchor = transaction.execute(
                        """
                        SELECT build_sha256 FROM code_snapshot_builds
                        WHERE operation_task_id = ? AND project_id = ?
                          AND workspace_root_sha256 = ? AND created_at = ? AND build_id = ?
                        """,
                        (
                            request.operation_task_id, request.project_id,
                            request.workspace_root_sha256, cursor["after_created_at"],
                            cursor["after_build_id"],
                        ),
                    ).fetchone()
                    if anchor is None or anchor["build_sha256"] != cursor["anchor_build_sha256"]:
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_ANCHOR_MISMATCH, "snapshot cursor anchor differs")
                    after_created_at = cursor["after_created_at"]
                    after_build_id = cursor["after_build_id"]
                if after_created_at is None:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_snapshot_builds
                        WHERE operation_task_id = ? AND project_id = ? AND workspace_root_sha256 = ?
                        ORDER BY created_at ASC, build_id ASC LIMIT ?
                        """,
                        (request.operation_task_id, request.project_id, request.workspace_root_sha256, request.page_size + 1),
                    ).fetchall()
                else:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_snapshot_builds
                        WHERE operation_task_id = ? AND project_id = ? AND workspace_root_sha256 = ?
                          AND (created_at > ? OR (created_at = ? AND build_id > ?))
                        ORDER BY created_at ASC, build_id ASC LIMIT ?
                        """,
                        (
                            request.operation_task_id, request.project_id, request.workspace_root_sha256,
                            after_created_at, after_created_at, after_build_id, request.page_size + 1,
                        ),
                    ).fetchall()
                builds: list[CodeSnapshotBuild] = []
                values: list[dict[str, object]] = []
                more = False
                for index, row in enumerate(rows[:request.page_size]):
                    build = self._code_build_from_row(row)
                    self._verify_code_build_rows(transaction, build)
                    value = self._code_build_value(build)
                    candidate_builds = tuple(builds + [build])
                    candidate_values = tuple(values + [value])
                    candidate_more = index + 1 < len(rows)
                    candidate_cursor = None
                    if candidate_more:
                        candidate_cursor = _encode_code_cursor(
                            {
                                "after_build_id": build.build_id,
                                "after_created_at": build.created_at,
                                "anchor_build_sha256": build.build_sha256,
                                "kind": "snapshot",
                                "operation_task_id": request.operation_task_id,
                                "project_id": request.project_id,
                                "workspace_root_sha256": request.workspace_root_sha256,
                            }
                        )
                    candidate_result_sha = code_snapshot_list_result_sha256(
                        candidate_builds,
                        candidate_cursor,
                        len(candidate_builds),
                    )
                    if self._code_result_byte_count(
                        candidate_values,
                        candidate_cursor,
                        len(candidate_builds),
                        candidate_result_sha,
                    ) > MAX_LOOKUP_BYTES:
                        if not builds:
                            raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "snapshot result item is too large")
                        more = True
                        break
                    builds.append(build)
                    values.append(value)
                    more = candidate_more
                next_cursor = None
                if more and builds:
                    last = builds[-1]
                    next_cursor = _encode_code_cursor(
                        {
                            "after_build_id": last.build_id,
                            "after_created_at": last.created_at,
                            "anchor_build_sha256": last.build_sha256,
                            "kind": "snapshot",
                            "operation_task_id": request.operation_task_id,
                            "project_id": request.project_id,
                            "workspace_root_sha256": request.workspace_root_sha256,
                        }
                    )
                result_sha256 = code_snapshot_list_result_sha256(
                    tuple(builds), next_cursor, len(builds)
                )
                return CodeSnapshotListResult(
                    items=tuple(builds),
                    next_cursor=next_cursor,
                    returned_count=len(builds),
                    result_sha256=result_sha256,
                )
        except CodeSnapshotError:
            raise
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "snapshot list failed") from exc

    def get_code_snapshot(
        self,
        request: CodeSnapshotLookupRequest,
    ) -> CodeSnapshotBuild:
        self._require_code_snapshot_ready()
        if not isinstance(request, CodeSnapshotLookupRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "snapshot lookup request is invalid")
        try:
            with self._read_transaction() as transaction:
                self._code_load_operation_task(transaction, request.operation_task_id)
                row = transaction.execute(
                    "SELECT * FROM code_snapshot_builds WHERE build_id = ?",
                    (request.snapshot_build_id,),
                ).fetchone()
                if row is None:
                    raise CodeSnapshotError(CodeFailureCode.BUILD_NOT_FOUND, "snapshot build is absent")
                # Check the persisted scope using the raw, bounded SQLite
                # scalar before constructing/validating a potentially foreign
                # (or corrupted) build row.  Scope is the first applicable
                # failure and must not be masked by row decoding.
                if row["operation_task_id"] != request.operation_task_id:
                    raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "snapshot build scope differs")
                if type(row["operation_task_id"]) is not str:
                    raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "snapshot build scope is invalid")
                build = self._code_build_from_row(row)
                self._code_validate_operation_task(
                    transaction,
                    request.operation_task_id,
                    build.workspace_root_sha256,
                    require_nonterminal=False,
                )
                if build.build_sha256 != request.expected_build_sha256:
                    raise CodeSnapshotError(CodeFailureCode.DIGEST_MISMATCH, "expected build digest differs")
                self._verify_code_build_rows(transaction, build)
                if self._code_result_byte_count(
                    (self._code_build_value(build),),
                    None,
                    1,
                    code_snapshot_list_result_sha256((build,), None, 1),
                ) > MAX_LOOKUP_BYTES:
                    raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "snapshot result is too large")
                return build
        except CodeSnapshotError:
            raise
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "snapshot lookup failed") from exc

    def list_code_files(
        self,
        request: CodeFileListRequest,
    ) -> CodeFileListResult:
        self._require_code_snapshot_ready()
        if not isinstance(request, CodeFileListRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "file list request is invalid")
        try:
            with self._read_transaction() as transaction:
                self._code_load_operation_task(transaction, request.operation_task_id)
                build_row = transaction.execute(
                    "SELECT * FROM code_snapshot_builds WHERE build_id = ?",
                    (request.snapshot_build_id,),
                ).fetchone()
                if build_row is None:
                    raise CodeSnapshotError(CodeFailureCode.BUILD_NOT_FOUND, "snapshot build is absent")
                # As with exact lookup, resolve task scope before decoding the
                # foreign build or its continuation cursor.
                if build_row["operation_task_id"] != request.operation_task_id:
                    raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "snapshot build scope differs")
                if type(build_row["operation_task_id"]) is not str:
                    raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "snapshot build scope is invalid")
                build = self._code_build_from_row(build_row)
                self._code_validate_operation_task(
                    transaction,
                    request.operation_task_id,
                    build.workspace_root_sha256,
                    require_nonterminal=False,
                )
                if build.build_sha256 != request.expected_build_sha256:
                    raise CodeSnapshotError(CodeFailureCode.DIGEST_MISMATCH, "expected build digest differs")
                self._verify_code_build_rows(transaction, build)
                after_ordinal: int | None = None
                after_file_id: str | None = None
                if request.cursor is not None:
                    cursor = _decode_code_cursor(request.cursor)
                    self._code_cursor_fields(
                        cursor,
                        frozenset(
                            {
                                "kind", "operation_task_id", "snapshot_build_id",
                                "anchor_file_sha256", "after_file_ordinal", "after_file_id",
                            }
                        ),
                    )
                    if (
                        cursor["kind"] != "file"
                        or cursor["operation_task_id"] != request.operation_task_id
                        or cursor["snapshot_build_id"] != request.snapshot_build_id
                        or isinstance(cursor["after_file_ordinal"], bool)
                        or not isinstance(cursor["after_file_ordinal"], int)
                        or cursor["after_file_ordinal"] < 0
                        or cursor["after_file_ordinal"] >= MAX_CODE_FILES
                        or not self._code_cursor_is_sha256(cursor["after_file_id"])
                        or not self._code_cursor_is_sha256(cursor["anchor_file_sha256"])
                    ):
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_SCOPE_MISMATCH, "file cursor scope differs")
                    anchor = transaction.execute(
                        """
                        SELECT file_sha256 FROM code_snapshot_files
                        WHERE build_id = ? AND file_ordinal = ? AND file_id = ?
                        """,
                        (request.snapshot_build_id, cursor["after_file_ordinal"], cursor["after_file_id"]),
                    ).fetchone()
                    if anchor is None or anchor["file_sha256"] != cursor["anchor_file_sha256"]:
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_ANCHOR_MISMATCH, "file cursor anchor differs")
                    after_ordinal = cursor["after_file_ordinal"]
                    after_file_id = cursor["after_file_id"]
                if after_ordinal is None:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_snapshot_files WHERE build_id = ?
                        ORDER BY file_ordinal ASC, file_id ASC LIMIT ?
                        """,
                        (request.snapshot_build_id, request.page_size + 1),
                    ).fetchall()
                else:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_snapshot_files
                        WHERE build_id = ?
                          AND (file_ordinal > ? OR (file_ordinal = ? AND file_id > ?))
                        ORDER BY file_ordinal ASC, file_id ASC LIMIT ?
                        """,
                        (request.snapshot_build_id, after_ordinal, after_ordinal, after_file_id, request.page_size + 1),
                    ).fetchall()
                facts: list[CodeFileFact] = []
                values: list[dict[str, object]] = []
                more = False
                for index, row in enumerate(rows[:request.page_size]):
                    fact = self._code_file_from_row(row)
                    value = self._code_file_value(fact)
                    candidate_facts = tuple(facts + [fact])
                    candidate_values = tuple(values + [value])
                    candidate_more = index + 1 < len(rows)
                    candidate_cursor = None
                    if candidate_more:
                        candidate_cursor = _encode_code_cursor(
                            {
                                "after_file_id": fact.file_id,
                                "after_file_ordinal": fact.file_ordinal,
                                "anchor_file_sha256": fact.file_sha256,
                                "kind": "file",
                                "operation_task_id": request.operation_task_id,
                                "snapshot_build_id": request.snapshot_build_id,
                            }
                        )
                    candidate_result_sha = code_file_list_result_sha256(
                        candidate_facts,
                        candidate_cursor,
                        len(candidate_facts),
                    )
                    if self._code_result_byte_count(
                        candidate_values,
                        candidate_cursor,
                        len(candidate_facts),
                        candidate_result_sha,
                    ) > MAX_LOOKUP_BYTES:
                        if not facts:
                            raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "file result item is too large")
                        more = True
                        break
                    facts.append(fact)
                    values.append(value)
                    more = candidate_more
                next_cursor = None
                if more and facts:
                    last = facts[-1]
                    next_cursor = _encode_code_cursor(
                        {
                            "after_file_id": last.file_id,
                            "after_file_ordinal": last.file_ordinal,
                            "anchor_file_sha256": last.file_sha256,
                            "kind": "file",
                            "operation_task_id": request.operation_task_id,
                            "snapshot_build_id": request.snapshot_build_id,
                        }
                    )
                result_sha256 = code_file_list_result_sha256(
                    tuple(facts), next_cursor, len(facts)
                )
                return CodeFileListResult(
                    items=tuple(facts),
                    next_cursor=next_cursor,
                    returned_count=len(facts),
                    result_sha256=result_sha256,
                )
        except CodeSnapshotError:
            raise
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "file list failed") from exc

    # ------------------------------------------------------------------
    # V3.1 deterministic code graph repository
    # ------------------------------------------------------------------

    def _require_code_graph_ready(self) -> sqlite3.Connection:
        connection = self._require_code_snapshot_ready()
        if not self._code_graph_ready:
            raise StorageError("code graph repository is not initialized")
        return connection

    @classmethod
    def _code_graph_from_row(cls, row: sqlite3.Row) -> CodeGraphBuild:
        try:
            text_fields = (
                "graph_build_id", "snapshot_build_id", "operation_task_id",
                "parser_profile_id", "parser_runtime_id", "parser_status",
                "symbol_sha256", "edge_sha256", "omission_sha256", "graph_sha256",
                "created_at", "audit_event_id", "actor", "trace_id",
                "audit_payload_json", "audit_payload_sha256",
            )
            if any(type(row[field]) is not str for field in text_fields):
                raise TypeError("code graph text field has an invalid SQLite type")
            integer_fields = ("symbol_count", "edge_count", "omission_count")
            if any(type(row[field]) is not int for field in integer_fields):
                raise TypeError("code graph integer field has an invalid SQLite type")
            return CodeGraphBuild(
                graph_build_id=row["graph_build_id"],
                snapshot_build_id=row["snapshot_build_id"],
                operation_task_id=row["operation_task_id"],
                parser_profile_id=row["parser_profile_id"],
                parser_runtime_id=row["parser_runtime_id"],
                parser_status=row["parser_status"],
                symbol_count=row["symbol_count"],
                edge_count=row["edge_count"],
                omission_count=row["omission_count"],
                symbol_sha256=row["symbol_sha256"],
                edge_sha256=row["edge_sha256"],
                omission_sha256=row["omission_sha256"],
                graph_sha256=row["graph_sha256"],
                created_at=row["created_at"],
                audit_event_id=row["audit_event_id"],
                actor=row["actor"],
                trace_id=row["trace_id"],
                audit_payload_json=row["audit_payload_json"],
                audit_payload_sha256=row["audit_payload_sha256"],
            )
        except (RecursionError, OverflowError):
            raise CodeSnapshotError(
                CodeFailureCode.GRAPH_CORRUPTION,
                "persisted code graph build is invalid",
            ) from None
        except (IndexError, KeyError, TypeError, ValueError, ValidationError) as exc:
            raise CodeSnapshotError(
                CodeFailureCode.GRAPH_CORRUPTION,
                "persisted code graph build is invalid",
            ) from exc

    @classmethod
    def _code_graph_symbol_from_row(cls, row: sqlite3.Row) -> CodeSymbol:
        try:
            text_fields = (
                "graph_build_id", "symbol_id", "file_id", "kind", "qualified_name",
                "symbol_sha256",
            )
            if any(type(row[field]) is not str for field in text_fields):
                raise TypeError("code graph symbol text field has an invalid SQLite type")
            parent = row["parent_symbol_id"]
            if parent is not None and type(parent) is not str:
                raise TypeError("code graph symbol parent has an invalid SQLite type")
            integer_fields = ("start_line", "start_col_utf8", "end_line", "end_col_utf8")
            if any(type(row[field]) is not int for field in integer_fields):
                raise TypeError("code graph symbol integer field has an invalid SQLite type")
            return CodeSymbol(
                symbol_id=row["symbol_id"],
                graph_build_id=row["graph_build_id"],
                file_id=row["file_id"],
                kind=row["kind"],
                qualified_name=row["qualified_name"],
                parent_symbol_id=parent,
                start_line=row["start_line"],
                start_col_utf8=row["start_col_utf8"],
                end_line=row["end_line"],
                end_col_utf8=row["end_col_utf8"],
                symbol_sha256=row["symbol_sha256"],
            )
        except (IndexError, KeyError, TypeError, ValueError, ValidationError) as exc:
            raise CodeSnapshotError(
                CodeFailureCode.GRAPH_CORRUPTION,
                "persisted code graph symbol is invalid",
            ) from exc

    @classmethod
    def _code_graph_edge_from_row(cls, row: sqlite3.Row) -> CodeEdge:
        try:
            text_fields = (
                "graph_build_id", "edge_id", "kind", "source_node_kind", "source_node_id",
                "destination_node_kind", "destination_node_id", "source_file_id", "certainty",
                "edge_sha256",
            )
            if any(type(row[field]) is not str for field in text_fields):
                raise TypeError("code graph edge text field has an invalid SQLite type")
            integer_fields = ("start_line", "start_col_utf8", "end_line", "end_col_utf8")
            if any(type(row[field]) is not int for field in integer_fields):
                raise TypeError("code graph edge integer field has an invalid SQLite type")
            return CodeEdge(
                edge_id=row["edge_id"],
                graph_build_id=row["graph_build_id"],
                kind=row["kind"],
                source_node=NodeRef(row["source_node_kind"], row["source_node_id"]),
                destination_node=NodeRef(row["destination_node_kind"], row["destination_node_id"]),
                source_file_id=row["source_file_id"],
                start_line=row["start_line"],
                start_col_utf8=row["start_col_utf8"],
                end_line=row["end_line"],
                end_col_utf8=row["end_col_utf8"],
                certainty=row["certainty"],
                edge_sha256=row["edge_sha256"],
            )
        except (IndexError, KeyError, TypeError, ValueError, ValidationError) as exc:
            raise CodeSnapshotError(
                CodeFailureCode.GRAPH_CORRUPTION,
                "persisted code graph edge is invalid",
            ) from exc

    @classmethod
    def _code_graph_omission_from_row(cls, row: sqlite3.Row) -> CodeGraphOmission:
        try:
            text_fields = (
                "graph_build_id", "omission_id", "file_id", "reason", "omission_sha256",
            )
            if any(type(row[field]) is not str for field in text_fields):
                raise TypeError("code graph omission text field has an invalid SQLite type")
            target = row["target_sha256"]
            if target is not None and type(target) is not str:
                raise TypeError("code graph omission target has an invalid SQLite type")
            if type(row["omission_ordinal"]) is not int:
                raise TypeError("code graph omission ordinal has an invalid SQLite type")
            coordinates = tuple(
                row[field]
                for field in ("start_line", "start_col_utf8", "end_line", "end_col_utf8")
            )
            if any(value is not None and type(value) is not int for value in coordinates):
                raise TypeError("code graph omission coordinate has an invalid SQLite type")
            return CodeGraphOmission(
                omission_id=row["omission_id"],
                graph_build_id=row["graph_build_id"],
                file_id=row["file_id"],
                omission_ordinal=row["omission_ordinal"],
                reason=row["reason"],
                start_line=coordinates[0],
                start_col_utf8=coordinates[1],
                end_line=coordinates[2],
                end_col_utf8=coordinates[3],
                target_sha256=target,
                omission_sha256=row["omission_sha256"],
            )
        except (IndexError, KeyError, TypeError, ValueError, ValidationError) as exc:
            raise CodeSnapshotError(
                CodeFailureCode.GRAPH_CORRUPTION,
                "persisted code graph omission is invalid",
            ) from exc

    @staticmethod
    def _code_graph_value(graph: CodeGraphBuild) -> dict[str, object]:
        return {
            "actor": graph.actor,
            "audit_event_id": graph.audit_event_id,
            "audit_payload_json": graph.audit_payload_json,
            "audit_payload_sha256": graph.audit_payload_sha256,
            "created_at": graph.created_at,
            "edge_count": graph.edge_count,
            "edge_sha256": graph.edge_sha256,
            "graph_build_id": graph.graph_build_id,
            "graph_sha256": graph.graph_sha256,
            "omission_count": graph.omission_count,
            "omission_sha256": graph.omission_sha256,
            "operation_task_id": graph.operation_task_id,
            "parser_profile_id": graph.parser_profile_id,
            "parser_runtime_id": graph.parser_runtime_id,
            "parser_status": graph.parser_status,
            "snapshot_build_id": graph.snapshot_build_id,
            "symbol_count": graph.symbol_count,
            "symbol_sha256": graph.symbol_sha256,
            "trace_id": graph.trace_id,
        }

    @staticmethod
    def _code_graph_symbol_value(symbol: CodeSymbol) -> dict[str, object]:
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

    @staticmethod
    def _code_graph_edge_value(edge: CodeEdge) -> dict[str, object]:
        return {
            "certainty": edge.certainty,
            "destination_node": {"node_id": edge.destination_node.node_id, "node_kind": edge.destination_node.node_kind},
            "edge_id": edge.edge_id,
            "edge_sha256": edge.edge_sha256,
            "end_col_utf8": edge.end_col_utf8,
            "end_line": edge.end_line,
            "graph_build_id": edge.graph_build_id,
            "kind": edge.kind,
            "source_file_id": edge.source_file_id,
            "source_node": {"node_id": edge.source_node.node_id, "node_kind": edge.source_node.node_kind},
            "start_col_utf8": edge.start_col_utf8,
            "start_line": edge.start_line,
        }

    @staticmethod
    def _code_graph_omission_value(omission: CodeGraphOmission) -> dict[str, object]:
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

    @staticmethod
    def _code_graph_symbol_sort_key(symbol: CodeSymbol) -> tuple[object, ...]:
        return (
            symbol.file_id, symbol.start_line, symbol.start_col_utf8, symbol.end_line,
            symbol.end_col_utf8, symbol.kind, symbol.qualified_name, symbol.symbol_id,
        )

    @staticmethod
    def _code_graph_edge_sort_key(edge: CodeEdge) -> tuple[object, ...]:
        return (
            edge.source_file_id, edge.start_line, edge.start_col_utf8, edge.end_line,
            edge.end_col_utf8, edge.kind, edge.source_node.node_kind, edge.source_node.node_id,
            edge.destination_node.node_kind, edge.destination_node.node_id, edge.edge_id,
        )

    @staticmethod
    def _code_graph_omission_sort_key(omission: CodeGraphOmission) -> tuple[object, ...]:
        present = omission.start_line is not None
        target_present = omission.target_sha256 is not None
        return (
            omission.file_id, 1 if present else 0,
            omission.start_line if present else 0,
            omission.start_col_utf8 if present else 0,
            omission.end_line if present else 0,
            omission.end_col_utf8 if present else 0,
            omission.reason, 1 if target_present else 0,
            omission.target_sha256 if target_present else "",
            omission.omission_ordinal, omission.omission_id,
        )

    @staticmethod
    def _code_graph_audit_payload(
        *,
        snapshot_build_id: str,
        graph_build_id: str,
        operation_task_id: str,
        parent_event_id: str | None,
        parser_profile_id: str,
        parser_runtime_id: str,
        parser_status: str,
        symbol_count: int,
        edge_count: int,
        omission_count: int,
        symbol_sha256: str,
        edge_sha256: str,
        omission_sha256: str,
        graph_sha256: str,
        actor: str,
        trace_id: str,
    ) -> str:
        return canonicalize_event_payload(
            {
                "actor": actor,
                "edge_count": edge_count,
                "edge_sha256": edge_sha256,
                "event_kind": _CODE_GRAPH_BUILT_EVENT,
                "graph_build_id": graph_build_id,
                "graph_sha256": graph_sha256,
                "omission_count": omission_count,
                "omission_sha256": omission_sha256,
                "parent_event_id": parent_event_id,
                "parser_profile_id": parser_profile_id,
                "parser_runtime_id": parser_runtime_id,
                "parser_status": parser_status,
                "schema_version": 1,
                "snapshot_build_id": snapshot_build_id,
                "symbol_count": symbol_count,
                "symbol_sha256": symbol_sha256,
                "task_id": operation_task_id,
                "trace_id": trace_id,
            }
        )

    def _code_graph_validate_snapshot_input(
        self,
        *,
        snapshot: CodeSourceSnapshot,
        build: CodeSnapshotBuild,
        files: tuple[CodeFileFact, ...],
    ) -> None:
        validate_code_graph_parser_boundary(snapshot)
        if (
            snapshot.project_id != build.project_id
            or snapshot.operation_task_id != build.operation_task_id
            or snapshot.workspace_root_sha256 != build.workspace_root_sha256
            or snapshot.capture_provenance != build.capture_provenance
            or snapshot.parser_profile_id != build.parser_profile_id
            or snapshot.manifest_sha256 != build.manifest_sha256
            or len(snapshot.files) != len(files)
        ):
            raise CodeSnapshotError(CodeFailureCode.DIGEST_MISMATCH, "code graph snapshot differs")
        for ordinal, (source_file, fact) in enumerate(zip(snapshot.files, files, strict=True)):
            source_provenance_sha256 = (
                hashlib.sha256(source_file.source_provenance.encode("utf-8")).hexdigest()
                if source_file.source_provenance is not None
                else None
            )
            if (
                fact.file_ordinal != ordinal
                or fact.path_posix != source_file.path_posix
                or fact.language != source_file.language
                or fact.source_provenance_sha256 != source_provenance_sha256
                or fact.byte_length != source_file.byte_length
                or fact.content_sha256 != source_file.content_sha256
                or fact.file_id != code_file_id(build.manifest_sha256, source_file.path_posix)
                or fact.file_sha256 != code_file_sha256(source_file, build.parser_profile_id)
            ):
                raise CodeSnapshotError(CodeFailureCode.DIGEST_MISMATCH, "code graph source bytes differ")

    def _verify_code_graph_rows(
        self,
        connection: sqlite3.Connection,
        graph: CodeGraphBuild,
    ) -> tuple[tuple[CodeSymbol, ...], tuple[CodeEdge, ...], tuple[CodeGraphOmission, ...]]:
        """Recompute every persisted V3.1 fact without consulting live source."""

        try:
            validate_code_graph_runtime()
            snapshot_row = connection.execute(
                "SELECT * FROM code_snapshot_builds WHERE build_id = ?",
                (graph.snapshot_build_id,),
            ).fetchone()
            if snapshot_row is None:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph snapshot is absent")
            snapshot = self._code_build_from_row(snapshot_row)
            self._code_validate_operation_task(
                connection,
                graph.operation_task_id,
                snapshot.workspace_root_sha256,
                require_nonterminal=False,
            )
            snapshot_files = self._verify_code_build_rows(connection, snapshot)
            if (
                graph.operation_task_id != snapshot.operation_task_id
                or graph.parser_profile_id != CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1
                or graph.parser_profile_id != snapshot.parser_profile_id
                or graph.parser_runtime_id != CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15
                or graph.parser_status != CODE_PARSER_STATUS_PARSED
            ):
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph scope or parser differs")
            file_paths = {item.file_id: item.path_posix for item in snapshot_files}
            symbol_rows = connection.execute(
                """
                SELECT * FROM code_graph_symbols
                WHERE graph_build_id = ?
                ORDER BY file_id ASC, start_line ASC, start_col_utf8 ASC, end_line ASC,
                         end_col_utf8 ASC, kind ASC, qualified_name ASC, symbol_id ASC
                """,
                (graph.graph_build_id,),
            ).fetchall()
            symbols = tuple(self._code_graph_symbol_from_row(row) for row in symbol_rows)
            if len(symbols) != graph.symbol_count or len(symbols) > MAX_SYMBOLS_PER_BUILD:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph symbol count differs")
            if tuple(sorted(symbols, key=self._code_graph_symbol_sort_key)) != symbols:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph symbol order differs")
            symbols_by_id = {item.symbol_id: item for item in symbols}
            if len(symbols_by_id) != len(symbols):
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph symbol identity differs")
            modules_by_file: dict[str, list[CodeSymbol]] = {}
            symbol_counts_by_file: dict[str, int] = {}
            for symbol in symbols:
                if symbol.graph_build_id != graph.graph_build_id or symbol.file_id not in file_paths:
                    raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph symbol reachability differs")
                symbol_counts_by_file[symbol.file_id] = (
                    symbol_counts_by_file.get(symbol.file_id, 0) + 1
                )
                if symbol_counts_by_file[symbol.file_id] > MAX_SYMBOLS_PER_FILE:
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_CORRUPTION,
                        "graph per-file symbol count differs",
                    )
                try:
                    _code_graph_validate_qualified_name(
                        kind=symbol.kind,
                        qualified_name=symbol.qualified_name,
                    )
                except ValidationError:
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_CORRUPTION,
                        "graph symbol qualified name differs",
                    ) from None
                expected_id = code_symbol_id(
                    snapshot_manifest_sha256=snapshot.manifest_sha256,
                    parser_runtime_id=graph.parser_runtime_id,
                    file_id=symbol.file_id,
                    file_path=file_paths[symbol.file_id],
                    qualified_name=symbol.qualified_name,
                    kind=symbol.kind,
                    start_line=symbol.start_line,
                    start_col_utf8=symbol.start_col_utf8,
                    end_line=symbol.end_line,
                    end_col_utf8=symbol.end_col_utf8,
                )
                if symbol.symbol_id != expected_id:
                    raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph symbol digest differs")
                if symbol.kind == "module":
                    modules_by_file.setdefault(symbol.file_id, []).append(symbol)
                    if symbol.parent_symbol_id is not None or symbol.qualified_name != "<module>":
                        raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph module differs")
                else:
                    parent = (
                        symbols_by_id.get(symbol.parent_symbol_id)
                        if symbol.parent_symbol_id is not None
                        else None
                    )
                    if (
                        parent is None
                        or parent.file_id != symbol.file_id
                        or parent.kind
                        not in {
                            "module", "class", "function", "async_function",
                            "method", "async_method",
                        }
                    ):
                        raise CodeSnapshotError(
                            CodeFailureCode.GRAPH_CORRUPTION,
                            "graph symbol parent differs",
                        )
                    if parent.kind == "module":
                        component = symbol.qualified_name
                    else:
                        prefix = f"{parent.qualified_name}."
                        component = (
                            symbol.qualified_name[len(prefix):]
                            if symbol.qualified_name.startswith(prefix)
                            else ""
                        )
                    if (
                        not component
                        or "." in component
                        or (component == "*" and symbol.kind != "import_binding")
                        or (
                            component != "*"
                            and (
                                not component.isidentifier()
                                or keyword.iskeyword(component)
                            )
                        )
                    ):
                        raise CodeSnapshotError(
                            CodeFailureCode.GRAPH_CORRUPTION,
                            "graph symbol qualified name differs",
                        )
            if set(modules_by_file) != set(file_paths) or any(len(items) != 1 for items in modules_by_file.values()):
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph module coverage differs")
            cursor_request = CodeSymbolListRequest(
                graph.operation_task_id,
                graph.snapshot_build_id,
                graph.graph_build_id,
                graph.graph_sha256,
                1,
            )
            try:
                for symbol in symbols:
                    self._code_graph_symbol_cursor(
                        request=cursor_request,
                        symbol=symbol,
                    )
            except ValidationError:
                raise CodeSnapshotError(
                    CodeFailureCode.GRAPH_CORRUPTION,
                    "graph symbol cursor exceeds its bound",
                ) from None
            edge_rows = connection.execute(
                """
                SELECT * FROM code_graph_edges
                WHERE graph_build_id = ?
                ORDER BY source_file_id ASC, start_line ASC, start_col_utf8 ASC, end_line ASC,
                         end_col_utf8 ASC, kind ASC, source_node_kind ASC, source_node_id ASC,
                         destination_node_kind ASC, destination_node_id ASC, edge_id ASC
                """,
                (graph.graph_build_id,),
            ).fetchall()
            edges = tuple(self._code_graph_edge_from_row(row) for row in edge_rows)
            if len(edges) != graph.edge_count or len(edges) > MAX_EDGES_PER_BUILD:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph edge count differs")
            if tuple(sorted(edges, key=self._code_graph_edge_sort_key)) != edges:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph edge order differs")
            node_ids = {("file", file_id) for file_id in file_paths}
            node_ids.update(("symbol", symbol_id) for symbol_id in symbols_by_id)
            for edge in edges:
                if (
                    edge.graph_build_id != graph.graph_build_id
                    or edge.source_file_id not in file_paths
                    or (edge.source_node.node_kind, edge.source_node.node_id) not in node_ids
                    or (edge.destination_node.node_kind, edge.destination_node.node_id) not in node_ids
                ):
                    raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph edge endpoint differs")
                source_symbol = (
                    symbols_by_id.get(edge.source_node.node_id)
                    if edge.source_node.node_kind == "symbol"
                    else None
                )
                destination_symbol = (
                    symbols_by_id.get(edge.destination_node.node_id)
                    if edge.destination_node.node_kind == "symbol"
                    else None
                )
                if (
                    edge.source_node.node_kind == "file"
                    and edge.source_node.node_id != edge.source_file_id
                ) or (
                    edge.source_node.node_kind == "symbol"
                    and (
                        source_symbol is None
                        or source_symbol.file_id != edge.source_file_id
                    )
                ):
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_CORRUPTION,
                        "graph edge source file differs",
                    )
                edge_span = (
                    edge.start_line,
                    edge.start_col_utf8,
                    edge.end_line,
                    edge.end_col_utf8,
                )
                destination_span = (
                    (
                        destination_symbol.start_line,
                        destination_symbol.start_col_utf8,
                        destination_symbol.end_line,
                        destination_symbol.end_col_utf8,
                    )
                    if destination_symbol is not None
                    else None
                )
                relation_is_valid = False
                if edge.kind == "contains":
                    relation_is_valid = (
                        destination_symbol is not None
                        and destination_symbol.file_id == edge.source_file_id
                        and destination_span == edge_span
                        and (
                            (
                                edge.source_node.node_kind == "file"
                                and destination_symbol.kind == "module"
                                and destination_symbol.parent_symbol_id is None
                            )
                            or (
                                edge.source_node.node_kind == "symbol"
                                and destination_symbol.parent_symbol_id
                                == edge.source_node.node_id
                            )
                        )
                    )
                elif edge.kind == "defines":
                    parent = (
                        symbols_by_id.get(destination_symbol.parent_symbol_id)
                        if destination_symbol is not None
                        and destination_symbol.parent_symbol_id is not None
                        else None
                    )
                    relation_is_valid = (
                        destination_symbol is not None
                        and destination_symbol.kind != "module"
                        and destination_symbol.file_id == edge.source_file_id
                        and destination_span == edge_span
                        and (
                            (
                                edge.source_node.node_kind == "file"
                                and parent is not None
                                and parent.kind == "module"
                                and parent.file_id == edge.source_file_id
                            )
                            or (
                                edge.source_node.node_kind == "symbol"
                                and destination_symbol.parent_symbol_id
                                == edge.source_node.node_id
                            )
                        )
                    )
                elif edge.kind == "imports":
                    relation_is_valid = (
                        edge.source_node.node_kind == "file"
                        and edge.destination_node.node_kind == "file"
                    )
                elif edge.kind == "references":
                    relation_is_valid = (
                        source_symbol is not None
                        and destination_symbol is not None
                        and source_symbol.file_id == edge.source_file_id
                        and destination_symbol.file_id == edge.source_file_id
                    )
                elif edge.kind == "inherits":
                    relation_is_valid = (
                        source_symbol is not None
                        and destination_symbol is not None
                        and source_symbol.kind == "class"
                        and destination_symbol.kind == "class"
                        and source_symbol.file_id == edge.source_file_id
                        and destination_symbol.file_id == edge.source_file_id
                    )
                if not relation_is_valid:
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_CORRUPTION,
                        "graph edge relation differs",
                    )
                expected_id = code_edge_id(
                    snapshot_manifest_sha256=snapshot.manifest_sha256,
                    kind=edge.kind,
                    source_node=edge.source_node,
                    destination_node=edge.destination_node,
                    source_file_id=edge.source_file_id,
                    start_line=edge.start_line,
                    start_col_utf8=edge.start_col_utf8,
                    end_line=edge.end_line,
                    end_col_utf8=edge.end_col_utf8,
                    certainty=edge.certainty,
                )
                if edge.edge_id != expected_id:
                    raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph edge digest differs")
            omission_rows = connection.execute(
                """
                SELECT * FROM code_graph_omissions
                WHERE graph_build_id = ?
                ORDER BY file_id ASC, (start_line IS NOT NULL) ASC, COALESCE(start_line, 0) ASC,
                         COALESCE(start_col_utf8, 0) ASC, COALESCE(end_line, 0) ASC,
                         COALESCE(end_col_utf8, 0) ASC, reason ASC, (target_sha256 IS NOT NULL) ASC,
                         COALESCE(target_sha256, '') ASC, omission_ordinal ASC, omission_id ASC
                """,
                (graph.graph_build_id,),
            ).fetchall()
            omissions = tuple(self._code_graph_omission_from_row(row) for row in omission_rows)
            if len(omissions) != graph.omission_count or len(omissions) > MAX_GRAPH_OMISSIONS_PER_BUILD:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph omission count differs")
            if tuple(sorted(omissions, key=self._code_graph_omission_sort_key)) != omissions:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph omission order differs")
            ordinals_by_file: dict[str, list[int]] = {}
            for omission in omissions:
                if omission.graph_build_id != graph.graph_build_id or omission.file_id not in file_paths:
                    raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph omission reachability differs")
                expected_id = code_omission_id(
                    snapshot_manifest_sha256=snapshot.manifest_sha256,
                    file_id=omission.file_id,
                    omission_ordinal=omission.omission_ordinal,
                    reason=omission.reason,
                    start_line=omission.start_line,
                    start_col_utf8=omission.start_col_utf8,
                    end_line=omission.end_line,
                    end_col_utf8=omission.end_col_utf8,
                    target_sha256=omission.target_sha256,
                )
                if omission.omission_id != expected_id:
                    raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph omission digest differs")
                ordinals_by_file.setdefault(omission.file_id, []).append(omission.omission_ordinal)
            if any(tuple(sorted(values)) != tuple(range(len(values))) for values in ordinals_by_file.values()):
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph omission ordinals differ")
            symbol_digest = code_graph_children_sha256(
                child_kind="symbol",
                ordered_row_sha256=tuple(item.symbol_sha256 for item in symbols),
            )
            edge_digest = code_graph_children_sha256(
                child_kind="edge",
                ordered_row_sha256=tuple(item.edge_sha256 for item in edges),
            )
            omission_digest = code_graph_children_sha256(
                child_kind="omission",
                ordered_row_sha256=tuple(item.omission_sha256 for item in omissions),
            )
            expected_graph_sha = code_graph_sha256(
                snapshot_build_sha256=snapshot.build_sha256,
                snapshot_manifest_sha256=snapshot.manifest_sha256,
                parser_profile_id=graph.parser_profile_id,
                parser_runtime_id=graph.parser_runtime_id,
                parser_status=graph.parser_status,
                symbol_count=graph.symbol_count,
                edge_count=graph.edge_count,
                omission_count=graph.omission_count,
                symbol_sha256=symbol_digest,
                edge_sha256=edge_digest,
                omission_sha256=omission_digest,
            )
            if (
                graph.symbol_sha256 != symbol_digest
                or graph.edge_sha256 != edge_digest
                or graph.omission_sha256 != omission_digest
                or graph.graph_sha256 != expected_graph_sha
            ):
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph aggregate differs")
            event_row = connection.execute(
                """
                SELECT sequence, event_id, task_id, event_type, actor, trace_id,
                       parent_event_id, payload_json, occurred_at, schema_version
                FROM harness_events WHERE event_id = ?
                """,
                (graph.audit_event_id,),
            ).fetchone()
            if event_row is None:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph audit event is absent")
            event = self._context_event_from_row(event_row)
            parent_row = connection.execute(
                """
                SELECT event_id FROM harness_events
                WHERE task_id = ? AND sequence < ?
                ORDER BY sequence DESC LIMIT 1
                """,
                (graph.operation_task_id, event.sequence),
            ).fetchone()
            if parent_row is not None and type(parent_row["event_id"]) is not str:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph parent event type differs")
            expected_parent = parent_row["event_id"] if parent_row is not None else None
            expected_payload = self._code_graph_audit_payload(
                snapshot_build_id=graph.snapshot_build_id,
                graph_build_id=graph.graph_build_id,
                operation_task_id=graph.operation_task_id,
                parent_event_id=expected_parent,
                parser_profile_id=graph.parser_profile_id,
                parser_runtime_id=graph.parser_runtime_id,
                parser_status=graph.parser_status,
                symbol_count=graph.symbol_count,
                edge_count=graph.edge_count,
                omission_count=graph.omission_count,
                symbol_sha256=graph.symbol_sha256,
                edge_sha256=graph.edge_sha256,
                omission_sha256=graph.omission_sha256,
                graph_sha256=graph.graph_sha256,
                actor=graph.actor,
                trace_id=graph.trace_id,
            )
            if (
                event.task_id != graph.operation_task_id
                or event.event_type != _CODE_GRAPH_BUILT_EVENT
                or event.schema_version != EVENT_SCHEMA_VERSION
                or event.actor != graph.actor
                or event.trace_id != graph.trace_id
                or event.parent_event_id != expected_parent
                or event.occurred_at != graph.created_at
                or event.payload_json != graph.audit_payload_json
                or event.payload_json != expected_payload
                or hashlib.sha256(event.payload_json.encode("utf-8")).hexdigest()
                != graph.audit_payload_sha256
            ):
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph audit event differs")
            return symbols, edges, omissions
        except CodeSnapshotError as exc:
            if exc.code is CodeFailureCode.BUILD_IDENTITY_MISMATCH:
                raise
            raise
        except (RecursionError, OverflowError):
            raise CodeSnapshotError(
                CodeFailureCode.GRAPH_CORRUPTION,
                "code graph verification failed",
            ) from None
        except (sqlite3.Error, IndexError, KeyError, TypeError, ValueError, ValidationError) as exc:
            raise CodeSnapshotError(
                CodeFailureCode.GRAPH_CORRUPTION,
                "code graph verification failed",
            ) from exc

    @staticmethod
    def _code_graph_symbol_insert_order(symbols: tuple[CodeSymbol, ...]) -> tuple[CodeSymbol, ...]:
        by_id = {symbol.symbol_id: symbol for symbol in symbols}
        ordered: list[CodeSymbol] = []
        added: set[str] = set()

        def visit(symbol: CodeSymbol) -> None:
            if symbol.symbol_id in added:
                return
            if symbol.parent_symbol_id is not None:
                parent = by_id.get(symbol.parent_symbol_id)
                if parent is None:
                    raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph symbol parent is absent")
                visit(parent)
            added.add(symbol.symbol_id)
            ordered.append(symbol)

        for symbol in symbols:
            visit(symbol)
        return tuple(ordered)

    def _code_graph_precommit_fk_check(
        self,
        connection: sqlite3.Connection,
        graph: CodeGraphBuild,
    ) -> None:
        rows = connection.execute(
            """
            SELECT
                (SELECT count(*) FROM code_graph_symbols WHERE graph_build_id = graph.graph_build_id) AS symbol_count,
                (SELECT count(*) FROM code_graph_edges WHERE graph_build_id = graph.graph_build_id) AS edge_count,
                (SELECT count(*) FROM code_graph_omissions WHERE graph_build_id = graph.graph_build_id) AS omission_count,
                EXISTS(SELECT 1 FROM tasks WHERE task_id = graph.operation_task_id) AS task_exists,
                EXISTS(SELECT 1 FROM code_snapshot_builds WHERE build_id = graph.snapshot_build_id) AS snapshot_exists,
                EXISTS(SELECT 1 FROM harness_events WHERE event_id = graph.audit_event_id) AS event_exists
            FROM code_graph_builds AS graph
            WHERE graph.graph_build_id = ?
            """,
            (graph.graph_build_id,),
        ).fetchone()
        if (
            rows is None
            or any(type(rows[field]) is not int for field in ("symbol_count", "edge_count", "omission_count", "task_exists", "snapshot_exists", "event_exists"))
            or rows["symbol_count"] != graph.symbol_count
            or rows["edge_count"] != graph.edge_count
            or rows["omission_count"] != graph.omission_count
            or rows["task_exists"] != 1
            or rows["snapshot_exists"] != 1
            or rows["event_exists"] != 1
        ):
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph foreign-key reachability failed")

    def _code_graph_load_request_snapshot(
        self,
        connection: sqlite3.Connection,
        request: CodeGraphBuildRequest,
    ) -> tuple[CodeSnapshotBuild, tuple[CodeFileFact, ...]]:
        self._code_load_operation_task(connection, request.operation_task_id)
        row = connection.execute(
            "SELECT * FROM code_snapshot_builds WHERE build_id = ?",
            (request.snapshot_build_id,),
        ).fetchone()
        if row is None:
            raise CodeSnapshotError(CodeFailureCode.BUILD_NOT_FOUND, "snapshot build is absent")
        if row["operation_task_id"] != request.operation_task_id:
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "snapshot build scope differs")
        if type(row["operation_task_id"]) is not str:
            raise CodeSnapshotError(CodeFailureCode.BUILD_IDENTITY_MISMATCH, "snapshot build scope is invalid")
        build = self._code_build_from_row(row)
        self._code_validate_operation_task(
            connection,
            request.operation_task_id,
            build.workspace_root_sha256,
            require_nonterminal=True,
        )
        files = self._verify_code_build_rows(connection, build)
        self._code_graph_validate_snapshot_input(
            snapshot=request.snapshot,
            build=build,
            files=files,
        )
        return build, files

    @staticmethod
    def _code_graph_precheck_snapshot_scope(
        connection: sqlite3.Connection,
        request: CodeGraphBuildRequest,
    ) -> None:
        """Reject a provably foreign persisted build before parser failures."""

        row = connection.execute(
            """
            SELECT operation_task_id, workspace_root_sha256
            FROM code_snapshot_builds
            WHERE build_id = ?
            """,
            (request.snapshot_build_id,),
        ).fetchone()
        if row is None:
            return
        operation_task_id = row["operation_task_id"]
        workspace_root_sha256 = row["workspace_root_sha256"]
        if type(operation_task_id) is not str or type(workspace_root_sha256) is not str:
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                "snapshot build scope is invalid",
            )
        if (
            operation_task_id != request.operation_task_id
            or workspace_root_sha256 != request.snapshot.workspace_root_sha256
        ):
            raise CodeSnapshotError(
                CodeFailureCode.INVALID_SCOPE,
                "snapshot build scope differs",
            )

    def _code_existing_graph_for_snapshot(
        self,
        connection: sqlite3.Connection,
        *,
        snapshot_build_id: str,
    ) -> CodeGraphBuild | None:
        row = connection.execute(
            "SELECT * FROM code_graph_builds WHERE snapshot_build_id = ?",
            (snapshot_build_id,),
        ).fetchone()
        if row is None:
            return None
        graph = self._code_graph_from_row(row)
        self._verify_code_graph_rows(connection, graph)
        return graph

    def build_code_graph(
        self,
        request: CodeGraphBuildRequest,
    ) -> CodeGraphBuildResult:
        """Parse and persist exactly one immutable V3.1 graph for a snapshot."""

        return self._build_code_graph(request)

    def _build_code_graph(
        self,
        request: CodeGraphBuildRequest,
        *,
        graph_build_id_factory: Callable[[], object] | None = None,
        event_id_factory: Callable[[], object] | None = None,
        timestamp_factory: Callable[[], str] | None = None,
    ) -> CodeGraphBuildResult:
        self._require_code_graph_ready()
        if not isinstance(request, CodeGraphBuildRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SNAPSHOT, "graph build request is invalid")
        if graph_build_id_factory is not None and not callable(graph_build_id_factory):
            raise ValidationError("graph_build_id_factory", "must be callable")
        if event_id_factory is not None and not callable(event_id_factory):
            raise ValidationError("event_id_factory", "must be callable")
        if timestamp_factory is not None and not callable(timestamp_factory):
            raise ValidationError("timestamp_factory", "must be callable")
        graph_build_id = str((uuid4 if graph_build_id_factory is None else graph_build_id_factory)())
        event_id = str((uuid4 if event_id_factory is None else event_id_factory)())
        created_at = (utc_timestamp if timestamp_factory is None else timestamp_factory)()
        snapshot = request.snapshot
        try:
            # Failure precedence is scope -> parser -> persisted identity.  The
            # task/workspace check needs no snapshot-build lookup and therefore
            # runs before the bounded preparse pass.
            with self._read_transaction() as transaction:
                self._code_validate_operation_task(
                    transaction,
                    request.operation_task_id,
                    snapshot.workspace_root_sha256,
                    require_nonterminal=True,
                )
                self._code_graph_precheck_snapshot_scope(transaction, request)
            validate_code_graph_preparse(snapshot)
            with self._read_transaction() as transaction:
                snapshot_build, snapshot_files = self._code_graph_load_request_snapshot(transaction, request)
                existing = self._code_existing_graph_for_snapshot(
                    transaction,
                    snapshot_build_id=snapshot_build.build_id,
                )
                if existing is not None:
                    return CodeGraphBuildResult(existing, False)
            prepared = prepare_code_graph(
                graph_build_id=graph_build_id,
                snapshot=snapshot,
                snapshot_files=snapshot_files,
            )
            symbol_sha256 = code_graph_children_sha256(
                child_kind="symbol",
                ordered_row_sha256=tuple(item.symbol_sha256 for item in prepared.symbols),
            )
            edge_sha256 = code_graph_children_sha256(
                child_kind="edge",
                ordered_row_sha256=tuple(item.edge_sha256 for item in prepared.edges),
            )
            omission_sha256 = code_graph_children_sha256(
                child_kind="omission",
                ordered_row_sha256=tuple(item.omission_sha256 for item in prepared.omissions),
            )
            graph_sha256 = code_graph_sha256(
                snapshot_build_sha256=snapshot_build.build_sha256,
                snapshot_manifest_sha256=snapshot_build.manifest_sha256,
                parser_profile_id=snapshot_build.parser_profile_id,
                parser_runtime_id=CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15,
                parser_status=CODE_PARSER_STATUS_PARSED,
                symbol_count=len(prepared.symbols),
                edge_count=len(prepared.edges),
                omission_count=len(prepared.omissions),
                symbol_sha256=symbol_sha256,
                edge_sha256=edge_sha256,
                omission_sha256=omission_sha256,
            )
            cursor_request = CodeSymbolListRequest(
                request.operation_task_id,
                request.snapshot_build_id,
                graph_build_id,
                graph_sha256,
                1,
            )
            try:
                for symbol in prepared.symbols:
                    self._code_graph_symbol_cursor(
                        request=cursor_request,
                        symbol=symbol,
                    )
            except ValidationError:
                raise CodeSnapshotError(
                    CodeFailureCode.BOUND_EXCEEDED,
                    "code graph symbol cursor exceeds its bound",
                ) from None
        except CodeSnapshotError:
            raise
        except (ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.INVALID_SNAPSHOT, "prepared graph is invalid") from exc

        operation_task_id = request.operation_task_id
        actor = request.actor
        trace_id = request.trace_id
        snapshot_build_id = snapshot_build.build_id
        workspace_root_sha256 = snapshot_build.workspace_root_sha256
        parser_profile_id = snapshot_build.parser_profile_id
        del snapshot
        del request

        try:
            for _attempt in range(2):
                retry_idempotent_read = False
                with self._transaction() as transaction:
                    self._code_validate_operation_task(
                        transaction,
                        operation_task_id,
                        workspace_root_sha256,
                        require_nonterminal=True,
                    )
                    build_row = transaction.execute(
                        "SELECT * FROM code_snapshot_builds WHERE build_id = ?",
                        (snapshot_build_id,),
                    ).fetchone()
                    if build_row is None:
                        raise CodeSnapshotError(CodeFailureCode.BUILD_NOT_FOUND, "snapshot build is absent")
                    if build_row["operation_task_id"] != operation_task_id:
                        raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "snapshot build scope differs")
                    persisted_snapshot = self._code_build_from_row(build_row)
                    self._verify_code_build_rows(transaction, persisted_snapshot)
                    collision = transaction.execute(
                        "SELECT graph_build_id FROM code_graph_builds WHERE snapshot_build_id = ?",
                        (snapshot_build_id,),
                    ).fetchone()
                    if collision is not None:
                        retry_idempotent_read = True
                    else:
                        parent_row = transaction.execute(
                            """
                            SELECT event_id FROM harness_events
                            WHERE task_id = ? ORDER BY sequence DESC LIMIT 1
                            """,
                            (operation_task_id,),
                        ).fetchone()
                        if parent_row is not None and type(parent_row["event_id"]) is not str:
                            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph parent event type differs")
                        parent_event_id = parent_row["event_id"] if parent_row is not None else None
                        payload_json = self._code_graph_audit_payload(
                            snapshot_build_id=snapshot_build_id,
                            graph_build_id=graph_build_id,
                            operation_task_id=operation_task_id,
                            parent_event_id=parent_event_id,
                            parser_profile_id=parser_profile_id,
                            parser_runtime_id=CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15,
                            parser_status=CODE_PARSER_STATUS_PARSED,
                            symbol_count=len(prepared.symbols),
                            edge_count=len(prepared.edges),
                            omission_count=len(prepared.omissions),
                            symbol_sha256=symbol_sha256,
                            edge_sha256=edge_sha256,
                            omission_sha256=omission_sha256,
                            graph_sha256=graph_sha256,
                            actor=actor,
                            trace_id=trace_id,
                        )
                        graph = CodeGraphBuild(
                            graph_build_id=graph_build_id,
                            snapshot_build_id=snapshot_build_id,
                            operation_task_id=operation_task_id,
                            parser_profile_id=parser_profile_id,
                            parser_runtime_id=CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15,
                            parser_status=CODE_PARSER_STATUS_PARSED,
                            symbol_count=len(prepared.symbols),
                            edge_count=len(prepared.edges),
                            omission_count=len(prepared.omissions),
                            symbol_sha256=symbol_sha256,
                            edge_sha256=edge_sha256,
                            omission_sha256=omission_sha256,
                            graph_sha256=graph_sha256,
                            created_at=created_at,
                            audit_event_id=event_id,
                            actor=actor,
                            trace_id=trace_id,
                            audit_payload_json=payload_json,
                            audit_payload_sha256=hashlib.sha256(payload_json.encode("utf-8")).hexdigest(),
                        )
                        self._insert_event(
                            transaction,
                            event_id=graph.audit_event_id,
                            task_id=graph.operation_task_id,
                            event_type=_CODE_GRAPH_BUILT_EVENT,
                            actor=graph.actor,
                            trace_id=graph.trace_id,
                            parent_event_id=parent_event_id,
                            payload_json=graph.audit_payload_json,
                            occurred_at=graph.created_at,
                            schema_version=EVENT_SCHEMA_VERSION,
                        )
                        transaction.execute(
                            """
                            INSERT INTO code_graph_builds(
                                graph_build_id, snapshot_build_id, operation_task_id, parser_profile_id,
                                parser_runtime_id, parser_status, symbol_count, edge_count, omission_count,
                                symbol_sha256, edge_sha256, omission_sha256, graph_sha256, created_at,
                                audit_event_id, actor, trace_id, audit_payload_json, audit_payload_sha256
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                graph.graph_build_id, graph.snapshot_build_id, graph.operation_task_id,
                                graph.parser_profile_id, graph.parser_runtime_id, graph.parser_status,
                                graph.symbol_count, graph.edge_count, graph.omission_count,
                                graph.symbol_sha256, graph.edge_sha256, graph.omission_sha256,
                                graph.graph_sha256, graph.created_at, graph.audit_event_id, graph.actor,
                                graph.trace_id, graph.audit_payload_json, graph.audit_payload_sha256,
                            ),
                        )
                        transaction.executemany(
                            """
                            INSERT INTO code_graph_symbols(
                                graph_build_id, symbol_id, file_id, kind, qualified_name, parent_symbol_id,
                                start_line, start_col_utf8, end_line, end_col_utf8, symbol_sha256
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            tuple(
                                (
                                    item.graph_build_id, item.symbol_id, item.file_id, item.kind,
                                    item.qualified_name, item.parent_symbol_id, item.start_line,
                                    item.start_col_utf8, item.end_line, item.end_col_utf8,
                                    item.symbol_sha256,
                                )
                                for item in self._code_graph_symbol_insert_order(prepared.symbols)
                            ),
                        )
                        transaction.executemany(
                            """
                            INSERT INTO code_graph_edges(
                                graph_build_id, edge_id, kind, source_node_kind, source_node_id,
                                destination_node_kind, destination_node_id, source_file_id, start_line,
                                start_col_utf8, end_line, end_col_utf8, certainty, edge_sha256
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            tuple(
                                (
                                    item.graph_build_id, item.edge_id, item.kind,
                                    item.source_node.node_kind, item.source_node.node_id,
                                    item.destination_node.node_kind, item.destination_node.node_id,
                                    item.source_file_id, item.start_line, item.start_col_utf8,
                                    item.end_line, item.end_col_utf8, item.certainty, item.edge_sha256,
                                )
                                for item in prepared.edges
                            ),
                        )
                        transaction.executemany(
                            """
                            INSERT INTO code_graph_omissions(
                                graph_build_id, omission_id, file_id, omission_ordinal, reason,
                                start_line, start_col_utf8, end_line, end_col_utf8, target_sha256,
                                omission_sha256
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            tuple(
                                (
                                    item.graph_build_id, item.omission_id, item.file_id,
                                    item.omission_ordinal, item.reason, item.start_line,
                                    item.start_col_utf8, item.end_line, item.end_col_utf8,
                                    item.target_sha256, item.omission_sha256,
                                )
                                for item in sorted(
                                    prepared.omissions,
                                    key=lambda omission: (
                                        omission.file_id,
                                        omission.omission_ordinal,
                                    ),
                                )
                            ),
                        )
                        self._verify_code_graph_rows(transaction, graph)
                        self._code_graph_precommit_fk_check(transaction, graph)
                        return CodeGraphBuildResult(graph, True)
                if retry_idempotent_read:
                    with self._read_transaction() as transaction:
                        existing = self._code_existing_graph_for_snapshot(
                            transaction,
                            snapshot_build_id=snapshot_build_id,
                        )
                        if existing is not None:
                            return CodeGraphBuildResult(existing, False)
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph identity changed during creation")
        except CodeSnapshotError:
            raise
        except sqlite3.IntegrityError as exc:
            raise CodeSnapshotError(
                CodeFailureCode.GRAPH_CORRUPTION,
                "code graph transaction integrity failed",
            ) from exc
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(
                CodeFailureCode.GRAPH_CORRUPTION,
                "code graph transaction failed",
            ) from exc

    def _code_graph_load_exact_verified(
        self,
        connection: sqlite3.Connection,
        *,
        operation_task_id: str,
        snapshot_build_id: str,
        graph_build_id: str,
        expected_graph_sha256: str,
    ) -> tuple[
        CodeGraphBuild,
        tuple[CodeSymbol, ...],
        tuple[CodeEdge, ...],
        tuple[CodeGraphOmission, ...],
    ]:
        operation_task = self._code_load_operation_task(
            connection,
            operation_task_id,
        )
        snapshot_row = connection.execute(
            "SELECT * FROM code_snapshot_builds WHERE build_id = ?",
            (snapshot_build_id,),
        ).fetchone()
        if snapshot_row is not None:
            # Resolve provable task/workspace scope from raw bounded scalars
            # before runtime or persisted-row decoding.  All later snapshot,
            # digest, and not-found failures follow the parser-runtime gate.
            if snapshot_row["operation_task_id"] != operation_task_id:
                raise CodeSnapshotError(
                    CodeFailureCode.INVALID_SCOPE,
                    "snapshot build scope differs",
                )
            if snapshot_row["workspace_root_sha256"] != self._code_root_digest(
                operation_task.workspace_root
            ):
                raise CodeSnapshotError(
                    CodeFailureCode.INVALID_SCOPE,
                    "snapshot workspace scope differs",
                )
        graph_scope_row = connection.execute(
            """
            SELECT operation_task_id
            FROM code_graph_builds
            WHERE graph_build_id = ?
            """,
            (graph_build_id,),
        ).fetchone()
        if (
            graph_scope_row is not None
            and graph_scope_row["operation_task_id"] != operation_task_id
        ):
            raise CodeSnapshotError(
                CodeFailureCode.INVALID_SCOPE,
                "graph build scope differs",
            )
        validate_code_graph_runtime()
        if snapshot_row is None:
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_NOT_FOUND,
                "snapshot build is absent",
            )
        if type(snapshot_row["operation_task_id"]) is not str:
            raise CodeSnapshotError(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                "snapshot build scope is invalid",
            )
        snapshot = self._code_build_from_row(snapshot_row)
        self._code_validate_operation_task(
            connection,
            operation_task_id,
            snapshot.workspace_root_sha256,
            require_nonterminal=False,
        )
        self._verify_code_build_rows(connection, snapshot)

        row = connection.execute(
            "SELECT * FROM code_graph_builds WHERE graph_build_id = ?",
            (graph_build_id,),
        ).fetchone()
        if row is None:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_BUILD_NOT_FOUND, "graph build is absent")
        if row["operation_task_id"] != operation_task_id:
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "graph build scope differs")
        if type(row["operation_task_id"]) is not str:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph build scope type differs")
        if row["snapshot_build_id"] != snapshot_build_id:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_BUILD_NOT_FOUND, "graph snapshot differs")
        if type(row["snapshot_build_id"]) is not str or type(row["graph_sha256"]) is not str:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph build identity type differs")
        if row["graph_sha256"] != expected_graph_sha256:
            raise CodeSnapshotError(CodeFailureCode.DIGEST_MISMATCH, "expected graph digest differs")
        graph = self._code_graph_from_row(row)
        symbols, edges, omissions = self._verify_code_graph_rows(connection, graph)
        return graph, symbols, edges, omissions

    def _code_graph_load_exact(
        self,
        connection: sqlite3.Connection,
        *,
        operation_task_id: str,
        snapshot_build_id: str,
        graph_build_id: str,
        expected_graph_sha256: str,
    ) -> CodeGraphBuild:
        graph, _, _, _ = self._code_graph_load_exact_verified(
            connection,
            operation_task_id=operation_task_id,
            snapshot_build_id=snapshot_build_id,
            graph_build_id=graph_build_id,
            expected_graph_sha256=expected_graph_sha256,
        )
        return graph

    def get_code_graph(self, request: CodeGraphLookupRequest) -> CodeGraphBuild:
        self._require_code_graph_ready()
        if not isinstance(request, CodeGraphLookupRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "graph lookup request is invalid")
        try:
            with self._read_transaction() as transaction:
                graph = self._code_graph_load_exact(
                    transaction,
                    operation_task_id=request.operation_task_id,
                    snapshot_build_id=request.snapshot_build_id,
                    graph_build_id=request.graph_build_id,
                    expected_graph_sha256=request.expected_graph_sha256,
                )
                if self._code_result_byte_count(
                    (self._code_graph_value(graph),),
                    None,
                    1,
                    graph.graph_sha256,
                ) > MAX_LOOKUP_BYTES:
                    raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "graph result is too large")
                return graph
        except CodeSnapshotError:
            raise
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "graph lookup failed") from exc

    def analyze_code_impact(self, request: ImpactAnalysisRequest) -> ImpactResult:
        """Run the V3.2 read-only traversal over one exact verified graph."""

        self._require_code_graph_ready()
        if not isinstance(request, ImpactAnalysisRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "impact request is invalid")
        try:
            with self._read_transaction() as transaction:
                self._code_load_operation_task(
                    transaction,
                    request.operation_task_id,
                )
                scope_row = transaction.execute(
                    """
                    SELECT operation_task_id, snapshot_build_id
                    FROM code_graph_builds
                    WHERE graph_build_id = ?
                    """,
                    (request.graph_build_id,),
                ).fetchone()
                if scope_row is None:
                    validate_code_graph_runtime()
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_BUILD_NOT_FOUND,
                        "graph build is absent",
                    )
                if scope_row["operation_task_id"] != request.operation_task_id:
                    raise CodeSnapshotError(
                        CodeFailureCode.INVALID_SCOPE,
                        "graph build scope differs",
                    )
                validate_code_graph_runtime()
                if type(scope_row["snapshot_build_id"]) is not str:
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_CORRUPTION,
                        "graph snapshot identity is invalid",
                    )
                graph, symbols, edges, _ = self._code_graph_load_exact_verified(
                    transaction,
                    operation_task_id=request.operation_task_id,
                    snapshot_build_id=scope_row["snapshot_build_id"],
                    graph_build_id=request.graph_build_id,
                    expected_graph_sha256=request.graph_sha256,
                )
                file_rows = transaction.execute(
                    """
                    SELECT file_id FROM code_snapshot_files
                    WHERE build_id = ?
                    ORDER BY file_ordinal ASC
                    """,
                    (graph.snapshot_build_id,),
                ).fetchall()
                file_ids = tuple(row["file_id"] for row in file_rows)
                if any(type(file_id) is not str for file_id in file_ids):
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_CORRUPTION,
                        "graph file node identity is invalid",
                    )
                return prepare_code_impact(
                    request,
                    file_ids=file_ids,
                    symbols=symbols,
                    edges=edges,
                )
        except CodeSnapshotError:
            raise
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "impact analysis failed") from exc

    def build_code_context(self, request: CodeContextRequest) -> CodeContextPacket:
        """Build the V3.3 packet from one exact verified graph without writes."""

        self._require_code_graph_ready()
        if not isinstance(request, CodeContextRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "context request is invalid")
        try:
            with self._read_transaction() as transaction:
                self._code_load_operation_task(
                    transaction,
                    request.operation_task_id,
                )
                scope_row = transaction.execute(
                    """
                    SELECT operation_task_id, snapshot_build_id
                    FROM code_graph_builds
                    WHERE graph_build_id = ?
                    """,
                    (request.graph_build_id,),
                ).fetchone()
                if scope_row is None:
                    validate_code_graph_runtime()
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_BUILD_NOT_FOUND,
                        "graph build is absent",
                    )
                if scope_row["operation_task_id"] != request.operation_task_id:
                    raise CodeSnapshotError(
                        CodeFailureCode.INVALID_SCOPE,
                        "graph build scope differs",
                    )
                validate_code_graph_runtime()
                if type(scope_row["snapshot_build_id"]) is not str:
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_CORRUPTION,
                        "graph snapshot identity is invalid",
                    )
                graph, symbols, edges, _ = self._code_graph_load_exact_verified(
                    transaction,
                    operation_task_id=request.operation_task_id,
                    snapshot_build_id=scope_row["snapshot_build_id"],
                    graph_build_id=request.graph_build_id,
                    expected_graph_sha256=request.graph_sha256,
                )
                file_rows = transaction.execute(
                    """
                    SELECT * FROM code_snapshot_files
                    WHERE build_id = ?
                    ORDER BY file_ordinal ASC, file_id ASC
                    """,
                    (graph.snapshot_build_id,),
                ).fetchall()
                files = tuple(self._code_file_from_row(row) for row in file_rows)
                if any(item.snapshot_build_id != graph.snapshot_build_id for item in files):
                    raise CodeSnapshotError(
                        CodeFailureCode.GRAPH_CORRUPTION,
                        "context file scope differs",
                    )

                if request.impact_result is not None:
                    supplied = request.impact_result
                    replay_request = ImpactAnalysisRequest(
                        supplied.operation_task_id,
                        supplied.graph_build_id,
                        supplied.graph_sha256,
                        supplied.roots,
                        supplied.direction,
                        supplied.edge_kinds,
                        supplied.max_depth,
                        supplied.max_nodes,
                        supplied.max_edges,
                    )
                    replayed = prepare_code_impact(
                        replay_request,
                        file_ids=tuple(item.file_id for item in files),
                        symbols=symbols,
                        edges=edges,
                    )
                    if replayed != supplied:
                        raise CodeSnapshotError(
                            CodeFailureCode.IMPACT_RESULT_MISMATCH,
                            "impact result differs from exact graph replay",
                        )
                return prepare_code_context(
                    request,
                    files=files,
                    symbols=symbols,
                    edges=edges,
                )
        except CodeSnapshotError:
            raise
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "context build failed") from exc

    def _code_graph_symbol_cursor(
        self,
        *,
        request: CodeSymbolListRequest,
        symbol: CodeSymbol,
    ) -> str:
        return _encode_code_cursor(
            {
                "after_end_col_utf8": symbol.end_col_utf8,
                "after_end_line": symbol.end_line,
                "after_file_id": symbol.file_id,
                "after_kind": symbol.kind,
                "after_qualified_name": symbol.qualified_name,
                "after_start_col_utf8": symbol.start_col_utf8,
                "after_start_line": symbol.start_line,
                "after_symbol_id": symbol.symbol_id,
                "anchor_symbol_sha256": symbol.symbol_sha256,
                "graph_build_id": request.graph_build_id,
                "graph_sha256": request.expected_graph_sha256,
                "kind": "symbol",
                "operation_task_id": request.operation_task_id,
                "snapshot_build_id": request.snapshot_build_id,
            }
        )

    def list_code_symbols(self, request: CodeSymbolListRequest) -> CodeSymbolListResult:
        self._require_code_graph_ready()
        if not isinstance(request, CodeSymbolListRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "symbol list request is invalid")
        try:
            with self._read_transaction() as transaction:
                self._code_graph_load_exact(
                    transaction,
                    operation_task_id=request.operation_task_id,
                    snapshot_build_id=request.snapshot_build_id,
                    graph_build_id=request.graph_build_id,
                    expected_graph_sha256=request.expected_graph_sha256,
                )
                after: tuple[object, ...] | None = None
                if request.cursor is not None:
                    cursor = _decode_code_cursor(request.cursor)
                    self._code_cursor_fields(
                        cursor,
                        frozenset(
                            {
                                "kind", "operation_task_id", "snapshot_build_id", "graph_build_id", "graph_sha256",
                                "after_file_id", "after_start_line", "after_start_col_utf8", "after_end_line",
                                "after_end_col_utf8", "after_kind", "after_qualified_name", "after_symbol_id",
                                "anchor_symbol_sha256",
                            }
                        ),
                    )
                    symbol_kinds = {
                        "module", "class", "function", "async_function", "method",
                        "async_method", "import_binding", "assignment_binding", "parameter",
                    }
                    coordinates = (
                        cursor["after_start_line"],
                        cursor["after_start_col_utf8"],
                        cursor["after_end_line"],
                        cursor["after_end_col_utf8"],
                    )
                    valid_span = (
                        all(type(value) is int for value in coordinates)
                        and coordinates[0] >= 1
                        and coordinates[1] >= 0
                        and coordinates[2] >= 1
                        and coordinates[3] >= 0
                        and all(value <= _MAX_CODE_SQLITE_INTEGER for value in coordinates)
                        and (coordinates[2], coordinates[3]) >= (coordinates[0], coordinates[1])
                    )
                    valid_qualified_name = False
                    if (
                        isinstance(cursor["after_kind"], str)
                        and cursor["after_kind"] in symbol_kinds
                        and isinstance(cursor["after_qualified_name"], str)
                    ):
                        try:
                            _code_graph_validate_qualified_name(
                                kind=cursor["after_kind"],
                                qualified_name=cursor["after_qualified_name"],
                            )
                            valid_qualified_name = True
                        except ValidationError:
                            pass
                    if (
                        cursor["kind"] != "symbol"
                        or cursor["operation_task_id"] != request.operation_task_id
                        or cursor["snapshot_build_id"] != request.snapshot_build_id
                        or cursor["graph_build_id"] != request.graph_build_id
                        or cursor["graph_sha256"] != request.expected_graph_sha256
                        or not self._code_cursor_is_sha256(cursor["after_file_id"])
                        or not valid_span
                        or not isinstance(cursor["after_kind"], str)
                        or cursor["after_kind"] not in symbol_kinds
                        or not valid_qualified_name
                        or not self._code_cursor_is_sha256(cursor["after_symbol_id"])
                        or not self._code_cursor_is_sha256(cursor["anchor_symbol_sha256"])
                    ):
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_SCOPE_MISMATCH, "symbol cursor scope differs")
                    anchor = transaction.execute(
                        """
                        SELECT symbol_sha256 FROM code_graph_symbols
                        WHERE graph_build_id = ? AND file_id = ? AND start_line = ? AND start_col_utf8 = ?
                          AND end_line = ? AND end_col_utf8 = ? AND kind = ? AND qualified_name = ? AND symbol_id = ?
                        """,
                        (
                            request.graph_build_id, cursor["after_file_id"], cursor["after_start_line"],
                            cursor["after_start_col_utf8"], cursor["after_end_line"], cursor["after_end_col_utf8"],
                            cursor["after_kind"], cursor["after_qualified_name"], cursor["after_symbol_id"],
                        ),
                    ).fetchone()
                    if anchor is None or anchor["symbol_sha256"] != cursor["anchor_symbol_sha256"]:
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_ANCHOR_MISMATCH, "symbol cursor anchor differs")
                    after = (
                        cursor["after_file_id"], cursor["after_start_line"], cursor["after_start_col_utf8"],
                        cursor["after_end_line"], cursor["after_end_col_utf8"], cursor["after_kind"],
                        cursor["after_qualified_name"], cursor["after_symbol_id"],
                    )
                if after is None:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_graph_symbols WHERE graph_build_id = ?
                        ORDER BY file_id ASC, start_line ASC, start_col_utf8 ASC, end_line ASC,
                                 end_col_utf8 ASC, kind ASC, qualified_name ASC, symbol_id ASC LIMIT ?
                        """,
                        (request.graph_build_id, request.page_size + 1),
                    ).fetchall()
                else:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_graph_symbols
                        WHERE graph_build_id = ?
                          AND (file_id, start_line, start_col_utf8, end_line, end_col_utf8, kind, qualified_name, symbol_id) > (?, ?, ?, ?, ?, ?, ?, ?)
                        ORDER BY file_id ASC, start_line ASC, start_col_utf8 ASC, end_line ASC,
                                 end_col_utf8 ASC, kind ASC, qualified_name ASC, symbol_id ASC LIMIT ?
                        """,
                        (request.graph_build_id, *after, request.page_size + 1),
                    ).fetchall()
                items: list[CodeSymbol] = []
                values: list[dict[str, object]] = []
                more = False
                for index, row in enumerate(rows[:request.page_size]):
                    item = self._code_graph_symbol_from_row(row)
                    candidate_items = tuple(items + [item])
                    candidate_values = tuple(values + [self._code_graph_symbol_value(item)])
                    candidate_more = index + 1 < len(rows)
                    candidate_cursor = self._code_graph_symbol_cursor(request=request, symbol=item) if candidate_more else None
                    candidate_digest = code_symbol_list_result_sha256(candidate_items, candidate_cursor, len(candidate_items))
                    if self._code_result_byte_count(candidate_values, candidate_cursor, len(candidate_items), candidate_digest) > MAX_LOOKUP_BYTES:
                        if not items:
                            raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "symbol result item is too large")
                        more = True
                        break
                    items.append(item)
                    values.append(self._code_graph_symbol_value(item))
                    more = candidate_more
                next_cursor = self._code_graph_symbol_cursor(request=request, symbol=items[-1]) if more and items else None
                digest = code_symbol_list_result_sha256(tuple(items), next_cursor, len(items))
                return CodeSymbolListResult(tuple(items), next_cursor, len(items), digest)
        except CodeSnapshotError:
            raise
        except OverflowError:
            raise CodeSnapshotError(
                CodeFailureCode.CURSOR_SCOPE_MISMATCH,
                "symbol cursor scope differs",
            ) from None
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "symbol list failed") from exc

    def _code_graph_edge_cursor(
        self,
        *,
        request: CodeEdgeListRequest,
        edge: CodeEdge,
    ) -> str:
        return _encode_code_cursor(
            {
                "after_destination_node_id": edge.destination_node.node_id,
                "after_destination_node_kind": edge.destination_node.node_kind,
                "after_edge_id": edge.edge_id,
                "after_end_col_utf8": edge.end_col_utf8,
                "after_end_line": edge.end_line,
                "after_kind": edge.kind,
                "after_source_file_id": edge.source_file_id,
                "after_source_node_id": edge.source_node.node_id,
                "after_source_node_kind": edge.source_node.node_kind,
                "after_start_col_utf8": edge.start_col_utf8,
                "after_start_line": edge.start_line,
                "anchor_edge_sha256": edge.edge_sha256,
                "graph_build_id": request.graph_build_id,
                "graph_sha256": request.expected_graph_sha256,
                "kind": "edge",
                "operation_task_id": request.operation_task_id,
                "snapshot_build_id": request.snapshot_build_id,
            }
        )

    def list_code_edges(self, request: CodeEdgeListRequest) -> CodeEdgeListResult:
        self._require_code_graph_ready()
        if not isinstance(request, CodeEdgeListRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "edge list request is invalid")
        try:
            with self._read_transaction() as transaction:
                self._code_graph_load_exact(
                    transaction,
                    operation_task_id=request.operation_task_id,
                    snapshot_build_id=request.snapshot_build_id,
                    graph_build_id=request.graph_build_id,
                    expected_graph_sha256=request.expected_graph_sha256,
                )
                after: tuple[object, ...] | None = None
                if request.cursor is not None:
                    cursor = _decode_code_cursor(request.cursor)
                    self._code_cursor_fields(
                        cursor,
                        frozenset(
                            {
                                "kind", "operation_task_id", "snapshot_build_id", "graph_build_id", "graph_sha256",
                                "after_source_file_id", "after_start_line", "after_start_col_utf8", "after_end_line",
                                "after_end_col_utf8", "after_kind", "after_source_node_kind", "after_source_node_id",
                                "after_destination_node_kind", "after_destination_node_id", "after_edge_id", "anchor_edge_sha256",
                            }
                        ),
                    )
                    node_kinds = {"file", "symbol"}
                    edge_kinds = {"contains", "imports", "defines", "references", "inherits"}
                    coordinates = (
                        cursor["after_start_line"],
                        cursor["after_start_col_utf8"],
                        cursor["after_end_line"],
                        cursor["after_end_col_utf8"],
                    )
                    valid_span = (
                        all(type(value) is int for value in coordinates)
                        and coordinates[0] >= 1
                        and coordinates[1] >= 0
                        and coordinates[2] >= 1
                        and coordinates[3] >= 0
                        and all(value <= _MAX_CODE_SQLITE_INTEGER for value in coordinates)
                        and (coordinates[2], coordinates[3]) >= (coordinates[0], coordinates[1])
                    )
                    if (
                        cursor["kind"] != "edge"
                        or cursor["operation_task_id"] != request.operation_task_id
                        or cursor["snapshot_build_id"] != request.snapshot_build_id
                        or cursor["graph_build_id"] != request.graph_build_id
                        or cursor["graph_sha256"] != request.expected_graph_sha256
                        or not self._code_cursor_is_sha256(cursor["after_source_file_id"])
                        or not valid_span
                        or not isinstance(cursor["after_kind"], str)
                        or cursor["after_kind"] not in edge_kinds
                        or not isinstance(cursor["after_source_node_kind"], str)
                        or cursor["after_source_node_kind"] not in node_kinds
                        or not self._code_cursor_is_sha256(cursor["after_source_node_id"])
                        or not isinstance(cursor["after_destination_node_kind"], str)
                        or cursor["after_destination_node_kind"] not in node_kinds
                        or not self._code_cursor_is_sha256(cursor["after_destination_node_id"])
                        or not self._code_cursor_is_sha256(cursor["after_edge_id"])
                        or not self._code_cursor_is_sha256(cursor["anchor_edge_sha256"])
                    ):
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_SCOPE_MISMATCH, "edge cursor scope differs")
                    anchor = transaction.execute(
                        """
                        SELECT edge_sha256 FROM code_graph_edges
                        WHERE graph_build_id = ? AND source_file_id = ? AND start_line = ? AND start_col_utf8 = ?
                          AND end_line = ? AND end_col_utf8 = ? AND kind = ? AND source_node_kind = ?
                          AND source_node_id = ? AND destination_node_kind = ? AND destination_node_id = ? AND edge_id = ?
                        """,
                        (
                            request.graph_build_id, cursor["after_source_file_id"], cursor["after_start_line"],
                            cursor["after_start_col_utf8"], cursor["after_end_line"], cursor["after_end_col_utf8"],
                            cursor["after_kind"], cursor["after_source_node_kind"], cursor["after_source_node_id"],
                            cursor["after_destination_node_kind"], cursor["after_destination_node_id"], cursor["after_edge_id"],
                        ),
                    ).fetchone()
                    if anchor is None or anchor["edge_sha256"] != cursor["anchor_edge_sha256"]:
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_ANCHOR_MISMATCH, "edge cursor anchor differs")
                    after = (
                        cursor["after_source_file_id"], cursor["after_start_line"], cursor["after_start_col_utf8"],
                        cursor["after_end_line"], cursor["after_end_col_utf8"], cursor["after_kind"],
                        cursor["after_source_node_kind"], cursor["after_source_node_id"],
                        cursor["after_destination_node_kind"], cursor["after_destination_node_id"], cursor["after_edge_id"],
                    )
                if after is None:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_graph_edges WHERE graph_build_id = ?
                        ORDER BY source_file_id ASC, start_line ASC, start_col_utf8 ASC, end_line ASC,
                                 end_col_utf8 ASC, kind ASC, source_node_kind ASC, source_node_id ASC,
                                 destination_node_kind ASC, destination_node_id ASC, edge_id ASC LIMIT ?
                        """,
                        (request.graph_build_id, request.page_size + 1),
                    ).fetchall()
                else:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_graph_edges
                        WHERE graph_build_id = ?
                          AND (source_file_id, start_line, start_col_utf8, end_line, end_col_utf8, kind, source_node_kind, source_node_id, destination_node_kind, destination_node_id, edge_id) > (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ORDER BY source_file_id ASC, start_line ASC, start_col_utf8 ASC, end_line ASC,
                                 end_col_utf8 ASC, kind ASC, source_node_kind ASC, source_node_id ASC,
                                 destination_node_kind ASC, destination_node_id ASC, edge_id ASC LIMIT ?
                        """,
                        (request.graph_build_id, *after, request.page_size + 1),
                    ).fetchall()
                items: list[CodeEdge] = []
                values: list[dict[str, object]] = []
                more = False
                for index, row in enumerate(rows[:request.page_size]):
                    item = self._code_graph_edge_from_row(row)
                    candidate_items = tuple(items + [item])
                    candidate_values = tuple(values + [self._code_graph_edge_value(item)])
                    candidate_more = index + 1 < len(rows)
                    candidate_cursor = self._code_graph_edge_cursor(request=request, edge=item) if candidate_more else None
                    candidate_digest = code_edge_list_result_sha256(candidate_items, candidate_cursor, len(candidate_items))
                    if self._code_result_byte_count(candidate_values, candidate_cursor, len(candidate_items), candidate_digest) > MAX_LOOKUP_BYTES:
                        if not items:
                            raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "edge result item is too large")
                        more = True
                        break
                    items.append(item)
                    values.append(self._code_graph_edge_value(item))
                    more = candidate_more
                next_cursor = self._code_graph_edge_cursor(request=request, edge=items[-1]) if more and items else None
                digest = code_edge_list_result_sha256(tuple(items), next_cursor, len(items))
                return CodeEdgeListResult(tuple(items), next_cursor, len(items), digest)
        except CodeSnapshotError:
            raise
        except OverflowError:
            raise CodeSnapshotError(
                CodeFailureCode.CURSOR_SCOPE_MISMATCH,
                "edge cursor scope differs",
            ) from None
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "edge list failed") from exc

    def _code_graph_omission_cursor(
        self,
        *,
        request: CodeOmissionListRequest,
        omission: CodeGraphOmission,
    ) -> str:
        return _encode_code_cursor(
            {
                "after_end_col_utf8": omission.end_col_utf8,
                "after_end_line": omission.end_line,
                "after_file_id": omission.file_id,
                "after_omission_id": omission.omission_id,
                "after_omission_ordinal": omission.omission_ordinal,
                "after_reason": omission.reason,
                "after_span_present": omission.start_line is not None,
                "after_start_col_utf8": omission.start_col_utf8,
                "after_start_line": omission.start_line,
                "after_target_present": omission.target_sha256 is not None,
                "after_target_sha256": omission.target_sha256,
                "anchor_omission_sha256": omission.omission_sha256,
                "graph_build_id": request.graph_build_id,
                "graph_sha256": request.expected_graph_sha256,
                "kind": "omission",
                "operation_task_id": request.operation_task_id,
                "snapshot_build_id": request.snapshot_build_id,
            }
        )

    def list_code_omissions(self, request: CodeOmissionListRequest) -> CodeOmissionListResult:
        self._require_code_graph_ready()
        if not isinstance(request, CodeOmissionListRequest):
            raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "omission list request is invalid")
        try:
            with self._read_transaction() as transaction:
                self._code_graph_load_exact(
                    transaction,
                    operation_task_id=request.operation_task_id,
                    snapshot_build_id=request.snapshot_build_id,
                    graph_build_id=request.graph_build_id,
                    expected_graph_sha256=request.expected_graph_sha256,
                )
                after: tuple[object, ...] | None = None
                if request.cursor is not None:
                    cursor = _decode_code_cursor(request.cursor)
                    self._code_cursor_fields(
                        cursor,
                        frozenset(
                            {
                                "kind", "operation_task_id", "snapshot_build_id", "graph_build_id", "graph_sha256",
                                "after_file_id", "after_span_present", "after_start_line", "after_start_col_utf8",
                                "after_end_line", "after_end_col_utf8", "after_reason", "after_target_present",
                                "after_target_sha256", "after_omission_ordinal", "after_omission_id",
                                "anchor_omission_sha256",
                            }
                        ),
                    )
                    span_present = cursor["after_span_present"]
                    target_present = cursor["after_target_present"]
                    coordinates = (
                        cursor["after_start_line"], cursor["after_start_col_utf8"],
                        cursor["after_end_line"], cursor["after_end_col_utf8"],
                    )
                    reasons = {
                        "unresolved_import", "ambiguous_import", "unresolved_reference", "ambiguous_reference",
                        "dynamic_reference", "reflection", "generated_construct", "unsupported_syntax",
                    }
                    valid_span = (
                        span_present is True
                        and all(type(value) is int for value in coordinates)
                        and coordinates[0] >= 1 and coordinates[1] >= 0
                        and coordinates[2] >= 1 and coordinates[3] >= 0
                        and all(value <= _MAX_CODE_SQLITE_INTEGER for value in coordinates)
                        and (coordinates[2], coordinates[3]) >= (coordinates[0], coordinates[1])
                    ) or (span_present is False and all(value is None for value in coordinates))
                    valid_omission_shape = (
                        cursor["after_reason"] == "unsupported_syntax"
                        and span_present is False
                        and target_present is False
                    ) or (
                        cursor["after_reason"] != "unsupported_syntax"
                        and span_present is True
                        and target_present is True
                    )
                    if (
                        cursor["kind"] != "omission"
                        or cursor["operation_task_id"] != request.operation_task_id
                        or cursor["snapshot_build_id"] != request.snapshot_build_id
                        or cursor["graph_build_id"] != request.graph_build_id
                        or cursor["graph_sha256"] != request.expected_graph_sha256
                        or not self._code_cursor_is_sha256(cursor["after_file_id"])
                        or type(span_present) is not bool
                        or not valid_span
                        or not isinstance(cursor["after_reason"], str)
                        or cursor["after_reason"] not in reasons
                        or type(target_present) is not bool
                        or not valid_omission_shape
                        or (target_present and not self._code_cursor_is_sha256(cursor["after_target_sha256"]))
                        or (not target_present and cursor["after_target_sha256"] is not None)
                        or type(cursor["after_omission_ordinal"]) is not int
                        or cursor["after_omission_ordinal"] < 0
                        or cursor["after_omission_ordinal"] >= MAX_GRAPH_OMISSIONS_PER_BUILD
                        or not self._code_cursor_is_sha256(cursor["after_omission_id"])
                        or not self._code_cursor_is_sha256(cursor["anchor_omission_sha256"])
                    ):
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_SCOPE_MISMATCH, "omission cursor scope differs")
                    anchor = transaction.execute(
                        """
                        SELECT omission_sha256 FROM code_graph_omissions
                        WHERE graph_build_id = ? AND file_id = ?
                          AND (start_line IS NOT NULL) = ?
                          AND start_line IS ? AND start_col_utf8 IS ? AND end_line IS ? AND end_col_utf8 IS ?
                          AND reason = ? AND (target_sha256 IS NOT NULL) = ? AND target_sha256 IS ?
                          AND omission_ordinal = ? AND omission_id = ?
                        """,
                        (
                            request.graph_build_id, cursor["after_file_id"], int(span_present),
                            *coordinates, cursor["after_reason"], int(target_present), cursor["after_target_sha256"],
                            cursor["after_omission_ordinal"], cursor["after_omission_id"],
                        ),
                    ).fetchone()
                    if anchor is None or anchor["omission_sha256"] != cursor["anchor_omission_sha256"]:
                        raise CodeSnapshotError(CodeFailureCode.CURSOR_ANCHOR_MISMATCH, "omission cursor anchor differs")
                    after = (
                        cursor["after_file_id"], int(span_present),
                        coordinates[0] if span_present else 0,
                        coordinates[1] if span_present else 0,
                        coordinates[2] if span_present else 0,
                        coordinates[3] if span_present else 0,
                        cursor["after_reason"], int(target_present),
                        cursor["after_target_sha256"] if target_present else "",
                        cursor["after_omission_ordinal"], cursor["after_omission_id"],
                    )
                if after is None:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_graph_omissions WHERE graph_build_id = ?
                        ORDER BY file_id ASC, (start_line IS NOT NULL) ASC, COALESCE(start_line, 0) ASC,
                                 COALESCE(start_col_utf8, 0) ASC, COALESCE(end_line, 0) ASC,
                                 COALESCE(end_col_utf8, 0) ASC, reason ASC, (target_sha256 IS NOT NULL) ASC,
                                 COALESCE(target_sha256, '') ASC, omission_ordinal ASC, omission_id ASC LIMIT ?
                        """,
                        (request.graph_build_id, request.page_size + 1),
                    ).fetchall()
                else:
                    rows = transaction.execute(
                        """
                        SELECT * FROM code_graph_omissions
                        WHERE graph_build_id = ?
                          AND (file_id, (start_line IS NOT NULL), COALESCE(start_line, 0), COALESCE(start_col_utf8, 0), COALESCE(end_line, 0), COALESCE(end_col_utf8, 0), reason, (target_sha256 IS NOT NULL), COALESCE(target_sha256, ''), omission_ordinal, omission_id) > (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ORDER BY file_id ASC, (start_line IS NOT NULL) ASC, COALESCE(start_line, 0) ASC,
                                 COALESCE(start_col_utf8, 0) ASC, COALESCE(end_line, 0) ASC,
                                 COALESCE(end_col_utf8, 0) ASC, reason ASC, (target_sha256 IS NOT NULL) ASC,
                                 COALESCE(target_sha256, '') ASC, omission_ordinal ASC, omission_id ASC LIMIT ?
                        """,
                        (request.graph_build_id, *after, request.page_size + 1),
                    ).fetchall()
                items: list[CodeGraphOmission] = []
                values: list[dict[str, object]] = []
                more = False
                for index, row in enumerate(rows[:request.page_size]):
                    item = self._code_graph_omission_from_row(row)
                    candidate_items = tuple(items + [item])
                    candidate_values = tuple(values + [self._code_graph_omission_value(item)])
                    candidate_more = index + 1 < len(rows)
                    candidate_cursor = self._code_graph_omission_cursor(request=request, omission=item) if candidate_more else None
                    candidate_digest = code_omission_list_result_sha256(candidate_items, candidate_cursor, len(candidate_items))
                    if self._code_result_byte_count(candidate_values, candidate_cursor, len(candidate_items), candidate_digest) > MAX_LOOKUP_BYTES:
                        if not items:
                            raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "omission result item is too large")
                        more = True
                        break
                    items.append(item)
                    values.append(self._code_graph_omission_value(item))
                    more = candidate_more
                next_cursor = self._code_graph_omission_cursor(request=request, omission=items[-1]) if more and items else None
                digest = code_omission_list_result_sha256(tuple(items), next_cursor, len(items))
                return CodeOmissionListResult(tuple(items), next_cursor, len(items), digest)
        except CodeSnapshotError:
            raise
        except OverflowError:
            raise CodeSnapshotError(
                CodeFailureCode.CURSOR_SCOPE_MISMATCH,
                "omission cursor scope differs",
            ) from None
        except (sqlite3.Error, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "omission list failed") from exc

    # ------------------------------------------------------------------
    # V2.3 exact-reference recovery repository
    # ------------------------------------------------------------------

    @staticmethod
    def _recovery_root_digest(project_root: str) -> str:
        return hashlib.sha256(project_root.encode("utf-8")).hexdigest()

    @staticmethod
    def _recovery_error(code: RecoveryFailureCode, message: str) -> RecoveryError:
        return RecoveryError(code, message)

    @classmethod
    def _recovery_task_item_from_row(cls, row: sqlite3.Row) -> tuple[TaskRecord, ContextItem]:
        try:
            task = cls._context_task_from_row(row)
            return task, task_context_item(task)
        except (StorageError, ValidationError, TypeError, ValueError) as exc:
            raise RecoveryError(
                RecoveryFailureCode.TASK_SNAPSHOT_CORRUPTION,
                "persisted task row is corrupt",
            ) from exc

    @staticmethod
    def _recovery_task_record_from_item(item: ContextItem) -> TaskRecord:
        try:
            value = item.content_value
            if not isinstance(value, dict):
                raise TypeError("task item is not an object")
            expected = {
                "created_at", "objective", "parent_task_id", "status", "task_id",
                "title", "updated_at", "version", "workspace_root",
            }
            if frozenset(value) != expected:
                raise TypeError("task item fields differ")
            return TaskRecord(
                task_id=str(value["task_id"]),
                workspace_root=str(value["workspace_root"]),
                title=str(value["title"]),
                objective=str(value["objective"]),
                parent_task_id=(
                    None if value["parent_task_id"] is None else str(value["parent_task_id"])
                ),
                status=TaskStatus(str(value["status"])),
                version=int(value["version"]),
                created_at=str(value["created_at"]),
                updated_at=str(value["updated_at"]),
            )
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise RecoveryError(
                RecoveryFailureCode.TASK_SNAPSHOT_CORRUPTION,
                "persisted task snapshot is corrupt",
            ) from exc

    @classmethod
    def _recovery_task_item_from_snapshot_row(
        cls,
        row: sqlite3.Row,
        *,
        task_id: str,
        task_version: int,
    ) -> tuple[TaskRecord, ContextItem]:
        try:
            canonical_json = row["canonical_task_json"]
            content_sha256 = row["content_sha256"]
            if not isinstance(canonical_json, str) or not isinstance(content_sha256, str):
                raise TypeError("task snapshot columns are not text")
            if canonicalize_context_json(json.loads(canonical_json)) != canonical_json:
                raise ValueError("task snapshot is not canonical")
            if hashlib.sha256(canonical_json.encode("utf-8")).hexdigest() != content_sha256:
                raise ValueError("task snapshot digest differs")
            item = ContextItem(
                provenance=ContextProvenance(
                    source_kind=ContextSourceKind.TASK,
                    source_id=task_id,
                    source_version=task_version,
                    source_locator=None,
                    content_sha256=content_sha256,
                ),
                content_type=ContextContentType.CANONICAL_JSON,
                content=canonical_json,
            )
            task = cls._recovery_task_record_from_item(item)
            if task.task_id != task_id or task.version != task_version:
                raise ValueError("task snapshot identity differs")
            return task, item
        except RecoveryError:
            raise
        except (KeyError, TypeError, ValueError, json.JSONDecodeError, ValidationError) as exc:
            raise RecoveryError(
                RecoveryFailureCode.TASK_SNAPSHOT_CORRUPTION,
                "persisted task snapshot is corrupt",
            ) from exc

    @staticmethod
    def _recovery_status_reachable(start: TaskStatus, target: TaskStatus, delta: int) -> bool:
        states = {start}
        for _ in range(delta):
            states = {
                next_status
                for state in states
                for next_status in TASK_TRANSITIONS[state]
            }
            if not states:
                return False
        return target in states

    @classmethod
    def _validate_recovery_current_task(
        cls,
        snapshot_task: TaskRecord,
        current_task: TaskRecord,
    ) -> None:
        if current_task.version < snapshot_task.version:
            raise RecoveryError(
                RecoveryFailureCode.TASK_SNAPSHOT_CORRUPTION,
                "current task version regressed",
            )
        immutable = (
            "task_id", "workspace_root", "title", "objective",
            "parent_task_id", "created_at",
        )
        if any(getattr(current_task, field) != getattr(snapshot_task, field) for field in immutable):
            raise RecoveryError(
                RecoveryFailureCode.TASK_SNAPSHOT_CORRUPTION,
                "current task immutable fields differ",
            )
        if current_task.version == snapshot_task.version:
            if current_task != snapshot_task:
                raise RecoveryError(
                    RecoveryFailureCode.TASK_SNAPSHOT_CORRUPTION,
                    "same-version task differs from its snapshot",
                )
            return
        if current_task.updated_at < snapshot_task.updated_at:
            raise RecoveryError(
                RecoveryFailureCode.TASK_SNAPSHOT_CORRUPTION,
                "current task timestamp regressed",
            )
        if not cls._recovery_status_reachable(
            snapshot_task.status,
            current_task.status,
            current_task.version - snapshot_task.version,
        ):
            raise RecoveryError(
                RecoveryFailureCode.TASK_SNAPSHOT_CORRUPTION,
                "current task state is not reachable from its snapshot",
            )

    @classmethod
    def _recovery_task_row(cls, connection: sqlite3.Connection, task_id: str) -> sqlite3.Row:
        row = connection.execute(
            """
            SELECT task_id, workspace_root, title, objective, parent_task_id,
                   status, version, created_at, updated_at
            FROM tasks WHERE task_id = ?
            """,
            (task_id,),
        ).fetchone()
        if row is None:
            raise RecoveryError(
                RecoveryFailureCode.OPERATION_TASK_NOT_FOUND,
                "operation task was not found",
            )
        return row

    @classmethod
    def _recovery_event_prefix(
        cls,
        connection: sqlite3.Connection,
        *,
        task_id: str,
        event_watermark: int,
        event_count: int,
        failure_code: RecoveryFailureCode,
    ) -> tuple[HarnessEvent, ...]:
        aggregate = connection.execute(
            """
            SELECT COUNT(*) AS count, COALESCE(MAX(sequence), 0) AS watermark
            FROM harness_events
            WHERE task_id = ? AND sequence <= ?
            """,
            (task_id, event_watermark),
        ).fetchone()
        if aggregate is None:
            raise RecoveryError(failure_code, "event horizon aggregate is missing")
        try:
            count = int(aggregate["count"])
            watermark = int(aggregate["watermark"])
        except (KeyError, TypeError, ValueError) as exc:
            raise RecoveryError(failure_code, "event horizon aggregate is corrupt") from exc
        if count != event_count or ((event_count == 0) != (event_watermark == 0)):
            raise RecoveryError(failure_code, "event horizon count differs")
        if event_count and watermark != event_watermark:
            raise RecoveryError(failure_code, "event horizon watermark differs")
        rows = connection.execute(
            """
            SELECT sequence, event_id, task_id, event_type, actor, trace_id,
                   parent_event_id, payload_json, occurred_at, schema_version
            FROM harness_events
            WHERE task_id = ? AND sequence <= ?
            ORDER BY sequence ASC
            LIMIT ?
            """,
            (task_id, event_watermark, MAX_RECOVERY_EVENT_PREFIX),
        ).fetchall()
        try:
            events = tuple(cls._context_event_from_row(row) for row in rows)
        except (StorageError, TypeError, ValueError) as exc:
            raise RecoveryError(failure_code, "event horizon row is corrupt") from exc
        if len(events) != min(event_count, MAX_CONTEXT_EVENT_CANDIDATES + 1):
            raise RecoveryError(failure_code, "event horizon prefix length differs")
        return events

    @classmethod
    def _verify_recovery_event_horizon(
        cls,
        connection: sqlite3.Connection,
        manifest: RecoveryManifest,
        *,
        failure_code: RecoveryFailureCode,
    ) -> tuple[HarnessEvent, ...]:
        prefix = cls._recovery_event_prefix(
            connection,
            task_id=manifest.task_id,
            event_watermark=manifest.event_watermark,
            event_count=manifest.event_count,
            failure_code=failure_code,
        )
        event_refs = tuple(
            reference for reference in manifest.references
            if reference.source_kind is ContextSourceKind.EVENT
        )
        for index, reference in enumerate(event_refs):
            if index >= len(prefix):
                raise RecoveryError(failure_code, "included event is outside the prefix")
            event = prefix[index]
            if event.event_id != reference.source_id or event.sequence != reference.source_version:
                raise RecoveryError(failure_code, "included event rank differs")
        included_count = len(event_refs)
        examined_count = min(manifest.event_count, MAX_CONTEXT_EVENT_CANDIDATES)
        range_omissions = tuple(
            item for item in manifest.omissions
            if item.source_kind is ContextSourceKind.EVENT
            and item.reason in {ContextOmissionReason.ITEM_LIMIT, ContextOmissionReason.BYTE_LIMIT}
        )
        candidate_omissions = tuple(
            item for item in manifest.omissions
            if item.source_kind is ContextSourceKind.EVENT
            and item.reason is ContextOmissionReason.CANDIDATE_LIMIT
        )
        if included_count < examined_count:
            if len(range_omissions) != 1:
                raise RecoveryError(failure_code, "event omission range is missing")
            omission = range_omissions[0]
            expected = prefix[included_count]
            if (
                omission.omitted_item_count != examined_count - included_count
                or omission.first_omitted_source_id != expected.event_id
                or omission.first_omitted_source_version != expected.sequence
            ):
                raise RecoveryError(failure_code, "event omission range differs")
            expected_position = included_count
            if manifest.packet_schema_version == CONTEXT_PACKET_SCHEMA_VERSION:
                if omission.first_omitted_position is not None:
                    raise RecoveryError(failure_code, "schema-1 event omission position differs")
            elif omission.first_omitted_position != expected_position:
                raise RecoveryError(failure_code, "event omission position differs")
        elif range_omissions:
            raise RecoveryError(failure_code, "unexpected event omission range")
        if manifest.event_count > MAX_CONTEXT_EVENT_CANDIDATES:
            if len(candidate_omissions) != 1:
                raise RecoveryError(failure_code, "candidate omission is missing")
            omission = candidate_omissions[0]
            expected = prefix[MAX_CONTEXT_EVENT_CANDIDATES]
            if (
                omission.omitted_item_count != manifest.event_count - MAX_CONTEXT_EVENT_CANDIDATES
                or omission.first_omitted_source_id != expected.event_id
                or omission.first_omitted_source_version != expected.sequence
            ):
                raise RecoveryError(failure_code, "candidate omission boundary differs")
            if manifest.packet_schema_version == CONTEXT_PACKET_SCHEMA_VERSION:
                if omission.first_omitted_position is not None:
                    raise RecoveryError(failure_code, "schema-1 candidate position differs")
            elif omission.first_omitted_position != MAX_CONTEXT_EVENT_CANDIDATES:
                raise RecoveryError(failure_code, "candidate omission position differs")
        elif candidate_omissions:
            raise RecoveryError(failure_code, "unexpected candidate omission")
        if included_count + sum(item.omitted_item_count for item in (*range_omissions, *candidate_omissions)) != manifest.event_count:
            raise RecoveryError(failure_code, "event omission arithmetic differs")
        return prefix

    @classmethod
    def _recovery_memory_item(
        cls,
        connection: sqlite3.Connection,
        operation: RecoveryOperationContext,
        reference: RecoveryReference,
        *,
        omission: bool = False,
    ) -> ContextItem:
        try:
            identity = cls._load_authorized_memory_identity(
                connection,
                MemoryOperationContext(
                    operation_task_id=operation.operation_task_id,
                    project_root=operation.project_root,
                    actor=operation.actor,
                    trace_id=operation.trace_id,
                ),
                reference.source_id,
            )
            current_revision = cls._load_memory_revision(
                connection,
                reference.source_id,
                cls._require_row_integer(identity, "current_version"),
            )
            record = cls._memory_record_from_identity(identity, current_revision)
            revision = cls._load_memory_revision(
                connection,
                reference.source_id,
                reference.source_version,
                missing_error=MemoryRevisionNotFoundError(
                    reference.source_id,
                    reference.source_version,
                ),
            )
            context_revision = MemoryContextRevision(
                project_root=record.project_root,
                scope=record.scope,
                scope_task_id=record.scope_task_id,
                provenance=record.provenance,
                revision=revision,
            )
            item = memory_context_item(context_revision)
            if not omission and item.provenance.content_sha256 != reference.content_sha256:
                raise RecoveryError(
                    RecoveryFailureCode.REFERENCE_DIGEST_MISMATCH,
                    "memory reference digest differs",
                )
            return item
        except RecoveryError:
            raise
        except MemoryRevisionNotFoundError as exc:
            raise RecoveryError(
                RecoveryFailureCode.OMISSION_ANCHOR_MISSING if omission else RecoveryFailureCode.REFERENCE_VERSION_MISMATCH,
                "exact memory revision was not found",
            ) from exc
        except MemoryNotFoundError as exc:
            raise RecoveryError(
                RecoveryFailureCode.OMISSION_ANCHOR_MISSING if omission else RecoveryFailureCode.REFERENCE_NOT_FOUND,
                "exact memory was not found",
            ) from exc
        except (MemoryServiceError, StorageError, ValidationError, TypeError, ValueError) as exc:
            raise RecoveryError(
                RecoveryFailureCode.OMISSION_ANCHOR_MISMATCH if omission else RecoveryFailureCode.REFERENCE_VERSION_MISMATCH,
                "exact memory source is corrupt",
            ) from exc

    def _recovery_skill_item(
        self,
        connection: sqlite3.Connection,
        operation: RecoveryOperationContext,
        reference: RecoveryReference,
        *,
        omission: bool = False,
    ) -> ContextItem:
        try:
            stored = self._load_skill_observation(connection, reference.source_id)
            if stored.observation.scope is SkillScope.REPOSITORY:
                if stored.observation.project_root != operation.project_root:
                    raise RecoveryError(
                        RecoveryFailureCode.WORKSPACE_BOUNDARY_MISMATCH,
                        "repository skill belongs to another project",
                    )
            item = skill_context_item(
                SkillRegistryEntry(
                    descriptor=stored.descriptor,
                    configured_root_id=stored.observation.configured_root_id,
                    source_observation_id=stored.observation.source_observation_id,
                )
            )
            if item.provenance.source_version != reference.source_version:
                raise RecoveryError(
                    RecoveryFailureCode.OMISSION_ANCHOR_MISMATCH if omission else RecoveryFailureCode.REFERENCE_VERSION_MISMATCH,
                    "skill reference version differs",
                )
            if not omission and item.provenance.content_sha256 != reference.content_sha256:
                raise RecoveryError(
                    RecoveryFailureCode.REFERENCE_DIGEST_MISMATCH,
                    "skill reference digest differs",
                )
            return item
        except RecoveryError:
            raise
        except SkillRegistryError as exc:
            raise RecoveryError(
                RecoveryFailureCode.OMISSION_ANCHOR_MISSING if omission else RecoveryFailureCode.REFERENCE_NOT_FOUND,
                "exact skill observation was not found",
            ) from exc
        except (ValidationError, TypeError, ValueError) as exc:
            raise RecoveryError(
                RecoveryFailureCode.OMISSION_ANCHOR_MISMATCH if omission else RecoveryFailureCode.REFERENCE_VERSION_MISMATCH,
                "exact skill source is corrupt",
            ) from exc

    @classmethod
    def _recovery_manifest_from_rows(
        cls,
        connection: sqlite3.Connection,
        manifest_row: sqlite3.Row,
    ) -> RecoveryManifest:
        try:
            manifest_id = str(manifest_row["manifest_id"])
            version = int(manifest_row["manifest_schema_version"])
            if version not in (1,):
                raise RecoveryError(
                    RecoveryFailureCode.UNSUPPORTED_MANIFEST_VERSION,
                    "unsupported recovery manifest schema",
                )
            reference_rows = connection.execute(
                """
                SELECT ordinal, source_kind, source_id, source_version, content_sha256
                FROM recovery_manifest_references
                WHERE manifest_id = ? ORDER BY ordinal LIMIT 257
                """,
                (manifest_id,),
            ).fetchall()
            omission_rows = connection.execute(
                """
                SELECT ordinal, source_kind, reason, omitted_item_count,
                       first_omitted_source_id, first_omitted_source_version,
                       first_omitted_position
                FROM recovery_manifest_omissions
                WHERE manifest_id = ? ORDER BY ordinal LIMIT 5
                """,
                (manifest_id,),
            ).fetchall()
            references = tuple(
                RecoveryReference(
                    ordinal=int(row["ordinal"]),
                    source_kind=ContextSourceKind(str(row["source_kind"])),
                    source_id=str(row["source_id"]),
                    source_version=int(row["source_version"]),
                    content_sha256=str(row["content_sha256"]),
                )
                for row in reference_rows
            )
            omissions = tuple(
                ContextOmission(
                    source_kind=ContextSourceKind(str(row["source_kind"])),
                    reason=ContextOmissionReason(str(row["reason"])),
                    omitted_item_count=int(row["omitted_item_count"]),
                    first_omitted_source_id=str(row["first_omitted_source_id"]),
                    first_omitted_source_version=int(row["first_omitted_source_version"]),
                    first_omitted_position=(
                        None if row["first_omitted_position"] is None
                        else int(row["first_omitted_position"])
                    ),
                )
                for row in omission_rows
            )
            if len(references) != int(manifest_row["reference_count"]) or len(omissions) != int(manifest_row["omission_count"]):
                raise ValueError("manifest child counts differ")
            manifest = RecoveryManifest(
                manifest_id=manifest_id,
                manifest_schema_version=version,
                task_id=str(manifest_row["task_id"]),
                task_version=int(manifest_row["task_version"]),
                workspace_root_sha256=str(manifest_row["workspace_root_sha256"]),
                event_count=int(manifest_row["event_count"]),
                event_watermark=int(manifest_row["event_watermark"]),
                packet_schema_version=int(manifest_row["packet_schema_version"]),
                references=references,
                omissions=omissions,
                expected_packet_sha256=str(manifest_row["expected_packet_sha256"]),
                created_at=str(manifest_row["created_at"]),
                created_event_id=str(manifest_row["created_event_id"]),
                created_event_sequence=int(manifest_row["created_event_sequence"]),
                manifest_sha256=str(manifest_row["manifest_sha256"]),
            )
            return manifest
        except RecoveryError:
            raise
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise RecoveryError(
                RecoveryFailureCode.MANIFEST_CORRUPTION,
                "persisted recovery manifest is corrupt",
            ) from exc

    @classmethod
    def _recovery_manifest_row(cls, connection: sqlite3.Connection, manifest_id: str) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM recovery_manifests WHERE manifest_id = ?",
            (manifest_id,),
        ).fetchone()
        if row is None:
            raise RecoveryError(
                RecoveryFailureCode.MANIFEST_NOT_FOUND,
                "recovery manifest was not found",
            )
        return row

    @staticmethod
    def _recovery_audit_payload(manifest: RecoveryManifest) -> str:
        return canonicalize_event_payload(
            {
                "event_count": manifest.event_count,
                "event_watermark": manifest.event_watermark,
                "manifest_id": manifest.manifest_id,
                "manifest_schema_version": manifest.manifest_schema_version,
                "omission_count": len(manifest.omissions),
                "packet_schema_version": manifest.packet_schema_version,
                "packet_sha256": manifest.expected_packet_sha256,
                "reference_count": len(manifest.references),
                "task_version": manifest.task_version,
            }
        )

    @classmethod
    def _verify_recovery_audit(
        cls,
        connection: sqlite3.Connection,
        manifest: RecoveryManifest,
    ) -> None:
        row = connection.execute(
            """
            SELECT sequence, event_id, task_id, event_type, parent_event_id,
                   payload_json, occurred_at, schema_version
            FROM harness_events
            WHERE sequence = ? AND event_id = ? AND task_id = ?
            """,
            (manifest.created_event_sequence, manifest.created_event_id, manifest.task_id),
        ).fetchone()
        if row is None:
            raise RecoveryError(RecoveryFailureCode.AUDIT_CORRUPTION, "recovery audit event is missing")
        if (
            row["event_type"] != _RECOVERY_MANIFEST_CREATED_EVENT
            or int(row["schema_version"]) != EVENT_SCHEMA_VERSION
            or row["occurred_at"] != manifest.created_at
            or row["parent_event_id"] is not None
            or int(row["sequence"]) <= manifest.event_watermark
            or row["payload_json"] != cls._recovery_audit_payload(manifest)
        ):
            raise RecoveryError(RecoveryFailureCode.AUDIT_CORRUPTION, "recovery audit event differs")
        between = connection.execute(
            """
            SELECT COUNT(*) AS count FROM harness_events
            WHERE task_id = ? AND sequence > ? AND sequence < ?
            """,
            (manifest.task_id, manifest.event_watermark, manifest.created_event_sequence),
        ).fetchone()
        if between is None or int(between["count"]) != 0:
            raise RecoveryError(RecoveryFailureCode.AUDIT_CORRUPTION, "recovery audit event is not first after horizon")

    def persist_recovery_manifest(
        self,
        operation: RecoveryOperationContext | RecoveryCaptureRequest,
        packet: ContextPacket | None = None,
        manifest_id: str | None = None,
        created_event_id: str | None = None,
        created_at: str | None = None,
    ) -> RecoveryManifest:
        """Atomically revalidate and persist one explicit packet capture."""

        if isinstance(operation, RecoveryCaptureRequest):
            request = operation
            operation = request.operation
            packet = request.packet
            manifest_id = manifest_id or str(uuid4())
            created_event_id = created_event_id or str(uuid4())
            created_at = created_at or utc_timestamp()
        if manifest_id is None or created_event_id is None or created_at is None:
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "capture identity is incomplete")
        if not isinstance(operation, RecoveryOperationContext) or not isinstance(packet, ContextPacket):
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "capture contract is invalid")
        try:
            with self._transaction() as transaction:
                task_row = self._recovery_task_row(transaction, operation.operation_task_id)
                current_task, current_task_item = self._recovery_task_item_from_row(task_row)
                if current_task.workspace_root != operation.project_root:
                    raise RecoveryError(RecoveryFailureCode.WORKSPACE_BOUNDARY_MISMATCH, "operation project does not match task")
                if current_task.status in TERMINAL_TASK_STATUSES:
                    raise RecoveryError(RecoveryFailureCode.TASK_NOT_RECOVERABLE, "current task is terminal")
                if packet.task_version != current_task.version or packet.items[0] != current_task_item:
                    raise RecoveryError(RecoveryFailureCode.SNAPSHOT_DRIFT, "capture task snapshot differs")
                references = tuple(
                    RecoveryReference(
                        ordinal=index,
                        source_kind=item.provenance.source_kind,
                        source_id=item.provenance.source_id,
                        source_version=item.provenance.source_version,
                        content_sha256=item.provenance.content_sha256,
                    )
                    for index, item in enumerate(packet.items)
                )
                event_count = len(
                    tuple(item for item in references if item.source_kind is ContextSourceKind.EVENT)
                ) + sum(
                    item.omitted_item_count
                    for item in packet.omissions
                    if item.source_kind is ContextSourceKind.EVENT
                )
                provisional_digest = recovery_manifest_sha256_from_parts(
                    manifest_id=manifest_id,
                    manifest_schema_version=RECOVERY_MANIFEST_SCHEMA_VERSION,
                    task_id=packet.task_id,
                    task_version=packet.task_version,
                    workspace_root_sha256=self._recovery_root_digest(operation.project_root),
                    event_count=event_count,
                    event_watermark=packet.event_watermark,
                    packet_schema_version=packet.packet_schema_version,
                    references=references,
                    omissions=packet.omissions,
                    expected_packet_sha256=packet.packet_sha256,
                    created_at=created_at,
                    created_event_id=created_event_id,
                    created_event_sequence=1,
                )
                provisional = RecoveryManifest(
                    manifest_id=manifest_id,
                    manifest_schema_version=RECOVERY_MANIFEST_SCHEMA_VERSION,
                    task_id=packet.task_id,
                    task_version=packet.task_version,
                    workspace_root_sha256=self._recovery_root_digest(operation.project_root),
                    event_count=event_count,
                    event_watermark=packet.event_watermark,
                    packet_schema_version=packet.packet_schema_version,
                    references=references,
                    omissions=packet.omissions,
                    expected_packet_sha256=packet.packet_sha256,
                    created_at=created_at,
                    created_event_id=created_event_id,
                    created_event_sequence=1,
                    manifest_sha256=provisional_digest,
                )
                # The sequence and digest are assigned after the audit insert;
                # the provisional object is only used for source checks.
                current_aggregate = transaction.execute(
                    """
                    SELECT COUNT(*) AS count, COALESCE(MAX(sequence), 0) AS watermark
                    FROM harness_events WHERE task_id = ?
                    """,
                    (operation.operation_task_id,),
                ).fetchone()
                if current_aggregate is None or int(current_aggregate["count"]) != event_count or int(current_aggregate["watermark"]) != packet.event_watermark:
                    raise RecoveryError(RecoveryFailureCode.SNAPSHOT_DRIFT, "capture event horizon changed")
                horizon = self._recovery_event_prefix(
                    transaction,
                    task_id=operation.operation_task_id,
                    event_watermark=packet.event_watermark,
                    event_count=event_count,
                    failure_code=RecoveryFailureCode.SNAPSHOT_DRIFT,
                )
                event_refs = tuple(
                    ref for ref in references if ref.source_kind is ContextSourceKind.EVENT
                )
                for index, ref in enumerate(event_refs):
                    if index >= len(horizon) or horizon[index].event_id != ref.source_id or horizon[index].sequence != ref.source_version:
                        raise RecoveryError(RecoveryFailureCode.SNAPSHOT_DRIFT, "capture event prefix differs")
                self._verify_recovery_event_horizon(
                    transaction,
                    provisional,
                    failure_code=RecoveryFailureCode.SNAPSHOT_DRIFT,
                )
                resolved: list[ContextItem] = [current_task_item]
                horizon_by_identity = {(event.event_id, event.sequence): event for event in horizon}
                for ref, item in zip(references[1:], packet.items[1:], strict=True):
                    try:
                        if ref.source_kind is ContextSourceKind.EVENT:
                            event = horizon_by_identity.get((ref.source_id, ref.source_version))
                            if event is None:
                                raise RecoveryError(RecoveryFailureCode.SNAPSHOT_DRIFT, "capture event reference is outside the prefix")
                            expected_item = event_context_item(event, operation.operation_task_id)
                        elif ref.source_kind is ContextSourceKind.MEMORY:
                            expected_item = self._recovery_memory_item(transaction, operation, ref)
                        elif ref.source_kind is ContextSourceKind.SKILL:
                            expected_item = self._recovery_skill_item(transaction, operation, ref)
                        else:
                            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "task reference is not first")
                    except RecoveryError:
                        raise
                    except (ValidationError, TypeError, ValueError, json.JSONDecodeError) as exc:
                        raise RecoveryError(RecoveryFailureCode.SNAPSHOT_DRIFT, "capture source is corrupt") from exc
                    # A packet can be structurally valid while its persisted
                    # source row has changed; capture classifies that as drift.
                    if expected_item != item:
                        raise RecoveryError(RecoveryFailureCode.SNAPSHOT_DRIFT, "capture source content differs")
                    resolved.append(expected_item)
                for omission in packet.omissions:
                    if omission.source_kind is ContextSourceKind.EVENT:
                        continue
                    anchor_ref = RecoveryReference(
                        ordinal=0,
                        source_kind=omission.source_kind,
                        source_id=omission.first_omitted_source_id,
                        source_version=omission.first_omitted_source_version,
                        content_sha256="0" * 64,
                    )
                    if omission.source_kind is ContextSourceKind.MEMORY:
                        self._recovery_memory_item(transaction, operation, anchor_ref, omission=True)
                    elif omission.source_kind is ContextSourceKind.SKILL:
                        self._recovery_skill_item(transaction, operation, anchor_ref, omission=True)
                factory = {
                    1: ContextPacket.create,
                    2: ContextPacket.create_memory_context,
                    3: ContextPacket.create_skill_context,
                }[packet.packet_schema_version]
                rebuilt = factory(
                    task_id=packet.task_id,
                    task_version=packet.task_version,
                    event_watermark=packet.event_watermark,
                    items=tuple(resolved),
                    omissions=packet.omissions,
                )
                if rebuilt.canonical_json != packet.canonical_json:
                    raise RecoveryError(RecoveryFailureCode.SNAPSHOT_DRIFT, "capture packet bytes differ")
                snapshot_row = transaction.execute(
                    "SELECT canonical_task_json, content_sha256, first_captured_at FROM recovery_task_snapshots WHERE task_id = ? AND task_version = ?",
                    (packet.task_id, packet.task_version),
                ).fetchone()
                if snapshot_row is None:
                    transaction.execute(
                        """
                        INSERT INTO recovery_task_snapshots(
                            task_id, task_version, canonical_task_json,
                            content_sha256, first_captured_at
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            packet.task_id,
                            packet.task_version,
                            current_task_item.content,
                            current_task_item.provenance.content_sha256,
                            created_at,
                        ),
                    )
                elif (
                    snapshot_row["canonical_task_json"] != current_task_item.content
                    or snapshot_row["content_sha256"] != current_task_item.provenance.content_sha256
                    or created_at < str(snapshot_row["first_captured_at"])
                ):
                    raise RecoveryError(RecoveryFailureCode.SNAPSHOT_DRIFT, "task snapshot differs")
                audit_payload = canonicalize_event_payload(
                    {
                        "event_count": event_count,
                        "event_watermark": packet.event_watermark,
                        "manifest_id": manifest_id,
                        "manifest_schema_version": RECOVERY_MANIFEST_SCHEMA_VERSION,
                        "omission_count": len(packet.omissions),
                        "packet_schema_version": packet.packet_schema_version,
                        "packet_sha256": packet.packet_sha256,
                        "reference_count": len(references),
                        "task_version": packet.task_version,
                    }
                )
                audit = self._insert_event(
                    transaction,
                    event_id=created_event_id,
                    task_id=packet.task_id,
                    event_type=_RECOVERY_MANIFEST_CREATED_EVENT,
                    actor=operation.actor,
                    trace_id=operation.trace_id,
                    parent_event_id=None,
                    payload_json=audit_payload,
                    occurred_at=created_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                digest = recovery_manifest_sha256_from_parts(
                    manifest_id=manifest_id,
                    manifest_schema_version=RECOVERY_MANIFEST_SCHEMA_VERSION,
                    task_id=packet.task_id,
                    task_version=packet.task_version,
                    workspace_root_sha256=self._recovery_root_digest(operation.project_root),
                    event_count=event_count,
                    event_watermark=packet.event_watermark,
                    packet_schema_version=packet.packet_schema_version,
                    references=references,
                    omissions=packet.omissions,
                    expected_packet_sha256=packet.packet_sha256,
                    created_at=created_at,
                    created_event_id=created_event_id,
                    created_event_sequence=audit.sequence,
                )
                manifest = RecoveryManifest(
                    manifest_id=manifest_id,
                    manifest_schema_version=RECOVERY_MANIFEST_SCHEMA_VERSION,
                    task_id=packet.task_id,
                    task_version=packet.task_version,
                    workspace_root_sha256=self._recovery_root_digest(operation.project_root),
                    event_count=event_count,
                    event_watermark=packet.event_watermark,
                    packet_schema_version=packet.packet_schema_version,
                    references=references,
                    omissions=packet.omissions,
                    expected_packet_sha256=packet.packet_sha256,
                    created_at=created_at,
                    created_event_id=created_event_id,
                    created_event_sequence=audit.sequence,
                    manifest_sha256=digest,
                )
                try:
                    transaction.execute(
                        """
                        INSERT INTO recovery_manifests(
                            manifest_id, manifest_schema_version, task_id,
                            task_version, workspace_root_sha256, event_count,
                            event_watermark, packet_schema_version, reference_count,
                            omission_count, expected_packet_sha256, created_at,
                            created_event_id, created_event_sequence, manifest_sha256
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            manifest.manifest_id, manifest.manifest_schema_version,
                            manifest.task_id, manifest.task_version,
                            manifest.workspace_root_sha256, manifest.event_count,
                            manifest.event_watermark, manifest.packet_schema_version,
                            len(manifest.references), len(manifest.omissions),
                            manifest.expected_packet_sha256, manifest.created_at,
                            manifest.created_event_id, manifest.created_event_sequence,
                            manifest.manifest_sha256,
                        ),
                    )
                    for reference in manifest.references:
                        transaction.execute(
                            "INSERT INTO recovery_manifest_references(manifest_id, ordinal, source_kind, source_id, source_version, content_sha256) VALUES (?, ?, ?, ?, ?, ?)",
                            (
                                manifest.manifest_id, reference.ordinal,
                                reference.source_kind.value, reference.source_id,
                                reference.source_version, reference.content_sha256,
                            ),
                        )
                    for ordinal, omission in enumerate(manifest.omissions):
                        transaction.execute(
                            "INSERT INTO recovery_manifest_omissions(manifest_id, ordinal, source_kind, reason, omitted_item_count, first_omitted_source_id, first_omitted_source_version, first_omitted_position) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (
                                manifest.manifest_id, ordinal, omission.source_kind.value,
                                omission.reason.value, omission.omitted_item_count,
                                omission.first_omitted_source_id,
                                omission.first_omitted_source_version,
                                omission.first_omitted_position,
                            ),
                        )
                    persisted = self._recovery_manifest_from_rows(
                        transaction,
                        self._recovery_manifest_row(
                            transaction,
                            manifest.manifest_id,
                        ),
                    )
                    self._verify_recovery_audit(transaction, persisted)
                    self._verify_recovery_event_horizon(
                        transaction,
                        persisted,
                        failure_code=RecoveryFailureCode.SNAPSHOT_DRIFT,
                    )
                    if persisted != manifest:
                        raise RecoveryError(
                            RecoveryFailureCode.SNAPSHOT_DRIFT,
                            "persisted recovery manifest differs",
                        )
                except sqlite3.IntegrityError as exc:
                    raise RecoveryError(RecoveryFailureCode.IDENTITY_COLLISION, "recovery identity already exists") from exc
                return persisted
        except RecoveryError:
            raise
        except sqlite3.IntegrityError as exc:
            raise RecoveryError(RecoveryFailureCode.IDENTITY_COLLISION, "recovery identity already exists") from exc
        except sqlite3.Error as exc:
            raise StorageError("recovery capture transaction failed") from exc

    def list_recoverable_tasks(
        self,
        request: RecoverableTaskListRequest,
    ) -> RecoverableTaskListResult:
        if not isinstance(request, RecoverableTaskListRequest):
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "recoverable task list request is invalid")
        root_digest = self._recovery_root_digest(request.project_root)
        try:
            with self._read_transaction() as transaction:
                if request.after is not None:
                    cursor = request.after
                    if cursor.workspace_root_sha256 != root_digest:
                        raise RecoveryError(RecoveryFailureCode.CURSOR_SCOPE_MISMATCH, "task cursor project differs")
                    anchor = transaction.execute(
                        "SELECT workspace_root, created_at FROM tasks WHERE task_id = ?",
                        (cursor.task_id,),
                    ).fetchone()
                    if anchor is None:
                        raise RecoveryError(RecoveryFailureCode.CURSOR_ANCHOR_NOT_FOUND, "task cursor anchor was not found")
                    if anchor["workspace_root"] != request.project_root:
                        raise RecoveryError(RecoveryFailureCode.CURSOR_SCOPE_MISMATCH, "task cursor anchor project differs")
                    if anchor["created_at"] != cursor.created_at:
                        raise RecoveryError(RecoveryFailureCode.CURSOR_ANCHOR_MISMATCH, "task cursor anchor changed")
                    comparison = "AND (created_at > ? OR (created_at = ? AND task_id > ?))"
                    comparison_parameters: tuple[object, ...] = (cursor.created_at, cursor.created_at, cursor.task_id)
                else:
                    comparison = ""
                    comparison_parameters = ()
                candidates = transaction.execute(
                    f"""
                    SELECT task_id, workspace_root, title, objective, parent_task_id,
                           status, version, created_at, updated_at
                    FROM tasks
                    WHERE workspace_root = ?
                      AND status IN ('created', 'active', 'blocked')
                      {comparison}
                    ORDER BY created_at ASC, task_id COLLATE BINARY ASC
                    LIMIT ?
                    """,
                    (request.project_root, *comparison_parameters, MAX_RECOVERY_TASK_CANDIDATES),
                ).fetchall()
                found: list[RecoverableTaskSummary] = []
                last_examined: sqlite3.Row | None = None
                last_returned: sqlite3.Row | None = None
                extra_found = False
                for candidate in candidates:
                    has_manifest = transaction.execute(
                        "SELECT 1 FROM recovery_manifests WHERE task_id = ? LIMIT 1",
                        (candidate["task_id"],),
                    ).fetchone()
                    if has_manifest is None:
                        last_examined = candidate
                        continue
                    task = self._task_from_row(candidate)
                    summary = RecoverableTaskSummary(
                        task_id=task.task_id,
                        current_task_version=task.version,
                        status=task.status,
                        created_at=task.created_at,
                        updated_at=task.updated_at,
                    )
                    if len(found) < request.result_limit:
                        found.append(summary)
                        last_returned = candidate
                        last_examined = candidate
                    else:
                        extra_found = True
                        break
                next_cursor = None
                cursor_row = last_returned if extra_found else last_examined
                if cursor_row is not None and (
                    extra_found or len(candidates) == MAX_RECOVERY_TASK_CANDIDATES
                ):
                    next_cursor = RecoveryTaskCursor(
                        root_digest,
                        str(cursor_row["created_at"]),
                        str(cursor_row["task_id"]),
                    )
                return RecoverableTaskListResult(tuple(found), next_cursor)
        except RecoveryError:
            raise
        except (sqlite3.Error, StorageError, ValidationError, ValueError, TypeError) as exc:
            raise StorageError("recoverable task list query failed") from exc

    def list_recovery_manifests(
        self,
        request: RecoveryManifestListRequest,
    ) -> RecoveryManifestListResult:
        if not isinstance(request, RecoveryManifestListRequest):
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "manifest list request is invalid")
        try:
            with self._read_transaction() as transaction:
                task_row = self._recovery_task_row(transaction, request.operation.operation_task_id)
                if task_row["workspace_root"] != request.operation.project_root:
                    raise RecoveryError(RecoveryFailureCode.WORKSPACE_BOUNDARY_MISMATCH, "operation project does not match task")
                after_sequence = 0
                if request.after is not None:
                    cursor = request.after
                    if cursor.task_id != request.operation.operation_task_id:
                        raise RecoveryError(RecoveryFailureCode.CURSOR_SCOPE_MISMATCH, "manifest cursor task differs")
                    anchor = transaction.execute(
                        "SELECT task_id FROM recovery_manifests WHERE task_id = ? AND created_event_sequence = ?",
                        (cursor.task_id, cursor.created_event_sequence),
                    ).fetchone()
                    if anchor is None:
                        raise RecoveryError(RecoveryFailureCode.CURSOR_ANCHOR_NOT_FOUND, "manifest cursor anchor was not found")
                    after_sequence = cursor.created_event_sequence
                rows = transaction.execute(
                    """
                    SELECT * FROM recovery_manifests
                    WHERE task_id = ? AND created_event_sequence > ?
                    ORDER BY created_event_sequence ASC
                    LIMIT ?
                    """,
                    (request.operation.operation_task_id, after_sequence, request.result_limit + 1),
                ).fetchall()
                summaries: list[RecoveryManifestSummary] = []
                for row in rows[:request.result_limit]:
                    manifest = self._recovery_manifest_from_rows(transaction, row)
                    self._verify_recovery_audit(transaction, manifest)
                    summaries.append(
                        RecoveryManifestSummary(
                            manifest_id=manifest.manifest_id,
                            task_id=manifest.task_id,
                            task_version=manifest.task_version,
                            packet_schema_version=manifest.packet_schema_version,
                            expected_packet_sha256=manifest.expected_packet_sha256,
                            reference_count=len(manifest.references),
                            omission_count=len(manifest.omissions),
                            created_at=manifest.created_at,
                            created_event_sequence=manifest.created_event_sequence,
                            manifest_sha256=manifest.manifest_sha256,
                        )
                    )
                next_cursor = None
                if len(rows) > request.result_limit and summaries:
                    next_cursor = RecoveryManifestCursor(
                        request.operation.operation_task_id,
                        summaries[-1].created_event_sequence,
                    )
                return RecoveryManifestListResult(tuple(summaries), next_cursor)
        except RecoveryError:
            raise
        except (sqlite3.Error, StorageError, ValidationError, ValueError, TypeError) as exc:
            raise StorageError("recovery manifest list query failed") from exc

    def read_recovery_snapshot(
        self,
        request: RecoverContextRequest,
    ) -> RecoverySnapshot:
        if not isinstance(request, RecoverContextRequest):
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "recover context request is invalid")
        try:
            with self._read_transaction() as transaction:
                task_row = self._recovery_task_row(transaction, request.operation.operation_task_id)
                if task_row["workspace_root"] != request.operation.project_root:
                    raise RecoveryError(RecoveryFailureCode.WORKSPACE_BOUNDARY_MISMATCH, "operation project does not match task")
                manifest_row = self._recovery_manifest_row(transaction, request.manifest_id)
                if manifest_row["task_id"] != request.operation.operation_task_id:
                    raise RecoveryError(RecoveryFailureCode.WORKSPACE_BOUNDARY_MISMATCH, "manifest belongs to another task")
                if str(manifest_row["workspace_root_sha256"]) != self._recovery_root_digest(request.operation.project_root):
                    raise RecoveryError(RecoveryFailureCode.WORKSPACE_BOUNDARY_MISMATCH, "manifest project digest differs")
                snapshot_row = transaction.execute(
                    "SELECT * FROM recovery_task_snapshots WHERE task_id = ? AND task_version = ?",
                    (manifest_row["task_id"], manifest_row["task_version"]),
                ).fetchone()
                if snapshot_row is None:
                    raise RecoveryError(RecoveryFailureCode.TASK_SNAPSHOT_CORRUPTION, "task snapshot is missing")
                snapshot_task, snapshot_item = self._recovery_task_item_from_snapshot_row(
                    snapshot_row,
                    task_id=str(manifest_row["task_id"]),
                    task_version=int(manifest_row["task_version"]),
                )
                current_task = self._task_from_row(task_row)
                self._validate_recovery_current_task(snapshot_task, current_task)
                if current_task.status in TERMINAL_TASK_STATUSES:
                    raise RecoveryError(RecoveryFailureCode.TASK_NOT_RECOVERABLE, "current task is terminal")
                manifest = self._recovery_manifest_from_rows(transaction, manifest_row)
                self._verify_recovery_audit(transaction, manifest)
                horizon = self._verify_recovery_event_horizon(
                    transaction,
                    manifest,
                    failure_code=RecoveryFailureCode.EVENT_HORIZON_MISMATCH,
                )
                event_by_identity = {(event.event_id, event.sequence): event for event in horizon}
                items: list[ContextItem] = []
                for reference in manifest.references:
                    if reference.source_kind is ContextSourceKind.TASK:
                        item = snapshot_item
                    elif reference.source_kind is ContextSourceKind.EVENT:
                        event = event_by_identity.get((reference.source_id, reference.source_version))
                        if event is None:
                            raise RecoveryError(RecoveryFailureCode.EVENT_HORIZON_MISMATCH, "included event is missing")
                        try:
                            item = event_context_item(event, manifest.task_id)
                        except (ValidationError, TypeError, ValueError) as exc:
                            raise RecoveryError(RecoveryFailureCode.REFERENCE_DIGEST_MISMATCH, "event content differs") from exc
                        if item.provenance.content_sha256 != reference.content_sha256:
                            raise RecoveryError(RecoveryFailureCode.REFERENCE_DIGEST_MISMATCH, "event content differs")
                    elif reference.source_kind is ContextSourceKind.MEMORY:
                        item = self._recovery_memory_item(transaction, request.operation, reference)
                    elif reference.source_kind is ContextSourceKind.SKILL:
                        item = self._recovery_skill_item(transaction, request.operation, reference)
                    else:
                        raise RecoveryError(RecoveryFailureCode.MANIFEST_CORRUPTION, "unknown reference kind")
                    if item.provenance.content_sha256 != reference.content_sha256:
                        raise RecoveryError(RecoveryFailureCode.REFERENCE_DIGEST_MISMATCH, "reference content digest differs")
                    items.append(item)
                for omission in manifest.omissions:
                    if omission.source_kind is ContextSourceKind.MEMORY:
                        self._recovery_memory_item(
                            transaction,
                            request.operation,
                            RecoveryReference(0, ContextSourceKind.MEMORY, omission.first_omitted_source_id, omission.first_omitted_source_version, "0" * 64),
                            omission=True,
                        )
                    elif omission.source_kind is ContextSourceKind.SKILL:
                        self._recovery_skill_item(
                            transaction,
                            request.operation,
                            RecoveryReference(0, ContextSourceKind.SKILL, omission.first_omitted_source_id, omission.first_omitted_source_version, "0" * 64),
                            omission=True,
                        )
                try:
                    factory = {
                        1: ContextPacket.create,
                        2: ContextPacket.create_memory_context,
                        3: ContextPacket.create_skill_context,
                    }[manifest.packet_schema_version]
                    packet = factory(
                        task_id=manifest.task_id,
                        task_version=manifest.task_version,
                        event_watermark=manifest.event_watermark,
                        items=tuple(items),
                        omissions=manifest.omissions,
                    )
                except (KeyError, ValidationError, ContextError, TypeError, ValueError) as exc:
                    raise RecoveryError(RecoveryFailureCode.PACKET_DIGEST_MISMATCH, "recovered packet validation failed") from exc
                if packet.packet_sha256 != manifest.expected_packet_sha256:
                    raise RecoveryError(RecoveryFailureCode.PACKET_DIGEST_MISMATCH, "recovered packet digest differs")
                return RecoverySnapshot(manifest, current_task, tuple(items))
        except RecoveryError:
            raise
        except sqlite3.Error as exc:
            raise StorageError("recovery snapshot query failed") from exc

    def _require_connection(self) -> sqlite3.Connection:
        if self._connection is None:
            raise StorageClosedError("SQLite storage is not initialized")
        return self._connection
