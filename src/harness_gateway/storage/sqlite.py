"""Private SQLite connection, migration, and repository implementation."""

from __future__ import annotations

import hashlib
import hmac
import json
import keyword
import os
import re
import sqlite3
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from importlib import resources
from pathlib import Path
from typing import Callable, Iterator
from uuid import UUID, uuid4

from harness_gateway.core.contracts import (
    AuthorityTime,
    AuthorityBinding,
    AuthorityAction,
    AuthorityBlockAudit,
    AuthorityBlockRecordKind,
    AuthorityBlockRecordShape,
    ContainmentAttempt,
    ContainmentAttemptState,
    ContainmentRequest,
    ContainmentSourceFactKind,
    ContainmentTriggerKind,
    AuthorityEvidence,
    AuthorityEvidenceObservation,
    AuthorityEvidenceObservationKind,
    AuthorityEvidenceOriginalMatchDomain,
    AuthorityEvidenceOriginalRecordKind,
    AuthorityExpiryObservation,
    AuthorityHeadResultIntent,
    AuthorityHeadKind,
    AuthorityHeadSnapshot,
    AuthorityLifecycleBundle,
    AuthorityReceipt,
    PrincipalBindingObservation,
    PrincipalBindingRotationEvidence,
    AuthorityResourceKind,
    AuthorityTransition,
    AuthorityIdentifierKind,
    TaskCapability,
    TaskCapabilityGrant,
    TaskCapabilityLease,
    TaskAuthorizationDecision,
    AdmissionDecisionCode,
    AuthorizationPhase,
    ToolAdmissionBlock,
    ToolAdmissionDecision,
    ToolAdmissionEvidence,
    AdapterDispatchProof,
    DispatchClaim,
    DispatchClaimReleaseKind,
    ToolAdapterId,
    ToolDispatchResponse,
    ToolEffect,
    ToolFailureCode,
    ToolBinding,
    ToolBrokerError,
    ToolInvocation,
    ToolInvocationRequest,
    ToolInvocationState,
    ToolOutcome,
    ToolOutcomeDigestKind,
    ToolResult,
    ToolTransition,
    ToolTransitionReason,
    ToolUnknownReason,
    ToolAuthorizationBlock,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    _authority_digest,
    capture_authority_time,
    classify_authority_change,
    compute_authority_receipt_sha256,
    compute_authority_expiry_observation_sha256,
    compute_authority_evidence_observation_sha256,
    compute_authority_transition_sha256,
    compute_principal_binding_observation_sha256,
    compute_trusted_principal_binding_equality_sha256,
    compute_task_capability_lease_sha256,
    task_capability_grant_facts,
    task_capability_grants_cover,
    authority_head_snapshot_facts,
    authority_evidence_id_sha256,
    authority_evidence_comparison_sha256,
    authority_block_grants_sha256,
    authority_block_window_start,
    authority_identifier_sha256,
    compute_authority_block_aggregation_key_sha256,
    compute_authority_block_audit_sha256,
    compute_authority_block_binding_sha256,
    compute_containment_attempt_sha256,
    compute_containment_head_evidence_sha256,
    compute_containment_outcome_sha256,
    compute_containment_request_sha256,
    compute_containment_restart_scan_sha256,
    compute_containment_selected_head_expiry_proof_sha256,
    compute_containment_trigger_sha256,
    execution_target_resource_sha256,
    operation_task_resource_sha256,
    workspace_root_resource_sha256,
    EXPECTED_EMPTY_HEAD_SHA256,
    TOOL_INVOCATION_SCHEMA_VERSION,
    TOOL_OUTCOME_SCHEMA_VERSION,
    TOOL_RESULT_SCHEMA_VERSION,
    TOOL_TRANSITION_SCHEMA_VERSION,
    PREPARED_TTL_SECONDS,
    DISPATCH_CLAIM_SECONDS,
    MAX_PREPARED_PER_TASK,
    MAX_GLOBAL_ADAPTER_CALLS,
    MAX_TASK_ADAPTER_CALLS,
    MAX_TOOL_INVOCATIONS_PER_TASK,
    MAX_AUTHORITY_BLOCK_DELTAS_PER_KEY_PER_WINDOW,
    MAX_AUTHORITY_BLOCK_UNIQUE_KEYS_PER_PRINCIPAL_TASK_WINDOW,
    MAX_TOOL_AUTHORIZATION_DENIALS_PER_PRINCIPAL_TASK_WINDOW,
    MAX_AUTHORITY_CHANGE_DENIALS_PER_PRINCIPAL_TASK_WINDOW,
    MAX_AUTHORITY_BLOCK_ROWS_PER_WINDOW,
    MAX_AUTHORITY_BLOCK_ROWS_GLOBAL,
    MAX_AUTHORITY_BLOCK_RETENTION_SECONDS,
    MAX_TOOL_RESULT_BYTES,
    MAX_TOOL_RESULT_ITEMS,
    dispatch_claim_sha256,
    tool_argument_facts,
    tool_outcome_sha256,
    tool_request_sha256,
    tool_transition_sha256,
    validate_tool_transition_outcome,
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
from harness_gateway.core.events import (
    canonicalize_event_payload,
    canonicalize_tool_transition_event_payload,
    utc_timestamp,
)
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
_SCHEMA7_MIGRATION_VERSION = 7
_SCHEMA7_MIGRATION_NAME = "0007_tool_invocations.sql"
_MEMORY_FTS_PROBE_TABLE = "memory_fts5_capability_probe"
_MEMORY_CREATED_EVENT = "memory.created"
_MEMORY_UPDATED_EVENT = "memory.updated"
_SKILL_REGISTRY_BUILT_EVENT = "skill.registry_built"
_RECOVERY_MANIFEST_CREATED_EVENT = "recovery.manifest_created"
_CODE_SNAPSHOT_BUILT_EVENT = "code.snapshot_built"
_CODE_GRAPH_BUILT_EVENT = "code.graph_built"
_SCHEMA7_RESERVED_EVENT_TYPES = frozenset(
    {
        "authority.lifecycle_transitioned",
        "authority.principal_binding_observed",
        "authority.evidence_observed",
        "authority.block_recorded",
        "authority.containment_requested",
        "tool.invocation_transitioned",
    }
)
_SCHEMA7_TOOL_TERMINAL_STATES = frozenset(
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
_SCHEMA7_TOOL_UNKNOWN_FAILURES = {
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
_SCHEMA7_MAX_TOOL_AUDIT_PAYLOAD_BYTES = 16_384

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

_SCHEMA7_REQUIRED_TABLE_NAMES = frozenset(
    {
        "task_capability_lease_versions",
        "task_capability_lease_heads",
        "task_capability_transitions",
        "authority_receipts",
        "authority_expiry_observations",
        "authority_evidence_observations",
        "principal_binding_observations",
        "authority_time_high_water",
        "task_authorization_decisions",
        "tool_admission_decisions",
        "authority_block_audits",
        "containment_requests",
        "containment_attempts",
        "tool_invocations",
        "tool_invocation_transitions",
        "tool_invocation_outcomes",
        "tool_dispatch_claims",
    }
)
_SCHEMA7_REQUIRED_INDEX_NAMES = frozenset(
    {
        "ux_task_capability_lease_versions_family_version",
        "ux_task_capability_lease_versions_digest",
        "ux_task_capability_lease_heads_binding",
        "ux_task_capability_transitions_family_ordinal",
        "ux_task_capability_transitions_event",
        "ux_authority_receipts_evidence_identity",
        "ux_authority_receipts_provider_key_nonce",
        "ux_authority_receipts_transition",
        "ux_authority_receipts_event",
        "ux_authority_expiry_observations_family_ordinal",
        "ux_authority_expiry_observations_transition",
        "ux_authority_expiry_observations_event",
        "ux_authority_evidence_observations_evidence_ordinal",
        "ux_authority_evidence_observations_original_identity",
        "ux_authority_evidence_observations_original_provider_key_nonce",
        "ux_authority_evidence_observations_event",
        "ux_principal_binding_observations_family_ordinal",
        "ux_principal_binding_observations_event",
        "idx_authority_block_audits_window_kind_binding",
        "ux_authority_block_audits_aggregation_ordinal",
        "ux_authority_block_audits_event",
        "idx_authority_block_audits_global_sequence",
        "ux_task_authorization_decisions_invocation_phase",
        "ux_task_authorization_decisions_transition",
        "ux_tool_admission_decisions_invocation_phase",
        "ux_tool_admission_decisions_transition",
        "ux_containment_requests_operation_claim",
        "ux_containment_requests_event",
        "idx_containment_requests_sequence",
        "ux_containment_attempts_request",
        "ux_containment_attempts_operation_claim",
        "idx_tool_invocations_task_state_order",
        "idx_tool_invocations_state_order",
        "idx_tool_invocations_retry",
        "ux_tool_invocations_task_mutating_root_nonterminal",
        "ux_tool_invocation_transitions_invocation_ordinal",
        "ux_tool_invocation_transitions_event",
        "idx_tool_invocation_transitions_task_sequence",
        "ux_tool_invocation_outcomes_transition",
        "ux_tool_dispatch_claims_invocation",
        "idx_tool_dispatch_claims_expiry",
    }
)
_SCHEMA7_REQUIRED_TRIGGER_NAMES = frozenset(
    {
        "trg_task_capability_lease_versions_insert_guard",
        "trg_task_capability_lease_versions_no_update",
        "trg_task_capability_lease_versions_no_delete",
        "trg_task_capability_lease_heads_insert_guard",
        "trg_task_capability_lease_heads_update_cas",
        "trg_task_capability_lease_heads_no_delete",
        "trg_task_capability_transitions_insert_guard",
        "trg_task_capability_transitions_no_update",
        "trg_task_capability_transitions_no_delete",
        "trg_authority_receipts_insert_guard",
        "trg_authority_receipts_no_update",
        "trg_authority_receipts_no_delete",
        "trg_authority_expiry_observations_insert_guard",
        "trg_authority_expiry_observations_no_update",
        "trg_authority_expiry_observations_no_delete",
        "trg_authority_evidence_observations_insert_guard",
        "trg_authority_evidence_observations_no_update",
        "trg_authority_evidence_observations_no_delete",
        "trg_principal_binding_observations_insert_guard",
        "trg_principal_binding_observations_no_update",
        "trg_principal_binding_observations_no_delete",
        "trg_authority_time_high_water_insert_guard",
        "trg_authority_time_high_water_update_cas",
        "trg_authority_time_high_water_no_delete",
        "trg_task_authorization_decisions_insert_guard",
        "trg_task_authorization_decisions_no_update",
        "trg_task_authorization_decisions_no_delete",
        "trg_tool_admission_decisions_insert_guard",
        "trg_tool_admission_decisions_no_update",
        "trg_tool_admission_decisions_no_delete",
        "trg_authority_block_audits_insert_guard",
        "trg_authority_block_audits_no_update",
        "trg_authority_block_audits_no_delete",
        "trg_containment_requests_insert_guard",
        "trg_containment_requests_no_update",
        "trg_containment_requests_no_delete",
        "trg_containment_attempts_insert_guard",
        "trg_containment_attempts_no_update",
        "trg_containment_attempts_no_delete",
        "trg_tool_invocations_insert_guard",
        "trg_tool_invocations_update_cas",
        "trg_tool_invocations_no_delete",
        "trg_tool_invocation_transitions_insert_guard",
        "trg_tool_invocation_transitions_no_update",
        "trg_tool_invocation_transitions_no_delete",
        "trg_tool_invocation_outcomes_insert_guard",
        "trg_tool_invocation_outcomes_no_update",
        "trg_tool_invocation_outcomes_no_delete",
        "trg_tool_dispatch_claims_insert_guard",
        "trg_tool_dispatch_claims_release_cas",
        "trg_tool_dispatch_claims_no_delete",
        "trg_harness_events_schema7_reserved_insert_guard",
        "trg_authority_receipts_evidence_conflict",
        "trg_authority_evidence_observations_evidence_conflict",
        "trg_authority_receipts_nonce_conflict",
        "trg_authority_evidence_observations_nonce_conflict",
        "trg_authority_receipts_transition_event_parity",
        "trg_authority_expiry_observations_transition_event_parity",
        "trg_authority_evidence_observations_pair_parity",
        "trg_principal_binding_observations_head_event_parity",
        "trg_authority_block_audits_record_kind_matrix",
        "trg_task_authorization_decisions_phase_parity",
        "trg_tool_admission_decisions_phase_parity",
        "trg_containment_requests_parent_parity",
        "trg_containment_attempts_request_parity",
        "trg_tool_invocation_transitions_parent_parity",
        "trg_task_capability_transitions_receipt_expiry_after_insert",
        "trg_tool_invocation_outcomes_parent_parity",
        "trg_tool_dispatch_claims_release_parity",
        "trg_tool_invocations_authorization_after_insert",
        "trg_authority_block_audits_evidence_after_insert",
    }
)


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


class _AuthorityChangeRejected(Exception):
    """Internal marker for one authenticated, auditable lifecycle rejection."""

    def __init__(self, reason: ToolAuthorizationInternalReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def _utc_timestamp() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _harness_add_seconds(value: object, seconds: object) -> str | None:
    """Add integral seconds to one canonical fixed-microsecond UTC value."""

    if type(value) is not str or type(seconds) is not int:
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
            tzinfo=timezone.utc
        )
    except (TypeError, ValueError, OverflowError):
        return None
    if parsed.strftime("%Y-%m-%dT%H:%M:%S.%fZ") != value:
        return None
    try:
        return (parsed + timedelta(seconds=seconds)).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )
    except (OverflowError, ValueError):
        return None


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


def _schema_create_statement(value: str) -> str:
    """Remove leading line comments before canonical CREATE inspection."""

    lines = value.splitlines()
    while lines and (not lines[0].strip() or lines[0].lstrip().startswith("--")):
        lines.pop(0)
    return _canonical_schema_sql("\n".join(lines))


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


def _schema7_schema_definitions(script: str) -> dict[str, str]:
    """Extract the frozen 17/41/71 schema-7 CREATE inventory."""

    required_names = (
        _SCHEMA7_REQUIRED_TABLE_NAMES
        | _SCHEMA7_REQUIRED_INDEX_NAMES
        | _SCHEMA7_REQUIRED_TRIGGER_NAMES
    )
    definitions: dict[str, str] = {}
    for statement in _sql_statements(script):
        canonical = _schema_create_statement(statement)
        if not canonical.upper().startswith("CREATE "):
            raise MigrationError("schema-7 migration contains a non-CREATE statement")
        match = _CODE_CREATE_SCHEMA_OBJECT_PATTERN.match(canonical)
        if match is None:
            raise MigrationError("schema-7 migration contains an unsupported CREATE statement")
        name = match.group("name").lower()
        if name not in required_names:
            raise MigrationError(
                f"schema-7 migration defines unexpected schema object: {name}"
            )
        if name in definitions:
            raise MigrationError(f"schema-7 migration defines {name} more than once")
        definitions[name] = canonical
    if frozenset(definitions) != required_names:
        raise MigrationError("schema-7 migration does not define the exact schema objects")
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
        self._schema7_repository_ready = False
        self._schema7_event_write_gate_active = False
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
            self._schema7_repository_ready = False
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
            schema7_migration = next(
                (
                    migration
                    for migration in migrations
                    if migration.version == _SCHEMA7_MIGRATION_VERSION
                    and migration.name == _SCHEMA7_MIGRATION_NAME
                ),
                None,
            )
            schema7_schema_definitions = (
                _schema7_schema_definitions(schema7_migration.sql)
                if schema7_migration is not None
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
            memory_migration_applied, skill_migration_applied, code_migration_applied, code_graph_migration_applied, schema7_migration_applied = (
                self._verify_and_apply_migrations(
                    migrations,
                    memory_schema_definitions,
                    skill_schema_definitions,
                    recovery_schema_definitions,
                    code_schema_definitions,
                    code_graph_schema_definitions,
                    code_graph_upgrade_data_version,
                    schema7_schema_definitions,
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
            if schema7_schema_definitions is not None:
                if not schema7_migration_applied:
                    with self._read_transaction() as transaction:
                        self._verify_schema7_readiness(
                            transaction,
                            schema7_schema_definitions,
                        )
                self._schema7_repository_ready = True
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
        self._schema7_repository_ready = False
        self._schema7_event_write_gate_active = False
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

    def read_authority_time_high_water(self) -> tuple[str | None, int]:
        """Return the exact persisted monotonic authority-time cursor."""

        connection = self._require_schema7_ready()
        try:
            row = connection.execute(
                """
                SELECT high_water_at, version
                FROM authority_time_high_water
                WHERE singleton = 1
                """
            ).fetchone()
        except sqlite3.Error as exc:
            raise StorageError("authority high-water read failed") from exc
        if row is None:
            return None, 0
        high_water = row["high_water_at"]
        version = row["version"]
        if type(high_water) is not str or type(version) is not int or version < 1:
            raise StorageError("persisted authority high-water row is invalid")
        if _harness_add_seconds(high_water, 0) != high_water:
            raise StorageError("persisted authority high-water timestamp is invalid")
        return high_water, version

    @staticmethod
    def _schema7_capture_authority_time(
        connection: sqlite3.Connection,
        source_now: str,
    ) -> AuthorityTime:
        row = connection.execute(
            """
            SELECT high_water_at, version
            FROM authority_time_high_water
            WHERE singleton = 1
            """
        ).fetchone()
        if row is None:
            return capture_authority_time(
                source_now, high_water_before=None, previous_version=0
            )
        if type(row["high_water_at"]) is not str or type(row["version"]) is not int:
            raise StorageError("authority high-water row is invalid")
        return capture_authority_time(
            source_now,
            high_water_before=row["high_water_at"],
            previous_version=row["version"],
        )

    @staticmethod
    def _schema7_read_trusted_clock(
        *,
        trusted_clock: Callable[[], str] | None,
        source_now: str | None,
    ) -> str:
        """Read an injected clock exactly once while the write lock is held."""

        if trusted_clock is not None and source_now is not None:
            raise ValidationError(
                "trusted_clock", "cannot be combined with a source_now fixture"
            )
        if trusted_clock is None:
            if source_now is None:
                raise ValidationError(
                    "trusted_clock", "requires a trusted clock callable"
                )
            return source_now
        if not callable(trusted_clock):
            raise ValidationError("trusted_clock", "must be callable")
        try:
            value = trusted_clock()
        except Exception as exc:
            raise StorageError("trusted authority clock is unavailable") from exc
        if type(value) is not str:
            raise ValidationError(
                "trusted_clock", "must return one canonical timestamp"
            )
        return value

    @staticmethod
    def _schema7_require_authority_time(
        connection: sqlite3.Connection,
        authority_time: AuthorityTime,
    ) -> None:
        """Prove that one pre-captured trusted time owns the current write CAS.

        The repository never calls a clock.  Its caller captures exactly one
        source value, while this write transaction reconstructs the expected
        clamp from the locked singleton row.  A concurrent authority commit
        therefore turns the supplied time into an ordinary optimistic conflict
        instead of allowing a stale positive decision to advance the mark.
        """

        if not isinstance(authority_time, AuthorityTime):
            raise ValidationError("authority_time", "must be an AuthorityTime")
        expected = SQLiteStorage._schema7_capture_authority_time(
            connection, authority_time.source_now
        )
        if authority_time != expected:
            raise StorageError(
                "authority time no longer owns the current high-water version"
            )

    @staticmethod
    def _schema7_advance_authority_time(
        connection: sqlite3.Connection,
        authority_time: AuthorityTime,
        *,
        last_fact_kind: str,
        last_fact_id: str,
        last_fact_sha256: str,
    ) -> None:
        """Advance the singleton mark after its deterministic primary fact."""

        closed_kinds = {
            "receipt",
            "expiry_observation",
            "authorization_decision",
            "evidence_observation",
            "principal_binding_observation",
            "authority_block_audit",
            "containment_request",
            "tool_transition",
        }
        if last_fact_kind not in closed_kinds:
            raise ValidationError("last_fact_kind", "must use a closed fact kind")
        try:
            canonical_id = str(UUID(last_fact_id))
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValidationError("last_fact_id", "must be a canonical UUID") from exc
        if canonical_id != last_fact_id:
            raise ValidationError("last_fact_id", "must be a canonical UUID")
        if not re.fullmatch(r"[0-9a-f]{64}", last_fact_sha256):
            raise ValidationError("last_fact_sha256", "must be lowercase SHA-256")

        if authority_time.authority_time_version == 1:
            cursor = connection.execute(
                """
                INSERT INTO authority_time_high_water (
                    singleton, high_water_schema_version, high_water_at,
                    last_fact_kind, last_fact_id, last_fact_sha256, version
                ) VALUES (1, 1, ?, ?, ?, ?, 1)
                """,
                (
                    authority_time.authority_time_high_water_after,
                    last_fact_kind,
                    last_fact_id,
                    last_fact_sha256,
                ),
            )
        else:
            cursor = connection.execute(
                """
                UPDATE authority_time_high_water
                SET high_water_at = ?, last_fact_kind = ?, last_fact_id = ?,
                    last_fact_sha256 = ?, version = ?
                WHERE singleton = 1
                  AND version = ?
                  AND high_water_at = ?
                """,
                (
                    authority_time.authority_time_high_water_after,
                    last_fact_kind,
                    last_fact_id,
                    last_fact_sha256,
                    authority_time.authority_time_version,
                    authority_time.authority_time_version - 1,
                    authority_time.authority_time_high_water_before,
                ),
            )
        if cursor.rowcount != 1:
            raise StorageError("authority high-water CAS lost")

    @staticmethod
    def _insert_task_authorization_decision(
        connection: sqlite3.Connection,
        decision: TaskAuthorizationDecision,
    ) -> None:
        """Insert a precomputed allow decision inside its Tool transaction."""

        if not isinstance(decision, TaskAuthorizationDecision):
            raise ValidationError("decision", "must be TaskAuthorizationDecision")
        required, required_json, required_sha, required_count = (
            task_capability_grant_facts(decision.required_grants, require_nonempty=True)
        )
        effective, effective_json, effective_sha, effective_count = (
            task_capability_grant_facts(decision.effective_grants, require_nonempty=True)
        )
        del required, effective
        connection.execute(
            """
            INSERT INTO task_authorization_decisions (
                authorization_id, authorization_domain,
                authorization_schema_version, authorization_phase,
                invocation_id, request_sha256, operation_task_id,
                operation_task_version, invocation_expected_state,
                invocation_expected_version, invocation_authorized_state,
                invocation_authorized_version, invocation_transition_id,
                authorized_transition_intent_sha256,
                stable_principal_binding_id, principal_binding_hmac_key_id,
                principal_binding_hmac_sha256, execution_target_id,
                workspace_root_sha256, capability_lease_family_id,
                capability_lease_version_id, capability_lease_version,
                capability_lease_sha256, current_head_ordinal,
                current_head_transition_id, current_head_transition_sha256,
                tool_binding_sha256, required_grants_json,
                required_grants_sha256, required_grants_count,
                effective_grants_json, effective_grants_sha256,
                effective_grants_count, source_now,
                authority_time_high_water_before, effective_authority_at,
                authority_time_high_water_after, authority_time_version,
                decision, authorization_sha256
            ) VALUES (
                ?, 'harness.gateway.authority.authorization.v1', 1, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'allow', ?
            )
            """,
            (
                decision.authorization_id,
                decision.authorization_phase.value,
                decision.invocation_id,
                decision.request_sha256,
                decision.operation_task_id,
                decision.operation_task_version,
                decision.invocation_expected_state,
                decision.invocation_expected_version,
                decision.invocation_authorized_state,
                decision.invocation_authorized_version,
                decision.invocation_transition_id,
                decision.authorized_transition_intent_sha256,
                decision.binding.stable_principal_binding_id,
                decision.binding.principal_binding_hmac_key_id,
                decision.binding.principal_binding_hmac_sha256,
                decision.binding.execution_target_id,
                decision.binding.workspace_root_sha256,
                decision.lease.lease_family_id,
                decision.lease.lease_version_id,
                decision.lease.lease_version,
                decision.lease.lease_sha256,
                decision.head.head_ordinal,
                decision.head.head_transition_id,
                decision.head.head_transition_sha256,
                decision.tool_binding_sha256,
                required_json,
                required_sha,
                required_count,
                effective_json,
                effective_sha,
                effective_count,
                decision.authority_time.source_now,
                decision.authority_time.authority_time_high_water_before,
                decision.authority_time.effective_authority_at,
                decision.authority_time.authority_time_high_water_after,
                decision.authority_time.authority_time_version,
                decision.authorization_sha256,
            ),
        )

    @staticmethod
    def _insert_tool_admission_decision(
        connection: sqlite3.Connection,
        admission: ToolAdmissionDecision,
    ) -> None:
        """Insert the separate admission decision in the same Tool transaction."""

        if not isinstance(admission, ToolAdmissionDecision):
            raise ValidationError("admission", "must be ToolAdmissionDecision")
        evidence_value = admission.evidence.canonical_value
        evidence_json = json.dumps(
            evidence_value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        evidence_sha256 = _authority_digest(
            "harness.gateway.tool.admission-evidence.v1",
            phase=admission.phase.value,
            evidence_json=evidence_value,
            evidence_count=8,
        )
        connection.execute(
            """
            INSERT INTO tool_admission_decisions (
                admission_id, admission_schema_version, invocation_id, phase,
                request_sha256, operation_task_id, operation_task_version,
                invocation_expected_state, invocation_expected_version,
                invocation_authorized_state, invocation_authorized_version,
                invocation_transition_id, transition_intent_sha256,
                evaluated_at, authority_time_version, decision_code,
                evidence_json, evidence_sha256, evidence_count,
                admission_sha256
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                admission.admission_id,
                1,
                admission.invocation_id,
                admission.phase.value,
                admission.request_sha256,
                admission.operation_task_id,
                admission.operation_task_version,
                admission.invocation_expected_state,
                admission.invocation_expected_version,
                admission.invocation_authorized_state,
                admission.invocation_authorized_version,
                admission.invocation_transition_id,
                admission.transition_intent_sha256,
                admission.evaluated_at,
                admission.authority_time_version,
                admission.decision_code.value,
                evidence_json,
                evidence_sha256,
                8,
                admission.admission_sha256,
            ),
        )

    def _insert_authorization_bundle(
        self,
        connection: sqlite3.Connection,
        *,
        decision: TaskAuthorizationDecision,
        admission: ToolAdmissionDecision,
    ) -> None:
        """Insert the paired allow/admission facts for a Tool write transaction.

        This helper deliberately accepts the already owning SQLite transaction;
        it cannot commit a free-standing allow row.  Slice C's prepare/dispatch
        repository paths must insert the event, these two deferred-FK rows, the
        invocation/transition (and claim for dispatch), then advance high water
        before the outer transaction commits.
        """

        if not isinstance(decision, TaskAuthorizationDecision):
            raise ValidationError("decision", "must be TaskAuthorizationDecision")
        if not isinstance(admission, ToolAdmissionDecision):
            raise ValidationError("admission", "must be ToolAdmissionDecision")
        if not admission.allowed:
            raise ValidationError("admission", "must be an allow decision")
        if (
            admission.invocation_id != decision.invocation_id
            or admission.phase.value != decision.authorization_phase.value
            or admission.request_sha256 != decision.request_sha256
            or admission.operation_task_id != decision.operation_task_id
            or admission.operation_task_version != decision.operation_task_version
            or admission.invocation_expected_state
            != decision.invocation_expected_state
            or admission.invocation_expected_version
            != decision.invocation_expected_version
            or admission.invocation_authorized_state
            != decision.invocation_authorized_state
            or admission.invocation_authorized_version
            != decision.invocation_authorized_version
            or admission.invocation_transition_id
            != decision.invocation_transition_id
            or admission.transition_intent_sha256
            != decision.authorized_transition_intent_sha256
            or admission.evaluated_at
            != decision.authority_time.effective_authority_at
            or admission.authority_time_version
            != decision.authority_time.authority_time_version
        ):
            raise ValidationError(
                "authorization_bundle", "authorization and admission facts drift"
            )
        self._schema7_require_authority_time(connection, decision.authority_time)
        self._insert_task_authorization_decision(connection, decision)
        self._insert_tool_admission_decision(connection, admission)

    @staticmethod
    def _insert_authority_receipt(
        connection: sqlite3.Connection,
        receipt: AuthorityReceipt,
        *,
        event_sequence: int,
    ) -> None:
        """Persist one already validated successful lifecycle receipt."""

        if not isinstance(receipt, AuthorityReceipt):
            raise ValidationError("receipt", "must be AuthorityReceipt")
        projections: list[object] = []
        for grants in (
            receipt.prior_selected_grants,
            receipt.prior_effective_grants,
            receipt.result_selected_grants,
            receipt.result_effective_grants,
            receipt.proposed_grants,
        ):
            _, canonical, digest, count = task_capability_grant_facts(grants)
            projections.extend((canonical, digest, count))
        connection.execute(
            """
            INSERT INTO authority_receipts (
                receipt_id, receipt_schema_version, provider_id,
                provider_key_id, action, lease_family_id,
                expected_head_transition_sha256, project_id,
                operation_task_id, stable_principal_binding_id,
                principal_binding_hmac_key_id,
                principal_binding_hmac_sha256, execution_target_id,
                workspace_root_sha256,
                prior_selected_grants_json, prior_selected_grants_sha256,
                prior_selected_grants_count, prior_effective_grants_json,
                prior_effective_grants_sha256, prior_effective_grants_count,
                result_selected_grants_json, result_selected_grants_sha256,
                result_selected_grants_count, result_effective_grants_json,
                result_effective_grants_sha256, result_effective_grants_count,
                proposed_grants_json, proposed_grants_sha256,
                proposed_grants_count, old_lease_sha256, new_lease_sha256,
                result_selected_lease_sha256, source_now,
                authority_time_high_water_before, effective_authority_at,
                authority_time_high_water_after, authority_time_version,
                evidence_issued_at, evidence_expires_at, evidence_id_sha256,
                nonce_sha256, presented_bytes_sha256,
                evidence_comparison_sha256, consumption_outcome,
                authority_transition_id, authority_audit_event_id,
                authority_audit_event_sequence, external_reference,
                receipt_sha256
            ) VALUES (
                ?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
            )
            """,
            (
                receipt.receipt_id,
                receipt.provider_id,
                receipt.provider_key_id,
                receipt.action.value,
                receipt.lease_family_id,
                receipt.expected_head_transition_sha256,
                receipt.binding.project_id,
                receipt.binding.operation_task_id,
                receipt.binding.stable_principal_binding_id,
                receipt.binding.principal_binding_hmac_key_id,
                receipt.binding.principal_binding_hmac_sha256,
                receipt.binding.execution_target_id,
                receipt.binding.workspace_root_sha256,
                *projections,
                receipt.old_lease_sha256,
                receipt.new_lease_sha256,
                receipt.result_selected_lease_sha256,
                receipt.authority_time.source_now,
                receipt.authority_time.authority_time_high_water_before,
                receipt.authority_time.effective_authority_at,
                receipt.authority_time.authority_time_high_water_after,
                receipt.authority_time.authority_time_version,
                receipt.evidence_issued_at,
                receipt.evidence_expires_at,
                receipt.evidence_id_sha256,
                receipt.nonce_sha256,
                receipt.presented_bytes_sha256,
                receipt.evidence_comparison_sha256,
                receipt.consumption_outcome,
                receipt.authority_transition_id,
                receipt.authority_audit_event_id,
                event_sequence,
                receipt.external_reference,
                receipt.receipt_sha256,
            ),
        )

    @staticmethod
    def _insert_task_capability_lease(
        connection: sqlite3.Connection,
        lease: TaskCapabilityLease,
    ) -> None:
        if not isinstance(lease, TaskCapabilityLease):
            raise ValidationError("lease", "must be TaskCapabilityLease")
        _, grants_json, grants_sha, grants_count = task_capability_grant_facts(
            lease.grants, require_nonempty=True
        )
        connection.execute(
            """
            INSERT INTO task_capability_lease_versions (
                lease_version_id, lease_schema_version, lease_family_id,
                lease_version, project_id, operation_task_id,
                stable_principal_binding_id, principal_binding_hmac_key_id,
                principal_binding_hmac_sha256, execution_target_id,
                workspace_root_sha256, grants_json, grants_sha256,
                grants_count, issued_at, not_before, expires_at, receipt_id,
                previous_lease_sha256, lease_sha256
            ) VALUES (?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                lease.lease_version_id,
                lease.lease_family_id,
                lease.lease_version,
                lease.binding.project_id,
                lease.binding.operation_task_id,
                lease.binding.stable_principal_binding_id,
                lease.binding.principal_binding_hmac_key_id,
                lease.binding.principal_binding_hmac_sha256,
                lease.binding.execution_target_id,
                lease.binding.workspace_root_sha256,
                grants_json,
                grants_sha,
                grants_count,
                lease.issued_at,
                lease.not_before,
                lease.expires_at,
                lease.receipt_id,
                lease.previous_lease_sha256,
                lease.lease_sha256,
            ),
        )

    @staticmethod
    def _insert_authority_transition(
        connection: sqlite3.Connection,
        transition: AuthorityTransition,
        *,
        event_sequence: int,
    ) -> None:
        if not isinstance(transition, AuthorityTransition):
            raise ValidationError("transition", "must be AuthorityTransition")
        sequence_row = connection.execute(
            "SELECT COALESCE(MAX(sequence), 0) + 1 AS value FROM task_capability_transitions"
        ).fetchone()
        if sequence_row is None or type(sequence_row["value"]) is not int:
            raise StorageError("authority transition sequence allocation failed")
        expected_json, expected_sha = authority_head_snapshot_facts(
            transition.expected_head
        )
        connection.execute(
            """
            INSERT INTO task_capability_transitions (
                transition_id, transition_schema_version, sequence,
                lease_family_id, operation_task_id, head_ordinal,
                from_head_kind, to_head_kind, action, expected_head_json,
                expected_head_sha256, result_head_json, result_head_sha256,
                selected_lease_version_id, selected_lease_sha256, receipt_id,
                expiry_observation_id, source_now,
                authority_time_high_water_before, effective_authority_at,
                authority_time_high_water_after, authority_time_version,
                actor, trace_id, event_id, event_sequence, previous_sha256,
                transition_sha256
            ) VALUES (?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                transition.transition_id,
                sequence_row["value"],
                transition.lease_family_id,
                transition.operation_task_id,
                transition.head_ordinal,
                None
                if transition.from_head_kind is None
                else transition.from_head_kind.value,
                transition.to_head_kind.value,
                transition.action.value,
                expected_json,
                expected_sha,
                transition.result_head.canonical_json,
                transition.result_head.result_head_sha256,
                transition.selected_lease_version_id,
                transition.selected_lease_sha256,
                transition.receipt_id,
                transition.expiry_observation_id,
                transition.authority_time.source_now,
                transition.authority_time.authority_time_high_water_before,
                transition.authority_time.effective_authority_at,
                transition.authority_time.authority_time_high_water_after,
                transition.authority_time.authority_time_version,
                transition.actor,
                transition.trace_id,
                transition.event_id,
                event_sequence,
                transition.previous_sha256,
                transition.transition_sha256,
            ),
        )

    @staticmethod
    def _cas_task_capability_head(
        connection: sqlite3.Connection,
        *,
        binding: AuthorityBinding,
        transition: AuthorityTransition,
    ) -> None:
        result = transition.result_head
        if transition.expected_head is None:
            cursor = connection.execute(
                """
                INSERT INTO task_capability_lease_heads (
                    lease_family_id, head_schema_version, project_id,
                    operation_task_id, stable_principal_binding_id,
                    execution_target_id, workspace_root_sha256,
                    selected_lease_version_id, selected_lease_sha256,
                    selected_lease_version, head_kind, head_ordinal,
                    head_transition_id, head_transition_sha256, updated_at
                ) VALUES (?,1,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    transition.lease_family_id,
                    binding.project_id,
                    binding.operation_task_id,
                    binding.stable_principal_binding_id,
                    binding.execution_target_id,
                    binding.workspace_root_sha256,
                    result.selected_lease_version_id,
                    result.selected_lease_sha256,
                    result.selected_lease_version,
                    result.head_kind.value,
                    result.head_ordinal,
                    result.head_transition_id,
                    transition.transition_sha256,
                    transition.authority_time.effective_authority_at,
                ),
            )
        else:
            expected = transition.expected_head
            cursor = connection.execute(
                """
                UPDATE task_capability_lease_heads
                SET selected_lease_version_id = ?, selected_lease_sha256 = ?,
                    selected_lease_version = ?, head_kind = ?,
                    head_ordinal = ?, head_transition_id = ?,
                    head_transition_sha256 = ?, updated_at = ?
                WHERE lease_family_id = ?
                  AND project_id = ? AND operation_task_id = ?
                  AND stable_principal_binding_id = ?
                  AND execution_target_id = ? AND workspace_root_sha256 = ?
                  AND selected_lease_version_id = ?
                  AND selected_lease_sha256 = ?
                  AND selected_lease_version = ? AND head_kind = ?
                  AND head_ordinal = ? AND head_transition_id = ?
                  AND head_transition_sha256 = ?
                """,
                (
                    result.selected_lease_version_id,
                    result.selected_lease_sha256,
                    result.selected_lease_version,
                    result.head_kind.value,
                    result.head_ordinal,
                    result.head_transition_id,
                    transition.transition_sha256,
                    transition.authority_time.effective_authority_at,
                    transition.lease_family_id,
                    binding.project_id,
                    binding.operation_task_id,
                    binding.stable_principal_binding_id,
                    binding.execution_target_id,
                    binding.workspace_root_sha256,
                    expected.selected_lease_version_id,
                    expected.selected_lease_sha256,
                    expected.selected_lease_version,
                    expected.head_kind.value,
                    expected.head_ordinal,
                    expected.head_transition_id,
                    expected.head_transition_sha256,
                ),
            )
        if cursor.rowcount != 1:
            expected_ordinal = (
                -1
                if transition.expected_head is None
                else transition.expected_head.head_ordinal
            )
            actual_row = connection.execute(
                "SELECT head_ordinal FROM task_capability_lease_heads WHERE lease_family_id=?",
                (transition.lease_family_id,),
            ).fetchone()
            actual_ordinal = -1 if actual_row is None else int(actual_row["head_ordinal"])
            raise OptimisticConflictError(
                binding.operation_task_id, expected_ordinal, actual_ordinal
            )

    def _write_authority_lifecycle_rows(
        self,
        connection: sqlite3.Connection,
        *,
        receipt: AuthorityReceipt,
        lease: TaskCapabilityLease | None,
        transition: AuthorityTransition,
    ) -> None:
        """Write a validated lifecycle bundle inside its owning transaction."""

        payload_json = canonicalize_event_payload(
            {
                "payload_schema_version": 1,
                "event_type": "authority.lifecycle_transitioned",
                "source_kind": "task_capability_transition",
                "transition_id": transition.transition_id,
                "transition_sha256": transition.transition_sha256,
                "lease_family_id": transition.lease_family_id,
                "head_ordinal": transition.head_ordinal,
                "action": transition.action.value,
                "receipt_id": transition.receipt_id,
                "receipt_sha256": transition.receipt_sha256,
                "expiry_observation_id": None,
                "expiry_observation_sha256": None,
                "authority_time_version": transition.authority_time.authority_time_version,
            }
        )
        self._require_schema7_ready()
        self._schema7_require_authority_time(connection, transition.authority_time)
        task_row = connection.execute(
            "SELECT task_id FROM tasks WHERE task_id = ?",
            (transition.operation_task_id,),
        ).fetchone()
        if task_row is None:
            raise TaskNotFoundError(transition.operation_task_id)
        event = self._insert_schema7_event(
            connection,
            event_id=transition.event_id,
            task_id=transition.operation_task_id,
            event_type="authority.lifecycle_transitioned",
            actor=transition.actor,
            trace_id=transition.trace_id,
            parent_event_id=None,
            payload_json=payload_json,
            occurred_at=transition.authority_time.effective_authority_at,
            schema_version=EVENT_SCHEMA_VERSION,
        )
        self._insert_authority_receipt(
            connection, receipt, event_sequence=event.sequence
        )
        if lease is not None:
            self._insert_task_capability_lease(connection, lease)
        self._insert_authority_transition(
            connection, transition, event_sequence=event.sequence
        )
        self._cas_task_capability_head(
            connection,
            binding=receipt.binding,
            transition=transition,
        )
        self._schema7_advance_authority_time(
            connection,
            transition.authority_time,
            last_fact_kind="receipt",
            last_fact_id=receipt.receipt_id,
            last_fact_sha256=receipt.receipt_sha256,
        )
        if connection.execute("PRAGMA foreign_key_check").fetchall():
            raise StorageError("authority lifecycle foreign-key check failed")

    @staticmethod
    def _authority_receipt_from_row(row: sqlite3.Row) -> AuthorityReceipt:
        """Reconstruct and revalidate one immutable successful receipt."""

        binding = AuthorityBinding(
            project_id=row["project_id"],
            operation_task_id=row["operation_task_id"],
            stable_principal_binding_id=row["stable_principal_binding_id"],
            principal_binding_hmac_key_id=row["principal_binding_hmac_key_id"],
            principal_binding_hmac_sha256=row["principal_binding_hmac_sha256"],
            execution_target_id=row["execution_target_id"],
            workspace_root_sha256=row["workspace_root_sha256"],
        )

        authority_time = AuthorityTime(
            source_now=row["source_now"],
            authority_time_high_water_before=row[
                "authority_time_high_water_before"
            ],
            effective_authority_at=row["effective_authority_at"],
            authority_time_high_water_after=row["authority_time_high_water_after"],
            authority_time_version=row["authority_time_version"],
        )
        return AuthorityReceipt(
            receipt_id=row["receipt_id"],
            provider_id=row["provider_id"],
            provider_key_id=row["provider_key_id"],
            action=AuthorityAction(row["action"]),
            lease_family_id=row["lease_family_id"],
            expected_head_transition_sha256=row[
                "expected_head_transition_sha256"
            ],
            binding=binding,
            prior_selected_grants=SQLiteStorage._schema7_grants_from_json(
                row["prior_selected_grants_json"]
            ),
            prior_effective_grants=SQLiteStorage._schema7_grants_from_json(
                row["prior_effective_grants_json"]
            ),
            result_selected_grants=SQLiteStorage._schema7_grants_from_json(
                row["result_selected_grants_json"]
            ),
            result_effective_grants=SQLiteStorage._schema7_grants_from_json(
                row["result_effective_grants_json"]
            ),
            proposed_grants=SQLiteStorage._schema7_grants_from_json(
                row["proposed_grants_json"]
            ),
            old_lease_sha256=row["old_lease_sha256"],
            new_lease_sha256=row["new_lease_sha256"],
            result_selected_lease_sha256=row["result_selected_lease_sha256"],
            authority_time=authority_time,
            evidence_issued_at=row["evidence_issued_at"],
            evidence_expires_at=row["evidence_expires_at"],
            evidence_id_sha256=row["evidence_id_sha256"],
            nonce_sha256=row["nonce_sha256"],
            presented_bytes_sha256=row["presented_bytes_sha256"],
            evidence_comparison_sha256=row["evidence_comparison_sha256"],
            authority_transition_id=row["authority_transition_id"],
            authority_audit_event_id=row["authority_audit_event_id"],
            receipt_sha256=row["receipt_sha256"],
            consumption_outcome=row["consumption_outcome"],
            external_reference=row["external_reference"],
        )

    @staticmethod
    def _schema7_require_effective_authority_evidence(
        evidence: AuthorityEvidence,
        authority_time: AuthorityTime,
    ) -> None:
        """Reject future/expired evidence before any identity reservation."""

        issued = datetime.strptime(
            evidence.evidence_issued_at, "%Y-%m-%dT%H:%M:%S.%fZ"
        ).replace(tzinfo=timezone.utc)
        expires = datetime.strptime(
            evidence.evidence_expires_at, "%Y-%m-%dT%H:%M:%S.%fZ"
        ).replace(tzinfo=timezone.utc)
        effective = datetime.strptime(
            authority_time.effective_authority_at, "%Y-%m-%dT%H:%M:%S.%fZ"
        ).replace(tzinfo=timezone.utc)
        if not issued <= effective < expires:
            raise ValidationError(
                "evidence_expires_at", "evidence is not effective"
            )

    @staticmethod
    def _schema7_find_authority_evidence_original(
        connection: sqlite3.Connection,
        evidence: AuthorityEvidence,
    ) -> dict[str, object] | None:
        """Find the authoritative receipt/rejected-original match under lock.

        Evidence-ID identity wins over the independent provider/key/nonce
        domain.  Only successful receipts and ordinal-zero rejected originals
        are authority evidence originals; later observations never become one.
        """

        receipt_by_id = connection.execute(
            "SELECT * FROM authority_receipts WHERE evidence_id_sha256 = ?",
            (evidence.evidence_id_sha256,),
        ).fetchone()
        rejected_by_id = connection.execute(
            """
            SELECT * FROM authority_evidence_observations
            WHERE evidence_id_sha256 = ? AND observation_kind = 'rejected_original'
            """,
            (evidence.evidence_id_sha256,),
        ).fetchone()
        if receipt_by_id is not None and rejected_by_id is not None:
            raise StorageError("authority evidence identity is ambiguous")
        if receipt_by_id is not None:
            return {
                "match_domain": AuthorityEvidenceOriginalMatchDomain.EVIDENCE_ID,
                "record_kind": AuthorityEvidenceOriginalRecordKind.RECEIPT,
                "receipt_id": receipt_by_id["receipt_id"],
                "observation_id": None,
                "comparison_sha256": receipt_by_id[
                    "evidence_comparison_sha256"
                ],
                "evidence_id_sha256": receipt_by_id["evidence_id_sha256"],
                "receipt": SQLiteStorage._authority_receipt_from_row(receipt_by_id),
            }
        if rejected_by_id is not None:
            return {
                "match_domain": AuthorityEvidenceOriginalMatchDomain.EVIDENCE_ID,
                "record_kind": AuthorityEvidenceOriginalRecordKind.REJECTED_ORIGINAL_OBSERVATION,
                "receipt_id": None,
                "observation_id": rejected_by_id["observation_id"],
                "comparison_sha256": rejected_by_id[
                    "presented_comparison_sha256"
                ],
                "evidence_id_sha256": rejected_by_id["evidence_id_sha256"],
                "receipt": None,
            }

        receipt_by_nonce = connection.execute(
            """
            SELECT * FROM authority_receipts
            WHERE provider_id = ? AND provider_key_id = ? AND nonce_sha256 = ?
            """,
            (evidence.provider_id, evidence.provider_key_id, evidence.nonce_sha256),
        ).fetchone()
        rejected_by_nonce = connection.execute(
            """
            SELECT * FROM authority_evidence_observations
            WHERE provider_id = ? AND provider_key_id = ? AND nonce_sha256 = ?
              AND observation_kind = 'rejected_original'
            """,
            (evidence.provider_id, evidence.provider_key_id, evidence.nonce_sha256),
        ).fetchone()
        if receipt_by_nonce is not None and rejected_by_nonce is not None:
            raise StorageError("authority evidence nonce is ambiguous")
        if receipt_by_nonce is not None:
            return {
                "match_domain": AuthorityEvidenceOriginalMatchDomain.PROVIDER_KEY_NONCE,
                "record_kind": AuthorityEvidenceOriginalRecordKind.RECEIPT,
                "receipt_id": receipt_by_nonce["receipt_id"],
                "observation_id": None,
                "comparison_sha256": receipt_by_nonce[
                    "evidence_comparison_sha256"
                ],
                "evidence_id_sha256": receipt_by_nonce["evidence_id_sha256"],
                "receipt": SQLiteStorage._authority_receipt_from_row(receipt_by_nonce),
            }
        if rejected_by_nonce is not None:
            return {
                "match_domain": AuthorityEvidenceOriginalMatchDomain.PROVIDER_KEY_NONCE,
                "record_kind": AuthorityEvidenceOriginalRecordKind.REJECTED_ORIGINAL_OBSERVATION,
                "receipt_id": None,
                "observation_id": rejected_by_nonce["observation_id"],
                "comparison_sha256": rejected_by_nonce[
                    "presented_comparison_sha256"
                ],
                "evidence_id_sha256": rejected_by_nonce["evidence_id_sha256"],
                "receipt": None,
            }
        return None

    @staticmethod
    def _insert_authority_evidence_observation(
        connection: sqlite3.Connection,
        observation: AuthorityEvidenceObservation,
        *,
        event_sequence: int,
    ) -> None:
        _, _, proposed_sha256, proposed_count = task_capability_grant_facts(
            observation.evidence.proposed_grants
        )
        evidence = observation.evidence
        values: dict[str, object] = {
            "observation_id": observation.observation_id,
            "observation_schema_version": 1,
            "evidence_id_sha256": evidence.evidence_id_sha256,
            "nonce_sha256": evidence.nonce_sha256,
            "provider_id": evidence.provider_id,
            "provider_key_id": evidence.provider_key_id,
            "presented_bytes_sha256": evidence.presented_bytes_sha256,
            "action": evidence.action.value,
            "lease_family_id": evidence.lease_family_id,
            "project_id": evidence.binding.project_id,
            "operation_task_id": evidence.binding.operation_task_id,
            "stable_principal_binding_id": evidence.binding.stable_principal_binding_id,
            "execution_target_id": evidence.binding.execution_target_id,
            "workspace_root_sha256": evidence.binding.workspace_root_sha256,
            "expected_head_transition_sha256": evidence.expected_head_transition_sha256,
            "presented_comparison_sha256": evidence.presented_comparison_sha256,
            "original_match_domain": observation.original_match_domain.value,
            "original_record_kind": observation.original_record_kind.value,
            "original_receipt_id": observation.original_receipt_id,
            "original_observation_id": observation.original_observation_id,
            "original_comparison_sha256": observation.original_comparison_sha256,
            "proposed_grants_sha256": proposed_sha256,
            "proposed_grants_count": proposed_count,
            "evidence_issued_at": evidence.evidence_issued_at,
            "evidence_expires_at": evidence.evidence_expires_at,
            "principal_binding_hmac_key_id": evidence.binding.principal_binding_hmac_key_id,
            "principal_binding_hmac_sha256": evidence.binding.principal_binding_hmac_sha256,
            "observation_kind": observation.observation_kind.value,
            "source_now": observation.authority_time.source_now,
            "authority_time_high_water_before": observation.authority_time.authority_time_high_water_before,
            "effective_authority_at": observation.authority_time.effective_authority_at,
            "authority_time_high_water_after": observation.authority_time.authority_time_high_water_after,
            "authority_time_version": observation.authority_time.authority_time_version,
            "evidence_ordinal": observation.evidence_ordinal,
            "previous_sha256": observation.previous_sha256,
            "linked_block_audit_id": observation.linked_block_audit_id,
            "event_id": observation.event_id,
            "event_sequence": event_sequence,
            "observation_sha256": observation.observation_sha256,
        }
        columns = tuple(values)
        connection.execute(
            f"INSERT INTO authority_evidence_observations ({','.join(columns)}) "
            f"VALUES ({','.join('?' for _ in columns)})",
            tuple(values[column] for column in columns),
        )

    @staticmethod
    def _schema7_authority_block_quota_check(
        connection: sqlite3.Connection,
        *,
        authority_time: AuthorityTime,
        window_start: str,
        record_kind: AuthorityBlockRecordKind,
        project_sha256: str,
        operation_task_sha256: str,
        principal_sha256: str,
        aggregation_key_sha256: str,
        allow_existing_key: bool = False,
    ) -> None:
        oldest = connection.execute(
            "SELECT MIN(created_at) AS value FROM authority_block_audits"
        ).fetchone()["value"]
        if oldest is not None:
            oldest_at = datetime.strptime(
                str(oldest), "%Y-%m-%dT%H:%M:%S.%fZ"
            ).replace(tzinfo=timezone.utc)
            effective_at = datetime.strptime(
                authority_time.effective_authority_at,
                "%Y-%m-%dT%H:%M:%S.%fZ",
            ).replace(tzinfo=timezone.utc)
            if effective_at - oldest_at > timedelta(days=30):
                raise StorageError("authority denial retention bound reached")
        totals = connection.execute(
            """
            SELECT count(*) AS global_rows,
                   sum(CASE WHEN window_start=? THEN 1 ELSE 0 END) AS window_rows,
                   sum(CASE WHEN window_start=? AND record_kind=?
                              AND project_sha256=? AND operation_task_sha256=?
                              AND stable_principal_binding_sha256=?
                            THEN 1 ELSE 0 END) AS principal_kind_rows
            FROM authority_block_audits
            """,
            (
                window_start,
                window_start,
                record_kind.value,
                project_sha256,
                operation_task_sha256,
                principal_sha256,
            ),
        ).fetchone()
        per_kind_limit = (
            256
            if record_kind is AuthorityBlockRecordKind.TOOL_AUTHORIZATION_DENIAL
            else 128
        )
        if (
            totals is None
            or int(totals["global_rows"]) >= 100_000
            or int(totals["window_rows"] or 0) >= 4_096
            or int(totals["principal_kind_rows"] or 0) >= per_kind_limit
        ):
            raise StorageError("authority denial quota reached")
        existing = connection.execute(
            """
            SELECT 1 FROM authority_block_audits
            WHERE window_start=? AND record_kind=? AND aggregation_key_sha256=?
            """,
            (window_start, record_kind.value, aggregation_key_sha256),
        ).fetchone()
        if existing is not None and not allow_existing_key:
            raise StorageError("authority denial aggregation key already exists")
        if existing is not None:
            return
        unique_count = connection.execute(
            """
            SELECT count(DISTINCT aggregation_key_sha256) AS value
            FROM authority_block_audits
            WHERE window_start=? AND record_kind=? AND project_sha256=?
              AND operation_task_sha256=?
              AND stable_principal_binding_sha256=?
            """,
            (
                window_start,
                record_kind.value,
                project_sha256,
                operation_task_sha256,
                principal_sha256,
            ),
        ).fetchone()
        if unique_count is None or int(unique_count["value"]) >= 64:
            raise StorageError("authority denial unique-key quota reached")

    def _write_authority_evidence_observation(
        self,
        connection: sqlite3.Connection,
        *,
        evidence: AuthorityEvidence,
        authority_time: AuthorityTime,
        actor: str,
        trace_id: str,
        observation_kind: AuthorityEvidenceObservationKind,
        original: dict[str, object] | None,
        denial_reason: ToolAuthorizationInternalReason | None,
    ) -> tuple[AuthorityEvidenceObservation, ToolAuthorizationBlock | None]:
        """Write one observation and its optional denial in frozen DAG order."""

        paired = observation_kind in {
            AuthorityEvidenceObservationKind.REJECTED_ORIGINAL,
            AuthorityEvidenceObservationKind.CONFLICTING_REUSE,
            AuthorityEvidenceObservationKind.REPLAY_REJECTED,
        }
        if paired != (denial_reason is not None):
            raise ValidationError(
                "denial_reason", "must exist exactly for paired evidence observations"
            )
        if observation_kind is AuthorityEvidenceObservationKind.REJECTED_ORIGINAL:
            if original is not None:
                raise ValidationError("evidence", "rejected original already has an origin")
            match_domain = AuthorityEvidenceOriginalMatchDomain.SELF
            record_kind = AuthorityEvidenceOriginalRecordKind.SELF
            original_receipt_id = None
            original_observation_id = None
            original_comparison = evidence.presented_comparison_sha256
        else:
            if original is None:
                raise ValidationError("evidence", "later observation requires an origin")
            match_domain = original["match_domain"]
            record_kind = original["record_kind"]
            original_receipt_id = original["receipt_id"]
            original_observation_id = original["observation_id"]
            original_comparison = original["comparison_sha256"]

        previous_row = connection.execute(
            """
            SELECT evidence_ordinal, observation_sha256
            FROM authority_evidence_observations
            WHERE evidence_id_sha256=? ORDER BY evidence_ordinal DESC LIMIT 1
            """,
            (evidence.evidence_id_sha256,),
        ).fetchone()
        evidence_ordinal = 0 if previous_row is None else int(
            previous_row["evidence_ordinal"]
        ) + 1
        previous_sha256 = (
            None if previous_row is None else str(previous_row["observation_sha256"])
        )
        observation_id = str(uuid4())
        observation_event_id = str(uuid4())
        block_audit_id = str(uuid4()) if paired else None
        block_event_id = str(uuid4()) if paired else None
        observation_sha256 = compute_authority_evidence_observation_sha256(
            observation_id=observation_id,
            evidence=evidence,
            original_match_domain=match_domain,
            original_record_kind=record_kind,
            original_receipt_id=original_receipt_id,
            original_observation_id=original_observation_id,
            original_comparison_sha256=original_comparison,
            observation_kind=observation_kind,
            authority_time=authority_time,
            evidence_ordinal=evidence_ordinal,
            previous_sha256=previous_sha256,
            linked_block_audit_id=block_audit_id,
            event_id=observation_event_id,
        )
        observation = AuthorityEvidenceObservation(
            observation_id=observation_id,
            evidence=evidence,
            original_match_domain=match_domain,
            original_record_kind=record_kind,
            original_receipt_id=original_receipt_id,
            original_observation_id=original_observation_id,
            original_comparison_sha256=original_comparison,
            observation_kind=observation_kind,
            authority_time=authority_time,
            evidence_ordinal=evidence_ordinal,
            previous_sha256=previous_sha256,
            linked_block_audit_id=block_audit_id,
            event_id=observation_event_id,
            observation_sha256=observation_sha256,
        )
        observation_payload = canonicalize_event_payload(
            {
                "payload_schema_version": 1,
                "event_type": "authority.evidence_observed",
                "source_kind": "authority_evidence_observation",
                "observation_id": observation.observation_id,
                "observation_sha256": observation.observation_sha256,
                "evidence_id_sha256": evidence.evidence_id_sha256,
                "observation_kind": observation.observation_kind.value,
                "evidence_ordinal": observation.evidence_ordinal,
                "linked_block_audit_id": observation.linked_block_audit_id,
                "authority_time_version": authority_time.authority_time_version,
            }
        )
        observation_event = self._insert_schema7_event(
            connection,
            event_id=observation_event_id,
            task_id=evidence.binding.operation_task_id,
            event_type="authority.evidence_observed",
            actor=actor,
            trace_id=trace_id,
            parent_event_id=None,
            payload_json=observation_payload,
            occurred_at=authority_time.effective_authority_at,
            schema_version=EVENT_SCHEMA_VERSION,
        )
        self._insert_authority_evidence_observation(
            connection, observation, event_sequence=observation_event.sequence
        )

        if not paired:
            self._schema7_advance_authority_time(
                connection,
                authority_time,
                last_fact_kind="evidence_observation",
                last_fact_id=observation.observation_id,
                last_fact_sha256=observation.observation_sha256,
            )
            return observation, None

        assert denial_reason is not None
        assert block_audit_id is not None and block_event_id is not None
        binding = evidence.binding
        project_sha256 = authority_identifier_sha256(
            AuthorityIdentifierKind.PROJECT, binding.project_id
        )
        operation_task_sha256 = operation_task_resource_sha256(
            binding.operation_task_id
        )
        principal_sha256 = authority_identifier_sha256(
            AuthorityIdentifierKind.STABLE_PRINCIPAL_BINDING,
            binding.stable_principal_binding_id,
        )
        execution_target_sha256 = execution_target_resource_sha256(
            binding.execution_target_id
        )
        binding_sha256 = compute_authority_block_binding_sha256(
            project_sha256=project_sha256,
            operation_task_sha256=operation_task_sha256,
            stable_principal_binding_sha256=principal_sha256,
            execution_target_sha256=execution_target_sha256,
            workspace_root_sha256=binding.workspace_root_sha256,
        )
        provider_id_sha256 = authority_identifier_sha256(
            AuthorityIdentifierKind.PROVIDER, evidence.provider_id
        )
        provider_key_id_sha256 = authority_identifier_sha256(
            AuthorityIdentifierKind.PROVIDER_KEY, evidence.provider_key_id
        )
        receipt_id_sha256 = authority_identifier_sha256(
            AuthorityIdentifierKind.AUTHORITY_RECEIPT,
            evidence.receipt_id,
        )
        aggregation_key_sha256 = compute_authority_block_aggregation_key_sha256(
            record_kind=AuthorityBlockRecordKind.AUTHORITY_CHANGE_DENIAL,
            public_reason=ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
            internal_reason=denial_reason,
            binding_sha256=binding_sha256,
            invocation_id_sha256=None,
            request_sha256=None,
            tool_binding_sha256=None,
            required_grants_sha256=None,
            required_grants_count=None,
            missing_grants_sha256=None,
            missing_grants_count=None,
            authority_action=evidence.action,
            provider_id_sha256=provider_id_sha256,
            provider_key_id_sha256=provider_key_id_sha256,
            expected_head_transition_sha256=evidence.expected_head_transition_sha256,
            receipt_id_sha256=receipt_id_sha256,
            presented_receipt_sha256=evidence.presented_receipt_sha256,
            evidence_id_sha256=evidence.evidence_id_sha256,
            nonce_sha256=evidence.nonce_sha256,
            evidence_observation_sha256=observation.observation_sha256,
        )
        window_start = authority_block_window_start(
            authority_time.effective_authority_at
        )
        self._schema7_authority_block_quota_check(
            connection,
            authority_time=authority_time,
            window_start=window_start,
            record_kind=AuthorityBlockRecordKind.AUTHORITY_CHANGE_DENIAL,
            project_sha256=project_sha256,
            operation_task_sha256=operation_task_sha256,
            principal_sha256=principal_sha256,
            aggregation_key_sha256=aggregation_key_sha256,
        )
        record_sha256 = compute_authority_block_audit_sha256(
            audit_id=block_audit_id,
            record_kind=AuthorityBlockRecordKind.AUTHORITY_CHANGE_DENIAL,
            record_shape=AuthorityBlockRecordShape.FULL,
            window_start=window_start,
            aggregation_key_sha256=aggregation_key_sha256,
            aggregation_ordinal=0,
            public_reason=ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
            internal_reason=denial_reason,
            project_sha256=project_sha256,
            operation_task_sha256=operation_task_sha256,
            stable_principal_binding_sha256=principal_sha256,
            execution_target_sha256=execution_target_sha256,
            workspace_root_sha256=binding.workspace_root_sha256,
            binding_sha256=binding_sha256,
            authority_time=authority_time,
            previous_sha256=None,
            occurrence_count=1,
            invocation_id_sha256=None,
            request_sha256=None,
            tool_binding_sha256=None,
            required_grants_sha256=None,
            required_grants_count=None,
            missing_grants_sha256=None,
            missing_grants_count=None,
            authority_action=evidence.action,
            provider_id_sha256=provider_id_sha256,
            provider_key_id_sha256=provider_key_id_sha256,
            expected_head_transition_sha256=evidence.expected_head_transition_sha256,
            receipt_id_sha256=receipt_id_sha256,
            presented_receipt_sha256=evidence.presented_receipt_sha256,
            evidence_id_sha256=evidence.evidence_id_sha256,
            nonce_sha256=evidence.nonce_sha256,
            evidence_observation_sha256=observation.observation_sha256,
            created_at=authority_time.effective_authority_at,
            event_id=block_event_id,
        )
        audit = AuthorityBlockAudit(
            audit_id=block_audit_id,
            record_kind=AuthorityBlockRecordKind.AUTHORITY_CHANGE_DENIAL,
            record_shape=AuthorityBlockRecordShape.FULL,
            window_start=window_start,
            aggregation_key_sha256=aggregation_key_sha256,
            aggregation_ordinal=0,
            public_reason=ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
            internal_reason=denial_reason,
            project_sha256=project_sha256,
            operation_task_sha256=operation_task_sha256,
            stable_principal_binding_sha256=principal_sha256,
            execution_target_sha256=execution_target_sha256,
            workspace_root_sha256=binding.workspace_root_sha256,
            binding_sha256=binding_sha256,
            authority_time=authority_time,
            previous_sha256=None,
            occurrence_count=1,
            invocation_id_sha256=None,
            request_sha256=None,
            tool_binding_sha256=None,
            required_grants_sha256=None,
            required_grants_count=None,
            missing_grants_sha256=None,
            missing_grants_count=None,
            authority_action=evidence.action,
            provider_id_sha256=provider_id_sha256,
            provider_key_id_sha256=provider_key_id_sha256,
            expected_head_transition_sha256=evidence.expected_head_transition_sha256,
            receipt_id_sha256=receipt_id_sha256,
            presented_receipt_sha256=evidence.presented_receipt_sha256,
            evidence_id_sha256=evidence.evidence_id_sha256,
            nonce_sha256=evidence.nonce_sha256,
            evidence_observation_sha256=observation.observation_sha256,
            created_at=authority_time.effective_authority_at,
            event_id=block_event_id,
            record_sha256=record_sha256,
        )
        block_payload = canonicalize_event_payload(
            {
                "payload_schema_version": 1,
                "event_type": "authority.block_recorded",
                "source_kind": "authority_block_audit",
                "audit_id": audit.audit_id,
                "record_sha256": audit.record_sha256,
                "record_kind": audit.record_kind.value,
                "record_shape": audit.record_shape.value,
                "aggregation_key_sha256": audit.aggregation_key_sha256,
                "aggregation_ordinal": audit.aggregation_ordinal,
                "operation_task_sha256": audit.operation_task_sha256,
                "authority_time_version": authority_time.authority_time_version,
            }
        )
        block_event = self._insert_schema7_event(
            connection,
            event_id=block_event_id,
            task_id=binding.operation_task_id,
            event_type="authority.block_recorded",
            actor=actor,
            trace_id=trace_id,
            parent_event_id=None,
            payload_json=block_payload,
            occurred_at=authority_time.effective_authority_at,
            schema_version=EVENT_SCHEMA_VERSION,
        )
        global_row = connection.execute(
            "SELECT COALESCE(MAX(global_sequence),0)+1 AS value FROM authority_block_audits"
        ).fetchone()
        if global_row is None or type(global_row["value"]) is not int:
            raise StorageError("authority denial sequence allocation failed")
        columns = (
            "audit_id", "audit_schema_version", "record_kind", "record_shape",
            "window_start", "aggregation_key_sha256", "aggregation_ordinal",
            "public_reason", "internal_reason", "project_sha256",
            "operation_task_sha256", "stable_principal_binding_sha256",
            "execution_target_sha256", "workspace_root_sha256", "binding_sha256",
            "source_now", "authority_time_high_water_before",
            "effective_authority_at", "authority_time_high_water_after",
            "authority_time_version", "previous_sha256", "global_sequence",
            "occurrence_count", "invocation_id_sha256", "request_sha256",
            "tool_binding_sha256", "required_grants_sha256",
            "required_grants_count", "missing_grants_sha256", "missing_grants_count",
            "authority_action", "provider_id_sha256", "provider_key_id_sha256",
            "expected_head_transition_sha256", "receipt_id_sha256",
            "presented_receipt_sha256", "evidence_id_sha256", "nonce_sha256",
            "evidence_observation_sha256", "created_at", "event_id",
            "event_sequence", "record_sha256",
        )
        values = (
            audit.audit_id, 1, audit.record_kind.value, audit.record_shape.value,
            audit.window_start, audit.aggregation_key_sha256, audit.aggregation_ordinal,
            audit.public_reason.value, audit.internal_reason.value,
            audit.project_sha256, audit.operation_task_sha256,
            audit.stable_principal_binding_sha256, audit.execution_target_sha256,
            audit.workspace_root_sha256, audit.binding_sha256,
            authority_time.source_now, authority_time.authority_time_high_water_before,
            authority_time.effective_authority_at,
            authority_time.authority_time_high_water_after,
            authority_time.authority_time_version, None, global_row["value"], 1,
            None, None, None, None, None, None, None, evidence.action.value,
            provider_id_sha256, provider_key_id_sha256,
            evidence.expected_head_transition_sha256, receipt_id_sha256,
            evidence.presented_receipt_sha256, evidence.evidence_id_sha256,
            evidence.nonce_sha256, observation.observation_sha256,
            authority_time.effective_authority_at, block_event_id,
            block_event.sequence, audit.record_sha256,
        )
        connection.execute(
            f"INSERT INTO authority_block_audits ({','.join(columns)}) "
            f"VALUES ({','.join('?' for _ in columns)})",
            values,
        )
        self._schema7_advance_authority_time(
            connection,
            authority_time,
            last_fact_kind="authority_block_audit",
            last_fact_id=audit.audit_id,
            last_fact_sha256=audit.record_sha256,
        )
        return observation, ToolAuthorizationBlock(
            ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
            denial_reason,
            audit_id=audit.audit_id,
        )

    def _record_rejected_authority_change(
        self,
        evidence: AuthorityEvidence,
        *,
        actor: str,
        trace_id: str,
        trusted_clock: Callable[[], str],
        internal_reason: ToolAuthorizationInternalReason,
    ) -> ToolAuthorizationBlock:
        """Atomically record one trusted original business/CAS rejection."""

        if not isinstance(evidence, AuthorityEvidence):
            raise ValidationError("evidence", "must be AuthorityEvidence")
        if not callable(trusted_clock):
            raise ValidationError("trusted_clock", "must be callable")
        allowed = {
            ToolAuthorizationInternalReason.EXPIRED,
            ToolAuthorizationInternalReason.REVOKED,
            ToolAuthorizationInternalReason.BINDING_MISMATCH,
            ToolAuthorizationInternalReason.AMBIGUOUS_HEAD,
            ToolAuthorizationInternalReason.QUOTA,
        }
        if internal_reason not in allowed:
            raise ValidationError(
                "internal_reason", "is not an authority-change business rejection"
            )
        try:
            with self._transaction() as connection:
                self._require_schema7_ready()
                locked_source_now = self._schema7_read_trusted_clock(
                    trusted_clock=trusted_clock, source_now=None
                )
                authority_time = self._schema7_capture_authority_time(
                    connection, locked_source_now
                )
                self._schema7_require_effective_authority_evidence(
                    evidence, authority_time
                )
                if self._schema7_find_authority_evidence_original(
                    connection, evidence
                ) is not None:
                    raise StorageError("authority evidence already has an origin")
                _, block = self._write_authority_evidence_observation(
                    connection,
                    evidence=evidence,
                    authority_time=authority_time,
                    actor=actor,
                    trace_id=trace_id,
                    observation_kind=AuthorityEvidenceObservationKind.REJECTED_ORIGINAL,
                    original=None,
                    denial_reason=internal_reason,
                )
                if block is None:
                    raise StorageError("authority rejection audit was not created")
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise StorageError("authority rejection foreign-key check failed")
                return block
        except (StorageError, TaskNotFoundError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise StorageError("authority rejection invariant failed") from exc
        except sqlite3.Error as exc:
            raise StorageError("authority rejection commit failed") from exc

    def _apply_authority_change(
        self,
        evidence: AuthorityEvidence,
        *,
        requested_lease_expires_at: str | None,
        actor: str,
        trace_id: str,
        trusted_clock: Callable[[], str],
    ) -> AuthorityReceipt | ToolAuthorizationBlock:
        """Classify and atomically persist one authenticated lifecycle change.

        The private authority provider supplies only validated evidence and a
        requested absolute result expiry. The repository invokes
        ``trusted_clock`` exactly once after ``BEGIN IMMEDIATE`` and constructs
        every history-, classifier-, and time-dependent fact while it owns the
        write lock.
        """

        if not isinstance(evidence, AuthorityEvidence):
            raise ValidationError("evidence", "must be AuthorityEvidence")
        if not callable(trusted_clock):
            raise ValidationError("trusted_clock", "must be callable")
        if evidence.action is AuthorityAction.REVOKE:
            if requested_lease_expires_at is not None:
                raise ValidationError(
                    "requested_lease_expires_at", "revoke has no result expiry"
                )
        elif requested_lease_expires_at is None:
            raise ValidationError(
                "requested_lease_expires_at",
                "version-creating actions require a result expiry",
            )
        terminal_evidence: AuthorityEvidenceObservationKind | None = None
        try:
            with self._transaction() as connection:
                self._require_schema7_ready()
                locked_source_now = self._schema7_read_trusted_clock(
                    trusted_clock=trusted_clock, source_now=None
                )
                authority_time = self._schema7_capture_authority_time(
                    connection, locked_source_now
                )
                self._schema7_require_effective_authority_evidence(
                    evidence, authority_time
                )

                original = self._schema7_find_authority_evidence_original(
                    connection, evidence
                )
                if original is not None:
                    if (
                        original["match_domain"]
                        is AuthorityEvidenceOriginalMatchDomain.EVIDENCE_ID
                    ):
                        observation_kind = (
                            AuthorityEvidenceObservationKind.IDEMPOTENT_DUPLICATE
                            if original["comparison_sha256"]
                            == evidence.presented_comparison_sha256
                            else AuthorityEvidenceObservationKind.CONFLICTING_REUSE
                        )
                    else:
                        observation_kind = (
                            AuthorityEvidenceObservationKind.REPLAY_REJECTED
                        )
                    _, evidence_block = self._write_authority_evidence_observation(
                        connection,
                        evidence=evidence,
                        authority_time=authority_time,
                        actor=actor,
                        trace_id=trace_id,
                        observation_kind=observation_kind,
                        original=original,
                        denial_reason=(
                            None
                            if observation_kind
                            is AuthorityEvidenceObservationKind.IDEMPOTENT_DUPLICATE
                            else ToolAuthorizationInternalReason.EVIDENCE_REPLAY
                        ),
                    )
                    if connection.execute("PRAGMA foreign_key_check").fetchall():
                        raise StorageError(
                            "authority evidence observation foreign-key check failed"
                        )
                    if (
                        observation_kind
                        is AuthorityEvidenceObservationKind.IDEMPOTENT_DUPLICATE
                        and isinstance(original["receipt"], AuthorityReceipt)
                    ):
                        return original["receipt"]
                    if (
                        observation_kind
                        is not AuthorityEvidenceObservationKind.IDEMPOTENT_DUPLICATE
                        and evidence_block is None
                    ):
                        raise StorageError("authority evidence denial was not created")
                    terminal_evidence = observation_kind

                if terminal_evidence is None:
                    current = self.read_current_task_authority(evidence.binding)
                    if current is None:
                        stable_head = connection.execute(
                            """
                            SELECT lease_family_id
                            FROM task_capability_lease_heads
                            WHERE project_id=? AND operation_task_id=?
                              AND stable_principal_binding_id=?
                              AND execution_target_id=? AND workspace_root_sha256=?
                            """,
                            evidence.binding.stable_family_key,
                        ).fetchone()
                        if stable_head is not None:
                            raise _AuthorityChangeRejected(
                                ToolAuthorizationInternalReason.BINDING_MISMATCH
                            )
                        current_lease = None
                        current_head = None
                    else:
                        current_lease, current_head = current

                    proposed = tuple(evidence.proposed_grants)
                    if current_head is None:
                        if not proposed:
                            raise ValidationError(
                                "proposed_grants", "issue requires grants"
                            )
                        if (
                            evidence.action is not AuthorityAction.ISSUE
                            or evidence.expected_head_transition_sha256
                            != EXPECTED_EMPTY_HEAD_SHA256
                        ):
                            raise _AuthorityChangeRejected(
                                ToolAuthorizationInternalReason.AMBIGUOUS_HEAD
                            )
                        lease_family_id = evidence.lease_family_id
                        prior_selected: tuple[TaskCapabilityGrant, ...] = ()
                        prior_effective: tuple[TaskCapabilityGrant, ...] = ()
                        old_lease_sha256 = None
                        lease_version = 1
                        previous_lease_sha256 = None
                        head_ordinal = 0
                        from_head_kind = None
                        previous_transition_sha256 = None
                        action = AuthorityAction.ISSUE
                    else:
                        assert current_lease is not None
                        if evidence.lease_family_id != current_lease.lease_family_id:
                            raise _AuthorityChangeRejected(
                                ToolAuthorizationInternalReason.BINDING_MISMATCH
                            )
                        if (
                            evidence.expected_head_transition_sha256
                            != current_head.head_transition_sha256
                        ):
                            raise _AuthorityChangeRejected(
                                ToolAuthorizationInternalReason.AMBIGUOUS_HEAD
                            )
                        lease_family_id = current_lease.lease_family_id
                        prior_selected = current_lease.grants
                        prior_effective = current_lease.effective_grants(
                            current_head, authority_time.effective_authority_at
                        )
                        old_lease_sha256 = current_lease.lease_sha256
                        lease_version = current_lease.lease_version + 1
                        previous_lease_sha256 = current_lease.lease_sha256
                        head_ordinal = current_head.head_ordinal + 1
                        from_head_kind = current_head.head_kind
                        previous_transition_sha256 = current_head.head_transition_sha256

                        if evidence.action is AuthorityAction.REVOKE:
                            if proposed:
                                raise ValidationError(
                                    "proposed_grants", "revoke requires no grants"
                                )
                            if current_head.head_kind is AuthorityHeadKind.REVOKED:
                                raise _AuthorityChangeRejected(
                                    ToolAuthorizationInternalReason.REVOKED
                                )
                            action = AuthorityAction.REVOKE
                        elif not prior_effective:
                            if not proposed:
                                raise ValidationError(
                                    "proposed_grants", "reissue requires grants"
                                )
                            if evidence.action is not AuthorityAction.REISSUE:
                                raise _AuthorityChangeRejected(
                                    (
                                        ToolAuthorizationInternalReason.REVOKED
                                        if current_head.head_kind
                                        is AuthorityHeadKind.REVOKED
                                        else ToolAuthorizationInternalReason.EXPIRED
                                    )
                                )
                            action = AuthorityAction.REISSUE
                        else:
                            classified = classify_authority_change(
                                prior_selected,
                                current_lease.expires_at,
                                proposed,
                                requested_lease_expires_at,
                            )
                            if evidence.action is not classified:
                                raise _AuthorityChangeRejected(
                                    ToolAuthorizationInternalReason.AMBIGUOUS_HEAD
                                )
                            action = classified

                    # The trusted provider's signed envelope owns the receipt
                    # identity.  Replacing it here would sever positive rows
                    # from replay/denial commitments to that exact envelope.
                    receipt_id = evidence.receipt_id
                    transition_id = str(uuid4())
                    event_id = str(uuid4())
                    version_action = action is not AuthorityAction.REVOKE
                    lease: TaskCapabilityLease | None
                    if version_action:
                        lease_version_id = str(uuid4())
                        lease_sha256 = compute_task_capability_lease_sha256(
                            lease_version_id=lease_version_id,
                            lease_family_id=lease_family_id,
                            lease_version=lease_version,
                            binding=evidence.binding,
                            grants=proposed,
                            issued_at=authority_time.effective_authority_at,
                            not_before=authority_time.effective_authority_at,
                            expires_at=requested_lease_expires_at,
                            receipt_id=receipt_id,
                            previous_lease_sha256=previous_lease_sha256,
                        )
                        lease = TaskCapabilityLease(
                            lease_version_id=lease_version_id,
                            lease_family_id=lease_family_id,
                            lease_version=lease_version,
                            binding=evidence.binding,
                            grants=proposed,
                            issued_at=authority_time.effective_authority_at,
                            not_before=authority_time.effective_authority_at,
                            expires_at=requested_lease_expires_at,
                            receipt_id=receipt_id,
                            previous_lease_sha256=previous_lease_sha256,
                            lease_sha256=lease_sha256,
                        )
                        result_selected = proposed
                        result_effective = proposed
                        result_selected_lease_id = lease_version_id
                        result_selected_lease_sha256 = lease_sha256
                        result_selected_lease_version = lease_version
                        result_kind = AuthorityHeadKind.ACTIVE
                        new_lease_sha256: str | None = lease_sha256
                    else:
                        assert current_lease is not None
                        lease = None
                        result_selected = current_lease.grants
                        result_effective = ()
                        result_selected_lease_id = current_lease.lease_version_id
                        result_selected_lease_sha256 = current_lease.lease_sha256
                        result_selected_lease_version = current_lease.lease_version
                        result_kind = AuthorityHeadKind.REVOKED
                        new_lease_sha256 = None

                    result_head = AuthorityHeadResultIntent(
                        head_kind=result_kind,
                        selected_lease_version_id=result_selected_lease_id,
                        selected_lease_sha256=result_selected_lease_sha256,
                        selected_lease_version=result_selected_lease_version,
                        head_ordinal=head_ordinal,
                        head_transition_id=transition_id,
                    )
                    receipt_sha256 = compute_authority_receipt_sha256(
                        receipt_id=receipt_id,
                        provider_id=evidence.provider_id,
                        provider_key_id=evidence.provider_key_id,
                        action=action,
                        lease_family_id=lease_family_id,
                        expected_head_transition_sha256=evidence.expected_head_transition_sha256,
                        binding=evidence.binding,
                        prior_selected_grants=prior_selected,
                        prior_effective_grants=prior_effective,
                        result_selected_grants=result_selected,
                        result_effective_grants=result_effective,
                        proposed_grants=proposed,
                        old_lease_sha256=old_lease_sha256,
                        new_lease_sha256=new_lease_sha256,
                        result_selected_lease_sha256=result_selected_lease_sha256,
                        authority_time=authority_time,
                        evidence_issued_at=evidence.evidence_issued_at,
                        evidence_expires_at=evidence.evidence_expires_at,
                        evidence_id_sha256=evidence.evidence_id_sha256,
                        nonce_sha256=evidence.nonce_sha256,
                        presented_bytes_sha256=evidence.presented_bytes_sha256,
                        evidence_comparison_sha256=evidence.presented_comparison_sha256,
                        consumption_outcome="accepted_once",
                        authority_transition_id=transition_id,
                        authority_audit_event_id=event_id,
                        external_reference=evidence.external_reference,
                    )
                    receipt = AuthorityReceipt(
                        receipt_id=receipt_id,
                        provider_id=evidence.provider_id,
                        provider_key_id=evidence.provider_key_id,
                        action=action,
                        lease_family_id=lease_family_id,
                        expected_head_transition_sha256=evidence.expected_head_transition_sha256,
                        binding=evidence.binding,
                        prior_selected_grants=prior_selected,
                        prior_effective_grants=prior_effective,
                        result_selected_grants=result_selected,
                        result_effective_grants=result_effective,
                        proposed_grants=proposed,
                        old_lease_sha256=old_lease_sha256,
                        new_lease_sha256=new_lease_sha256,
                        result_selected_lease_sha256=result_selected_lease_sha256,
                        authority_time=authority_time,
                        evidence_issued_at=evidence.evidence_issued_at,
                        evidence_expires_at=evidence.evidence_expires_at,
                        evidence_id_sha256=evidence.evidence_id_sha256,
                        nonce_sha256=evidence.nonce_sha256,
                        presented_bytes_sha256=evidence.presented_bytes_sha256,
                        evidence_comparison_sha256=evidence.presented_comparison_sha256,
                        authority_transition_id=transition_id,
                        authority_audit_event_id=event_id,
                        receipt_sha256=receipt_sha256,
                        external_reference=evidence.external_reference,
                    )
                    transition_sha256 = compute_authority_transition_sha256(
                        transition_id=transition_id,
                        lease_family_id=lease_family_id,
                        operation_task_id=evidence.binding.operation_task_id,
                        head_ordinal=head_ordinal,
                        from_head_kind=from_head_kind,
                        to_head_kind=result_kind,
                        action=action,
                        expected_head=current_head,
                        result_head=result_head,
                        selected_lease_version_id=result_selected_lease_id,
                        selected_lease_sha256=result_selected_lease_sha256,
                        receipt_id=receipt_id,
                        receipt_sha256=receipt_sha256,
                        expiry_observation_id=None,
                        expiry_observation_sha256=None,
                        authority_time=authority_time,
                        actor=actor,
                        trace_id=trace_id,
                        event_id=event_id,
                        previous_sha256=previous_transition_sha256,
                    )
                    transition = AuthorityTransition(
                        transition_id=transition_id,
                        lease_family_id=lease_family_id,
                        operation_task_id=evidence.binding.operation_task_id,
                        head_ordinal=head_ordinal,
                        from_head_kind=from_head_kind,
                        to_head_kind=result_kind,
                        action=action,
                        expected_head=current_head,
                        result_head=result_head,
                        selected_lease_version_id=result_selected_lease_id,
                        selected_lease_sha256=result_selected_lease_sha256,
                        receipt_id=receipt_id,
                        receipt_sha256=receipt_sha256,
                        expiry_observation_id=None,
                        expiry_observation_sha256=None,
                        authority_time=authority_time,
                        actor=actor,
                        trace_id=trace_id,
                        event_id=event_id,
                        previous_sha256=previous_transition_sha256,
                        transition_sha256=transition_sha256,
                    )
                    self._write_authority_lifecycle_rows(
                        connection,
                        receipt=receipt,
                        lease=lease,
                        transition=transition,
                    )
                    self._schema7_contain_authority_loss(
                        connection,
                        binding=evidence.binding,
                        effective_grants=result_effective,
                        trigger_kind=ContainmentTriggerKind.AUTHORITY_GRANT_LOSS,
                        source_fact_kind=(
                            ContainmentSourceFactKind.AUTHORITY_TRANSITION
                        ),
                        source_fact_id=transition.transition_id,
                        source_fact_sha256=transition.transition_sha256,
                        authority_time=authority_time,
                    )
                    return receipt
        except _AuthorityChangeRejected as rejection:
            return self._record_rejected_authority_change(
                evidence,
                actor=actor,
                trace_id=trace_id,
                trusted_clock=trusted_clock,
                internal_reason=rejection.reason,
            )
        except OptimisticConflictError:
            return self._record_rejected_authority_change(
                evidence,
                actor=actor,
                trace_id=trace_id,
                trusted_clock=trusted_clock,
                internal_reason=ToolAuthorizationInternalReason.AMBIGUOUS_HEAD,
            )
        except (StorageError, TaskNotFoundError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise StorageError("authority change CAS failed") from exc
        except sqlite3.Error as exc:
            raise StorageError("authority change commit failed") from exc
        if terminal_evidence is not None:
            raise StorageError(
                f"authority evidence {terminal_evidence.value} was rejected"
            )
        raise StorageError("authority change transaction produced no result")

    def record_authorization_block(
        self,
        *,
        block: ToolAuthorizationBlock,
        authorization_phase: object,
        authority_binding: AuthorityBinding,
        invocation_id: str,
        request_sha256: str | None,
        tool_binding_sha256: str,
        required_grants: tuple[TaskCapabilityGrant, ...],
        authority_time: AuthorityTime | None = None,
        trusted_clock: Callable[[], str] | None = None,
        actor: str,
        trace_id: str,
        **_: object,
    ) -> ToolAuthorizationBlock:
        """Append one bounded digest-only Tool authorization denial.

        Full records and bounded one-occurrence deltas are chained under the
        schema-7 write lock.  Once a chain reaches its eight-delta bound, one
        terminal saturation marker is appended and the public result becomes
        the generic quota block.  Raw task/principal/resource values are used
        only long enough to compute the closed digest projection and are never
        inserted in ``authority_block_audits``.
        """

        if not isinstance(block, ToolAuthorizationBlock):
            raise ValidationError("block", "must be ToolAuthorizationBlock")
        if block.audit_id is not None:
            return block
        phase = getattr(authorization_phase, "value", authorization_phase)
        if phase not in {"prepare", "dispatch"}:
            raise ValidationError("authorization_phase", "must be prepare or dispatch")
        if not isinstance(authority_binding, AuthorityBinding):
            raise ValidationError("authority_binding", "must be AuthorityBinding")
        if request_sha256 is None or not re.fullmatch(r"[0-9a-f]{64}", request_sha256):
            raise ValidationError("request_sha256", "must be lowercase SHA-256")
        if not re.fullmatch(r"[0-9a-f]{64}", tool_binding_sha256):
            raise ValidationError("tool_binding_sha256", "must be lowercase SHA-256")
        if authority_time is None and trusted_clock is None:
            raise ValidationError(
                "trusted_clock", "requires a trusted clock or captured fixture time"
            )
        if authority_time is not None and trusted_clock is not None:
            raise ValidationError(
                "trusted_clock", "cannot be combined with captured authority_time"
            )
        if authority_time is not None and not isinstance(authority_time, AuthorityTime):
            raise ValidationError("authority_time", "must be AuthorityTime")
        if trusted_clock is not None and not callable(trusted_clock):
            raise ValidationError("trusted_clock", "must be callable")

        required = tuple(required_grants)
        required_sha256, required_count = authority_block_grants_sha256(required)
        if block.decision is ToolAuthorizationPublicReason.CAPABILITY_REQUIRED:
            missing_sha256, missing_count = authority_block_grants_sha256(
                block.missing_grants, missing=True
            )
        else:
            missing_sha256 = None
            missing_count = None

        project_sha256 = authority_identifier_sha256(
            AuthorityIdentifierKind.PROJECT, authority_binding.project_id
        )
        operation_task_sha256 = operation_task_resource_sha256(
            authority_binding.operation_task_id
        )
        principal_sha256 = authority_identifier_sha256(
            AuthorityIdentifierKind.STABLE_PRINCIPAL_BINDING,
            authority_binding.stable_principal_binding_id,
        )
        execution_target_sha256 = execution_target_resource_sha256(
            authority_binding.execution_target_id
        )
        binding_sha256 = compute_authority_block_binding_sha256(
            project_sha256=project_sha256,
            operation_task_sha256=operation_task_sha256,
            stable_principal_binding_sha256=principal_sha256,
            execution_target_sha256=execution_target_sha256,
            workspace_root_sha256=authority_binding.workspace_root_sha256,
        )
        invocation_sha256 = authority_identifier_sha256(
            AuthorityIdentifierKind.TOOL_INVOCATION, invocation_id
        )
        record_kind = AuthorityBlockRecordKind.TOOL_AUTHORIZATION_DENIAL
        aggregation_key_sha256 = compute_authority_block_aggregation_key_sha256(
            record_kind=record_kind,
            public_reason=block.decision,
            internal_reason=block.internal_reason,
            binding_sha256=binding_sha256,
            invocation_id_sha256=invocation_sha256,
            request_sha256=request_sha256,
            tool_binding_sha256=tool_binding_sha256,
            required_grants_sha256=required_sha256,
            required_grants_count=required_count,
            missing_grants_sha256=missing_sha256,
            missing_grants_count=missing_count,
            authority_action=None,
            provider_id_sha256=None,
            provider_key_id_sha256=None,
            expected_head_transition_sha256=None,
            receipt_id_sha256=None,
            presented_receipt_sha256=None,
            evidence_id_sha256=None,
            nonce_sha256=None,
            evidence_observation_sha256=None,
        )
        try:
            owned_connection = self._require_schema7_ready()
            transaction_scope = (
                nullcontext(owned_connection)
                if owned_connection.in_transaction
                else self._transaction()
            )
            with transaction_scope as connection:
                self._require_schema7_ready()
                if trusted_clock is not None:
                    locked_source_now = self._schema7_read_trusted_clock(
                        trusted_clock=trusted_clock, source_now=None
                    )
                    authority_time = self._schema7_capture_authority_time(
                        connection, locked_source_now
                    )
                else:
                    assert authority_time is not None
                    self._schema7_require_authority_time(connection, authority_time)
                window_start = authority_block_window_start(
                    authority_time.effective_authority_at
                )
                task_row = connection.execute(
                    "SELECT task_id FROM tasks WHERE task_id = ?",
                    (authority_binding.operation_task_id,),
                ).fetchone()
                if task_row is None:
                    raise TaskNotFoundError(authority_binding.operation_task_id)

                chain = connection.execute(
                    """
                    SELECT aggregation_ordinal, record_shape, record_sha256, audit_id
                    FROM authority_block_audits
                    WHERE window_start = ? AND record_kind = ?
                      AND aggregation_key_sha256 = ?
                    ORDER BY aggregation_ordinal ASC
                    """,
                    (window_start, record_kind.value, aggregation_key_sha256),
                ).fetchall()
                if chain and (
                    block.decision
                    is ToolAuthorizationPublicReason.OPERATION_UNAVAILABLE
                    and block.internal_reason
                    is ToolAuthorizationInternalReason.FUTURE_ACTIVATION
                ):
                    return replace(block, audit_id=str(chain[0]["audit_id"]))
                if chain and chain[-1]["record_shape"] == "saturation":
                    return ToolAuthorizationBlock(
                        ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                        ToolAuthorizationInternalReason.QUOTA,
                        audit_id=str(chain[-1]["audit_id"]),
                    )
                self._schema7_authority_block_quota_check(
                    connection,
                    authority_time=authority_time,
                    window_start=window_start,
                    record_kind=record_kind,
                    project_sha256=project_sha256,
                    operation_task_sha256=operation_task_sha256,
                    principal_sha256=principal_sha256,
                    aggregation_key_sha256=aggregation_key_sha256,
                    allow_existing_key=bool(chain),
                )
                if not chain:
                    shape = AuthorityBlockRecordShape.FULL
                    aggregation_ordinal = 0
                    previous_sha256 = None
                elif len(chain) <= 8:
                    shape = AuthorityBlockRecordShape.DELTA
                    aggregation_ordinal = len(chain)
                    previous_sha256 = str(chain[-1]["record_sha256"])
                else:
                    shape = AuthorityBlockRecordShape.SATURATION
                    aggregation_ordinal = len(chain)
                    previous_sha256 = str(chain[-1]["record_sha256"])

                audit_id = str(uuid4())
                event_id = str(uuid4())
                record_sha256 = compute_authority_block_audit_sha256(
                    audit_id=audit_id,
                    record_kind=record_kind,
                    record_shape=shape,
                    window_start=window_start,
                    aggregation_key_sha256=aggregation_key_sha256,
                    aggregation_ordinal=aggregation_ordinal,
                    public_reason=block.decision,
                    internal_reason=block.internal_reason,
                    project_sha256=project_sha256,
                    operation_task_sha256=operation_task_sha256,
                    stable_principal_binding_sha256=principal_sha256,
                    execution_target_sha256=execution_target_sha256,
                    workspace_root_sha256=authority_binding.workspace_root_sha256,
                    binding_sha256=binding_sha256,
                    authority_time=authority_time,
                    previous_sha256=previous_sha256,
                    occurrence_count=1,
                    invocation_id_sha256=invocation_sha256,
                    request_sha256=request_sha256,
                    tool_binding_sha256=tool_binding_sha256,
                    required_grants_sha256=required_sha256,
                    required_grants_count=required_count,
                    missing_grants_sha256=missing_sha256,
                    missing_grants_count=missing_count,
                    authority_action=None,
                    provider_id_sha256=None,
                    provider_key_id_sha256=None,
                    expected_head_transition_sha256=None,
                    receipt_id_sha256=None,
                    presented_receipt_sha256=None,
                    evidence_id_sha256=None,
                    nonce_sha256=None,
                    evidence_observation_sha256=None,
                    created_at=authority_time.effective_authority_at,
                    event_id=event_id,
                )
                audit = AuthorityBlockAudit(
                    audit_id=audit_id,
                    record_kind=record_kind,
                    record_shape=shape,
                    window_start=window_start,
                    aggregation_key_sha256=aggregation_key_sha256,
                    aggregation_ordinal=aggregation_ordinal,
                    public_reason=block.decision,
                    internal_reason=block.internal_reason,
                    project_sha256=project_sha256,
                    operation_task_sha256=operation_task_sha256,
                    stable_principal_binding_sha256=principal_sha256,
                    execution_target_sha256=execution_target_sha256,
                    workspace_root_sha256=authority_binding.workspace_root_sha256,
                    binding_sha256=binding_sha256,
                    authority_time=authority_time,
                    previous_sha256=previous_sha256,
                    occurrence_count=1,
                    invocation_id_sha256=invocation_sha256,
                    request_sha256=request_sha256,
                    tool_binding_sha256=tool_binding_sha256,
                    required_grants_sha256=required_sha256,
                    required_grants_count=required_count,
                    missing_grants_sha256=missing_sha256,
                    missing_grants_count=missing_count,
                    authority_action=None,
                    provider_id_sha256=None,
                    provider_key_id_sha256=None,
                    expected_head_transition_sha256=None,
                    receipt_id_sha256=None,
                    presented_receipt_sha256=None,
                    evidence_id_sha256=None,
                    nonce_sha256=None,
                    evidence_observation_sha256=None,
                    created_at=authority_time.effective_authority_at,
                    event_id=event_id,
                    record_sha256=record_sha256,
                )
                payload_json = canonicalize_event_payload(
                    {
                        "payload_schema_version": 1,
                        "event_type": "authority.block_recorded",
                        "source_kind": "authority_block_audit",
                        "audit_id": audit.audit_id,
                        "record_sha256": audit.record_sha256,
                        "record_kind": audit.record_kind.value,
                        "record_shape": audit.record_shape.value,
                        "aggregation_key_sha256": audit.aggregation_key_sha256,
                        "aggregation_ordinal": audit.aggregation_ordinal,
                        "operation_task_sha256": audit.operation_task_sha256,
                        "authority_time_version": audit.authority_time.authority_time_version,
                    }
                )
                event = self._insert_schema7_event(
                    connection,
                    event_id=event_id,
                    task_id=authority_binding.operation_task_id,
                    event_type="authority.block_recorded",
                    actor=actor,
                    trace_id=trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=authority_time.effective_authority_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                global_row = connection.execute(
                    "SELECT COALESCE(MAX(global_sequence), 0) + 1 AS value FROM authority_block_audits"
                ).fetchone()
                if global_row is None or type(global_row["value"]) is not int:
                    raise StorageError("authority denial sequence allocation failed")
                connection.execute(
                    """
                    INSERT INTO authority_block_audits (
                        audit_id, audit_schema_version, record_kind,
                        record_shape, window_start, aggregation_key_sha256,
                        aggregation_ordinal, public_reason, internal_reason,
                        project_sha256, operation_task_sha256,
                        stable_principal_binding_sha256,
                        execution_target_sha256, workspace_root_sha256,
                        binding_sha256, source_now,
                        authority_time_high_water_before,
                        effective_authority_at, authority_time_high_water_after,
                        authority_time_version, previous_sha256, global_sequence,
                        occurrence_count, invocation_id_sha256, request_sha256,
                        tool_binding_sha256, required_grants_sha256,
                        required_grants_count, missing_grants_sha256,
                        missing_grants_count, authority_action,
                        provider_id_sha256, provider_key_id_sha256,
                        expected_head_transition_sha256, receipt_id_sha256,
                        presented_receipt_sha256, evidence_id_sha256,
                        nonce_sha256, evidence_observation_sha256, created_at,
                        event_id, event_sequence, record_sha256
                    ) VALUES (
                        ?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
                        ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
                    )
                    """,
                    (
                        audit.audit_id,
                        audit.record_kind.value,
                        audit.record_shape.value,
                        audit.window_start,
                        audit.aggregation_key_sha256,
                        audit.aggregation_ordinal,
                        audit.public_reason.value,
                        audit.internal_reason.value,
                        audit.project_sha256,
                        audit.operation_task_sha256,
                        audit.stable_principal_binding_sha256,
                        audit.execution_target_sha256,
                        audit.workspace_root_sha256,
                        audit.binding_sha256,
                        audit.authority_time.source_now,
                        audit.authority_time.authority_time_high_water_before,
                        audit.authority_time.effective_authority_at,
                        audit.authority_time.authority_time_high_water_after,
                        audit.authority_time.authority_time_version,
                        audit.previous_sha256,
                        global_row["value"],
                        audit.occurrence_count,
                        audit.invocation_id_sha256,
                        audit.request_sha256,
                        audit.tool_binding_sha256,
                        audit.required_grants_sha256,
                        audit.required_grants_count,
                        audit.missing_grants_sha256,
                        audit.missing_grants_count,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        audit.created_at,
                        audit.event_id,
                        event.sequence,
                        audit.record_sha256,
                    ),
                )
                self._schema7_advance_authority_time(
                    connection,
                    authority_time,
                    last_fact_kind="authority_block_audit",
                    last_fact_id=audit.audit_id,
                    last_fact_sha256=audit.record_sha256,
                )
                if shape is AuthorityBlockRecordShape.SATURATION:
                    return ToolAuthorizationBlock(
                        ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                        ToolAuthorizationInternalReason.QUOTA,
                        audit_id=audit.audit_id,
                    )
                return replace(block, audit_id=audit.audit_id)
        except (
            OptimisticConflictError,
            StorageError,
            TaskNotFoundError,
            ValidationError,
        ):
            raise
        except sqlite3.IntegrityError as exc:
            raise StorageError("authority denial audit invariant failed") from exc
        except sqlite3.Error as exc:
            raise StorageError("authority denial audit commit failed") from exc

    @staticmethod
    def _insert_authority_expiry_observation(
        connection: sqlite3.Connection,
        observation: AuthorityExpiryObservation,
        *,
        event_sequence: int,
    ) -> None:
        if not isinstance(observation, AuthorityExpiryObservation):
            raise ValidationError(
                "observation", "must be AuthorityExpiryObservation"
            )
        expected_json, expected_sha = authority_head_snapshot_facts(
            observation.expected_head
        )
        values: dict[str, object] = {
            "observation_id": observation.observation_id,
            "observation_schema_version": 1,
            "lease_family_id": observation.lease_family_id,
            "operation_task_id": observation.operation_task_id,
            "expected_head_json": expected_json,
            "expected_head_sha256": expected_sha,
            "result_head_json": observation.result_head.canonical_json,
            "result_head_sha256": observation.result_head.result_head_sha256,
        }
        for prefix, grants in (
            ("prior_selected", observation.prior_selected_grants),
            ("prior_effective", observation.prior_effective_grants),
            ("result_selected", observation.result_selected_grants),
            ("result_effective", observation.result_effective_grants),
        ):
            _, canonical, digest, count = task_capability_grant_facts(grants)
            values[f"{prefix}_grants_json"] = canonical
            values[f"{prefix}_grants_sha256"] = digest
            values[f"{prefix}_grants_count"] = count
        values.update(
            {
                "expired_lease_sha256": observation.expired_lease_sha256,
                "source_now": observation.authority_time.source_now,
                "authority_time_high_water_before": observation.authority_time.authority_time_high_water_before,
                "effective_authority_at": observation.authority_time.effective_authority_at,
                "authority_time_high_water_after": observation.authority_time.authority_time_high_water_after,
                "authority_time_version": observation.authority_time.authority_time_version,
                "observation_ordinal": observation.observation_ordinal,
                "previous_sha256": observation.previous_sha256,
                "authority_transition_id": observation.authority_transition_id,
                "authority_audit_event_id": observation.authority_audit_event_id,
                "authority_audit_event_sequence": event_sequence,
                "observation_sha256": observation.observation_sha256,
            }
        )
        columns = tuple(values)
        connection.execute(
            f"INSERT INTO authority_expiry_observations ({','.join(columns)}) "
            f"VALUES ({','.join('?' for _ in columns)})",
            tuple(values[column] for column in columns),
        )

    def _observe_authority_expiry(
        self,
        binding: AuthorityBinding,
        *,
        trusted_clock: Callable[[], str],
        actor: str,
        trace_id: str,
    ) -> AuthorityExpiryObservation:
        """Advance one expired active head to ``expired_observed`` exactly once."""

        if not isinstance(binding, AuthorityBinding):
            raise ValidationError("binding", "must be AuthorityBinding")
        if not callable(trusted_clock):
            raise ValidationError("trusted_clock", "must be callable")
        try:
            with self._transaction() as connection:
                self._require_schema7_ready()
                locked_source_now = self._schema7_read_trusted_clock(
                    trusted_clock=trusted_clock, source_now=None
                )
                authority_time = self._schema7_capture_authority_time(
                    connection, locked_source_now
                )
                current = self.read_current_task_authority(binding)
                if current is None:
                    raise ValidationError("binding", "has no current authority")
                lease, head = current
                if (
                    head.head_kind is not AuthorityHeadKind.ACTIVE
                    or lease.effective_grants(
                        head, authority_time.effective_authority_at
                    )
                ):
                    raise ValidationError(
                        "authority", "head is not an expired active lease"
                    )
                ordinal_row = connection.execute(
                    """
                    SELECT count(*) AS count, max(observation_sha256) AS ignored
                    FROM authority_expiry_observations
                    WHERE lease_family_id = ?
                    """,
                    (lease.lease_family_id,),
                ).fetchone()
                if ordinal_row is None or type(ordinal_row["count"]) is not int:
                    raise StorageError("expiry observation ordinal allocation failed")
                observation_ordinal = int(ordinal_row["count"])
                previous_row = connection.execute(
                    """
                    SELECT observation_sha256
                    FROM authority_expiry_observations
                    WHERE lease_family_id = ?
                    ORDER BY observation_ordinal DESC LIMIT 1
                    """,
                    (lease.lease_family_id,),
                ).fetchone()
                previous_sha256 = (
                    None
                    if previous_row is None
                    else str(previous_row["observation_sha256"])
                )
                observation_id = str(uuid4())
                transition_id = str(uuid4())
                event_id = str(uuid4())
                result_head = AuthorityHeadResultIntent(
                    head_kind=AuthorityHeadKind.EXPIRED_OBSERVED,
                    selected_lease_version_id=lease.lease_version_id,
                    selected_lease_sha256=lease.lease_sha256,
                    selected_lease_version=lease.lease_version,
                    head_ordinal=head.head_ordinal + 1,
                    head_transition_id=transition_id,
                )
                observation_sha256 = compute_authority_expiry_observation_sha256(
                    observation_id=observation_id,
                    lease_family_id=lease.lease_family_id,
                    operation_task_id=lease.binding.operation_task_id,
                    expected_head=head,
                    result_head=result_head,
                    prior_selected_grants=lease.grants,
                    prior_effective_grants=(),
                    result_selected_grants=lease.grants,
                    result_effective_grants=(),
                    expired_lease_sha256=lease.lease_sha256,
                    authority_time=authority_time,
                    observation_ordinal=observation_ordinal,
                    previous_sha256=previous_sha256,
                    authority_transition_id=transition_id,
                    authority_audit_event_id=event_id,
                )
                observation = AuthorityExpiryObservation(
                    observation_id=observation_id,
                    lease_family_id=lease.lease_family_id,
                    operation_task_id=lease.binding.operation_task_id,
                    expected_head=head,
                    result_head=result_head,
                    prior_selected_grants=lease.grants,
                    prior_effective_grants=(),
                    result_selected_grants=lease.grants,
                    result_effective_grants=(),
                    expired_lease_sha256=lease.lease_sha256,
                    authority_time=authority_time,
                    observation_ordinal=observation_ordinal,
                    previous_sha256=previous_sha256,
                    authority_transition_id=transition_id,
                    authority_audit_event_id=event_id,
                    observation_sha256=observation_sha256,
                )
                transition_sha256 = compute_authority_transition_sha256(
                    transition_id=transition_id,
                    lease_family_id=lease.lease_family_id,
                    operation_task_id=lease.binding.operation_task_id,
                    head_ordinal=head.head_ordinal + 1,
                    from_head_kind=head.head_kind,
                    to_head_kind=AuthorityHeadKind.EXPIRED_OBSERVED,
                    action=AuthorityAction.OBSERVE_EXPIRY,
                    expected_head=head,
                    result_head=result_head,
                    selected_lease_version_id=lease.lease_version_id,
                    selected_lease_sha256=lease.lease_sha256,
                    receipt_id=None,
                    receipt_sha256=None,
                    expiry_observation_id=observation_id,
                    expiry_observation_sha256=observation_sha256,
                    authority_time=authority_time,
                    actor=actor,
                    trace_id=trace_id,
                    event_id=event_id,
                    previous_sha256=head.head_transition_sha256,
                )
                transition = AuthorityTransition(
                    transition_id=transition_id,
                    lease_family_id=lease.lease_family_id,
                    operation_task_id=lease.binding.operation_task_id,
                    head_ordinal=head.head_ordinal + 1,
                    from_head_kind=head.head_kind,
                    to_head_kind=AuthorityHeadKind.EXPIRED_OBSERVED,
                    action=AuthorityAction.OBSERVE_EXPIRY,
                    expected_head=head,
                    result_head=result_head,
                    selected_lease_version_id=lease.lease_version_id,
                    selected_lease_sha256=lease.lease_sha256,
                    receipt_id=None,
                    receipt_sha256=None,
                    expiry_observation_id=observation_id,
                    expiry_observation_sha256=observation_sha256,
                    authority_time=authority_time,
                    actor=actor,
                    trace_id=trace_id,
                    event_id=event_id,
                    previous_sha256=head.head_transition_sha256,
                    transition_sha256=transition_sha256,
                )
                payload_json = canonicalize_event_payload(
                    {
                        "payload_schema_version": 1,
                        "event_type": "authority.lifecycle_transitioned",
                        "source_kind": "task_capability_transition",
                        "transition_id": transition.transition_id,
                        "transition_sha256": transition.transition_sha256,
                        "lease_family_id": transition.lease_family_id,
                        "head_ordinal": transition.head_ordinal,
                        "action": transition.action.value,
                        "receipt_id": None,
                        "receipt_sha256": None,
                        "expiry_observation_id": observation.observation_id,
                        "expiry_observation_sha256": observation.observation_sha256,
                        "authority_time_version": authority_time.authority_time_version,
                    }
                )
                event = self._insert_schema7_event(
                    connection,
                    event_id=event_id,
                    task_id=binding.operation_task_id,
                    event_type="authority.lifecycle_transitioned",
                    actor=actor,
                    trace_id=trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=authority_time.effective_authority_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                self._insert_authority_expiry_observation(
                    connection, observation, event_sequence=event.sequence
                )
                self._insert_authority_transition(
                    connection, transition, event_sequence=event.sequence
                )
                self._cas_task_capability_head(
                    connection, binding=binding, transition=transition
                )
                self._schema7_advance_authority_time(
                    connection,
                    authority_time,
                    last_fact_kind="expiry_observation",
                    last_fact_id=observation.observation_id,
                    last_fact_sha256=observation.observation_sha256,
                )
                self._schema7_contain_authority_loss(
                    connection,
                    binding=binding,
                    effective_grants=(),
                    trigger_kind=ContainmentTriggerKind.AUTHORITY_TIME_EXPIRED,
                    source_fact_kind=(
                        ContainmentSourceFactKind.AUTHORITY_EXPIRY_OBSERVATION
                    ),
                    source_fact_id=observation.observation_id,
                    source_fact_sha256=observation.observation_sha256,
                    authority_time=authority_time,
                )
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise StorageError("authority expiry foreign-key check failed")
                return observation
        except (StorageError, ValidationError, OptimisticConflictError):
            raise
        except sqlite3.IntegrityError as exc:
            raise StorageError("authority expiry invariant failed") from exc
        except sqlite3.Error as exc:
            raise StorageError("authority expiry commit failed") from exc

    def _commit_principal_binding_rotation(
        self,
        evidence: PrincipalBindingRotationEvidence,
        *,
        actor: str,
        trace_id: str,
        trusted_clock: Callable[[], str],
    ) -> PrincipalBindingObservation:
        """Verify locked rotation history and persist one neutral observation."""

        if not isinstance(evidence, PrincipalBindingRotationEvidence):
            raise ValidationError(
                "evidence", "must be PrincipalBindingRotationEvidence"
            )
        if not callable(trusted_clock):
            raise ValidationError("trusted_clock", "must be callable")
        old_binding = AuthorityBinding(
            project_id=evidence.binding.project_id,
            operation_task_id=evidence.binding.operation_task_id,
            stable_principal_binding_id=evidence.binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=(
                evidence.old_principal_binding_hmac_key_id
            ),
            principal_binding_hmac_sha256=(
                evidence.old_principal_binding_hmac_sha256
            ),
            execution_target_id=evidence.binding.execution_target_id,
            workspace_root_sha256=evidence.binding.workspace_root_sha256,
        )
        try:
            with self._transaction() as connection:
                self._require_schema7_ready()
                locked_source_now = self._schema7_read_trusted_clock(
                    trusted_clock=trusted_clock, source_now=None
                )
                authority_time = self._schema7_capture_authority_time(
                    connection, locked_source_now
                )
                issued = datetime.strptime(
                    evidence.evidence_issued_at, "%Y-%m-%dT%H:%M:%S.%fZ"
                ).replace(tzinfo=timezone.utc)
                effective = datetime.strptime(
                    authority_time.effective_authority_at,
                    "%Y-%m-%dT%H:%M:%S.%fZ",
                ).replace(tzinfo=timezone.utc)
                expires = datetime.strptime(
                    evidence.evidence_expires_at, "%Y-%m-%dT%H:%M:%S.%fZ"
                ).replace(tzinfo=timezone.utc)
                if not issued <= effective < expires:
                    raise ValidationError(
                        "rotation_evidence", "is not effective at trusted time"
                    )

                current = self.read_current_task_authority(old_binding)
                if (
                    current is None
                    or current[0].lease_family_id != evidence.lease_family_id
                    or current[1] != evidence.expected_current_head
                ):
                    raise OptimisticConflictError(
                        evidence.binding.operation_task_id,
                        evidence.expected_current_head.head_ordinal,
                        -1 if current is None else current[1].head_ordinal,
                    )
                lease, head = current
                latest_binding_row = connection.execute(
                    """
                    SELECT new_provider_id, new_provider_key_id,
                           new_principal_binding_hmac_key_id,
                           new_principal_binding_hmac_sha256
                    FROM principal_binding_observations
                    WHERE lease_family_id=?
                    ORDER BY observation_ordinal DESC LIMIT 1
                    """,
                    (evidence.lease_family_id,),
                ).fetchone()
                if latest_binding_row is None:
                    provider_row = connection.execute(
                        """
                        SELECT provider_id, provider_key_id
                        FROM authority_receipts WHERE receipt_id=?
                        """,
                        (lease.receipt_id,),
                    ).fetchone()
                    if provider_row is None:
                        raise StorageError(
                            "principal-binding source receipt is unavailable"
                        )
                    expected_old = (
                        provider_row["provider_id"],
                        provider_row["provider_key_id"],
                        lease.binding.principal_binding_hmac_key_id,
                        lease.binding.principal_binding_hmac_sha256,
                    )
                else:
                    expected_old = tuple(latest_binding_row)
                presented_old = (
                    evidence.old_provider_id,
                    evidence.old_provider_key_id,
                    evidence.old_principal_binding_hmac_key_id,
                    evidence.old_principal_binding_hmac_sha256,
                )
                if presented_old != expected_old:
                    raise ValidationError(
                        "rotation_evidence",
                        "old provider/HMAC projection is not current",
                    )
                trusted_equality = (
                    compute_trusted_principal_binding_equality_sha256(
                        lease_family_id=evidence.lease_family_id,
                        binding=evidence.binding,
                        old_provider_id=evidence.old_provider_id,
                        old_provider_key_id=evidence.old_provider_key_id,
                        old_principal_binding_hmac_key_id=(
                            evidence.old_principal_binding_hmac_key_id
                        ),
                        old_principal_binding_hmac_sha256=(
                            evidence.old_principal_binding_hmac_sha256
                        ),
                        new_provider_id=evidence.new_provider_id,
                        new_provider_key_id=evidence.new_provider_key_id,
                        new_principal_binding_hmac_key_id=(
                            evidence.new_principal_binding_hmac_key_id
                        ),
                        new_principal_binding_hmac_sha256=(
                            evidence.new_principal_binding_hmac_sha256
                        ),
                        current_head=head,
                    )
                )
                if trusted_equality != evidence.trusted_equality_claim_sha256:
                    raise ValidationError(
                        "trusted_equality_claim_sha256",
                        "does not match locked authority head",
                    )
                ordinal_row = connection.execute(
                    """
                    SELECT count(*) AS count
                    FROM principal_binding_observations
                    WHERE lease_family_id=?
                    """,
                    (evidence.lease_family_id,),
                ).fetchone()
                previous_row = connection.execute(
                    """
                    SELECT observation_sha256
                    FROM principal_binding_observations
                    WHERE lease_family_id=?
                    ORDER BY observation_ordinal DESC LIMIT 1
                    """,
                    (evidence.lease_family_id,),
                ).fetchone()
                if ordinal_row is None or type(ordinal_row["count"]) is not int:
                    raise StorageError(
                        "principal-binding observation ordinal allocation failed"
                    )
                observation_ordinal = int(ordinal_row["count"])
                previous_sha256 = (
                    None
                    if previous_row is None
                    else str(previous_row["observation_sha256"])
                )
                event_id = str(uuid4())
                observation_sha256 = (
                    compute_principal_binding_observation_sha256(
                        observation_id=evidence.observation_id,
                        lease_family_id=evidence.lease_family_id,
                        binding=evidence.binding,
                        old_provider_id=evidence.old_provider_id,
                        old_provider_key_id=evidence.old_provider_key_id,
                        old_principal_binding_hmac_key_id=(
                            evidence.old_principal_binding_hmac_key_id
                        ),
                        old_principal_binding_hmac_sha256=(
                            evidence.old_principal_binding_hmac_sha256
                        ),
                        new_provider_id=evidence.new_provider_id,
                        new_provider_key_id=evidence.new_provider_key_id,
                        new_principal_binding_hmac_key_id=(
                            evidence.new_principal_binding_hmac_key_id
                        ),
                        new_principal_binding_hmac_sha256=(
                            evidence.new_principal_binding_hmac_sha256
                        ),
                        trusted_equality_evidence_sha256=trusted_equality,
                        current_head=head,
                        authority_time=authority_time,
                        actor=actor,
                        trace_id=trace_id,
                        observation_ordinal=observation_ordinal,
                        previous_sha256=previous_sha256,
                        event_id=event_id,
                    )
                )
                observation = PrincipalBindingObservation(
                    observation_id=evidence.observation_id,
                    lease_family_id=evidence.lease_family_id,
                    binding=evidence.binding,
                    old_provider_id=evidence.old_provider_id,
                    old_provider_key_id=evidence.old_provider_key_id,
                    old_principal_binding_hmac_key_id=(
                        evidence.old_principal_binding_hmac_key_id
                    ),
                    old_principal_binding_hmac_sha256=(
                        evidence.old_principal_binding_hmac_sha256
                    ),
                    new_provider_id=evidence.new_provider_id,
                    new_provider_key_id=evidence.new_provider_key_id,
                    new_principal_binding_hmac_key_id=(
                        evidence.new_principal_binding_hmac_key_id
                    ),
                    new_principal_binding_hmac_sha256=(
                        evidence.new_principal_binding_hmac_sha256
                    ),
                    trusted_equality_evidence_sha256=trusted_equality,
                    current_head=head,
                    authority_time=authority_time,
                    actor=actor,
                    trace_id=trace_id,
                    observation_ordinal=observation_ordinal,
                    previous_sha256=previous_sha256,
                    event_id=event_id,
                    observation_sha256=observation_sha256,
                )
                payload_json = canonicalize_event_payload(
                    {
                        "payload_schema_version": 1,
                        "event_type": "authority.principal_binding_observed",
                        "source_kind": "principal_binding_observation",
                        "observation_id": observation.observation_id,
                        "observation_sha256": observation.observation_sha256,
                        "lease_family_id": observation.lease_family_id,
                        "observation_ordinal": observation.observation_ordinal,
                        "current_head_transition_id": head.head_transition_id,
                        "current_head_transition_sha256": (
                            head.head_transition_sha256
                        ),
                        "authority_time_version": (
                            authority_time.authority_time_version
                        ),
                    }
                )
                event = self._insert_schema7_event(
                    connection,
                    event_id=event_id,
                    task_id=evidence.binding.operation_task_id,
                    event_type="authority.principal_binding_observed",
                    actor=actor,
                    trace_id=trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=authority_time.effective_authority_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                current_head_json, current_head_sha = authority_head_snapshot_facts(
                    head
                )
                values: dict[str, object] = {
                    "observation_id": observation.observation_id,
                    "observation_schema_version": 1,
                    "lease_family_id": observation.lease_family_id,
                    "project_id": observation.binding.project_id,
                    "operation_task_id": observation.binding.operation_task_id,
                    "stable_principal_binding_id": observation.binding.stable_principal_binding_id,
                    "execution_target_id": observation.binding.execution_target_id,
                    "workspace_root_sha256": observation.binding.workspace_root_sha256,
                    "old_provider_id": observation.old_provider_id,
                    "old_provider_key_id": observation.old_provider_key_id,
                    "old_principal_binding_hmac_key_id": observation.old_principal_binding_hmac_key_id,
                    "old_principal_binding_hmac_sha256": observation.old_principal_binding_hmac_sha256,
                    "new_provider_id": observation.new_provider_id,
                    "new_provider_key_id": observation.new_provider_key_id,
                    "new_principal_binding_hmac_key_id": observation.new_principal_binding_hmac_key_id,
                    "new_principal_binding_hmac_sha256": observation.new_principal_binding_hmac_sha256,
                    "trusted_equality_evidence_sha256": observation.trusted_equality_evidence_sha256,
                    "current_head_json": current_head_json,
                    "current_head_sha256": current_head_sha,
                    "current_head_ordinal": head.head_ordinal,
                    "current_head_transition_id": head.head_transition_id,
                    "current_head_transition_sha256": head.head_transition_sha256,
                    "source_now": authority_time.source_now,
                    "authority_time_high_water_before": authority_time.authority_time_high_water_before,
                    "effective_authority_at": authority_time.effective_authority_at,
                    "authority_time_high_water_after": authority_time.authority_time_high_water_after,
                    "authority_time_version": authority_time.authority_time_version,
                    "actor": actor,
                    "trace_id": trace_id,
                    "observation_ordinal": observation_ordinal,
                    "previous_sha256": previous_sha256,
                    "event_id": event_id,
                    "event_sequence": event.sequence,
                    "observation_sha256": observation_sha256,
                }
                columns = tuple(values)
                connection.execute(
                    f"INSERT INTO principal_binding_observations ({','.join(columns)}) "
                    f"VALUES ({','.join('?' for _ in columns)})",
                    tuple(values[column] for column in columns),
                )
                self._schema7_advance_authority_time(
                    connection,
                    authority_time,
                    last_fact_kind="principal_binding_observation",
                    last_fact_id=observation.observation_id,
                    last_fact_sha256=observation.observation_sha256,
                )
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise StorageError(
                        "principal-binding observation foreign-key check failed"
                    )
                return observation
        except (StorageError, ValidationError, OptimisticConflictError):
            raise
        except sqlite3.IntegrityError as exc:
            raise StorageError(
                "principal-binding rotation invariant failed"
            ) from exc
        except sqlite3.Error as exc:
            raise StorageError("principal-binding rotation commit failed") from exc

    def _commit_principal_binding_observation(
        self,
        observation: PrincipalBindingObservation,
        *,
        trusted_clock: Callable[[], str] | None = None,
    ) -> PrincipalBindingObservation:
        """Persist one trusted HMAC-key rotation without changing authority."""

        if not isinstance(observation, PrincipalBindingObservation):
            raise ValidationError(
                "observation", "must be PrincipalBindingObservation"
            )
        if trusted_clock is not None and not callable(trusted_clock):
            raise ValidationError("trusted_clock", "must be callable")
        if (
            observation.binding.principal_binding_hmac_key_id
            != observation.new_principal_binding_hmac_key_id
            or observation.binding.principal_binding_hmac_sha256
            != observation.new_principal_binding_hmac_sha256
        ):
            raise ValidationError(
                "binding", "must carry the observation's new HMAC projection"
            )
        old_binding = AuthorityBinding(
            project_id=observation.binding.project_id,
            operation_task_id=observation.binding.operation_task_id,
            stable_principal_binding_id=observation.binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=observation.old_principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=observation.old_principal_binding_hmac_sha256,
            execution_target_id=observation.binding.execution_target_id,
            workspace_root_sha256=observation.binding.workspace_root_sha256,
        )
        try:
            with self._transaction() as connection:
                self._require_schema7_ready()
                if trusted_clock is None:
                    self._schema7_require_authority_time(
                        connection, observation.authority_time
                    )
                    authority_time = observation.authority_time
                else:
                    locked_source_now = self._schema7_read_trusted_clock(
                        trusted_clock=trusted_clock, source_now=None
                    )
                    authority_time = self._schema7_capture_authority_time(
                        connection, locked_source_now
                    )
                current = self.read_current_task_authority(old_binding)
                if (
                    current is None
                    or current[1] != observation.current_head
                    or current[0].lease_family_id != observation.lease_family_id
                ):
                    raise OptimisticConflictError(
                        observation.binding.operation_task_id,
                        observation.current_head.head_ordinal,
                        -1 if current is None else current[1].head_ordinal,
                    )
                latest_binding_row = connection.execute(
                    """
                    SELECT new_provider_id, new_provider_key_id,
                           new_principal_binding_hmac_key_id,
                           new_principal_binding_hmac_sha256
                    FROM principal_binding_observations
                    WHERE lease_family_id=?
                    ORDER BY observation_ordinal DESC LIMIT 1
                    """,
                    (observation.lease_family_id,),
                ).fetchone()
                if latest_binding_row is None:
                    provider_row = connection.execute(
                        """
                        SELECT provider_id, provider_key_id
                        FROM authority_receipts WHERE receipt_id=?
                        """,
                        (current[0].receipt_id,),
                    ).fetchone()
                    if provider_row is None:
                        raise StorageError(
                            "principal-binding source receipt is unavailable"
                        )
                    expected_old = (
                        provider_row["provider_id"],
                        provider_row["provider_key_id"],
                        current[0].binding.principal_binding_hmac_key_id,
                        current[0].binding.principal_binding_hmac_sha256,
                    )
                else:
                    expected_old = tuple(latest_binding_row)
                presented_old = (
                    observation.old_provider_id,
                    observation.old_provider_key_id,
                    observation.old_principal_binding_hmac_key_id,
                    observation.old_principal_binding_hmac_sha256,
                )
                if presented_old != expected_old:
                    raise ValidationError(
                        "observation", "old provider/HMAC projection is not current"
                    )
                ordinal_row = connection.execute(
                    """
                    SELECT count(*) AS count
                    FROM principal_binding_observations
                    WHERE lease_family_id = ?
                    """,
                    (observation.lease_family_id,),
                ).fetchone()
                previous_row = connection.execute(
                    """
                    SELECT observation_sha256
                    FROM principal_binding_observations
                    WHERE lease_family_id = ?
                    ORDER BY observation_ordinal DESC LIMIT 1
                    """,
                    (observation.lease_family_id,),
                ).fetchone()
                expected_ordinal = int(ordinal_row["count"])
                expected_previous = (
                    None
                    if previous_row is None
                    else str(previous_row["observation_sha256"])
                )
                observation_sha256 = compute_principal_binding_observation_sha256(
                    observation_id=observation.observation_id,
                    lease_family_id=observation.lease_family_id,
                    binding=observation.binding,
                    old_provider_id=observation.old_provider_id,
                    old_provider_key_id=observation.old_provider_key_id,
                    old_principal_binding_hmac_key_id=(
                        observation.old_principal_binding_hmac_key_id
                    ),
                    old_principal_binding_hmac_sha256=(
                        observation.old_principal_binding_hmac_sha256
                    ),
                    new_provider_id=observation.new_provider_id,
                    new_provider_key_id=observation.new_provider_key_id,
                    new_principal_binding_hmac_key_id=(
                        observation.new_principal_binding_hmac_key_id
                    ),
                    new_principal_binding_hmac_sha256=(
                        observation.new_principal_binding_hmac_sha256
                    ),
                    trusted_equality_evidence_sha256=(
                        observation.trusted_equality_evidence_sha256
                    ),
                    current_head=current[1],
                    authority_time=authority_time,
                    actor=observation.actor,
                    trace_id=observation.trace_id,
                    observation_ordinal=expected_ordinal,
                    previous_sha256=expected_previous,
                    event_id=observation.event_id,
                )
                observation = PrincipalBindingObservation(
                    observation_id=observation.observation_id,
                    lease_family_id=observation.lease_family_id,
                    binding=observation.binding,
                    old_provider_id=observation.old_provider_id,
                    old_provider_key_id=observation.old_provider_key_id,
                    old_principal_binding_hmac_key_id=(
                        observation.old_principal_binding_hmac_key_id
                    ),
                    old_principal_binding_hmac_sha256=(
                        observation.old_principal_binding_hmac_sha256
                    ),
                    new_provider_id=observation.new_provider_id,
                    new_provider_key_id=observation.new_provider_key_id,
                    new_principal_binding_hmac_key_id=(
                        observation.new_principal_binding_hmac_key_id
                    ),
                    new_principal_binding_hmac_sha256=(
                        observation.new_principal_binding_hmac_sha256
                    ),
                    trusted_equality_evidence_sha256=(
                        observation.trusted_equality_evidence_sha256
                    ),
                    current_head=current[1],
                    authority_time=authority_time,
                    actor=observation.actor,
                    trace_id=observation.trace_id,
                    observation_ordinal=expected_ordinal,
                    previous_sha256=expected_previous,
                    event_id=observation.event_id,
                    observation_sha256=observation_sha256,
                )
                payload_json = canonicalize_event_payload(
                    {
                        "payload_schema_version": 1,
                        "event_type": "authority.principal_binding_observed",
                        "source_kind": "principal_binding_observation",
                        "observation_id": observation.observation_id,
                        "observation_sha256": observation.observation_sha256,
                        "lease_family_id": observation.lease_family_id,
                        "observation_ordinal": observation.observation_ordinal,
                        "current_head_transition_id": observation.current_head.head_transition_id,
                        "current_head_transition_sha256": observation.current_head.head_transition_sha256,
                        "authority_time_version": observation.authority_time.authority_time_version,
                    }
                )
                event = self._insert_schema7_event(
                    connection,
                    event_id=observation.event_id,
                    task_id=observation.binding.operation_task_id,
                    event_type="authority.principal_binding_observed",
                    actor=observation.actor,
                    trace_id=observation.trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=observation.authority_time.effective_authority_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                current_head_json, current_head_sha = authority_head_snapshot_facts(
                    observation.current_head
                )
                values: dict[str, object] = {
                    "observation_id": observation.observation_id,
                    "observation_schema_version": 1,
                    "lease_family_id": observation.lease_family_id,
                    "project_id": observation.binding.project_id,
                    "operation_task_id": observation.binding.operation_task_id,
                    "stable_principal_binding_id": observation.binding.stable_principal_binding_id,
                    "execution_target_id": observation.binding.execution_target_id,
                    "workspace_root_sha256": observation.binding.workspace_root_sha256,
                    "old_provider_id": observation.old_provider_id,
                    "old_provider_key_id": observation.old_provider_key_id,
                    "old_principal_binding_hmac_key_id": observation.old_principal_binding_hmac_key_id,
                    "old_principal_binding_hmac_sha256": observation.old_principal_binding_hmac_sha256,
                    "new_provider_id": observation.new_provider_id,
                    "new_provider_key_id": observation.new_provider_key_id,
                    "new_principal_binding_hmac_key_id": observation.new_principal_binding_hmac_key_id,
                    "new_principal_binding_hmac_sha256": observation.new_principal_binding_hmac_sha256,
                    "trusted_equality_evidence_sha256": observation.trusted_equality_evidence_sha256,
                    "current_head_json": current_head_json,
                    "current_head_sha256": current_head_sha,
                    "current_head_ordinal": observation.current_head.head_ordinal,
                    "current_head_transition_id": observation.current_head.head_transition_id,
                    "current_head_transition_sha256": observation.current_head.head_transition_sha256,
                    "source_now": observation.authority_time.source_now,
                    "authority_time_high_water_before": observation.authority_time.authority_time_high_water_before,
                    "effective_authority_at": observation.authority_time.effective_authority_at,
                    "authority_time_high_water_after": observation.authority_time.authority_time_high_water_after,
                    "authority_time_version": observation.authority_time.authority_time_version,
                    "actor": observation.actor,
                    "trace_id": observation.trace_id,
                    "observation_ordinal": observation.observation_ordinal,
                    "previous_sha256": observation.previous_sha256,
                    "event_id": observation.event_id,
                    "event_sequence": event.sequence,
                    "observation_sha256": observation.observation_sha256,
                }
                columns = tuple(values)
                connection.execute(
                    f"INSERT INTO principal_binding_observations ({','.join(columns)}) "
                    f"VALUES ({','.join('?' for _ in columns)})",
                    tuple(values[column] for column in columns),
                )
                self._schema7_advance_authority_time(
                    connection,
                    observation.authority_time,
                    last_fact_kind="principal_binding_observation",
                    last_fact_id=observation.observation_id,
                    last_fact_sha256=observation.observation_sha256,
                )
                return observation
        except (StorageError, ValidationError, OptimisticConflictError):
            raise
        except sqlite3.IntegrityError as exc:
            raise StorageError("principal-binding observation invariant failed") from exc
        except sqlite3.Error as exc:
            raise StorageError("principal-binding observation commit failed") from exc

    @staticmethod
    def _schema7_grants_from_json(value: object) -> tuple[TaskCapabilityGrant, ...]:
        if type(value) is not str or _harness_canonical_json(value) != value:
            raise StorageError("persisted authority grants JSON is invalid")
        try:
            parsed = json.loads(value)
            if not isinstance(parsed, list):
                raise TypeError
            grants = tuple(
                TaskCapabilityGrant(
                    capability=TaskCapability(item["capability"]),
                    resource_kind=AuthorityResourceKind(item["resource_kind"]),
                    resource_identity_digest=item["resource_identity_digest"],
                )
                for item in parsed
                if isinstance(item, dict)
                and set(item)
                == {"capability", "resource_kind", "resource_identity_digest"}
            )
            if len(grants) != len(parsed):
                raise TypeError
            return grants
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted authority grant tuple is invalid") from exc

    @staticmethod
    def _schema7_authority_time_from_row(row: sqlite3.Row) -> AuthorityTime:
        """Rebuild one trusted-time tuple without accepting coerced values."""

        return AuthorityTime(
            source_now=row["source_now"],
            authority_time_high_water_before=row[
                "authority_time_high_water_before"
            ],
            effective_authority_at=row["effective_authority_at"],
            authority_time_high_water_after=row[
                "authority_time_high_water_after"
            ],
            authority_time_version=row["authority_time_version"],
        )

    @staticmethod
    def _schema7_binding_from_row(row: sqlite3.Row) -> AuthorityBinding:
        return AuthorityBinding(
            project_id=row["project_id"],
            operation_task_id=row["operation_task_id"],
            stable_principal_binding_id=row["stable_principal_binding_id"],
            principal_binding_hmac_key_id=row[
                "principal_binding_hmac_key_id"
            ],
            principal_binding_hmac_sha256=row[
                "principal_binding_hmac_sha256"
            ],
            execution_target_id=row["execution_target_id"],
            workspace_root_sha256=row["workspace_root_sha256"],
        )

    @classmethod
    def _schema7_grant_projection_from_row(
        cls,
        row: sqlite3.Row,
        prefix: str,
        *,
        require_nonempty: bool = False,
    ) -> tuple[TaskCapabilityGrant, ...]:
        grants = cls._schema7_grants_from_json(row[f"{prefix}_grants_json"])
        _, canonical, digest, count = task_capability_grant_facts(
            grants, require_nonempty=require_nonempty
        )
        if (
            row[f"{prefix}_grants_json"] != canonical
            or row[f"{prefix}_grants_sha256"] != digest
            or row[f"{prefix}_grants_count"] != count
        ):
            raise StorageError("persisted authority grant projection differs")
        return grants

    @staticmethod
    def _schema7_head_from_json(
        value: object,
        digest: object,
        *,
        nullable: bool,
    ) -> AuthorityHeadSnapshot | None:
        if value == "null":
            if not nullable or digest != EXPECTED_EMPTY_HEAD_SHA256:
                raise StorageError("persisted authority empty head differs")
            return None
        if type(value) is not str or _harness_canonical_json(value) != value:
            raise StorageError("persisted authority head JSON is invalid")
        try:
            parsed = json.loads(value)
            if not isinstance(parsed, dict) or set(parsed) != {
                "head_kind",
                "selected_lease_version_id",
                "selected_lease_sha256",
                "selected_lease_version",
                "head_ordinal",
                "head_transition_id",
                "head_transition_sha256",
            }:
                raise TypeError
            head = AuthorityHeadSnapshot(
                head_kind=AuthorityHeadKind(parsed["head_kind"]),
                selected_lease_version_id=parsed["selected_lease_version_id"],
                selected_lease_sha256=parsed["selected_lease_sha256"],
                selected_lease_version=parsed["selected_lease_version"],
                head_ordinal=parsed["head_ordinal"],
                head_transition_id=parsed["head_transition_id"],
                head_transition_sha256=parsed["head_transition_sha256"],
            )
            canonical, expected_digest = authority_head_snapshot_facts(head)
            if value != canonical or digest != expected_digest:
                raise ValueError
            return head
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted authority head differs") from exc

    @staticmethod
    def _schema7_result_head_from_json(
        value: object, digest: object
    ) -> AuthorityHeadResultIntent:
        if type(value) is not str or _harness_canonical_json(value) != value:
            raise StorageError("persisted authority result head JSON is invalid")
        try:
            parsed = json.loads(value)
            if not isinstance(parsed, dict) or set(parsed) != {
                "head_kind",
                "selected_lease_version_id",
                "selected_lease_sha256",
                "selected_lease_version",
                "head_ordinal",
                "head_transition_id",
            }:
                raise TypeError
            result = AuthorityHeadResultIntent(
                head_kind=AuthorityHeadKind(parsed["head_kind"]),
                selected_lease_version_id=parsed["selected_lease_version_id"],
                selected_lease_sha256=parsed["selected_lease_sha256"],
                selected_lease_version=parsed["selected_lease_version"],
                head_ordinal=parsed["head_ordinal"],
                head_transition_id=parsed["head_transition_id"],
            )
            if value != result.canonical_json or digest != result.result_head_sha256:
                raise ValueError
            return result
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted authority result head differs") from exc

    @classmethod
    def _schema7_lease_from_row(cls, row: sqlite3.Row) -> TaskCapabilityLease:
        if row["lease_schema_version"] != 1:
            raise StorageError("persisted lease schema differs")
        grants = cls._schema7_grants_from_json(row["grants_json"])
        _, canonical, digest, count = task_capability_grant_facts(
            grants, require_nonempty=True
        )
        if (
            row["grants_json"] != canonical
            or row["grants_sha256"] != digest
            or row["grants_count"] != count
        ):
            raise StorageError("persisted lease grants differ")
        return TaskCapabilityLease(
            lease_version_id=row["lease_version_id"],
            lease_family_id=row["lease_family_id"],
            lease_version=row["lease_version"],
            binding=cls._schema7_binding_from_row(row),
            grants=grants,
            issued_at=row["issued_at"],
            not_before=row["not_before"],
            expires_at=row["expires_at"],
            receipt_id=row["receipt_id"],
            previous_lease_sha256=row["previous_lease_sha256"],
            lease_sha256=row["lease_sha256"],
        )

    @classmethod
    def _schema7_receipt_from_row(cls, row: sqlite3.Row) -> AuthorityReceipt:
        if row["receipt_schema_version"] != 1:
            raise StorageError("persisted authority receipt schema differs")
        receipt = cls._authority_receipt_from_row(row)
        for prefix, grants in (
            ("prior_selected", receipt.prior_selected_grants),
            ("prior_effective", receipt.prior_effective_grants),
            ("result_selected", receipt.result_selected_grants),
            ("result_effective", receipt.result_effective_grants),
            ("proposed", receipt.proposed_grants),
        ):
            _, canonical, digest, count = task_capability_grant_facts(grants)
            if (
                row[f"{prefix}_grants_json"] != canonical
                or row[f"{prefix}_grants_sha256"] != digest
                or row[f"{prefix}_grants_count"] != count
            ):
                raise StorageError("persisted authority receipt grants differ")
        return receipt

    @classmethod
    def _schema7_expiry_from_row(
        cls, row: sqlite3.Row
    ) -> AuthorityExpiryObservation:
        if row["observation_schema_version"] != 1:
            raise StorageError("persisted expiry observation schema differs")
        expected = cls._schema7_head_from_json(
            row["expected_head_json"], row["expected_head_sha256"], nullable=False
        )
        assert expected is not None
        result = cls._schema7_result_head_from_json(
            row["result_head_json"], row["result_head_sha256"]
        )
        return AuthorityExpiryObservation(
            observation_id=row["observation_id"],
            lease_family_id=row["lease_family_id"],
            operation_task_id=row["operation_task_id"],
            expected_head=expected,
            result_head=result,
            prior_selected_grants=cls._schema7_grant_projection_from_row(
                row, "prior_selected"
            ),
            prior_effective_grants=cls._schema7_grant_projection_from_row(
                row, "prior_effective"
            ),
            result_selected_grants=cls._schema7_grant_projection_from_row(
                row, "result_selected"
            ),
            result_effective_grants=cls._schema7_grant_projection_from_row(
                row, "result_effective"
            ),
            expired_lease_sha256=row["expired_lease_sha256"],
            authority_time=cls._schema7_authority_time_from_row(row),
            observation_ordinal=row["observation_ordinal"],
            previous_sha256=row["previous_sha256"],
            authority_transition_id=row["authority_transition_id"],
            authority_audit_event_id=row["authority_audit_event_id"],
            observation_sha256=row["observation_sha256"],
        )

    @staticmethod
    def _schema7_event_row_matches(
        event: sqlite3.Row | None,
        *,
        event_type: str,
        task_id: str,
        actor: str,
        trace_id: str,
        payload_json: str,
        occurred_at: str,
    ) -> bool:
        return event is not None and (
            event["event_type"] == event_type
            and event["task_id"] == task_id
            and event["actor"] == actor
            and event["trace_id"] == trace_id
            and event["parent_event_id"] is None
            and event["payload_json"] == payload_json
            and event["occurred_at"] == occurred_at
            and event["schema_version"] == EVENT_SCHEMA_VERSION
        )

    def _verify_schema7_lifecycle_rows(
        self, connection: sqlite3.Connection
    ) -> None:
        """Rebuild the complete lease/receipt/transition/head digest DAG."""

        try:
            receipt_rows = connection.execute(
                "SELECT * FROM authority_receipts ORDER BY authority_time_version"
            ).fetchall()
            receipts = {
                receipt.receipt_id: receipt
                for receipt in (
                    self._schema7_receipt_from_row(row) for row in receipt_rows
                )
            }
            if len(receipts) != len(receipt_rows):
                raise StorageError("authority receipt identity is ambiguous")

            lease_rows = connection.execute(
                """
                SELECT * FROM task_capability_lease_versions
                ORDER BY lease_family_id, lease_version
                """
            ).fetchall()
            leases = {
                lease.lease_version_id: lease
                for lease in (
                    self._schema7_lease_from_row(row) for row in lease_rows
                )
            }
            leases_by_sha = {lease.lease_sha256: lease for lease in leases.values()}
            if len(leases) != len(lease_rows) or len(leases_by_sha) != len(lease_rows):
                raise StorageError("authority lease identity is ambiguous")

            prior_by_family: dict[str, TaskCapabilityLease] = {}
            for lease in leases.values():
                previous = prior_by_family.get(lease.lease_family_id)
                if (
                    lease.lease_version != (1 if previous is None else previous.lease_version + 1)
                    or lease.previous_lease_sha256
                    != (None if previous is None else previous.lease_sha256)
                ):
                    raise StorageError("authority lease version chain differs")
                receipt = receipts.get(lease.receipt_id)
                if receipt is None or (
                    receipt.lease_family_id != lease.lease_family_id
                    or receipt.binding != lease.binding
                    or receipt.new_lease_sha256 != lease.lease_sha256
                    or receipt.result_selected_lease_sha256 != lease.lease_sha256
                    or receipt.result_selected_grants != lease.grants
                    or receipt.authority_time.effective_authority_at
                    != lease.issued_at
                ):
                    raise StorageError("authority lease receipt parity differs")
                prior_by_family[lease.lease_family_id] = lease

            expiry_rows = connection.execute(
                """
                SELECT * FROM authority_expiry_observations
                ORDER BY lease_family_id, observation_ordinal
                """
            ).fetchall()
            expiries = {
                expiry.observation_id: expiry
                for expiry in (
                    self._schema7_expiry_from_row(row) for row in expiry_rows
                )
            }
            if len(expiries) != len(expiry_rows):
                raise StorageError("authority expiry identity is ambiguous")

            transition_rows = connection.execute(
                """
                SELECT * FROM task_capability_transitions
                ORDER BY sequence, lease_family_id, head_ordinal
                """
            ).fetchall()
            if [row["sequence"] for row in transition_rows] != list(
                range(1, len(transition_rows) + 1)
            ):
                raise StorageError("authority transition sequence differs")
            transitions: dict[str, AuthorityTransition] = {}
            last_by_family: dict[str, AuthorityTransition] = {}
            for row in transition_rows:
                expected = self._schema7_head_from_json(
                    row["expected_head_json"],
                    row["expected_head_sha256"],
                    nullable=True,
                )
                result = self._schema7_result_head_from_json(
                    row["result_head_json"], row["result_head_sha256"]
                )
                receipt = (
                    None
                    if row["receipt_id"] is None
                    else receipts.get(row["receipt_id"])
                )
                expiry = (
                    None
                    if row["expiry_observation_id"] is None
                    else expiries.get(row["expiry_observation_id"])
                )
                if (row["receipt_id"] is not None and receipt is None) or (
                    row["expiry_observation_id"] is not None and expiry is None
                ):
                    raise StorageError("authority transition source is absent")
                transition = AuthorityTransition(
                    transition_id=row["transition_id"],
                    lease_family_id=row["lease_family_id"],
                    operation_task_id=row["operation_task_id"],
                    head_ordinal=row["head_ordinal"],
                    from_head_kind=(
                        None
                        if row["from_head_kind"] is None
                        else AuthorityHeadKind(row["from_head_kind"])
                    ),
                    to_head_kind=AuthorityHeadKind(row["to_head_kind"]),
                    action=AuthorityAction(row["action"]),
                    expected_head=expected,
                    result_head=result,
                    selected_lease_version_id=row["selected_lease_version_id"],
                    selected_lease_sha256=row["selected_lease_sha256"],
                    receipt_id=row["receipt_id"],
                    receipt_sha256=(None if receipt is None else receipt.receipt_sha256),
                    expiry_observation_id=row["expiry_observation_id"],
                    expiry_observation_sha256=(
                        None if expiry is None else expiry.observation_sha256
                    ),
                    authority_time=self._schema7_authority_time_from_row(row),
                    actor=row["actor"],
                    trace_id=row["trace_id"],
                    event_id=row["event_id"],
                    previous_sha256=row["previous_sha256"],
                    transition_sha256=row["transition_sha256"],
                )
                previous = last_by_family.get(transition.lease_family_id)
                expected_previous = None if previous is None else AuthorityHeadSnapshot(
                    head_kind=previous.to_head_kind,
                    selected_lease_version_id=previous.selected_lease_version_id,
                    selected_lease_sha256=previous.selected_lease_sha256,
                    selected_lease_version=previous.result_head.selected_lease_version,
                    head_ordinal=previous.head_ordinal,
                    head_transition_id=previous.transition_id,
                    head_transition_sha256=previous.transition_sha256,
                )
                if transition.expected_head != expected_previous:
                    raise StorageError("authority transition CAS chain differs")

                selected = leases.get(transition.selected_lease_version_id)
                if selected is None or (
                    selected.lease_family_id != transition.lease_family_id
                    or selected.lease_sha256 != transition.selected_lease_sha256
                    or selected.lease_version
                    != transition.result_head.selected_lease_version
                ):
                    raise StorageError("authority transition selected lease differs")

                if receipt is not None:
                    result_head = AuthorityHeadSnapshot(
                        head_kind=transition.to_head_kind,
                        selected_lease_version_id=transition.selected_lease_version_id,
                        selected_lease_sha256=transition.selected_lease_sha256,
                        selected_lease_version=transition.result_head.selected_lease_version,
                        head_ordinal=transition.head_ordinal,
                        head_transition_id=transition.transition_id,
                        head_transition_sha256=transition.transition_sha256,
                    )
                    created_lease = (
                        None
                        if receipt.action is AuthorityAction.REVOKE
                        else leases_by_sha.get(receipt.new_lease_sha256 or "")
                    )
                    AuthorityLifecycleBundle(
                        receipt=receipt,
                        lease=created_lease,
                        transition=transition,
                        result_head=result_head,
                    )
                    if (
                        receipt.authority_audit_event_id != transition.event_id
                        or receipt.expected_head_transition_sha256
                        != (
                            EXPECTED_EMPTY_HEAD_SHA256
                            if expected is None
                            else expected.head_transition_sha256
                        )
                        or receipt.old_lease_sha256
                        != (None if expected is None else expected.selected_lease_sha256)
                    ):
                        raise StorageError("authority receipt CAS parity differs")
                    if receipt.action in {
                        AuthorityAction.REPLACE,
                        AuthorityAction.GRANT,
                        AuthorityAction.RESTRICT,
                        AuthorityAction.RENEW,
                    }:
                        prior_lease = leases_by_sha.get(receipt.old_lease_sha256 or "")
                        if prior_lease is None or created_lease is None or (
                            classify_authority_change(
                                prior_lease.grants,
                                prior_lease.expires_at,
                                receipt.proposed_grants,
                                created_lease.expires_at,
                            )
                            is not receipt.action
                        ):
                            raise StorageError("authority lifecycle classifier differs")
                else:
                    assert expiry is not None
                    if (
                        expiry.authority_transition_id != transition.transition_id
                        or expiry.authority_audit_event_id != transition.event_id
                        or expiry.authority_time != transition.authority_time
                        or expiry.expected_head != expected
                        or expiry.result_head != result
                        or expiry.expired_lease_sha256
                        != transition.selected_lease_sha256
                        or row["event_sequence"]
                        != next(
                            item["authority_audit_event_sequence"]
                            for item in expiry_rows
                            if item["observation_id"] == expiry.observation_id
                        )
                    ):
                        raise StorageError("authority expiry transition differs")

                payload = canonicalize_event_payload(
                    {
                        "payload_schema_version": 1,
                        "event_type": "authority.lifecycle_transitioned",
                        "source_kind": "task_capability_transition",
                        "transition_id": transition.transition_id,
                        "transition_sha256": transition.transition_sha256,
                        "lease_family_id": transition.lease_family_id,
                        "head_ordinal": transition.head_ordinal,
                        "action": transition.action.value,
                        "receipt_id": transition.receipt_id,
                        "receipt_sha256": (
                            None if receipt is None else receipt.receipt_sha256
                        ),
                        "expiry_observation_id": transition.expiry_observation_id,
                        "expiry_observation_sha256": (
                            None if expiry is None else expiry.observation_sha256
                        ),
                        "authority_time_version": (
                            transition.authority_time.authority_time_version
                        ),
                    }
                )
                event = connection.execute(
                    "SELECT * FROM harness_events WHERE event_id=? AND sequence=?",
                    (transition.event_id, row["event_sequence"]),
                ).fetchone()
                if not self._schema7_event_row_matches(
                    event,
                    event_type="authority.lifecycle_transitioned",
                    task_id=transition.operation_task_id,
                    actor=transition.actor,
                    trace_id=transition.trace_id,
                    payload_json=payload,
                    occurred_at=transition.authority_time.effective_authority_at,
                ):
                    raise StorageError("authority lifecycle event differs")
                transitions[transition.transition_id] = transition
                last_by_family[transition.lease_family_id] = transition

            head_rows = connection.execute(
                "SELECT * FROM task_capability_lease_heads ORDER BY lease_family_id"
            ).fetchall()
            if len(head_rows) != len(last_by_family):
                raise StorageError("authority head family count differs")
            for row in head_rows:
                latest = last_by_family.get(row["lease_family_id"])
                selected = leases.get(row["selected_lease_version_id"])
                if latest is None or selected is None or (
                    row["head_schema_version"] != 1
                    or row["project_id"] != selected.binding.project_id
                    or row["operation_task_id"] != selected.binding.operation_task_id
                    or row["stable_principal_binding_id"]
                    != selected.binding.stable_principal_binding_id
                    or row["execution_target_id"]
                    != selected.binding.execution_target_id
                    or row["workspace_root_sha256"]
                    != selected.binding.workspace_root_sha256
                    or row["selected_lease_sha256"] != selected.lease_sha256
                    or row["selected_lease_version"] != selected.lease_version
                    or row["head_kind"] != latest.to_head_kind.value
                    or row["head_ordinal"] != latest.head_ordinal
                    or row["head_transition_id"] != latest.transition_id
                    or row["head_transition_sha256"] != latest.transition_sha256
                    or row["updated_at"]
                    != latest.authority_time.effective_authority_at
                ):
                    raise StorageError("authority current head projection differs")
        except (StorageError, ValidationError, ValueError, TypeError, KeyError) as exc:
            raise MigrationError("schema-7 authority lifecycle differs") from exc

    @classmethod
    def _schema7_containment_request_from_row(
        cls, row: sqlite3.Row
    ) -> ContainmentRequest:
        """Reconstruct one immutable containment binding from typed columns."""

        try:
            return ContainmentRequest(
                request_id=str(row["request_id"]),
                request_sequence=int(row["request_sequence"]),
                operation_id=str(row["operation_id"]),
                operation_state=ToolInvocationState(str(row["operation_state"])),
                operation_state_version=int(row["operation_state_version"]),
                operation_transition_id=str(row["operation_transition_id"]),
                operation_transition_sha256=str(
                    row["operation_transition_sha256"]
                ),
                project_id=str(row["project_id"]),
                operation_task_id=str(row["operation_task_id"]),
                operation_task_version=int(row["operation_task_version"]),
                stable_principal_binding_id=str(
                    row["stable_principal_binding_id"]
                ),
                principal_binding_hmac_key_id=str(
                    row["principal_binding_hmac_key_id"]
                ),
                principal_binding_hmac_sha256=str(
                    row["principal_binding_hmac_sha256"]
                ),
                execution_target_id=str(row["execution_target_id"]),
                workspace_root_sha256=str(row["workspace_root_sha256"]),
                dispatch_claim_id=str(row["dispatch_claim_id"]),
                dispatch_claim_sha256=str(row["dispatch_claim_sha256"]),
                dispatch_claim_expires_at=str(row["dispatch_claim_expires_at"]),
                capability_lease_family_id=str(
                    row["capability_lease_family_id"]
                ),
                capability_lease_version_id=str(
                    row["capability_lease_version_id"]
                ),
                capability_lease_sha256=str(row["capability_lease_sha256"]),
                current_head_kind=AuthorityHeadKind(str(row["current_head_kind"])),
                current_head_ordinal=int(row["current_head_ordinal"]),
                current_head_transition_id=str(
                    row["current_head_transition_id"]
                ),
                current_head_transition_sha256=str(
                    row["current_head_transition_sha256"]
                ),
                required_grants=cls._schema7_grants_from_json(
                    row["required_grants_json"]
                ),
                trigger_kind=ContainmentTriggerKind(str(row["trigger_kind"])),
                source_fact_kind=ContainmentSourceFactKind(
                    str(row["source_fact_kind"])
                ),
                source_fact_id=str(row["source_fact_id"]),
                source_fact_sha256=str(row["source_fact_sha256"]),
                trigger_sha256=str(row["trigger_sha256"]),
                head_evidence_sha256=str(row["head_evidence_sha256"]),
                authority_time=AuthorityTime(
                    source_now=str(row["source_now"]),
                    authority_time_high_water_before=str(
                        row["authority_time_high_water_before"]
                    ),
                    effective_authority_at=str(row["effective_authority_at"]),
                    authority_time_high_water_after=str(
                        row["authority_time_high_water_after"]
                    ),
                    authority_time_version=int(row["authority_time_version"]),
                ),
                requested_at=str(row["requested_at"]),
                event_id=str(row["event_id"]),
                event_sequence=int(row["event_sequence"]),
                previous_request_sha256=(
                    None
                    if row["previous_request_sha256"] is None
                    else str(row["previous_request_sha256"])
                ),
                request_sha256=str(row["request_sha256"]),
                request_schema_version=int(row["request_schema_version"]),
            )
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted containment request is invalid") from exc

    @staticmethod
    def _schema7_containment_attempt_from_row(
        row: sqlite3.Row,
    ) -> ContainmentAttempt:
        try:
            return ContainmentAttempt(
                attempt_id=str(row["attempt_id"]),
                request_id=str(row["request_id"]),
                request_sha256=str(row["request_sha256"]),
                operation_id=str(row["operation_id"]),
                dispatch_claim_id=str(row["dispatch_claim_id"]),
                dispatch_claim_sha256=str(row["dispatch_claim_sha256"]),
                attempt_ordinal=int(row["attempt_ordinal"]),
                backend_attempt_claim_sha256=(
                    None
                    if row["backend_attempt_claim_sha256"] is None
                    else str(row["backend_attempt_claim_sha256"])
                ),
                state=ContainmentAttemptState(str(row["state"])),
                attempted_at=str(row["attempted_at"]),
                terminal_transition_id=(
                    None
                    if row["terminal_transition_id"] is None
                    else str(row["terminal_transition_id"])
                ),
                terminal_outcome_sha256=(
                    None
                    if row["terminal_outcome_sha256"] is None
                    else str(row["terminal_outcome_sha256"])
                ),
                outcome_sha256=str(row["outcome_sha256"]),
                attempt_sha256=str(row["attempt_sha256"]),
                attempt_schema_version=int(row["attempt_schema_version"]),
            )
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted containment attempt is invalid") from exc

    @staticmethod
    def _schema7_containment_carrier(
        connection: sqlite3.Connection, operation_id: str
    ) -> sqlite3.Row:
        row = connection.execute(
            """
            SELECT
                invocation.invocation_id, invocation.state AS operation_state,
                invocation.state_version AS operation_state_version,
                operation_transition.transition_id AS operation_transition_id,
                operation_transition.transition_sha256 AS operation_transition_sha256,
                invocation.project_id, invocation.operation_task_id,
                invocation.operation_task_version,
                invocation.stable_principal_binding_id,
                invocation.principal_binding_hmac_key_id,
                invocation.principal_binding_hmac_sha256,
                invocation.execution_target_id, invocation.workspace_root_sha256,
                invocation.required_grants_json,
                invocation.required_grants_sha256,
                invocation.required_grants_count,
                claim.claim_id AS dispatch_claim_id,
                claim.claim_sha256 AS dispatch_claim_sha256,
                claim.dispatch_claim_expires_at,
                head.lease_family_id AS capability_lease_family_id,
                head.selected_lease_version_id AS capability_lease_version_id,
                head.selected_lease_sha256 AS capability_lease_sha256,
                head.head_kind AS current_head_kind,
                head.head_ordinal AS current_head_ordinal,
                head.head_transition_id AS current_head_transition_id,
                head.head_transition_sha256 AS current_head_transition_sha256
            FROM tool_invocations AS invocation
            JOIN tool_invocation_transitions AS operation_transition
              ON operation_transition.invocation_id = invocation.invocation_id
             AND operation_transition.ordinal = invocation.current_transition_ordinal
            JOIN tool_dispatch_claims AS claim
              ON claim.invocation_id = invocation.invocation_id
            JOIN task_capability_lease_heads AS head
              ON head.project_id = invocation.project_id
             AND head.operation_task_id = invocation.operation_task_id
             AND head.stable_principal_binding_id = invocation.stable_principal_binding_id
             AND head.execution_target_id = invocation.execution_target_id
             AND head.workspace_root_sha256 = invocation.workspace_root_sha256
            JOIN task_capability_lease_versions AS lease
              ON lease.lease_version_id = head.selected_lease_version_id
             AND lease.lease_family_id = head.lease_family_id
             AND lease.lease_sha256 = head.selected_lease_sha256
            WHERE invocation.invocation_id = ?
            """,
            (operation_id,),
        ).fetchone()
        if row is None:
            raise StorageError("containment operation carrier is unavailable")
        if str(row["operation_state"]) in {
            ToolInvocationState.PREPARED.value,
            ToolInvocationState.REJECTED.value,
            ToolInvocationState.CANCELLED.value,
            ToolInvocationState.TIMED_OUT.value,
        }:
            raise StorageError("pre-dispatch operation cannot be contained")
        grants = SQLiteStorage._schema7_grants_from_json(
            row["required_grants_json"]
        )
        _, grants_json, grants_sha, grants_count = task_capability_grant_facts(
            grants, require_nonempty=True
        )
        if (
            grants_json != row["required_grants_json"]
            or grants_sha != row["required_grants_sha256"]
            or grants_count != row["required_grants_count"]
        ):
            raise StorageError("containment required-grant carrier differs")
        return row

    @staticmethod
    def _schema7_containment_stable_carrier(
        request: ContainmentRequest,
    ) -> tuple[object, ...]:
        return (
            request.operation_id,
            request.project_id,
            request.operation_task_id,
            request.operation_task_version,
            request.stable_principal_binding_id,
            request.principal_binding_hmac_key_id,
            request.principal_binding_hmac_sha256,
            request.execution_target_id,
            request.workspace_root_sha256,
            request.dispatch_claim_id,
            request.dispatch_claim_sha256,
            request.dispatch_claim_expires_at,
            request.required_grants_json,
            request.required_grants_sha256,
            request.required_grants_count,
        )

    def _schema7_reconcile_containment_attempt(
        self,
        connection: sqlite3.Connection,
        request: ContainmentRequest,
    ) -> ContainmentAttempt | None:
        existing = connection.execute(
            "SELECT * FROM containment_attempts WHERE request_id = ?",
            (request.request_id,),
        ).fetchone()
        if existing is not None:
            attempt = self._schema7_containment_attempt_from_row(existing)
            if (
                attempt.request_sha256 != request.request_sha256
                or attempt.operation_id != request.operation_id
                or attempt.dispatch_claim_id != request.dispatch_claim_id
                or attempt.dispatch_claim_sha256 != request.dispatch_claim_sha256
            ):
                raise StorageError("containment attempt stable carrier differs")
            return attempt

        terminal = connection.execute(
            """
            SELECT outcome.terminal_transition_id, outcome.outcome_sha256,
                   outcome.terminal_state, outcome.dispatch_claim_id,
                   outcome.dispatch_claim_sha256, outcome.completed_at,
                   transition.ordinal, transition.occurred_at
            FROM tool_invocation_outcomes AS outcome
            JOIN tool_invocation_transitions AS transition
              ON transition.transition_id = outcome.terminal_transition_id
             AND transition.invocation_id = outcome.invocation_id
             AND transition.outcome_sha256 = outcome.outcome_sha256
            WHERE outcome.invocation_id = ?
            """,
            (request.operation_id,),
        ).fetchone()
        if terminal is None or str(terminal["terminal_state"]) == (
            ToolInvocationState.OUTCOME_UNKNOWN.value
        ):
            return None
        if (
            terminal["dispatch_claim_id"] != request.dispatch_claim_id
            or terminal["dispatch_claim_sha256"] != request.dispatch_claim_sha256
            or int(terminal["ordinal"]) < request.operation_state_version
            or terminal["completed_at"] != terminal["occurred_at"]
        ):
            raise StorageError("containment terminal proof differs")
        attempt_id = str(uuid4())
        attempted_at = str(terminal["occurred_at"])
        terminal_transition_id = str(terminal["terminal_transition_id"])
        terminal_outcome_sha256 = str(terminal["outcome_sha256"])
        outcome_sha = compute_containment_outcome_sha256(
            attempt_id=attempt_id,
            request_id=request.request_id,
            request_sha256=request.request_sha256,
            operation_id=request.operation_id,
            dispatch_claim_id=request.dispatch_claim_id,
            dispatch_claim_sha256=request.dispatch_claim_sha256,
            state=ContainmentAttemptState.ALREADY_TERMINAL,
            attempted_at=attempted_at,
            backend_attempt_claim_sha256=None,
            terminal_transition_id=terminal_transition_id,
            terminal_outcome_sha256=terminal_outcome_sha256,
        )
        attempt_sha = compute_containment_attempt_sha256(
            attempt_id=attempt_id,
            request_id=request.request_id,
            request_sha256=request.request_sha256,
            operation_id=request.operation_id,
            dispatch_claim_id=request.dispatch_claim_id,
            dispatch_claim_sha256=request.dispatch_claim_sha256,
            attempt_ordinal=0,
            backend_attempt_claim_sha256=None,
            state=ContainmentAttemptState.ALREADY_TERMINAL,
            attempted_at=attempted_at,
            terminal_transition_id=terminal_transition_id,
            terminal_outcome_sha256=terminal_outcome_sha256,
            outcome_sha256=outcome_sha,
        )
        attempt = ContainmentAttempt(
            attempt_id=attempt_id,
            request_id=request.request_id,
            request_sha256=request.request_sha256,
            operation_id=request.operation_id,
            dispatch_claim_id=request.dispatch_claim_id,
            dispatch_claim_sha256=request.dispatch_claim_sha256,
            backend_attempt_claim_sha256=None,
            state=ContainmentAttemptState.ALREADY_TERMINAL,
            attempted_at=attempted_at,
            terminal_transition_id=terminal_transition_id,
            terminal_outcome_sha256=terminal_outcome_sha256,
            outcome_sha256=outcome_sha,
            attempt_sha256=attempt_sha,
        )
        connection.execute(
            """
            INSERT INTO containment_attempts (
                attempt_id, attempt_schema_version, request_id, request_sha256,
                operation_id, dispatch_claim_id, dispatch_claim_sha256,
                attempt_ordinal, backend_attempt_claim_sha256, state,
                attempted_at, terminal_transition_id, terminal_outcome_sha256,
                outcome_sha256, attempt_sha256
            ) VALUES (?,1,?,?,?,?,?,0,NULL,?,?,?,?,?,?)
            """,
            (
                attempt.attempt_id,
                attempt.request_id,
                attempt.request_sha256,
                attempt.operation_id,
                attempt.dispatch_claim_id,
                attempt.dispatch_claim_sha256,
                attempt.state.value,
                attempt.attempted_at,
                attempt.terminal_transition_id,
                attempt.terminal_outcome_sha256,
                attempt.outcome_sha256,
                attempt.attempt_sha256,
            ),
        )
        return attempt

    def _schema7_insert_containment_request(
        self,
        connection: sqlite3.Connection,
        *,
        operation_id: str,
        trigger_kind: ContainmentTriggerKind,
        source_fact_kind: ContainmentSourceFactKind,
        source_fact_id: str,
        source_fact_sha256: str | None,
        authority_time: AuthorityTime,
        advance_high_water: bool,
    ) -> tuple[ContainmentRequest, bool]:
        """Insert one event-first request from a repository-owned source fact."""

        carrier = self._schema7_containment_carrier(connection, operation_id)
        if trigger_kind is ContainmentTriggerKind.KILL_SWITCH:
            raise StorageError("kill-switch containment has no E1 source")
        if trigger_kind is ContainmentTriggerKind.RESTART_ORPHAN:
            if source_fact_kind is not ContainmentSourceFactKind.RESTART_SCAN:
                raise StorageError("restart containment source differs")
            if source_fact_id != operation_id or source_fact_sha256 is not None:
                raise StorageError("restart containment source identity differs")
            source_fact_sha256 = compute_containment_restart_scan_sha256(
                invocation_id=operation_id,
                operation_state=str(carrier["operation_state"]),
                operation_state_version=int(carrier["operation_state_version"]),
                operation_transition_id=str(carrier["operation_transition_id"]),
                operation_transition_sha256=str(
                    carrier["operation_transition_sha256"]
                ),
                dispatch_claim_id=str(carrier["dispatch_claim_id"]),
                dispatch_claim_sha256=str(carrier["dispatch_claim_sha256"]),
                dispatch_claim_expires_at=str(carrier["dispatch_claim_expires_at"]),
                stable_principal_binding_id=str(
                    carrier["stable_principal_binding_id"]
                ),
                principal_binding_hmac_key_id=str(
                    carrier["principal_binding_hmac_key_id"]
                ),
                principal_binding_hmac_sha256=str(
                    carrier["principal_binding_hmac_sha256"]
                ),
                capability_lease_family_id=str(
                    carrier["capability_lease_family_id"]
                ),
                capability_lease_version_id=str(
                    carrier["capability_lease_version_id"]
                ),
                capability_lease_sha256=str(carrier["capability_lease_sha256"]),
                current_head_transition_id=str(
                    carrier["current_head_transition_id"]
                ),
                current_head_transition_sha256=str(
                    carrier["current_head_transition_sha256"]
                ),
                source_now=authority_time.source_now,
                authority_time_version=authority_time.authority_time_version,
            )
        if source_fact_sha256 is None:
            raise StorageError("containment source digest is unavailable")

        existing_row = connection.execute(
            """
            SELECT * FROM containment_requests
            WHERE operation_id = ? AND dispatch_claim_sha256 = ?
            """,
            (operation_id, carrier["dispatch_claim_sha256"]),
        ).fetchone()
        if existing_row is not None:
            existing = self._schema7_containment_request_from_row(existing_row)
            candidate_static = (
                operation_id,
                str(carrier["project_id"]),
                str(carrier["operation_task_id"]),
                int(carrier["operation_task_version"]),
                str(carrier["stable_principal_binding_id"]),
                str(carrier["principal_binding_hmac_key_id"]),
                str(carrier["principal_binding_hmac_sha256"]),
                str(carrier["execution_target_id"]),
                str(carrier["workspace_root_sha256"]),
                str(carrier["dispatch_claim_id"]),
                str(carrier["dispatch_claim_sha256"]),
                str(carrier["dispatch_claim_expires_at"]),
                str(carrier["required_grants_json"]),
                str(carrier["required_grants_sha256"]),
                int(carrier["required_grants_count"]),
            )
            if self._schema7_containment_stable_carrier(existing) != candidate_static:
                raise StorageError("containment stable carrier mismatch")
            self._schema7_reconcile_containment_attempt(connection, existing)
            return existing, False

        request_sequence_row = connection.execute(
            """
            SELECT COALESCE(max(request_sequence), 0) + 1 AS next_sequence
            FROM containment_requests
            """
        ).fetchone()
        previous_row = connection.execute(
            """
            SELECT request_sha256 FROM containment_requests
            ORDER BY request_sequence DESC LIMIT 1
            """
        ).fetchone()
        if request_sequence_row is None:
            raise StorageError("containment request sequence allocation failed")
        request_sequence = int(request_sequence_row["next_sequence"])
        previous_request_sha256 = (
            None if previous_row is None else str(previous_row["request_sha256"])
        )
        request_id = str(uuid4())
        event_id = str(uuid4())
        required_grants = self._schema7_grants_from_json(
            carrier["required_grants_json"]
        )
        head_evidence_sha256 = compute_containment_head_evidence_sha256(
            current_head_kind=str(carrier["current_head_kind"]),
            current_head_ordinal=int(carrier["current_head_ordinal"]),
            current_head_transition_id=str(carrier["current_head_transition_id"]),
            current_head_transition_sha256=str(
                carrier["current_head_transition_sha256"]
            ),
            capability_lease_family_id=str(
                carrier["capability_lease_family_id"]
            ),
            capability_lease_version_id=str(
                carrier["capability_lease_version_id"]
            ),
            capability_lease_sha256=str(carrier["capability_lease_sha256"]),
            required_grants_sha256=str(carrier["required_grants_sha256"]),
            required_grants_count=int(carrier["required_grants_count"]),
            source_fact_kind=source_fact_kind,
            source_fact_id=source_fact_id,
            source_fact_sha256=source_fact_sha256,
            authority_time_version=authority_time.authority_time_version,
        )
        trigger_sha256 = compute_containment_trigger_sha256(
            trigger_kind=trigger_kind,
            source_fact_kind=source_fact_kind,
            source_fact_id=source_fact_id,
            source_fact_sha256=source_fact_sha256,
            operation_id=operation_id,
            dispatch_claim_id=str(carrier["dispatch_claim_id"]),
            dispatch_claim_sha256=str(carrier["dispatch_claim_sha256"]),
            current_head_transition_id=str(carrier["current_head_transition_id"]),
            current_head_transition_sha256=str(
                carrier["current_head_transition_sha256"]
            ),
            authority_time_version=authority_time.authority_time_version,
        )
        request_sha256 = compute_containment_request_sha256(
            request_id=request_id,
            operation_id=operation_id,
            operation_state=str(carrier["operation_state"]),
            operation_state_version=int(carrier["operation_state_version"]),
            operation_transition_id=str(carrier["operation_transition_id"]),
            operation_transition_sha256=str(
                carrier["operation_transition_sha256"]
            ),
            project_id=str(carrier["project_id"]),
            operation_task_id=str(carrier["operation_task_id"]),
            operation_task_version=int(carrier["operation_task_version"]),
            stable_principal_binding_id=str(
                carrier["stable_principal_binding_id"]
            ),
            principal_binding_hmac_key_id=str(
                carrier["principal_binding_hmac_key_id"]
            ),
            principal_binding_hmac_sha256=str(
                carrier["principal_binding_hmac_sha256"]
            ),
            execution_target_id=str(carrier["execution_target_id"]),
            workspace_root_sha256=str(carrier["workspace_root_sha256"]),
            dispatch_claim_id=str(carrier["dispatch_claim_id"]),
            dispatch_claim_sha256=str(carrier["dispatch_claim_sha256"]),
            dispatch_claim_expires_at=str(carrier["dispatch_claim_expires_at"]),
            capability_lease_family_id=str(
                carrier["capability_lease_family_id"]
            ),
            capability_lease_version_id=str(
                carrier["capability_lease_version_id"]
            ),
            capability_lease_sha256=str(carrier["capability_lease_sha256"]),
            current_head_kind=str(carrier["current_head_kind"]),
            current_head_ordinal=int(carrier["current_head_ordinal"]),
            current_head_transition_id=str(carrier["current_head_transition_id"]),
            current_head_transition_sha256=str(
                carrier["current_head_transition_sha256"]
            ),
            required_grants_sha256=str(carrier["required_grants_sha256"]),
            required_grants_count=int(carrier["required_grants_count"]),
            trigger_kind=trigger_kind,
            source_fact_kind=source_fact_kind,
            source_fact_id=source_fact_id,
            source_fact_sha256=source_fact_sha256,
            trigger_sha256=trigger_sha256,
            head_evidence_sha256=head_evidence_sha256,
            authority_time=authority_time,
            requested_at=authority_time.effective_authority_at,
        )
        payload_json = canonicalize_event_payload(
            {
                "payload_schema_version": 1,
                "event_type": "authority.containment_requested",
                "source_kind": "containment_request",
                "request_id": request_id,
                "request_sha256": request_sha256,
                "operation_id": operation_id,
                "dispatch_claim_sha256": str(carrier["dispatch_claim_sha256"]),
                "trigger_kind": trigger_kind.value,
                "trigger_sha256": trigger_sha256,
                "request_sequence": request_sequence,
                "authority_time_version": authority_time.authority_time_version,
            }
        )
        event = self._insert_schema7_event(
            connection,
            event_id=event_id,
            task_id=str(carrier["operation_task_id"]),
            event_type="authority.containment_requested",
            actor="containment",
            trace_id=f"containment:{request_id}",
            parent_event_id=None,
            payload_json=payload_json,
            occurred_at=authority_time.effective_authority_at,
            schema_version=EVENT_SCHEMA_VERSION,
        )
        request = ContainmentRequest(
            request_id=request_id,
            request_sequence=request_sequence,
            operation_id=operation_id,
            operation_state=ToolInvocationState(str(carrier["operation_state"])),
            operation_state_version=int(carrier["operation_state_version"]),
            operation_transition_id=str(carrier["operation_transition_id"]),
            operation_transition_sha256=str(
                carrier["operation_transition_sha256"]
            ),
            project_id=str(carrier["project_id"]),
            operation_task_id=str(carrier["operation_task_id"]),
            operation_task_version=int(carrier["operation_task_version"]),
            stable_principal_binding_id=str(
                carrier["stable_principal_binding_id"]
            ),
            principal_binding_hmac_key_id=str(
                carrier["principal_binding_hmac_key_id"]
            ),
            principal_binding_hmac_sha256=str(
                carrier["principal_binding_hmac_sha256"]
            ),
            execution_target_id=str(carrier["execution_target_id"]),
            workspace_root_sha256=str(carrier["workspace_root_sha256"]),
            dispatch_claim_id=str(carrier["dispatch_claim_id"]),
            dispatch_claim_sha256=str(carrier["dispatch_claim_sha256"]),
            dispatch_claim_expires_at=str(carrier["dispatch_claim_expires_at"]),
            capability_lease_family_id=str(
                carrier["capability_lease_family_id"]
            ),
            capability_lease_version_id=str(
                carrier["capability_lease_version_id"]
            ),
            capability_lease_sha256=str(carrier["capability_lease_sha256"]),
            current_head_kind=AuthorityHeadKind(str(carrier["current_head_kind"])),
            current_head_ordinal=int(carrier["current_head_ordinal"]),
            current_head_transition_id=str(carrier["current_head_transition_id"]),
            current_head_transition_sha256=str(
                carrier["current_head_transition_sha256"]
            ),
            required_grants=required_grants,
            trigger_kind=trigger_kind,
            source_fact_kind=source_fact_kind,
            source_fact_id=source_fact_id,
            source_fact_sha256=source_fact_sha256,
            trigger_sha256=trigger_sha256,
            head_evidence_sha256=head_evidence_sha256,
            authority_time=authority_time,
            requested_at=authority_time.effective_authority_at,
            event_id=event_id,
            event_sequence=event.sequence,
            previous_request_sha256=previous_request_sha256,
            request_sha256=request_sha256,
        )
        values: dict[str, object] = {
            "request_id": request.request_id,
            "request_schema_version": request.request_schema_version,
            "request_sequence": request.request_sequence,
            "operation_kind": "tool_invocation",
            "operation_id": request.operation_id,
            "operation_state": request.operation_state.value,
            "operation_state_version": request.operation_state_version,
            "operation_transition_id": request.operation_transition_id,
            "operation_transition_sha256": request.operation_transition_sha256,
            "project_id": request.project_id,
            "operation_task_id": request.operation_task_id,
            "operation_task_version": request.operation_task_version,
            "stable_principal_binding_id": request.stable_principal_binding_id,
            "principal_binding_hmac_key_id": request.principal_binding_hmac_key_id,
            "principal_binding_hmac_sha256": request.principal_binding_hmac_sha256,
            "execution_target_id": request.execution_target_id,
            "workspace_root_sha256": request.workspace_root_sha256,
            "dispatch_claim_id": request.dispatch_claim_id,
            "dispatch_claim_sha256": request.dispatch_claim_sha256,
            "dispatch_claim_expires_at": request.dispatch_claim_expires_at,
            "capability_lease_family_id": request.capability_lease_family_id,
            "capability_lease_version_id": request.capability_lease_version_id,
            "capability_lease_sha256": request.capability_lease_sha256,
            "current_head_kind": request.current_head_kind.value,
            "current_head_ordinal": request.current_head_ordinal,
            "current_head_transition_id": request.current_head_transition_id,
            "current_head_transition_sha256": request.current_head_transition_sha256,
            "required_grants_json": request.required_grants_json,
            "required_grants_sha256": request.required_grants_sha256,
            "required_grants_count": request.required_grants_count,
            "trigger_kind": request.trigger_kind.value,
            "source_fact_kind": request.source_fact_kind.value,
            "source_fact_id": request.source_fact_id,
            "source_fact_sha256": request.source_fact_sha256,
            "trigger_sha256": request.trigger_sha256,
            "head_evidence_sha256": request.head_evidence_sha256,
            "source_now": request.authority_time.source_now,
            "authority_time_high_water_before": (
                request.authority_time.authority_time_high_water_before
            ),
            "effective_authority_at": request.authority_time.effective_authority_at,
            "authority_time_high_water_after": (
                request.authority_time.authority_time_high_water_after
            ),
            "authority_time_version": request.authority_time.authority_time_version,
            "requested_at": request.requested_at,
            "event_id": request.event_id,
            "event_sequence": request.event_sequence,
            "previous_request_sha256": request.previous_request_sha256,
            "request_sha256": request.request_sha256,
        }
        columns = tuple(values)
        connection.execute(
            f"INSERT INTO containment_requests ({','.join(columns)}) "
            f"VALUES ({','.join('?' for _ in columns)})",
            tuple(values[column] for column in columns),
        )
        if advance_high_water:
            self._schema7_advance_authority_time(
                connection,
                authority_time,
                last_fact_kind="containment_request",
                last_fact_id=request.request_id,
                last_fact_sha256=request.request_sha256,
            )
        self._schema7_reconcile_containment_attempt(connection, request)
        return request, True

    def _schema7_contain_authority_loss(
        self,
        connection: sqlite3.Connection,
        *,
        binding: AuthorityBinding,
        effective_grants: tuple[TaskCapabilityGrant, ...],
        trigger_kind: ContainmentTriggerKind,
        source_fact_kind: ContainmentSourceFactKind,
        source_fact_id: str,
        source_fact_sha256: str,
        authority_time: AuthorityTime,
    ) -> tuple[ContainmentRequest, ...]:
        rows = connection.execute(
            """
            SELECT invocation_id, required_grants_json
            FROM tool_invocations
            WHERE state = 'dispatching' AND project_id = ?
              AND operation_task_id = ? AND stable_principal_binding_id = ?
              AND execution_target_id = ? AND workspace_root_sha256 = ?
            ORDER BY invocation_id ASC
            """,
            binding.stable_family_key,
        ).fetchall()
        requests: list[ContainmentRequest] = []
        for row in rows:
            required = self._schema7_grants_from_json(row["required_grants_json"])
            if task_capability_grants_cover(effective_grants, required):
                continue
            request, _created = self._schema7_insert_containment_request(
                connection,
                operation_id=str(row["invocation_id"]),
                trigger_kind=trigger_kind,
                source_fact_kind=source_fact_kind,
                source_fact_id=source_fact_id,
                source_fact_sha256=source_fact_sha256,
                authority_time=authority_time,
                advance_high_water=False,
            )
            requests.append(request)
        return tuple(requests)

    def read_containment_request(
        self, operation_id: str
    ) -> tuple[ContainmentRequest, ContainmentAttempt | None] | None:
        """Read the sole exact-claim containment fact for one Tool invocation."""

        connection = self._require_schema7_ready()
        try:
            with self._read_transaction() as transaction:
                row = transaction.execute(
                    "SELECT * FROM containment_requests WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    return None
                request = self._schema7_containment_request_from_row(row)
                attempt_row = transaction.execute(
                    "SELECT * FROM containment_attempts WHERE request_id = ?",
                    (request.request_id,),
                ).fetchone()
                attempt = (
                    None
                    if attempt_row is None
                    else self._schema7_containment_attempt_from_row(attempt_row)
                )
                return request, attempt
        except (StorageError, ValidationError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("containment request read failed") from exc

    def _verify_schema7_containment_rows(
        self, connection: sqlite3.Connection
    ) -> None:
        """Recompute the complete containment digest DAG on every reopen."""

        rows = connection.execute(
            "SELECT * FROM containment_requests ORDER BY request_sequence ASC"
        ).fetchall()
        previous_sha256: str | None = None
        for expected_sequence, row in enumerate(rows, start=1):
            try:
                request = self._schema7_containment_request_from_row(row)
            except StorageError as exc:
                raise MigrationError("schema-7 containment request differs") from exc
            if (
                request.request_sequence != expected_sequence
                or request.previous_request_sha256 != previous_sha256
            ):
                raise MigrationError("schema-7 containment request chain differs")
            previous_sha256 = request.request_sha256

            invocation = connection.execute(
                "SELECT * FROM tool_invocations WHERE invocation_id = ?",
                (request.operation_id,),
            ).fetchone()
            operation_transition = connection.execute(
                """
                SELECT * FROM tool_invocation_transitions
                WHERE transition_id = ? AND invocation_id = ?
                """,
                (request.operation_transition_id, request.operation_id),
            ).fetchone()
            claim = connection.execute(
                """
                SELECT * FROM tool_dispatch_claims
                WHERE claim_id = ? AND invocation_id = ?
                """,
                (request.dispatch_claim_id, request.operation_id),
            ).fetchone()
            lease = connection.execute(
                """
                SELECT * FROM task_capability_lease_versions
                WHERE lease_version_id = ? AND lease_family_id = ?
                """,
                (
                    request.capability_lease_version_id,
                    request.capability_lease_family_id,
                ),
            ).fetchone()
            head_transition = connection.execute(
                """
                SELECT * FROM task_capability_transitions
                WHERE transition_id = ? AND lease_family_id = ?
                """,
                (
                    request.current_head_transition_id,
                    request.capability_lease_family_id,
                ),
            ).fetchone()
            if any(
                item is None
                for item in (invocation, operation_transition, claim, lease, head_transition)
            ):
                raise MigrationError("schema-7 containment parent is missing")
            assert invocation is not None
            assert operation_transition is not None
            assert claim is not None
            assert lease is not None
            assert head_transition is not None
            static_values = (
                invocation["project_id"],
                invocation["operation_task_id"],
                invocation["operation_task_version"],
                invocation["stable_principal_binding_id"],
                invocation["principal_binding_hmac_key_id"],
                invocation["principal_binding_hmac_sha256"],
                invocation["execution_target_id"],
                invocation["workspace_root_sha256"],
                invocation["required_grants_json"],
                invocation["required_grants_sha256"],
                invocation["required_grants_count"],
            )
            request_static = (
                request.project_id,
                request.operation_task_id,
                request.operation_task_version,
                request.stable_principal_binding_id,
                request.principal_binding_hmac_key_id,
                request.principal_binding_hmac_sha256,
                request.execution_target_id,
                request.workspace_root_sha256,
                request.required_grants_json,
                request.required_grants_sha256,
                request.required_grants_count,
            )
            if static_values != request_static:
                raise MigrationError("schema-7 containment binding differs")
            if (
                operation_transition["transition_sha256"]
                != request.operation_transition_sha256
                or operation_transition["to_state"]
                != request.operation_state.value
                or operation_transition["ordinal"]
                != request.operation_state_version
                or claim["claim_sha256"] != request.dispatch_claim_sha256
                or claim["dispatch_claim_expires_at"]
                != request.dispatch_claim_expires_at
                or lease["lease_sha256"] != request.capability_lease_sha256
                or head_transition["transition_sha256"]
                != request.current_head_transition_sha256
                or head_transition["head_ordinal"] != request.current_head_ordinal
                or head_transition["to_head_kind"]
                != request.current_head_kind.value
                or head_transition["selected_lease_version_id"]
                != request.capability_lease_version_id
                or head_transition["selected_lease_sha256"]
                != request.capability_lease_sha256
            ):
                raise MigrationError("schema-7 containment carrier differs")

            event = connection.execute(
                """
                SELECT * FROM harness_events
                WHERE event_id = ? AND sequence = ? AND task_id = ?
                """,
                (
                    request.event_id,
                    request.event_sequence,
                    request.operation_task_id,
                ),
            ).fetchone()
            expected_payload = canonicalize_event_payload(
                {
                    "payload_schema_version": 1,
                    "event_type": "authority.containment_requested",
                    "source_kind": "containment_request",
                    "request_id": request.request_id,
                    "request_sha256": request.request_sha256,
                    "operation_id": request.operation_id,
                    "dispatch_claim_sha256": request.dispatch_claim_sha256,
                    "trigger_kind": request.trigger_kind.value,
                    "trigger_sha256": request.trigger_sha256,
                    "request_sequence": request.request_sequence,
                    "authority_time_version": (
                        request.authority_time.authority_time_version
                    ),
                }
            )
            if event is None or (
                event["event_type"] != "authority.containment_requested"
                or event["parent_event_id"] is not None
                or event["payload_json"] != expected_payload
                or event["occurred_at"] != request.requested_at
            ):
                raise MigrationError("schema-7 containment event differs")

            if request.source_fact_kind is ContainmentSourceFactKind.AUTHORITY_TRANSITION:
                source = connection.execute(
                    """
                    SELECT transition_sha256 FROM task_capability_transitions
                    WHERE transition_id = ?
                    """,
                    (request.source_fact_id,),
                ).fetchone()
                source_sha = None if source is None else source["transition_sha256"]
            elif request.source_fact_kind is (
                ContainmentSourceFactKind.AUTHORITY_EXPIRY_OBSERVATION
            ):
                source = connection.execute(
                    """
                    SELECT observation_sha256 FROM authority_expiry_observations
                    WHERE observation_id = ?
                    """,
                    (request.source_fact_id,),
                ).fetchone()
                source_sha = None if source is None else source["observation_sha256"]
            elif request.source_fact_kind is ContainmentSourceFactKind.TOOL_TRANSITION:
                source = connection.execute(
                    """
                    SELECT transition_sha256 FROM tool_invocation_transitions
                    WHERE transition_id = ? AND invocation_id = ?
                    """,
                    (request.source_fact_id, request.operation_id),
                ).fetchone()
                source_sha = None if source is None else source["transition_sha256"]
            elif request.source_fact_kind is ContainmentSourceFactKind.RESTART_SCAN:
                source_sha = compute_containment_restart_scan_sha256(
                    invocation_id=request.operation_id,
                    operation_state=request.operation_state,
                    operation_state_version=request.operation_state_version,
                    operation_transition_id=request.operation_transition_id,
                    operation_transition_sha256=request.operation_transition_sha256,
                    dispatch_claim_id=request.dispatch_claim_id,
                    dispatch_claim_sha256=request.dispatch_claim_sha256,
                    dispatch_claim_expires_at=request.dispatch_claim_expires_at,
                    stable_principal_binding_id=request.stable_principal_binding_id,
                    principal_binding_hmac_key_id=(
                        request.principal_binding_hmac_key_id
                    ),
                    principal_binding_hmac_sha256=(
                        request.principal_binding_hmac_sha256
                    ),
                    capability_lease_family_id=(
                        request.capability_lease_family_id
                    ),
                    capability_lease_version_id=(
                        request.capability_lease_version_id
                    ),
                    capability_lease_sha256=request.capability_lease_sha256,
                    current_head_transition_id=request.current_head_transition_id,
                    current_head_transition_sha256=(
                        request.current_head_transition_sha256
                    ),
                    source_now=request.authority_time.source_now,
                    authority_time_version=(
                        request.authority_time.authority_time_version
                    ),
                )
                if request.source_fact_id != request.operation_id:
                    raise MigrationError("schema-7 restart source identity differs")
            elif request.source_fact_kind is (
                ContainmentSourceFactKind.SELECTED_HEAD_EXPIRY_PROOF
            ):
                source_sha = compute_containment_selected_head_expiry_proof_sha256(
                    source_fact_id=request.source_fact_id,
                    operation_id=request.operation_id,
                    capability_lease_family_id=request.capability_lease_family_id,
                    capability_lease_version_id=request.capability_lease_version_id,
                    capability_lease_sha256=request.capability_lease_sha256,
                    current_head_kind=request.current_head_kind,
                    current_head_ordinal=request.current_head_ordinal,
                    current_head_transition_id=request.current_head_transition_id,
                    current_head_transition_sha256=(
                        request.current_head_transition_sha256
                    ),
                    authority_time=request.authority_time,
                )
            else:
                raise MigrationError("schema-7 containment source kind is unreachable")
            if source_sha != request.source_fact_sha256:
                raise MigrationError("schema-7 containment source digest differs")

            selected_grants = self._schema7_grants_from_json(lease["grants_json"])
            selected_effective = (
                selected_grants
                if request.current_head_kind is AuthorityHeadKind.ACTIVE
                and lease["not_before"] <= request.requested_at < lease["expires_at"]
                else ()
            )
            if request.trigger_kind in {
                ContainmentTriggerKind.AUTHORITY_GRANT_LOSS,
                ContainmentTriggerKind.AUTHORITY_TIME_EXPIRED,
            } and task_capability_grants_cover(
                selected_effective, request.required_grants
            ):
                raise MigrationError("schema-7 containment authority still covers Tool")

            attempt_row = connection.execute(
                "SELECT * FROM containment_attempts WHERE request_id = ?",
                (request.request_id,),
            ).fetchone()
            outcome = connection.execute(
                "SELECT * FROM tool_invocation_outcomes WHERE invocation_id = ?",
                (request.operation_id,),
            ).fetchone()
            reliable_terminal = outcome is not None and (
                outcome["terminal_state"] != ToolInvocationState.OUTCOME_UNKNOWN.value
            )
            if reliable_terminal != (attempt_row is not None):
                raise MigrationError("schema-7 containment attempt state differs")
            if attempt_row is not None:
                try:
                    attempt = self._schema7_containment_attempt_from_row(attempt_row)
                except StorageError as exc:
                    raise MigrationError(
                        "schema-7 containment attempt differs"
                    ) from exc
                assert outcome is not None
                terminal_transition = connection.execute(
                    """
                    SELECT ordinal, occurred_at FROM tool_invocation_transitions
                    WHERE transition_id = ? AND invocation_id = ?
                    """,
                    (attempt.terminal_transition_id, request.operation_id),
                ).fetchone()
                if terminal_transition is None or (
                    attempt.state is not ContainmentAttemptState.ALREADY_TERMINAL
                    or attempt.request_sha256 != request.request_sha256
                    or attempt.operation_id != request.operation_id
                    or attempt.dispatch_claim_id != request.dispatch_claim_id
                    or attempt.dispatch_claim_sha256 != request.dispatch_claim_sha256
                    or attempt.terminal_transition_id
                    != outcome["terminal_transition_id"]
                    or attempt.terminal_outcome_sha256 != outcome["outcome_sha256"]
                    or outcome["dispatch_claim_id"] != request.dispatch_claim_id
                    or outcome["dispatch_claim_sha256"]
                    != request.dispatch_claim_sha256
                    or terminal_transition["ordinal"]
                    < request.operation_state_version
                    or attempt.attempted_at != terminal_transition["occurred_at"]
                ):
                    raise MigrationError("schema-7 containment terminal proof differs")

    def _verify_schema7_observation_rows(
        self, connection: sqlite3.Connection
    ) -> None:
        """Rebuild digest-only evidence and principal observation families.

        These tables intentionally do not retain raw proposed grants or signed
        presentation bytes.  Their persisted digest preimages are therefore
        reconstructed directly from the typed columns and the immutable
        authority-time/head projections.
        """

        try:
            evidence_rows = connection.execute(
                """
                SELECT * FROM authority_evidence_observations
                ORDER BY evidence_id_sha256, evidence_ordinal
                """
            ).fetchall()
            previous_by_evidence: dict[str, tuple[int, str]] = {}
            for row in evidence_rows:
                evidence_id = str(row["evidence_id_sha256"])
                previous = previous_by_evidence.get(evidence_id)
                ordinal = int(row["evidence_ordinal"])
                expected_ordinal = 0 if previous is None else previous[0] + 1
                expected_previous = None if previous is None else previous[1]
                if ordinal != expected_ordinal or row["previous_sha256"] != expected_previous:
                    raise MigrationError(
                        "schema-7 evidence observation ordinal chain differs"
                    )
                value = _authority_digest(
                    "harness.gateway.authority.evidence-observation.v1",
                    observation_id=str(row["observation_id"]),
                    evidence_id_sha256=evidence_id,
                    nonce_sha256=str(row["nonce_sha256"]),
                    provider_id=str(row["provider_id"]),
                    provider_key_id=str(row["provider_key_id"]),
                    presented_bytes_sha256=str(row["presented_bytes_sha256"]),
                    action=str(row["action"]),
                    lease_family_id=str(row["lease_family_id"]),
                    project_id=str(row["project_id"]),
                    operation_task_id=str(row["operation_task_id"]),
                    stable_principal_binding_id=str(
                        row["stable_principal_binding_id"]
                    ),
                    execution_target_id=str(row["execution_target_id"]),
                    workspace_root_sha256=str(row["workspace_root_sha256"]),
                    expected_head_transition_sha256=str(
                        row["expected_head_transition_sha256"]
                    ),
                    presented_comparison_sha256=str(
                        row["presented_comparison_sha256"]
                    ),
                    original_match_domain=str(row["original_match_domain"]),
                    original_record_kind=str(row["original_record_kind"]),
                    original_receipt_id=row["original_receipt_id"],
                    original_observation_id=row["original_observation_id"],
                    original_comparison_sha256=str(
                        row["original_comparison_sha256"]
                    ),
                    proposed_grants_sha256=str(row["proposed_grants_sha256"]),
                    proposed_grants_count=int(row["proposed_grants_count"]),
                    evidence_issued_at=str(row["evidence_issued_at"]),
                    evidence_expires_at=str(row["evidence_expires_at"]),
                    principal_binding_hmac_key_id=str(
                        row["principal_binding_hmac_key_id"]
                    ),
                    principal_binding_hmac_sha256=str(
                        row["principal_binding_hmac_sha256"]
                    ),
                    observation_kind=str(row["observation_kind"]),
                    source_now=str(row["source_now"]),
                    authority_time_high_water_before=str(
                        row["authority_time_high_water_before"]
                    ),
                    effective_authority_at=str(row["effective_authority_at"]),
                    authority_time_high_water_after=str(
                        row["authority_time_high_water_after"]
                    ),
                    authority_time_version=int(row["authority_time_version"]),
                    evidence_ordinal=ordinal,
                    previous_sha256=row["previous_sha256"],
                    linked_block_audit_id=row["linked_block_audit_id"],
                    event_id=str(row["event_id"]),
                )
                if value != row["observation_sha256"]:
                    raise MigrationError(
                        "schema-7 evidence observation digest differs"
                    )
                event = connection.execute(
                    "SELECT * FROM harness_events WHERE event_id=? AND sequence=?",
                    (row["event_id"], row["event_sequence"]),
                ).fetchone()
                expected_payload = canonicalize_event_payload(
                    {
                        "payload_schema_version": 1,
                        "event_type": "authority.evidence_observed",
                        "source_kind": "authority_evidence_observation",
                        "observation_id": row["observation_id"],
                        "observation_sha256": row["observation_sha256"],
                        "evidence_id_sha256": row["evidence_id_sha256"],
                        "observation_kind": row["observation_kind"],
                        "evidence_ordinal": row["evidence_ordinal"],
                        "linked_block_audit_id": row["linked_block_audit_id"],
                        "authority_time_version": row["authority_time_version"],
                    }
                )
                if not self._schema7_event_row_matches(
                    event,
                    event_type="authority.evidence_observed",
                    task_id=str(row["operation_task_id"]),
                    actor=str(event["actor"]) if event is not None else "",
                    trace_id=str(event["trace_id"]) if event is not None else "",
                    payload_json=expected_payload,
                    occurred_at=str(row["effective_authority_at"]),
                ):
                    raise MigrationError("schema-7 evidence event differs")
                previous_by_evidence[evidence_id] = (
                    ordinal,
                    str(row["observation_sha256"]),
                )

            principal_rows = connection.execute(
                """
                SELECT * FROM principal_binding_observations
                ORDER BY lease_family_id, observation_ordinal
                """
            ).fetchall()
            previous_by_family: dict[str, tuple[int, str]] = {}
            for row in principal_rows:
                head = self._schema7_head_from_json(
                    row["current_head_json"], row["current_head_sha256"], nullable=False
                )
                assert head is not None
                binding = AuthorityBinding(
                    project_id=str(row["project_id"]),
                    operation_task_id=str(row["operation_task_id"]),
                    stable_principal_binding_id=str(
                        row["stable_principal_binding_id"]
                    ),
                    principal_binding_hmac_key_id=str(
                        row["new_principal_binding_hmac_key_id"]
                    ),
                    principal_binding_hmac_sha256=str(
                        row["new_principal_binding_hmac_sha256"]
                    ),
                    execution_target_id=str(row["execution_target_id"]),
                    workspace_root_sha256=str(row["workspace_root_sha256"]),
                )
                observation = PrincipalBindingObservation(
                    observation_id=str(row["observation_id"]),
                    lease_family_id=str(row["lease_family_id"]),
                    binding=binding,
                    old_provider_id=str(row["old_provider_id"]),
                    old_provider_key_id=str(row["old_provider_key_id"]),
                    old_principal_binding_hmac_key_id=str(
                        row["old_principal_binding_hmac_key_id"]
                    ),
                    old_principal_binding_hmac_sha256=str(
                        row["old_principal_binding_hmac_sha256"]
                    ),
                    new_provider_id=str(row["new_provider_id"]),
                    new_provider_key_id=str(row["new_provider_key_id"]),
                    new_principal_binding_hmac_key_id=str(
                        row["new_principal_binding_hmac_key_id"]
                    ),
                    new_principal_binding_hmac_sha256=str(
                        row["new_principal_binding_hmac_sha256"]
                    ),
                    trusted_equality_evidence_sha256=str(
                        row["trusted_equality_evidence_sha256"]
                    ),
                    current_head=head,
                    authority_time=self._schema7_authority_time_from_row(row),
                    actor=str(row["actor"]),
                    trace_id=str(row["trace_id"]),
                    observation_ordinal=int(row["observation_ordinal"]),
                    previous_sha256=row["previous_sha256"],
                    event_id=str(row["event_id"]),
                    observation_sha256=str(row["observation_sha256"]),
                )
                previous = previous_by_family.get(observation.lease_family_id)
                expected_ordinal = 0 if previous is None else previous[0] + 1
                expected_previous = None if previous is None else previous[1]
                if (
                    observation.observation_ordinal != expected_ordinal
                    or observation.previous_sha256 != expected_previous
                ):
                    raise MigrationError(
                        "schema-7 principal observation ordinal chain differs"
                    )
                expected_payload = canonicalize_event_payload(
                    {
                        "payload_schema_version": 1,
                        "event_type": "authority.principal_binding_observed",
                        "source_kind": "principal_binding_observation",
                        "observation_id": observation.observation_id,
                        "observation_sha256": observation.observation_sha256,
                        "lease_family_id": observation.lease_family_id,
                        "observation_ordinal": observation.observation_ordinal,
                        "current_head_transition_id": head.head_transition_id,
                        "current_head_transition_sha256": head.head_transition_sha256,
                        "authority_time_version": observation.authority_time.authority_time_version,
                    }
                )
                event = connection.execute(
                    "SELECT * FROM harness_events WHERE event_id=? AND sequence=?",
                    (row["event_id"], row["event_sequence"]),
                ).fetchone()
                if not self._schema7_event_row_matches(
                    event,
                    event_type="authority.principal_binding_observed",
                    task_id=observation.binding.operation_task_id,
                    actor=observation.actor,
                    trace_id=observation.trace_id,
                    payload_json=expected_payload,
                    occurred_at=observation.authority_time.effective_authority_at,
                ):
                    raise MigrationError("schema-7 principal observation event differs")
                previous_by_family[observation.lease_family_id] = (
                    observation.observation_ordinal,
                    observation.observation_sha256,
                )
        except (StorageError, ValidationError, ValueError, TypeError, KeyError) as exc:
            if isinstance(exc, MigrationError):
                raise
            raise MigrationError("schema-7 observation reconstruction failed") from exc

    def _verify_schema7_block_rows(self, connection: sqlite3.Connection) -> None:
        """Rebuild denial rows, aggregation chains, and block events."""

        try:
            rows = connection.execute(
                "SELECT * FROM authority_block_audits ORDER BY global_sequence"
            ).fetchall()
            previous_by_key: dict[str, tuple[int, str]] = {}
            for expected_sequence, row in enumerate(rows, start=1):
                if int(row["global_sequence"]) != expected_sequence:
                    raise MigrationError("schema-7 denial global sequence differs")
                audit = AuthorityBlockAudit(
                    audit_id=str(row["audit_id"]),
                    record_kind=AuthorityBlockRecordKind(str(row["record_kind"])),
                    record_shape=AuthorityBlockRecordShape(str(row["record_shape"])),
                    window_start=str(row["window_start"]),
                    aggregation_key_sha256=str(row["aggregation_key_sha256"]),
                    aggregation_ordinal=int(row["aggregation_ordinal"]),
                    public_reason=ToolAuthorizationPublicReason(str(row["public_reason"])),
                    internal_reason=ToolAuthorizationInternalReason(str(row["internal_reason"])),
                    project_sha256=str(row["project_sha256"]),
                    operation_task_sha256=str(row["operation_task_sha256"]),
                    stable_principal_binding_sha256=str(row["stable_principal_binding_sha256"]),
                    execution_target_sha256=str(row["execution_target_sha256"]),
                    workspace_root_sha256=str(row["workspace_root_sha256"]),
                    binding_sha256=str(row["binding_sha256"]),
                    authority_time=self._schema7_authority_time_from_row(row),
                    previous_sha256=row["previous_sha256"],
                    occurrence_count=int(row["occurrence_count"]),
                    invocation_id_sha256=row["invocation_id_sha256"],
                    request_sha256=row["request_sha256"],
                    tool_binding_sha256=row["tool_binding_sha256"],
                    required_grants_sha256=row["required_grants_sha256"],
                    required_grants_count=row["required_grants_count"],
                    missing_grants_sha256=row["missing_grants_sha256"],
                    missing_grants_count=row["missing_grants_count"],
                    authority_action=row["authority_action"],
                    provider_id_sha256=row["provider_id_sha256"],
                    provider_key_id_sha256=row["provider_key_id_sha256"],
                    expected_head_transition_sha256=row["expected_head_transition_sha256"],
                    receipt_id_sha256=row["receipt_id_sha256"],
                    presented_receipt_sha256=row["presented_receipt_sha256"],
                    evidence_id_sha256=row["evidence_id_sha256"],
                    nonce_sha256=row["nonce_sha256"],
                    evidence_observation_sha256=row["evidence_observation_sha256"],
                    created_at=str(row["created_at"]),
                    event_id=str(row["event_id"]),
                    record_sha256=str(row["record_sha256"]),
                )
                previous = previous_by_key.get(audit.aggregation_key_sha256)
                expected_ordinal = 0 if previous is None else previous[0] + 1
                expected_previous = None if previous is None else previous[1]
                if (
                    audit.aggregation_ordinal != expected_ordinal
                    or audit.previous_sha256 != expected_previous
                ):
                    raise MigrationError("schema-7 denial aggregation chain differs")
                if audit.record_shape is AuthorityBlockRecordShape.FULL:
                    if audit.aggregation_ordinal != 0:
                        raise MigrationError("schema-7 denial full ordinal differs")
                elif audit.aggregation_ordinal <= 0:
                    raise MigrationError("schema-7 denial delta ordinal differs")
                event = connection.execute(
                    "SELECT * FROM harness_events WHERE event_id=? AND sequence=?",
                    (row["event_id"], row["event_sequence"]),
                ).fetchone()
                expected_payload = canonicalize_event_payload(
                    {
                        "payload_schema_version": 1,
                        "event_type": "authority.block_recorded",
                        "source_kind": "authority_block_audit",
                        "audit_id": audit.audit_id,
                        "record_sha256": audit.record_sha256,
                        "record_kind": audit.record_kind.value,
                        "record_shape": audit.record_shape.value,
                        "aggregation_key_sha256": audit.aggregation_key_sha256,
                        "aggregation_ordinal": audit.aggregation_ordinal,
                        "operation_task_sha256": audit.operation_task_sha256,
                        "authority_time_version": audit.authority_time.authority_time_version,
                    }
                )
                if not self._schema7_event_row_matches(
                    event,
                    event_type="authority.block_recorded",
                    task_id=str(row["operation_task_sha256"]),
                    actor=str(event["actor"]) if event is not None else "",
                    trace_id=str(event["trace_id"]) if event is not None else "",
                    payload_json=expected_payload,
                    occurred_at=audit.created_at,
                ):
                    # Block events intentionally carry a digest-only task
                    # envelope.  Their task_id is not part of the block
                    # preimage, so compare the immutable payload and envelope
                    # fields separately when the digest-only projection is
                    # valid.
                    if event is None or event["payload_json"] != expected_payload:
                        raise MigrationError("schema-7 denial event differs")
                previous_by_key[audit.aggregation_key_sha256] = (
                    audit.aggregation_ordinal,
                    audit.record_sha256,
                )
        except (StorageError, ValidationError, ValueError, TypeError, KeyError) as exc:
            if isinstance(exc, MigrationError):
                raise
            raise MigrationError("schema-7 denial reconstruction failed") from exc

    def read_current_task_authority(
        self,
        binding: AuthorityBinding,
    ) -> tuple[TaskCapabilityLease, AuthorityHeadSnapshot] | None:
        """Read one exact stable binding's immutable selected lease and head."""

        if not isinstance(binding, AuthorityBinding):
            raise ValidationError("binding", "must be an AuthorityBinding")
        connection = self._require_schema7_ready()
        try:
            rows = connection.execute(
                """
                SELECT
                    head.lease_family_id, head.head_kind, head.head_ordinal,
                    head.head_transition_id, head.head_transition_sha256,
                    head.selected_lease_version_id, head.selected_lease_sha256,
                    head.selected_lease_version,
                    lease.lease_schema_version, lease.project_id,
                    lease.operation_task_id, lease.stable_principal_binding_id,
                    lease.principal_binding_hmac_key_id,
                    lease.principal_binding_hmac_sha256,
                    lease.execution_target_id, lease.workspace_root_sha256,
                    lease.grants_json, lease.grants_sha256, lease.grants_count,
                    lease.issued_at, lease.not_before, lease.expires_at,
                    lease.receipt_id, lease.previous_lease_sha256,
                    lease.lease_sha256,
                    receipt.authority_time_version AS lease_authority_time_version
                FROM task_capability_lease_heads AS head
                JOIN task_capability_lease_versions AS lease
                  ON lease.lease_version_id = head.selected_lease_version_id
                 AND lease.lease_sha256 = head.selected_lease_sha256
                 AND lease.lease_version = head.selected_lease_version
                 AND lease.lease_family_id = head.lease_family_id
                JOIN authority_receipts AS receipt
                  ON receipt.receipt_id = lease.receipt_id
                 AND receipt.lease_family_id = lease.lease_family_id
                 AND receipt.operation_task_id = lease.operation_task_id
                WHERE head.project_id = ?
                  AND head.operation_task_id = ?
                  AND head.stable_principal_binding_id = ?
                  AND head.execution_target_id = ?
                  AND head.workspace_root_sha256 = ?
                """,
                binding.stable_family_key,
            ).fetchall()
        except sqlite3.Error as exc:
            raise StorageError("current task authority read failed") from exc
        if not rows:
            return None
        if len(rows) != 1:
            raise StorageError("current task authority binding is ambiguous")
        row = rows[0]
        try:
            stored_binding = AuthorityBinding(
                project_id=row["project_id"],
                operation_task_id=row["operation_task_id"],
                stable_principal_binding_id=row["stable_principal_binding_id"],
                principal_binding_hmac_key_id=row["principal_binding_hmac_key_id"],
                principal_binding_hmac_sha256=row["principal_binding_hmac_sha256"],
                execution_target_id=row["execution_target_id"],
                workspace_root_sha256=row["workspace_root_sha256"],
            )
            if stored_binding.stable_family_key != binding.stable_family_key:
                return None
            observations = connection.execute(
                """
                SELECT observation_ordinal,
                       old_principal_binding_hmac_key_id,
                       old_principal_binding_hmac_sha256,
                       new_principal_binding_hmac_key_id,
                       new_principal_binding_hmac_sha256
                FROM principal_binding_observations
                WHERE lease_family_id = ? AND authority_time_version > ?
                ORDER BY observation_ordinal ASC
                """,
                (row["lease_family_id"], row["lease_authority_time_version"]),
            ).fetchall()
            current_hmac = (
                stored_binding.principal_binding_hmac_key_id,
                stored_binding.principal_binding_hmac_sha256,
            )
            for observation in observations:
                if (
                    (
                        observation["old_principal_binding_hmac_key_id"],
                        observation["old_principal_binding_hmac_sha256"],
                    )
                    != current_hmac
                ):
                    raise StorageError(
                        "persisted principal-binding observation chain is invalid"
                    )
                current_hmac = (
                    str(observation["new_principal_binding_hmac_key_id"]),
                    str(observation["new_principal_binding_hmac_sha256"]),
                )
            if current_hmac != (
                binding.principal_binding_hmac_key_id,
                binding.principal_binding_hmac_sha256,
            ):
                return None
            grants = self._schema7_grants_from_json(row["grants_json"])
            lease = TaskCapabilityLease(
                lease_version_id=row["selected_lease_version_id"],
                lease_family_id=row["lease_family_id"],
                lease_version=row["selected_lease_version"],
                binding=stored_binding,
                grants=grants,
                issued_at=row["issued_at"],
                not_before=row["not_before"],
                expires_at=row["expires_at"],
                receipt_id=row["receipt_id"],
                previous_lease_sha256=row["previous_lease_sha256"],
                lease_sha256=row["lease_sha256"],
            )
            head = AuthorityHeadSnapshot(
                head_kind=AuthorityHeadKind(row["head_kind"]),
                selected_lease_version_id=row["selected_lease_version_id"],
                selected_lease_sha256=row["selected_lease_sha256"],
                selected_lease_version=row["selected_lease_version"],
                head_ordinal=row["head_ordinal"],
                head_transition_id=row["head_transition_id"],
                head_transition_sha256=row["head_transition_sha256"],
            )
            if (
                row["lease_schema_version"] != 1
                or type(row["lease_authority_time_version"]) is not int
                or row["grants_count"] != len(grants)
                or lease.lease_sha256 != head.selected_lease_sha256
                or lease.lease_version_id != head.selected_lease_version_id
                or lease.lease_version != head.selected_lease_version
            ):
                raise ValueError
            return lease, head
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted current task authority is invalid") from exc

    @staticmethod
    def _schema7_tool_invocation_from_row(row: sqlite3.Row) -> ToolInvocation:
        try:
            return ToolInvocation(
                invocation_schema_version=int(row["invocation_schema_version"]),
                invocation_id=str(row["invocation_id"]),
                operation_task_id=str(row["operation_task_id"]),
                operation_task_version=int(row["operation_task_version"]),
                project_id=str(row["project_id"]),
                stable_principal_binding_id=str(row["stable_principal_binding_id"]),
                principal_binding_hmac_key_id=str(row["principal_binding_hmac_key_id"]),
                principal_binding_hmac_sha256=str(row["principal_binding_hmac_sha256"]),
                execution_target_id=str(row["execution_target_id"]),
                workspace_root_sha256=str(row["workspace_root_sha256"]),
                adapter_id=ToolAdapterId(str(row["adapter_id"])),
                tool_name=str(row["tool_name"]),
                effect=ToolEffect(str(row["effect"])),
                arguments_sha256=str(row["arguments_sha256"]),
                arguments_byte_count=int(row["arguments_byte_count"]),
                arguments_item_count=int(row["arguments_item_count"]),
                request_sha256=str(row["request_sha256"]),
                tool_binding_sha256=str(row["tool_binding_sha256"]),
                required_grants_json=str(row["required_grants_json"]),
                required_grants_sha256=str(row["required_grants_sha256"]),
                required_grants_count=int(row["required_grants_count"]),
                deadline_at=str(row["deadline_at"]),
                prepared_expires_at=str(row["prepared_expires_at"]),
                retry_of_invocation_id=(
                    None
                    if row["retry_of_invocation_id"] is None
                    else str(row["retry_of_invocation_id"])
                ),
                prepare_authorization_id=str(row["prepare_authorization_id"]),
                prepare_authorization_sha256=str(row["prepare_authorization_sha256"]),
                prepare_admission_id=str(row["prepare_admission_id"]),
                prepare_admission_sha256=str(row["prepare_admission_sha256"]),
                prepare_capability_lease_family_id=str(row["prepare_capability_lease_family_id"]),
                prepare_capability_lease_version_id=str(row["prepare_capability_lease_version_id"]),
                prepare_capability_lease_version=int(row["prepare_capability_lease_version"]),
                prepare_capability_lease_sha256=str(row["prepare_capability_lease_sha256"]),
                prepare_current_head_ordinal=int(row["prepare_current_head_ordinal"]),
                prepare_current_head_transition_id=str(row["prepare_current_head_transition_id"]),
                prepare_current_head_transition_sha256=str(row["prepare_current_head_transition_sha256"]),
                dispatch_authorization_id=(None if row["dispatch_authorization_id"] is None else str(row["dispatch_authorization_id"])),
                dispatch_authorization_sha256=(None if row["dispatch_authorization_sha256"] is None else str(row["dispatch_authorization_sha256"])),
                dispatch_admission_id=(None if row["dispatch_admission_id"] is None else str(row["dispatch_admission_id"])),
                dispatch_admission_sha256=(None if row["dispatch_admission_sha256"] is None else str(row["dispatch_admission_sha256"])),
                dispatch_capability_lease_family_id=(None if row["dispatch_capability_lease_family_id"] is None else str(row["dispatch_capability_lease_family_id"])),
                dispatch_capability_lease_version_id=(None if row["dispatch_capability_lease_version_id"] is None else str(row["dispatch_capability_lease_version_id"])),
                dispatch_capability_lease_version=(None if row["dispatch_capability_lease_version"] is None else int(row["dispatch_capability_lease_version"])),
                dispatch_capability_lease_sha256=(None if row["dispatch_capability_lease_sha256"] is None else str(row["dispatch_capability_lease_sha256"])),
                dispatch_current_head_ordinal=(None if row["dispatch_current_head_ordinal"] is None else int(row["dispatch_current_head_ordinal"])),
                dispatch_current_head_transition_id=(None if row["dispatch_current_head_transition_id"] is None else str(row["dispatch_current_head_transition_id"])),
                dispatch_current_head_transition_sha256=(None if row["dispatch_current_head_transition_sha256"] is None else str(row["dispatch_current_head_transition_sha256"])),
                state=ToolInvocationState(str(row["state"])),
                state_version=int(row["state_version"]),
                created_at=str(row["created_at"]),
                updated_at=str(row["updated_at"]),
                dispatched_at=(None if row["dispatched_at"] is None else str(row["dispatched_at"])),
                terminal_at=(None if row["terminal_at"] is None else str(row["terminal_at"])),
                actor=str(row["actor"]),
                trace_id=str(row["trace_id"]),
                current_transition_ordinal=int(row["current_transition_ordinal"]),
            )
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted Tool invocation violates its contract") from exc

    @staticmethod
    def _schema7_tool_outcome_from_row(row: sqlite3.Row) -> ToolOutcome:
        try:
            return ToolOutcome(
                outcome_schema_version=int(row["outcome_schema_version"]),
                invocation_id=str(row["invocation_id"]),
                operation_task_id=str(row["operation_task_id"]),
                terminal_transition_id=str(row["terminal_transition_id"]),
                dispatch_claim_id=(None if row["dispatch_claim_id"] is None else str(row["dispatch_claim_id"])),
                dispatch_claim_sha256=(None if row["dispatch_claim_sha256"] is None else str(row["dispatch_claim_sha256"])),
                terminal_state=ToolInvocationState(str(row["terminal_state"])),
                result_schema_version=(None if row["result_schema_version"] is None else int(row["result_schema_version"])),
                digest_kind=ToolOutcomeDigestKind(str(row["digest_kind"])),
                failure_code=(None if row["failure_code"] is None else ToolFailureCode(str(row["failure_code"]))),
                tool_is_error=(None if row["tool_is_error"] is None else bool(row["tool_is_error"])),
                complete_response_sha256=(None if row["complete_response_sha256"] is None else str(row["complete_response_sha256"])),
                complete_response_byte_count=(None if row["complete_response_byte_count"] is None else int(row["complete_response_byte_count"])),
                complete_response_item_count=(None if row["complete_response_item_count"] is None else int(row["complete_response_item_count"])),
                untrusted_fragment_sha256=(None if row["untrusted_fragment_sha256"] is None else str(row["untrusted_fragment_sha256"])),
                untrusted_fragment_byte_count=(None if row["untrusted_fragment_byte_count"] is None else int(row["untrusted_fragment_byte_count"])),
                protocol_code=(None if row["protocol_code"] is None else int(row["protocol_code"])),
                unknown_reason=(None if row["unknown_reason"] is None else ToolUnknownReason(str(row["unknown_reason"]))),
                http_status_class=(None if row["http_status_class"] is None else int(row["http_status_class"])),
                upstream_session_id_sha256=(None if row["upstream_session_id_sha256"] is None else str(row["upstream_session_id_sha256"])),
                json_rpc_id_sha256=(None if row["json_rpc_id_sha256"] is None else str(row["json_rpc_id_sha256"])),
                adapter_id=ToolAdapterId(str(row["adapter_id"])),
                completed_at=str(row["completed_at"]),
                outcome_sha256=str(row["outcome_sha256"]),
            )
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted Tool outcome violates its contract") from exc

    @staticmethod
    def _schema7_tool_transition_from_row(row: sqlite3.Row) -> ToolTransition:
        try:
            return ToolTransition(
                transition_schema_version=int(row["transition_schema_version"]),
                transition_id=str(row["transition_id"]),
                invocation_id=str(row["invocation_id"]),
                operation_task_id=str(row["operation_task_id"]),
                ordinal=int(row["ordinal"]),
                from_state=(
                    None
                    if row["from_state"] is None
                    else ToolInvocationState(str(row["from_state"]))
                ),
                to_state=ToolInvocationState(str(row["to_state"])),
                reason=ToolTransitionReason(str(row["reason"])),
                dispatch_proof=(
                    None
                    if row["dispatch_proof"] is None
                    else AdapterDispatchProof(str(row["dispatch_proof"]))
                ),
                authorization_id=(
                    None
                    if row["authorization_id"] is None
                    else str(row["authorization_id"])
                ),
                authorization_sha256=(
                    None
                    if row["authorization_sha256"] is None
                    else str(row["authorization_sha256"])
                ),
                admission_id=(
                    None if row["admission_id"] is None else str(row["admission_id"])
                ),
                admission_sha256=(
                    None
                    if row["admission_sha256"] is None
                    else str(row["admission_sha256"])
                ),
                occurred_at=str(row["occurred_at"]),
                claim_source_now=(
                    None
                    if row["claim_source_now"] is None
                    else str(row["claim_source_now"])
                ),
                claim_high_water_before=(
                    None
                    if row["claim_high_water_before"] is None
                    else str(row["claim_high_water_before"])
                ),
                claim_effective_at=(
                    None
                    if row["claim_effective_at"] is None
                    else str(row["claim_effective_at"])
                ),
                claim_high_water_after=(
                    None
                    if row["claim_high_water_after"] is None
                    else str(row["claim_high_water_after"])
                ),
                claim_authority_time_version=(
                    None
                    if row["claim_authority_time_version"] is None
                    else int(row["claim_authority_time_version"])
                ),
                actor=str(row["actor"]),
                trace_id=str(row["trace_id"]),
                harness_event_id=str(row["harness_event_id"]),
                parent_event_id=(
                    None
                    if row["parent_event_id"] is None
                    else str(row["parent_event_id"])
                ),
                previous_transition_sha256=(
                    None
                    if row["previous_transition_sha256"] is None
                    else str(row["previous_transition_sha256"])
                ),
                outcome_sha256=(
                    None
                    if row["outcome_sha256"] is None
                    else str(row["outcome_sha256"])
                ),
                transition_sha256=str(row["transition_sha256"]),
            )
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted Tool transition violates its contract") from exc

    @staticmethod
    def _schema7_tool_add_seconds(value: str, seconds: int) -> str:
        try:
            parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
                tzinfo=timezone.utc
            )
            if parsed.strftime("%Y-%m-%dT%H:%M:%S.%fZ") != value:
                raise ValueError
            return (parsed + timedelta(seconds=seconds)).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValidationError("timestamp", "must be canonical UTC") from exc

    @staticmethod
    def _schema7_tool_operational_time(
        connection: sqlite3.Connection,
        source_now: str,
        *,
        floor_at: str,
    ) -> str:
        """Validate a pre-dispatch clock without creating AuthorityTime facts."""

        if (
            _harness_add_seconds(source_now, 0) != source_now
            or _harness_add_seconds(floor_at, 0) != floor_at
        ):
            raise ValidationError(
                "trusted_clock", "must return one canonical timestamp"
            )
        row = connection.execute(
            "SELECT high_water_at FROM authority_time_high_water WHERE singleton = 1"
        ).fetchone()
        durable_floor = floor_at
        if row is not None:
            if type(row["high_water_at"]) is not str or (
                _harness_add_seconds(row["high_water_at"], 0)
                != row["high_water_at"]
            ):
                raise StorageError("authority high-water row is invalid")
            durable_floor = max(durable_floor, str(row["high_water_at"]))
        source_plus_skew = _harness_add_seconds(source_now, 30)
        if source_plus_skew is None or source_plus_skew < durable_floor:
            raise ValidationError(
                "trusted_clock", "exceeds the trusted rollback bound"
            )
        return max(source_now, durable_floor)

    @staticmethod
    def _schema7_tool_validate_authorization(
        decision: TaskAuthorizationDecision,
        *,
        phase: AuthorizationPhase,
        request: ToolInvocationRequest,
        binding: ToolBinding,
        authority_binding: AuthorityBinding,
        operation_task_version: int,
        invocation: ToolInvocation | None,
    ) -> None:
        if not isinstance(decision, TaskAuthorizationDecision):
            raise StorageError("Tool authority callback did not return a decision")
        expected_state = "absent" if phase is AuthorizationPhase.PREPARE else "prepared"
        expected_version = -1 if invocation is None else invocation.state_version
        authorized_state = (
            ToolInvocationState.PREPARED.value
            if phase is AuthorizationPhase.PREPARE
            else ToolInvocationState.DISPATCHING.value
        )
        authorized_version = 0 if invocation is None else invocation.state_version + 1
        if (
            decision.authorization_phase is not phase
            or decision.invocation_id != request.invocation_id
            or decision.operation_task_id != request.operation_task_id
            or decision.operation_task_version != operation_task_version
            or decision.invocation_expected_state != expected_state
            or decision.invocation_expected_version != expected_version
            or decision.invocation_authorized_state != authorized_state
            or decision.invocation_authorized_version != authorized_version
            or decision.binding != authority_binding
            or decision.tool_binding_sha256 != binding.tool_binding_sha256
            or decision.required_grants != binding.required_grants
        ):
            raise StorageError("Tool authorization decision is not transaction-bound")
        if invocation is not None and decision.request_sha256 != invocation.request_sha256:
            raise StorageError("Tool dispatch authorization request digest differs")

    @staticmethod
    def _schema7_make_tool_admission(
        *,
        phase: AuthorizationPhase,
        decision: TaskAuthorizationDecision,
        evidence: ToolAdmissionEvidence,
        admission_id: str,
    ) -> ToolAdmissionDecision:
        evidence_value = evidence.canonical_value
        evidence_sha256 = _authority_digest(
            "harness.gateway.tool.admission-evidence.v1",
            phase=phase.value,
            evidence_json=evidence_value,
            evidence_count=8,
        )
        admission_sha256 = _authority_digest(
            "harness.gateway.tool.admission.v1",
            admission_id=admission_id,
            invocation_id=decision.invocation_id,
            phase=phase.value,
            request_sha256=decision.request_sha256,
            operation_task_id=decision.operation_task_id,
            operation_task_version=decision.operation_task_version,
            invocation_expected_state=decision.invocation_expected_state,
            invocation_expected_version=decision.invocation_expected_version,
            invocation_authorized_state=decision.invocation_authorized_state,
            invocation_authorized_version=decision.invocation_authorized_version,
            invocation_transition_id=decision.invocation_transition_id,
            transition_intent_sha256=decision.authorized_transition_intent_sha256,
            evaluated_at=decision.authority_time.effective_authority_at,
            authority_time_version=decision.authority_time.authority_time_version,
            decision_code=evidence.decision_code().value,
            evidence_json=evidence_value,
            evidence_sha256=evidence_sha256,
            evidence_count=8,
        )
        return ToolAdmissionDecision(
            admission_id=admission_id,
            invocation_id=decision.invocation_id,
            phase=phase,
            request_sha256=decision.request_sha256,
            operation_task_id=decision.operation_task_id,
            operation_task_version=decision.operation_task_version,
            invocation_expected_state=decision.invocation_expected_state,
            invocation_expected_version=decision.invocation_expected_version,
            invocation_authorized_state=decision.invocation_authorized_state,
            invocation_authorized_version=decision.invocation_authorized_version,
            invocation_transition_id=decision.invocation_transition_id,
            transition_intent_sha256=decision.authorized_transition_intent_sha256,
            evaluated_at=decision.authority_time.effective_authority_at,
            authority_time_version=decision.authority_time.authority_time_version,
            evidence=evidence,
            decision_code=evidence.decision_code(),
            admission_sha256=admission_sha256,
        )

    @staticmethod
    def _schema7_tool_admission_callback(
        admit: Callable[..., object] | None,
        *,
        candidate: ToolAdmissionDecision,
        request: ToolInvocationRequest,
        binding: ToolBinding,
        authorization: TaskAuthorizationDecision,
        invocation: ToolInvocation | None,
    ) -> ToolAdmissionDecision | ToolAdmissionBlock:
        if admit is None:
            return candidate
        if not callable(admit):
            raise ValidationError("admit", "must be callable")
        returned = admit(
            request=request,
            binding=binding,
            authorization=authorization,
            invocation=invocation,
            proposed_admission=candidate,
            evidence=candidate.evidence,
        )
        if returned is None:
            return candidate
        if isinstance(returned, ToolAdmissionBlock):
            return returned
        if not isinstance(returned, ToolAdmissionDecision) or returned != candidate:
            raise StorageError("Tool admission callback altered repository evidence")
        return returned

    @staticmethod
    def _schema7_tool_event_payload(
        invocation: ToolInvocation,
        transition: ToolTransition,
        outcome: ToolOutcome | None,
    ) -> str:
        payload = {
            "payload_schema_version": 1,
            "event_type": "tool.invocation_transitioned",
            "source_kind": "tool_invocation_transition",
            "invocation_id": invocation.invocation_id,
            "operation_task_id": invocation.operation_task_id,
            "ordinal": transition.ordinal,
            "from_state": (
                None if transition.from_state is None else transition.from_state.value
            ),
            "to_state": transition.to_state.value,
            "reason": transition.reason.value,
            "dispatch_proof": (
                None
                if transition.dispatch_proof is None
                else transition.dispatch_proof.value
            ),
            "adapter_id": invocation.adapter_id.value,
            "tool_name": invocation.tool_name,
            "effect": invocation.effect.value,
            "arguments_sha256": invocation.arguments_sha256,
            "arguments_byte_count": invocation.arguments_byte_count,
            "arguments_item_count": invocation.arguments_item_count,
            "request_sha256": invocation.request_sha256,
            "tool_binding_sha256": invocation.tool_binding_sha256,
            "required_grants_sha256": invocation.required_grants_sha256,
            "required_grants_count": invocation.required_grants_count,
            "authorization_id": transition.authorization_id,
            "authorization_sha256": transition.authorization_sha256,
            "admission_id": transition.admission_id,
            "admission_sha256": transition.admission_sha256,
            "outcome_sha256": None if outcome is None else outcome.outcome_sha256,
            "outcome_digest_kind": (
                None if outcome is None else outcome.digest_kind.value
            ),
            "outcome_schema_version": (
                None if outcome is None else outcome.outcome_schema_version
            ),
            "result_schema_version": (
                None if outcome is None else outcome.result_schema_version
            ),
            "complete_response_sha256": (
                None if outcome is None else outcome.complete_response_sha256
            ),
            "complete_response_byte_count": (
                None if outcome is None else outcome.complete_response_byte_count
            ),
            "complete_response_item_count": (
                None if outcome is None else outcome.complete_response_item_count
            ),
            "untrusted_fragment_sha256": (
                None if outcome is None else outcome.untrusted_fragment_sha256
            ),
            "untrusted_fragment_byte_count": (
                None if outcome is None else outcome.untrusted_fragment_byte_count
            ),
            "protocol_code": None if outcome is None else outcome.protocol_code,
            "failure_code": (
                None
                if outcome is None or outcome.failure_code is None
                else outcome.failure_code.value
            ),
            "unknown_reason": (
                None
                if outcome is None or outcome.unknown_reason is None
                else outcome.unknown_reason.value
            ),
            "http_status_class": (
                None if outcome is None else outcome.http_status_class
            ),
            "upstream_session_id_sha256": (
                None if outcome is None else outcome.upstream_session_id_sha256
            ),
            "json_rpc_id_sha256": (
                None if outcome is None else outcome.json_rpc_id_sha256
            ),
            "transition_sha256": transition.transition_sha256,
            "claim_source_now": transition.claim_source_now,
            "claim_high_water_before": transition.claim_high_water_before,
            "claim_effective_at": transition.claim_effective_at,
            "claim_high_water_after": transition.claim_high_water_after,
            "claim_authority_time_version": transition.claim_authority_time_version,
        }
        payload_json = canonicalize_tool_transition_event_payload(payload)
        if len(payload_json.encode("utf-8")) > _SCHEMA7_MAX_TOOL_AUDIT_PAYLOAD_BYTES:
            raise StorageError("Tool event payload exceeds its frozen bound")
        return payload_json

    def _schema7_build_tool_transition(
        self,
        connection: sqlite3.Connection,
        invocation: ToolInvocation,
        *,
        transition_id: str,
        event_id: str,
        to_state: ToolInvocationState,
        reason: ToolTransitionReason,
        dispatch_proof: AdapterDispatchProof | None,
        occurred_at: str,
        authorization: TaskAuthorizationDecision | None,
        admission: ToolAdmissionDecision | None,
        authority_time: AuthorityTime | None,
        outcome: ToolOutcome | None,
    ) -> ToolTransition:
        previous = connection.execute(
            """
            SELECT transition_sha256, harness_event_id, to_state
            FROM tool_invocation_transitions
            WHERE invocation_id = ? AND ordinal = ?
            """,
            (invocation.invocation_id, invocation.current_transition_ordinal),
        ).fetchone()
        if previous is None:
            if invocation.state is not ToolInvocationState.PREPARED or invocation.state_version != 0:
                raise StorageError("Tool prepare projection has no initial edge")
            ordinal = 0
            from_state = None
            parent_event_id = None
            previous_sha256 = None
        else:
            ordinal = invocation.current_transition_ordinal + 1
            from_state = invocation.state
            parent_event_id = str(previous["harness_event_id"])
            previous_sha256 = str(previous["transition_sha256"])
            if str(previous["to_state"]) != invocation.state.value:
                raise StorageError("Tool transition projection is stale")
        authorization_id = None if authorization is None else authorization.authorization_id
        authorization_sha256 = (
            None if authorization is None else authorization.authorization_sha256
        )
        admission_id = None if admission is None else admission.admission_id
        admission_sha256 = None if admission is None else admission.admission_sha256
        outcome_sha256 = None if outcome is None else outcome.outcome_sha256
        time_values = (
            (None, None, None, None, None)
            if authority_time is None
            else (
                authority_time.source_now,
                authority_time.authority_time_high_water_before,
                authority_time.effective_authority_at,
                authority_time.authority_time_high_water_after,
                authority_time.authority_time_version,
            )
        )
        digest = tool_transition_sha256(
            transition_id=transition_id,
            invocation_id=invocation.invocation_id,
            operation_task_id=invocation.operation_task_id,
            ordinal=ordinal,
            from_state=from_state,
            to_state=to_state,
            reason=reason,
            dispatch_proof=dispatch_proof,
            authorization_id=authorization_id,
            authorization_sha256=authorization_sha256,
            admission_id=admission_id,
            admission_sha256=admission_sha256,
            occurred_at=occurred_at,
            claim_source_now=time_values[0],
            claim_high_water_before=time_values[1],
            claim_effective_at=time_values[2],
            claim_high_water_after=time_values[3],
            claim_authority_time_version=time_values[4],
            actor=invocation.actor,
            trace_id=invocation.trace_id,
            previous_transition_sha256=previous_sha256,
            outcome_sha256=outcome_sha256,
        )
        transition = ToolTransition(
            transition_schema_version=TOOL_TRANSITION_SCHEMA_VERSION,
            transition_id=transition_id,
            invocation_id=invocation.invocation_id,
            operation_task_id=invocation.operation_task_id,
            ordinal=ordinal,
            from_state=from_state,
            to_state=to_state,
            reason=reason,
            dispatch_proof=dispatch_proof,
            authorization_id=authorization_id,
            authorization_sha256=authorization_sha256,
            admission_id=admission_id,
            admission_sha256=admission_sha256,
            occurred_at=occurred_at,
            claim_source_now=time_values[0],
            claim_high_water_before=time_values[1],
            claim_effective_at=time_values[2],
            claim_high_water_after=time_values[3],
            claim_authority_time_version=time_values[4],
            actor=invocation.actor,
            trace_id=invocation.trace_id,
            harness_event_id=event_id,
            parent_event_id=parent_event_id,
            previous_transition_sha256=previous_sha256,
            outcome_sha256=outcome_sha256,
            transition_sha256=digest,
        )
        validate_tool_transition_outcome(transition, outcome)
        return transition

    def _schema7_insert_tool_event(
        self,
        connection: sqlite3.Connection,
        invocation: ToolInvocation,
        transition: ToolTransition,
        outcome: ToolOutcome | None,
    ) -> HarnessEvent:
        payload_json = self._schema7_tool_event_payload(
            invocation, transition, outcome
        )
        return self._insert_schema7_event(
            connection,
            event_id=transition.harness_event_id,
            task_id=transition.operation_task_id,
            event_type="tool.invocation_transitioned",
            actor=transition.actor,
            trace_id=transition.trace_id,
            parent_event_id=transition.parent_event_id,
            payload_json=payload_json,
            occurred_at=transition.occurred_at,
            schema_version=EVENT_SCHEMA_VERSION,
        )

    @staticmethod
    def _schema7_insert_tool_transition_row(
        connection: sqlite3.Connection,
        transition: ToolTransition,
        *,
        event_sequence: int,
    ) -> None:
        sequence_row = connection.execute(
            "SELECT COALESCE(MAX(transition_sequence), 0) + 1 AS value FROM tool_invocation_transitions"
        ).fetchone()
        if sequence_row is None or type(sequence_row["value"]) is not int:
            raise StorageError("Tool transition sequence allocation failed")
        connection.execute(
            """
            INSERT INTO tool_invocation_transitions (
                transition_id, transition_schema_version, transition_sequence,
                invocation_id, operation_task_id, ordinal, from_state, to_state,
                reason, dispatch_proof, authorization_id, authorization_sha256,
                admission_id, admission_sha256, occurred_at, claim_source_now,
                claim_high_water_before, claim_effective_at,
                claim_high_water_after, claim_authority_time_version, actor,
                trace_id, harness_event_id, harness_event_sequence,
                previous_transition_sha256, outcome_sha256, transition_sha256
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                transition.transition_id,
                transition.transition_schema_version,
                sequence_row["value"],
                transition.invocation_id,
                transition.operation_task_id,
                transition.ordinal,
                None if transition.from_state is None else transition.from_state.value,
                transition.to_state.value,
                transition.reason.value,
                (
                    None
                    if transition.dispatch_proof is None
                    else transition.dispatch_proof.value
                ),
                transition.authorization_id,
                transition.authorization_sha256,
                transition.admission_id,
                transition.admission_sha256,
                transition.occurred_at,
                transition.claim_source_now,
                transition.claim_high_water_before,
                transition.claim_effective_at,
                transition.claim_high_water_after,
                transition.claim_authority_time_version,
                transition.actor,
                transition.trace_id,
                transition.harness_event_id,
                event_sequence,
                transition.previous_transition_sha256,
                transition.outcome_sha256,
                transition.transition_sha256,
            ),
        )

    def _schema7_insert_tool_transition(
        self,
        connection: sqlite3.Connection,
        invocation: ToolInvocation,
        transition: ToolTransition,
        outcome: ToolOutcome | None,
    ) -> None:
        event = self._schema7_insert_tool_event(
            connection, invocation, transition, outcome
        )
        self._schema7_insert_tool_transition_row(
            connection, transition, event_sequence=event.sequence
        )

    @staticmethod
    def _schema7_make_tool_outcome(
        invocation: ToolInvocation,
        *,
        transition_id: str,
        claim: DispatchClaim | None,
        terminal_state: ToolInvocationState,
        completed_at: str,
        digest_kind: ToolOutcomeDigestKind,
        failure_code: ToolFailureCode | None,
        tool_is_error: bool | None,
        result_schema_version: int | None = None,
        complete_response_sha256: str | None = None,
        complete_response_byte_count: int | None = None,
        complete_response_item_count: int | None = None,
        untrusted_fragment_sha256: str | None = None,
        untrusted_fragment_byte_count: int | None = None,
        protocol_code: int | None = None,
        unknown_reason: ToolUnknownReason | None = None,
        http_status_class: int | None = None,
        upstream_session_id_sha256: str | None = None,
        json_rpc_id_sha256: str | None = None,
    ) -> ToolOutcome:
        values = {
            "invocation_id": invocation.invocation_id,
            "operation_task_id": invocation.operation_task_id,
            "terminal_transition_id": transition_id,
            "dispatch_claim_id": None if claim is None else claim.claim_id,
            "dispatch_claim_sha256": None if claim is None else claim.claim_sha256,
            "terminal_state": terminal_state,
            "result_schema_version": result_schema_version,
            "digest_kind": digest_kind,
            "failure_code": failure_code,
            "tool_is_error": tool_is_error,
            "complete_response_sha256": complete_response_sha256,
            "complete_response_byte_count": complete_response_byte_count,
            "complete_response_item_count": complete_response_item_count,
            "untrusted_fragment_sha256": untrusted_fragment_sha256,
            "untrusted_fragment_byte_count": untrusted_fragment_byte_count,
            "protocol_code": protocol_code,
            "unknown_reason": unknown_reason,
            "http_status_class": http_status_class,
            "upstream_session_id_sha256": upstream_session_id_sha256,
            "json_rpc_id_sha256": json_rpc_id_sha256,
            "adapter_id": invocation.adapter_id,
            "completed_at": completed_at,
        }
        return ToolOutcome(
            outcome_schema_version=TOOL_OUTCOME_SCHEMA_VERSION,
            **values,
            outcome_sha256=tool_outcome_sha256(**values),
        )

    @staticmethod
    def _schema7_insert_tool_outcome(
        connection: sqlite3.Connection, outcome: ToolOutcome
    ) -> None:
        connection.execute(
            """
            INSERT INTO tool_invocation_outcomes (
                invocation_id, outcome_schema_version, operation_task_id,
                terminal_transition_id, dispatch_claim_id,
                dispatch_claim_sha256, terminal_state, result_schema_version,
                digest_kind, failure_code, tool_is_error,
                complete_response_sha256, complete_response_byte_count,
                complete_response_item_count, untrusted_fragment_sha256,
                untrusted_fragment_byte_count, protocol_code, unknown_reason,
                http_status_class, upstream_session_id_sha256,
                json_rpc_id_sha256, adapter_id, completed_at, outcome_sha256
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                outcome.invocation_id,
                outcome.outcome_schema_version,
                outcome.operation_task_id,
                outcome.terminal_transition_id,
                outcome.dispatch_claim_id,
                outcome.dispatch_claim_sha256,
                outcome.terminal_state.value,
                outcome.result_schema_version,
                outcome.digest_kind.value,
                None if outcome.failure_code is None else outcome.failure_code.value,
                None if outcome.tool_is_error is None else int(outcome.tool_is_error),
                outcome.complete_response_sha256,
                outcome.complete_response_byte_count,
                outcome.complete_response_item_count,
                outcome.untrusted_fragment_sha256,
                outcome.untrusted_fragment_byte_count,
                outcome.protocol_code,
                None if outcome.unknown_reason is None else outcome.unknown_reason.value,
                outcome.http_status_class,
                outcome.upstream_session_id_sha256,
                outcome.json_rpc_id_sha256,
                outcome.adapter_id.value,
                outcome.completed_at,
                outcome.outcome_sha256,
            ),
        )

    @staticmethod
    def _schema7_dispatch_claim_from_row(row: sqlite3.Row) -> DispatchClaim:
        try:
            if (
                int(row["claim_schema_version"]) != 1
                or row["previous_claim_sha256"] is not None
            ):
                raise ValueError
            return DispatchClaim(
                claim_id=str(row["claim_id"]),
                invocation_id=str(row["invocation_id"]),
                worker_instance_hmac_sha256=str(row["worker_instance_hmac_sha256"]),
                nonce_sha256=str(row["nonce_sha256"]),
                claim_seconds=int(row["claim_seconds"]),
                claimed_at=str(row["claimed_at"]),
                dispatch_claim_expires_at=str(row["dispatch_claim_expires_at"]),
                dispatch_transition_id=str(row["dispatch_transition_id"]),
                dispatch_transition_sha256=str(row["dispatch_transition_sha256"]),
                claim_sha256=str(row["claim_sha256"]),
                released_at=(
                    None if row["released_at"] is None else str(row["released_at"])
                ),
                release_kind=(
                    None
                    if row["release_kind"] is None
                    else DispatchClaimReleaseKind(str(row["release_kind"]))
                ),
                release_transition_id=(
                    None
                    if row["release_transition_id"] is None
                    else str(row["release_transition_id"])
                ),
                release_transition_sha256=(
                    None
                    if row["release_transition_sha256"] is None
                    else str(row["release_transition_sha256"])
                ),
            )
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise StorageError("persisted DispatchClaim violates its contract") from exc

    def _schema7_verify_tool_history(
        self,
        connection: sqlite3.Connection,
        invocation: ToolInvocation,
        outcome: ToolOutcome | None,
    ) -> tuple[ToolTransition, ...]:
        rows = connection.execute(
            """
            SELECT transition.*, event.parent_event_id
            FROM tool_invocation_transitions AS transition
            JOIN harness_events AS event
              ON event.event_id = transition.harness_event_id
             AND event.sequence = transition.harness_event_sequence
             AND event.task_id = transition.operation_task_id
            WHERE transition.invocation_id = ?
            ORDER BY transition.ordinal ASC
            """,
            (invocation.invocation_id,),
        ).fetchall()
        if len(rows) != invocation.current_transition_ordinal + 1:
            raise StorageError("Tool transition history length differs")
        transitions = tuple(
            self._schema7_tool_transition_from_row(row) for row in rows
        )
        previous: ToolTransition | None = None
        for ordinal, transition in enumerate(transitions):
            if (
                transition.ordinal != ordinal
                or transition.invocation_id != invocation.invocation_id
                or transition.operation_task_id != invocation.operation_task_id
                or transition.actor != invocation.actor
                or transition.trace_id != invocation.trace_id
            ):
                raise StorageError("Tool transition history identity differs")
            if previous is None:
                if (
                    transition.from_state is not None
                    or transition.previous_transition_sha256 is not None
                    or transition.parent_event_id is not None
                ):
                    raise StorageError("Tool initial transition chain differs")
            elif (
                transition.from_state is not previous.to_state
                or transition.previous_transition_sha256
                != previous.transition_sha256
                or transition.parent_event_id != previous.harness_event_id
                or transition.occurred_at < previous.occurred_at
            ):
                raise StorageError("Tool transition digest/event chain differs")
            transition_outcome = (
                outcome
                if transition.to_state in _SCHEMA7_TOOL_TERMINAL_STATES
                else None
            )
            event_row = connection.execute(
                """
                SELECT event_type, actor, trace_id, parent_event_id,
                       payload_json, occurred_at, schema_version
                FROM harness_events
                WHERE event_id = ? AND sequence = ? AND task_id = ?
                """,
                (
                    transition.harness_event_id,
                    rows[ordinal]["harness_event_sequence"],
                    invocation.operation_task_id,
                ),
            ).fetchone()
            if event_row is None or (
                str(event_row["event_type"]) != "tool.invocation_transitioned"
                or int(event_row["schema_version"]) != EVENT_SCHEMA_VERSION
                or str(event_row["actor"]) != transition.actor
                or str(event_row["trace_id"]) != transition.trace_id
                or event_row["parent_event_id"] != transition.parent_event_id
                or str(event_row["occurred_at"]) != transition.occurred_at
                or str(event_row["payload_json"])
                != self._schema7_tool_event_payload(
                    invocation, transition, transition_outcome
                )
            ):
                raise StorageError("Tool transition event parity differs")
            validate_tool_transition_outcome(transition, transition_outcome)
            previous = transition
        if not transitions:
            raise StorageError("Tool invocation lacks its prepare transition")
        last = transitions[-1]
        if (
            transitions[0].to_state is not ToolInvocationState.PREPARED
            or last.to_state is not invocation.state
            or last.ordinal != invocation.current_transition_ordinal
            or last.occurred_at != invocation.updated_at
        ):
            raise StorageError("Tool invocation projection differs from history")
        if invocation.state in _SCHEMA7_TOOL_TERMINAL_STATES:
            if outcome is None or invocation.terminal_at != outcome.completed_at:
                raise StorageError("Tool terminal outcome projection differs")
        elif outcome is not None:
            raise StorageError("nonterminal Tool invocation has an outcome")
        if outcome is not None:
            if invocation.state is ToolInvocationState.SUCCEEDED and (
                outcome.digest_kind is not ToolOutcomeDigestKind.NORMALIZED_RESULT
                or outcome.tool_is_error is not False
                or outcome.failure_code is not None
                or outcome.unknown_reason is not None
            ):
                raise StorageError("successful Tool outcome matrix differs")
            if invocation.state is ToolInvocationState.TOOL_ERROR and (
                outcome.digest_kind is not ToolOutcomeDigestKind.NORMALIZED_RESULT
                or outcome.tool_is_error is not True
                or outcome.failure_code is not ToolFailureCode.TOOL_ERROR
                or outcome.unknown_reason is not None
            ):
                raise StorageError("Tool-error outcome matrix differs")
            if invocation.state is ToolInvocationState.OUTCOME_UNKNOWN and (
                outcome.tool_is_error is not None
                or outcome.unknown_reason is None
                or _SCHEMA7_TOOL_UNKNOWN_FAILURES.get(outcome.unknown_reason)
                is not outcome.failure_code
            ):
                raise StorageError("unknown Tool outcome matrix differs")
            if invocation.state in {
                ToolInvocationState.REJECTED,
                ToolInvocationState.CANCELLED,
                ToolInvocationState.TIMED_OUT,
            } and (
                outcome.digest_kind is not ToolOutcomeDigestKind.NONE
                or outcome.tool_is_error is not None
                or outcome.failure_code is None
                or outcome.unknown_reason is not None
                or outcome.dispatch_claim_id is not None
                or outcome.dispatch_claim_sha256 is not None
            ):
                raise StorageError("pre-dispatch Tool outcome matrix differs")

        alias_checks = (
            ("prepare", invocation.prepare_authorization_id, invocation.prepare_authorization_sha256, invocation.prepare_admission_id, invocation.prepare_admission_sha256),
            ("dispatch", invocation.dispatch_authorization_id, invocation.dispatch_authorization_sha256, invocation.dispatch_admission_id, invocation.dispatch_admission_sha256),
        )
        for phase, authorization_id, authorization_sha, admission_id, admission_sha in alias_checks:
            if authorization_id is None:
                if phase == "prepare":
                    raise StorageError("Tool prepare evidence is absent")
                continue
            linked = connection.execute(
                """
                SELECT authorization.authorization_sha256,
                       authorization.invocation_transition_id AS authorization_transition_id,
                       admission.admission_sha256,
                       admission.invocation_transition_id AS admission_transition_id
                FROM task_authorization_decisions AS authorization
                JOIN tool_admission_decisions AS admission
                  ON admission.invocation_id = authorization.invocation_id
                 AND admission.phase = authorization.authorization_phase
                WHERE authorization.authorization_id = ?
                  AND admission.admission_id = ?
                  AND authorization.invocation_id = ?
                  AND authorization.authorization_phase = ?
                """,
                (
                    authorization_id,
                    admission_id,
                    invocation.invocation_id,
                    phase,
                ),
            ).fetchone()
            expected_transition = transitions[0 if phase == "prepare" else 1]
            if linked is None or (
                str(linked["authorization_sha256"]) != authorization_sha
                or str(linked["admission_sha256"]) != admission_sha
                or str(linked["authorization_transition_id"])
                != str(linked["admission_transition_id"])
                or str(linked["authorization_transition_id"])
                != expected_transition.transition_id
            ):
                raise StorageError("Tool authorization/admission alias differs")

        claim_row = connection.execute(
            """
            SELECT claim.*, transition.transition_sha256
                   AS dispatch_transition_sha256
            FROM tool_dispatch_claims AS claim
            JOIN tool_invocation_transitions AS transition
              ON transition.transition_id = claim.dispatch_transition_id
            WHERE claim.invocation_id = ?
            """,
            (invocation.invocation_id,),
        ).fetchone()
        if invocation.dispatch_authorization_id is None:
            if claim_row is not None:
                raise StorageError("pre-dispatch Tool invocation has a claim")
        else:
            if claim_row is None:
                raise StorageError("dispatched Tool invocation lacks a claim")
            claim = self._schema7_dispatch_claim_from_row(claim_row)
            dispatch_transition = transitions[1]
            if (
                claim.dispatch_transition_id != dispatch_transition.transition_id
                or claim.dispatch_transition_sha256
                != dispatch_transition.transition_sha256
                or claim.claimed_at != dispatch_transition.occurred_at
            ):
                raise StorageError("DispatchClaim transition parity differs")
            if invocation.state is ToolInvocationState.DISPATCHING:
                if claim.released_at is not None:
                    raise StorageError("live DispatchClaim is already released")
            else:
                expected_release_kind = (
                    DispatchClaimReleaseKind.DISPATCH_CLAIM_EXPIRED
                    if outcome is not None
                    and outcome.unknown_reason
                    is ToolUnknownReason.DISPATCH_CLAIM_EXPIRED
                    else DispatchClaimReleaseKind.WORKER_RESULT
                )
                if (
                    claim.released_at != last.occurred_at
                    or claim.release_kind is not expected_release_kind
                    or claim.release_transition_id != last.transition_id
                    or claim.release_transition_sha256 != last.transition_sha256
                    or outcome is None
                    or outcome.dispatch_claim_id != claim.claim_id
                    or outcome.dispatch_claim_sha256 != claim.claim_sha256
                ):
                    raise StorageError("released DispatchClaim parity differs")
                if (
                    expected_release_kind
                    is DispatchClaimReleaseKind.DISPATCH_CLAIM_EXPIRED
                ) != (last.occurred_at >= claim.dispatch_claim_expires_at):
                    raise StorageError("DispatchClaim half-open release fence differs")
        return transitions

    def _schema7_load_tool_response(
        self,
        connection: sqlite3.Connection,
        invocation_id: str,
    ) -> ToolDispatchResponse | None:
        row = connection.execute(
            "SELECT * FROM tool_invocations WHERE invocation_id = ?",
            (invocation_id,),
        ).fetchone()
        if row is None:
            return None
        invocation = self._schema7_tool_invocation_from_row(row)
        outcome_row = connection.execute(
            "SELECT * FROM tool_invocation_outcomes WHERE invocation_id = ?",
            (invocation_id,),
        ).fetchone()
        outcome = (
            None
            if outcome_row is None
            else self._schema7_tool_outcome_from_row(outcome_row)
        )
        self._schema7_verify_tool_history(connection, invocation, outcome)
        return ToolDispatchResponse(
            invocation=invocation,
            outcome=outcome,
            result_available=False,
            result=None,
        )

    @staticmethod
    def _schema7_insert_tool_invocation(
        connection: sqlite3.Connection, invocation: ToolInvocation
    ) -> None:
        connection.execute(
            """
            INSERT INTO tool_invocations (
                invocation_id, invocation_schema_version, operation_task_id,
                operation_task_version, project_id,
                stable_principal_binding_id, principal_binding_hmac_key_id,
                principal_binding_hmac_sha256, execution_target_id,
                workspace_root_sha256, adapter_id, tool_name, effect,
                arguments_sha256, arguments_byte_count, arguments_item_count,
                request_sha256, tool_binding_sha256, required_grants_json,
                required_grants_sha256, required_grants_count, deadline_at,
                prepared_expires_at, retry_of_invocation_id,
                prepare_authorization_id, prepare_authorization_sha256,
                prepare_admission_id, prepare_admission_sha256,
                prepare_capability_lease_family_id,
                prepare_capability_lease_version_id,
                prepare_capability_lease_version,
                prepare_capability_lease_sha256,
                prepare_current_head_ordinal,
                prepare_current_head_transition_id,
                prepare_current_head_transition_sha256,
                dispatch_authorization_id, dispatch_authorization_sha256,
                dispatch_admission_id, dispatch_admission_sha256,
                dispatch_capability_lease_family_id,
                dispatch_capability_lease_version_id,
                dispatch_capability_lease_version,
                dispatch_capability_lease_sha256,
                dispatch_current_head_ordinal,
                dispatch_current_head_transition_id,
                dispatch_current_head_transition_sha256, state, state_version,
                created_at, updated_at, dispatched_at, terminal_at, actor,
                trace_id, current_transition_ordinal
            ) VALUES (
                ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
            )
            """,
            (
                invocation.invocation_id,
                invocation.invocation_schema_version,
                invocation.operation_task_id,
                invocation.operation_task_version,
                invocation.project_id,
                invocation.stable_principal_binding_id,
                invocation.principal_binding_hmac_key_id,
                invocation.principal_binding_hmac_sha256,
                invocation.execution_target_id,
                invocation.workspace_root_sha256,
                invocation.adapter_id.value,
                invocation.tool_name,
                invocation.effect.value,
                invocation.arguments_sha256,
                invocation.arguments_byte_count,
                invocation.arguments_item_count,
                invocation.request_sha256,
                invocation.tool_binding_sha256,
                invocation.required_grants_json,
                invocation.required_grants_sha256,
                invocation.required_grants_count,
                invocation.deadline_at,
                invocation.prepared_expires_at,
                invocation.retry_of_invocation_id,
                invocation.prepare_authorization_id,
                invocation.prepare_authorization_sha256,
                invocation.prepare_admission_id,
                invocation.prepare_admission_sha256,
                invocation.prepare_capability_lease_family_id,
                invocation.prepare_capability_lease_version_id,
                invocation.prepare_capability_lease_version,
                invocation.prepare_capability_lease_sha256,
                invocation.prepare_current_head_ordinal,
                invocation.prepare_current_head_transition_id,
                invocation.prepare_current_head_transition_sha256,
                invocation.dispatch_authorization_id,
                invocation.dispatch_authorization_sha256,
                invocation.dispatch_admission_id,
                invocation.dispatch_admission_sha256,
                invocation.dispatch_capability_lease_family_id,
                invocation.dispatch_capability_lease_version_id,
                invocation.dispatch_capability_lease_version,
                invocation.dispatch_capability_lease_sha256,
                invocation.dispatch_current_head_ordinal,
                invocation.dispatch_current_head_transition_id,
                invocation.dispatch_current_head_transition_sha256,
                invocation.state.value,
                invocation.state_version,
                invocation.created_at,
                invocation.updated_at,
                invocation.dispatched_at,
                invocation.terminal_at,
                invocation.actor,
                invocation.trace_id,
                invocation.current_transition_ordinal,
            ),
        )

    def read_tool_invocation(
        self,
        invocation_id: str,
    ) -> ToolDispatchResponse | None:
        """Read one durable invocation and terminal outcome without raw rows."""

        connection = self._require_schema7_ready()
        if not isinstance(invocation_id, str):
            raise ValidationError("invocation_id", "must be text")
        try:
            with self._read_transaction() as transaction:
                return self._schema7_load_tool_response(transaction, invocation_id)
        except StorageError:
            raise
        except sqlite3.Error as exc:
            raise StorageError("Tool invocation read failed") from exc

    def read_active_tool_task_version(self, operation_task_id: str) -> int | None:
        connection = self._require_schema7_ready()
        if not isinstance(operation_task_id, str):
            raise ValidationError("operation_task_id", "must be text")
        try:
            row = connection.execute(
                "SELECT version, status FROM tasks WHERE task_id = ?",
                (operation_task_id,),
            ).fetchone()
        except sqlite3.Error as exc:
            raise StorageError("active task version read failed") from exc
        if row is None:
            return None
        status = str(row["status"])
        if status != TaskStatus.ACTIVE.value:
            return None
        return int(row["version"])

    def reopen_after_uncertain_tool_commit(
        self, *, trusted_clock: Callable[[], str] | None = None
    ) -> None:
        """Cold-reopen, verify history, and optionally bind restart orphans.

        The existing no-argument broker path remains a pure cold-read
        reconciliation.  A recovery owner may supply only the trusted clock;
        invocation, claim, trigger, source, and ordering are all selected by
        the repository under ``BEGIN IMMEDIATE``.
        """

        if trusted_clock is not None and not callable(trusted_clock):
            raise ValidationError("trusted_clock", "must be callable")
        self.close()
        self.initialize()
        try:
            # First repair the eventless subordinate fact for any request that
            # lost a later terminal race.  This consumes neither a clock nor a
            # high-water version.
            with self._transaction() as connection:
                rows = connection.execute(
                    "SELECT * FROM containment_requests ORDER BY request_sequence"
                ).fetchall()
                for row in rows:
                    self._schema7_reconcile_containment_attempt(
                        connection,
                        self._schema7_containment_request_from_row(row),
                    )
            if trusted_clock is None:
                return

            # One request per write lock keeps the high-water primary
            # unambiguous and preserves deterministic invocation ordering.
            for _index in range(MAX_TOOL_INVOCATIONS_PER_TASK + 1):
                with self._transaction() as connection:
                    candidate = connection.execute(
                        """
                        SELECT invocation.invocation_id
                        FROM tool_invocations AS invocation
                        JOIN tool_dispatch_claims AS claim
                          ON claim.invocation_id = invocation.invocation_id
                        WHERE invocation.state = 'dispatching'
                          AND claim.released_at IS NULL
                          AND NOT EXISTS (
                              SELECT 1 FROM containment_requests AS request
                              WHERE request.operation_id = invocation.invocation_id
                                AND request.dispatch_claim_sha256 = claim.claim_sha256
                          )
                        ORDER BY invocation.invocation_id ASC
                        LIMIT 1
                        """
                    ).fetchone()
                    if candidate is None:
                        break
                    if _index == MAX_TOOL_INVOCATIONS_PER_TASK:
                        raise StorageError(
                            "restart containment scan exceeded its bound"
                        )
                    source_now = self._schema7_read_trusted_clock(
                        trusted_clock=trusted_clock, source_now=None
                    )
                    authority_time = self._schema7_capture_authority_time(
                        connection, source_now
                    )
                    operation_id = str(candidate["invocation_id"])
                    self._schema7_insert_containment_request(
                        connection,
                        operation_id=operation_id,
                        trigger_kind=ContainmentTriggerKind.RESTART_ORPHAN,
                        source_fact_kind=ContainmentSourceFactKind.RESTART_SCAN,
                        source_fact_id=operation_id,
                        source_fact_sha256=None,
                        authority_time=authority_time,
                        advance_high_water=True,
                    )
        except (StorageError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise StorageError("restart containment invariant failed") from exc
        except sqlite3.Error as exc:
            raise StorageError("restart containment scan failed") from exc

    def prepare_tool_invocation(
        self,
        *,
        request: ToolInvocationRequest,
        binding: ToolBinding,
        arguments_sha256: str,
        arguments_byte_count: int,
        arguments_item_count: int,
        authorize: Callable[..., object],
        admit: Callable[..., object] | None,
        trusted_clock: Callable[[], str],
        principal_binding: AuthorityBinding | None = None,
        principal_binding_hmac_key_id: str | None = None,
        principal_binding_hmac_sha256: str | None = None,
        **_: object,
    ) -> object:
        """Atomically persist one authorized absent-to-prepared transition."""

        self._require_schema7_ready()
        if (
            not isinstance(request, ToolInvocationRequest)
            or not isinstance(binding, ToolBinding)
            or not isinstance(principal_binding, AuthorityBinding)
            or not callable(authorize)
            or not callable(trusted_clock)
            or (admit is not None and not callable(admit))
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        try:
            canonical_arguments, checked_sha, checked_bytes, checked_items = (
                tool_argument_facts(request.arguments_json)
            )
            del canonical_arguments
        except ValidationError as exc:
            raise ToolBrokerError(ToolFailureCode.INVALID_ARGUMENTS) from exc
        if (
            (checked_sha, checked_bytes, checked_items)
            != (arguments_sha256, arguments_byte_count, arguments_item_count)
            or principal_binding_hmac_key_id
            != principal_binding.principal_binding_hmac_key_id
            or principal_binding_hmac_sha256
            != principal_binding.principal_binding_hmac_sha256
            or binding.adapter_id
            not in {
                ToolAdapterId.OFFLINE_FAKE.value,
                ToolAdapterId.CODING_TOOLS_VPS.value,
            }
            or binding.effect is not ToolEffect.READ_ONLY
            or binding.execution_target_id != principal_binding.execution_target_id
            or request.tool_name != binding.tool_name
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        try:
            with self._transaction() as connection:
                existing = self._schema7_load_tool_response(
                    connection, request.invocation_id
                )
                if existing is not None:
                    return existing, False
                task_row = connection.execute(
                    "SELECT * FROM tasks WHERE task_id = ?",
                    (request.operation_task_id,),
                ).fetchone()
                if task_row is None:
                    return ToolAdmissionBlock(AdmissionDecisionCode.TASK_INELIGIBLE)
                task = self._task_from_row(task_row)
                if task.status is not TaskStatus.ACTIVE:
                    return ToolAdmissionBlock(AdmissionDecisionCode.TASK_INELIGIBLE)
                if (
                    request.expected_operation_task_version is not None
                    and request.expected_operation_task_version != task.version
                ):
                    raise ToolBrokerError(ToolFailureCode.IDEMPOTENCY_CONFLICT)
                if (
                    principal_binding.operation_task_id != task.task_id
                    or principal_binding.workspace_root_sha256
                    != workspace_root_resource_sha256(task.workspace_root)
                ):
                    raise ToolBrokerError(ToolFailureCode.INGRESS_FORBIDDEN)
                invocation_count = int(
                    connection.execute(
                        "SELECT count(*) FROM tool_invocations WHERE operation_task_id = ?",
                        (task.task_id,),
                    ).fetchone()[0]
                )
                prepared_count = int(
                    connection.execute(
                        """
                        SELECT count(*) FROM tool_invocations
                        WHERE operation_task_id = ? AND state = 'prepared'
                        """,
                        (task.task_id,),
                    ).fetchone()[0]
                )
                decision = authorize(
                    request=request,
                    binding=binding,
                    principal_binding=principal_binding,
                    principal_binding_hmac_key_id=principal_binding_hmac_key_id,
                    principal_binding_hmac_sha256=principal_binding_hmac_sha256,
                    operation_task_version=task.version,
                    arguments_sha256=arguments_sha256,
                    arguments_byte_count=arguments_byte_count,
                    arguments_item_count=arguments_item_count,
                )
                if isinstance(decision, ToolAuthorizationBlock):
                    return decision
                self._schema7_tool_validate_authorization(
                    decision,
                    phase=AuthorizationPhase.PREPARE,
                    request=request,
                    binding=binding,
                    authority_binding=principal_binding,
                    operation_task_version=task.version,
                    invocation=None,
                )
                assert isinstance(decision, TaskAuthorizationDecision)
                effective_at = decision.authority_time.effective_authority_at
                quota_ok = (
                    invocation_count < MAX_TOOL_INVOCATIONS_PER_TASK
                    and prepared_count < MAX_PREPARED_PER_TASK
                )
                evidence = ToolAdmissionEvidence(
                    task_lifecycle=task.status.value,
                    kill_switch="clear",
                    integration_readiness="ready",
                    enforcement_readiness="ready",
                    quota_state="within_budget" if quota_ok else "exhausted",
                    deadline_state=(
                        "within_deadline"
                        if effective_at < request.deadline_at
                        else "expired"
                    ),
                    cancellation_state="not_cancelled",
                    adapter_budget="available",
                )
                if evidence.decision_code() is not AdmissionDecisionCode.ALLOW:
                    return ToolAdmissionBlock(evidence.decision_code())
                candidate_admission = self._schema7_make_tool_admission(
                    phase=AuthorizationPhase.PREPARE,
                    decision=decision,
                    evidence=evidence,
                    admission_id=str(uuid4()),
                )
                admission = self._schema7_tool_admission_callback(
                    admit,
                    candidate=candidate_admission,
                    request=request,
                    binding=binding,
                    authorization=decision,
                    invocation=None,
                )
                if isinstance(admission, ToolAdmissionBlock):
                    return admission
                prepared_expires_at = min(
                    self._schema7_tool_add_seconds(
                        effective_at, PREPARED_TTL_SECONDS
                    ),
                    request.deadline_at,
                )
                invocation = ToolInvocation(
                    invocation_schema_version=TOOL_INVOCATION_SCHEMA_VERSION,
                    invocation_id=request.invocation_id,
                    operation_task_id=request.operation_task_id,
                    operation_task_version=task.version,
                    project_id=principal_binding.project_id,
                    stable_principal_binding_id=principal_binding.stable_principal_binding_id,
                    principal_binding_hmac_key_id=principal_binding.principal_binding_hmac_key_id,
                    principal_binding_hmac_sha256=principal_binding.principal_binding_hmac_sha256,
                    execution_target_id=principal_binding.execution_target_id,
                    workspace_root_sha256=principal_binding.workspace_root_sha256,
                    adapter_id=ToolAdapterId(binding.adapter_id),
                    tool_name=binding.tool_name,
                    effect=binding.effect,
                    arguments_sha256=arguments_sha256,
                    arguments_byte_count=arguments_byte_count,
                    arguments_item_count=arguments_item_count,
                    request_sha256=decision.request_sha256,
                    tool_binding_sha256=binding.tool_binding_sha256,
                    required_grants_json=binding.required_grants_json,
                    required_grants_sha256=binding.required_grants_sha256,
                    required_grants_count=binding.required_grants_count,
                    deadline_at=request.deadline_at,
                    prepared_expires_at=prepared_expires_at,
                    retry_of_invocation_id=request.retry_of_invocation_id,
                    prepare_authorization_id=decision.authorization_id,
                    prepare_authorization_sha256=decision.authorization_sha256,
                    prepare_admission_id=admission.admission_id,
                    prepare_admission_sha256=admission.admission_sha256,
                    prepare_capability_lease_family_id=decision.lease.lease_family_id,
                    prepare_capability_lease_version_id=decision.lease.lease_version_id,
                    prepare_capability_lease_version=decision.lease.lease_version,
                    prepare_capability_lease_sha256=decision.lease.lease_sha256,
                    prepare_current_head_ordinal=decision.head.head_ordinal,
                    prepare_current_head_transition_id=decision.head.head_transition_id,
                    prepare_current_head_transition_sha256=decision.head.head_transition_sha256,
                    dispatch_authorization_id=None,
                    dispatch_authorization_sha256=None,
                    dispatch_admission_id=None,
                    dispatch_admission_sha256=None,
                    dispatch_capability_lease_family_id=None,
                    dispatch_capability_lease_version_id=None,
                    dispatch_capability_lease_version=None,
                    dispatch_capability_lease_sha256=None,
                    dispatch_current_head_ordinal=None,
                    dispatch_current_head_transition_id=None,
                    dispatch_current_head_transition_sha256=None,
                    state=ToolInvocationState.PREPARED,
                    state_version=0,
                    created_at=effective_at,
                    updated_at=effective_at,
                    dispatched_at=None,
                    terminal_at=None,
                    actor=request.actor,
                    trace_id=request.trace_id,
                    current_transition_ordinal=0,
                )
                transition = self._schema7_build_tool_transition(
                    connection,
                    invocation,
                    transition_id=decision.invocation_transition_id,
                    event_id=str(uuid4()),
                    to_state=ToolInvocationState.PREPARED,
                    reason=ToolTransitionReason.INVOCATION_PREPARED,
                    dispatch_proof=None,
                    occurred_at=effective_at,
                    authorization=decision,
                    admission=admission,
                    authority_time=None,
                    outcome=None,
                )
                event = self._schema7_insert_tool_event(
                    connection, invocation, transition, None
                )
                self._insert_authorization_bundle(
                    connection, decision=decision, admission=admission
                )
                self._schema7_insert_tool_invocation(connection, invocation)
                self._schema7_insert_tool_transition_row(
                    connection, transition, event_sequence=event.sequence
                )
                self._schema7_advance_authority_time(
                    connection,
                    decision.authority_time,
                    last_fact_kind="authorization_decision",
                    last_fact_id=decision.authorization_id,
                    last_fact_sha256=decision.authorization_sha256,
                )
                response = self._schema7_load_tool_response(
                    connection, invocation.invocation_id
                )
                if response is None:
                    raise StorageError("prepared Tool invocation disappeared")
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise StorageError("Tool prepare foreign-key check failed")
                return response, True
        except (ToolBrokerError, StorageError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT) from exc
        except sqlite3.Error as exc:
            raise StorageError("Tool prepare transaction failed") from exc

    def _schema7_predispatch_terminal(
        self,
        connection: sqlite3.Connection,
        invocation: ToolInvocation,
        *,
        failure_code: ToolFailureCode,
        completed_at: str,
    ) -> ToolDispatchResponse:
        if invocation.state is not ToolInvocationState.PREPARED:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
        if failure_code is ToolFailureCode.REQUEST_CANCELLED_BEFORE_DISPATCH:
            terminal_state = ToolInvocationState.CANCELLED
            reason = ToolTransitionReason.PREDISPATCH_CANCELLED
        elif failure_code is ToolFailureCode.REQUEST_TIMEOUT_BEFORE_DISPATCH:
            terminal_state = ToolInvocationState.TIMED_OUT
            reason = ToolTransitionReason.PREDISPATCH_TIMED_OUT
        else:
            terminal_state = ToolInvocationState.REJECTED
            reason = ToolTransitionReason.PREDISPATCH_REJECTED
        transition_id = str(uuid4())
        outcome = self._schema7_make_tool_outcome(
            invocation,
            transition_id=transition_id,
            claim=None,
            terminal_state=terminal_state,
            completed_at=completed_at,
            digest_kind=ToolOutcomeDigestKind.NONE,
            failure_code=failure_code,
            tool_is_error=None,
        )
        transition = self._schema7_build_tool_transition(
            connection,
            invocation,
            transition_id=transition_id,
            event_id=str(uuid4()),
            to_state=terminal_state,
            reason=reason,
            dispatch_proof=AdapterDispatchProof.NOT_SENT,
            occurred_at=completed_at,
            authorization=None,
            admission=None,
            authority_time=None,
            outcome=outcome,
        )
        self._schema7_insert_tool_transition(
            connection, invocation, transition, outcome
        )
        self._schema7_insert_tool_outcome(connection, outcome)
        cursor = connection.execute(
            """
            UPDATE tool_invocations
            SET state = ?, state_version = state_version + 1,
                current_transition_ordinal = current_transition_ordinal + 1,
                updated_at = ?, terminal_at = ?
            WHERE invocation_id = ? AND state = 'prepared'
              AND state_version = ?
            """,
            (
                terminal_state.value,
                completed_at,
                completed_at,
                invocation.invocation_id,
                invocation.state_version,
            ),
        )
        if cursor.rowcount != 1:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
        response = self._schema7_load_tool_response(
            connection, invocation.invocation_id
        )
        if response is None or response.outcome != outcome:
            raise StorageError("pre-dispatch Tool terminal reconstruction differs")
        return response

    def reject_prepared_tool_invocation(
        self,
        *,
        invocation_id: str,
        expected_state_version: int,
        failure_code: ToolFailureCode,
        trusted_clock: Callable[[], str],
        actor: str | None = None,
        trace_id: str | None = None,
        **_: object,
    ) -> ToolDispatchResponse:
        self._require_schema7_ready()
        if not callable(trusted_clock):
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        try:
            failure = ToolFailureCode(failure_code)
        except (TypeError, ValueError) as exc:
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT) from exc
        try:
            with self._transaction() as connection:
                response = self._schema7_load_tool_response(connection, invocation_id)
                if response is None:
                    raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
                invocation = response.invocation
                if invocation.state in _SCHEMA7_TOOL_TERMINAL_STATES:
                    return response
                if (
                    invocation.state is not ToolInvocationState.PREPARED
                    or invocation.state_version != expected_state_version
                    or (actor is not None and actor != invocation.actor)
                    or (trace_id is not None and trace_id != invocation.trace_id)
                ):
                    raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
                source_now = self._schema7_read_trusted_clock(
                    trusted_clock=trusted_clock, source_now=None
                )
                completed_at = self._schema7_tool_operational_time(
                    connection,
                    source_now,
                    floor_at=invocation.updated_at,
                )
                terminal = self._schema7_predispatch_terminal(
                    connection,
                    invocation,
                    failure_code=failure,
                    completed_at=completed_at,
                )
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise StorageError("Tool rejection foreign-key check failed")
                return terminal
        except (ToolBrokerError, StorageError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT) from exc
        except sqlite3.Error as exc:
            raise StorageError("Tool rejection transaction failed") from exc

    def claim_tool_invocation_dispatch(
        self,
        *,
        invocation_id: str,
        expected_state_version: int,
        request: ToolInvocationRequest,
        binding: ToolBinding,
        authorize: Callable[..., object],
        admit: Callable[..., object] | None,
        trusted_clock: Callable[[], str],
        worker_instance_hmac_sha256: str,
        worker_nonce: bytes,
        cancel_requested: bool = False,
        principal_binding: AuthorityBinding | None = None,
        principal_binding_hmac_key_id: str | None = None,
        principal_binding_hmac_sha256: str | None = None,
        **_: object,
    ) -> object:
        """Atomically authorize and fence one prepared adapter dispatch."""

        self._require_schema7_ready()
        if (
            not isinstance(request, ToolInvocationRequest)
            or not isinstance(binding, ToolBinding)
            or not isinstance(principal_binding, AuthorityBinding)
            or not callable(authorize)
            or not callable(trusted_clock)
            or (admit is not None and not callable(admit))
            or type(worker_nonce) is not bytes
            or len(worker_nonce) < 32
            or type(cancel_requested) is not bool
            or re.fullmatch(r"[0-9a-f]{64}", worker_instance_hmac_sha256)
            is None
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        nonce_sha256 = hashlib.sha256(worker_nonce).hexdigest()
        try:
            with self._transaction() as connection:
                response = self._schema7_load_tool_response(connection, invocation_id)
                if response is None:
                    raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
                invocation = response.invocation
                if invocation.state is not ToolInvocationState.PREPARED:
                    return response, False
                if invocation.state_version != expected_state_version:
                    return response, False
                _, argument_sha, argument_bytes, argument_items = tool_argument_facts(
                    request.arguments_json
                )
                request_matches = (
                    request.invocation_id == invocation.invocation_id
                    and request.operation_task_id == invocation.operation_task_id
                    and request.tool_name == invocation.tool_name
                    and request.deadline_at == invocation.deadline_at
                    and request.retry_of_invocation_id
                    == invocation.retry_of_invocation_id
                    and (argument_sha, argument_bytes, argument_items)
                    == (
                        invocation.arguments_sha256,
                        invocation.arguments_byte_count,
                        invocation.arguments_item_count,
                    )
                )
                if not request_matches:
                    raise ToolBrokerError(ToolFailureCode.IDEMPOTENCY_CONFLICT)
                binding_matches = (
                    binding.adapter_id == invocation.adapter_id.value
                    and binding.tool_name == invocation.tool_name
                    and binding.effect is invocation.effect
                    and binding.tool_binding_sha256
                    == invocation.tool_binding_sha256
                    and binding.required_grants_json
                    == invocation.required_grants_json
                    and binding.required_grants_sha256
                    == invocation.required_grants_sha256
                    and binding.required_grants_count
                    == invocation.required_grants_count
                    and binding.execution_target_id
                    == invocation.execution_target_id
                )
                principal_matches = (
                    principal_binding.project_id == invocation.project_id
                    and principal_binding.operation_task_id
                    == invocation.operation_task_id
                    and principal_binding.stable_principal_binding_id
                    == invocation.stable_principal_binding_id
                    and principal_binding_hmac_key_id
                    == invocation.principal_binding_hmac_key_id
                    and principal_binding_hmac_sha256
                    == invocation.principal_binding_hmac_sha256
                    and principal_binding.execution_target_id
                    == invocation.execution_target_id
                    and principal_binding.workspace_root_sha256
                    == invocation.workspace_root_sha256
                )
                if not principal_matches:
                    raise ToolBrokerError(ToolFailureCode.INGRESS_FORBIDDEN)
                task_row = connection.execute(
                    "SELECT * FROM tasks WHERE task_id = ?",
                    (invocation.operation_task_id,),
                ).fetchone()
                task = None if task_row is None else self._task_from_row(task_row)
                if (
                    task is None
                    or task.status is not TaskStatus.ACTIVE
                    or task.version != invocation.operation_task_version
                ):
                    source_now = self._schema7_read_trusted_clock(
                        trusted_clock=trusted_clock, source_now=None
                    )
                    completed_at = self._schema7_tool_operational_time(
                        connection,
                        source_now,
                        floor_at=invocation.updated_at,
                    )
                    terminal = self._schema7_predispatch_terminal(
                        connection,
                        invocation,
                        failure_code=ToolFailureCode.TASK_NOT_DISPATCHABLE,
                        completed_at=completed_at,
                    )
                    return terminal, False
                if not binding_matches:
                    source_now = self._schema7_read_trusted_clock(
                        trusted_clock=trusted_clock, source_now=None
                    )
                    completed_at = self._schema7_tool_operational_time(
                        connection,
                        source_now,
                        floor_at=invocation.updated_at,
                    )
                    terminal = self._schema7_predispatch_terminal(
                        connection,
                        invocation,
                        failure_code=ToolFailureCode.CATALOG_DRIFT,
                        completed_at=completed_at,
                    )
                    return terminal, False
                decision = authorize(
                    request=request,
                    binding=binding,
                    principal_binding=principal_binding,
                    principal_binding_hmac_key_id=principal_binding_hmac_key_id,
                    principal_binding_hmac_sha256=principal_binding_hmac_sha256,
                    invocation=invocation,
                )
                if isinstance(decision, ToolAuthorizationBlock):
                    return decision
                self._schema7_tool_validate_authorization(
                    decision,
                    phase=AuthorizationPhase.DISPATCH,
                    request=request,
                    binding=binding,
                    authority_binding=principal_binding,
                    operation_task_version=invocation.operation_task_version,
                    invocation=invocation,
                )
                assert isinstance(decision, TaskAuthorizationDecision)
                effective_at = decision.authority_time.effective_authority_at
                if effective_at >= invocation.prepared_expires_at or effective_at >= invocation.deadline_at:
                    terminal = self._schema7_predispatch_terminal(
                        connection,
                        invocation,
                        failure_code=ToolFailureCode.REQUEST_TIMEOUT_BEFORE_DISPATCH,
                        completed_at=effective_at,
                    )
                    return terminal, False
                if cancel_requested:
                    terminal = self._schema7_predispatch_terminal(
                        connection,
                        invocation,
                        failure_code=ToolFailureCode.REQUEST_CANCELLED_BEFORE_DISPATCH,
                        completed_at=effective_at,
                    )
                    return terminal, False
                global_live = int(
                    connection.execute(
                        "SELECT count(*) FROM tool_invocations WHERE state = 'dispatching'"
                    ).fetchone()[0]
                )
                task_live = int(
                    connection.execute(
                        """
                        SELECT count(*) FROM tool_invocations
                        WHERE operation_task_id = ? AND state = 'dispatching'
                        """,
                        (invocation.operation_task_id,),
                    ).fetchone()[0]
                )
                adapter_available = (
                    global_live < MAX_GLOBAL_ADAPTER_CALLS
                    and task_live < MAX_TASK_ADAPTER_CALLS
                )
                evidence = ToolAdmissionEvidence(
                    task_lifecycle=task.status.value,
                    kill_switch="clear",
                    integration_readiness="ready",
                    enforcement_readiness="ready",
                    quota_state="within_budget",
                    deadline_state="within_deadline",
                    cancellation_state="not_cancelled",
                    adapter_budget=(
                        "available" if adapter_available else "exhausted"
                    ),
                )
                if evidence.decision_code() is not AdmissionDecisionCode.ALLOW:
                    return ToolAdmissionBlock(evidence.decision_code())
                candidate_admission = self._schema7_make_tool_admission(
                    phase=AuthorizationPhase.DISPATCH,
                    decision=decision,
                    evidence=evidence,
                    admission_id=str(uuid4()),
                )
                admission = self._schema7_tool_admission_callback(
                    admit,
                    candidate=candidate_admission,
                    request=request,
                    binding=binding,
                    authorization=decision,
                    invocation=invocation,
                )
                if isinstance(admission, ToolAdmissionBlock):
                    return admission
                transition = self._schema7_build_tool_transition(
                    connection,
                    invocation,
                    transition_id=decision.invocation_transition_id,
                    event_id=str(uuid4()),
                    to_state=ToolInvocationState.DISPATCHING,
                    reason=ToolTransitionReason.DISPATCH_CLAIMED,
                    dispatch_proof=None,
                    occurred_at=effective_at,
                    authorization=decision,
                    admission=admission,
                    authority_time=None,
                    outcome=None,
                )
                claim_id = str(uuid4())
                expires_at = self._schema7_tool_add_seconds(
                    effective_at, DISPATCH_CLAIM_SECONDS
                )
                claim = DispatchClaim(
                    claim_id=claim_id,
                    invocation_id=invocation.invocation_id,
                    worker_instance_hmac_sha256=worker_instance_hmac_sha256,
                    nonce_sha256=nonce_sha256,
                    claim_seconds=DISPATCH_CLAIM_SECONDS,
                    claimed_at=effective_at,
                    dispatch_claim_expires_at=expires_at,
                    dispatch_transition_id=transition.transition_id,
                    dispatch_transition_sha256=transition.transition_sha256,
                    claim_sha256=dispatch_claim_sha256(
                        claim_id=claim_id,
                        invocation_id=invocation.invocation_id,
                        worker_instance_hmac_sha256=worker_instance_hmac_sha256,
                        nonce_sha256=nonce_sha256,
                        claim_seconds=DISPATCH_CLAIM_SECONDS,
                        claimed_at=effective_at,
                        dispatch_claim_expires_at=expires_at,
                        dispatch_transition_id=transition.transition_id,
                        dispatch_transition_sha256=transition.transition_sha256,
                    ),
                )
                event = self._schema7_insert_tool_event(
                    connection, invocation, transition, None
                )
                self._insert_authorization_bundle(
                    connection, decision=decision, admission=admission
                )
                self._schema7_insert_tool_transition_row(
                    connection, transition, event_sequence=event.sequence
                )
                connection.execute(
                    """
                    INSERT INTO tool_dispatch_claims (
                        claim_id, claim_schema_version, invocation_id,
                        worker_instance_hmac_sha256, nonce_sha256, claim_seconds,
                        claimed_at, dispatch_claim_expires_at, released_at,
                        release_kind, dispatch_transition_id,
                        release_transition_id, release_transition_sha256,
                        previous_claim_sha256, claim_sha256
                    ) VALUES (?,1,?,?,?,?,?,?,NULL,NULL,?,NULL,NULL,NULL,?)
                    """,
                    (
                        claim.claim_id,
                        claim.invocation_id,
                        claim.worker_instance_hmac_sha256,
                        claim.nonce_sha256,
                        claim.claim_seconds,
                        claim.claimed_at,
                        claim.dispatch_claim_expires_at,
                        claim.dispatch_transition_id,
                        claim.claim_sha256,
                    ),
                )
                cursor = connection.execute(
                    """
                    UPDATE tool_invocations
                    SET dispatch_authorization_id = ?,
                        dispatch_authorization_sha256 = ?,
                        dispatch_admission_id = ?, dispatch_admission_sha256 = ?,
                        dispatch_capability_lease_family_id = ?,
                        dispatch_capability_lease_version_id = ?,
                        dispatch_capability_lease_version = ?,
                        dispatch_capability_lease_sha256 = ?,
                        dispatch_current_head_ordinal = ?,
                        dispatch_current_head_transition_id = ?,
                        dispatch_current_head_transition_sha256 = ?,
                        state = 'dispatching', state_version = state_version + 1,
                        current_transition_ordinal = current_transition_ordinal + 1,
                        updated_at = ?, dispatched_at = ?
                    WHERE invocation_id = ? AND state = 'prepared'
                      AND state_version = ?
                    """,
                    (
                        decision.authorization_id,
                        decision.authorization_sha256,
                        admission.admission_id,
                        admission.admission_sha256,
                        decision.lease.lease_family_id,
                        decision.lease.lease_version_id,
                        decision.lease.lease_version,
                        decision.lease.lease_sha256,
                        decision.head.head_ordinal,
                        decision.head.head_transition_id,
                        decision.head.head_transition_sha256,
                        effective_at,
                        effective_at,
                        invocation.invocation_id,
                        invocation.state_version,
                    ),
                )
                if cursor.rowcount != 1:
                    raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
                self._schema7_advance_authority_time(
                    connection,
                    decision.authority_time,
                    last_fact_kind="authorization_decision",
                    last_fact_id=decision.authorization_id,
                    last_fact_sha256=decision.authorization_sha256,
                )
                claimed = self._schema7_load_tool_response(
                    connection, invocation.invocation_id
                )
                if claimed is None or claimed.invocation.state is not ToolInvocationState.DISPATCHING:
                    raise StorageError("Tool dispatch claim reconstruction differs")
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise StorageError("Tool dispatch foreign-key check failed")
                return claimed, True
        except (ToolBrokerError, StorageError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT) from exc
        except sqlite3.Error as exc:
            raise StorageError("Tool dispatch transaction failed") from exc

    @staticmethod
    def _schema7_require_matching_tool_claim(
        connection: sqlite3.Connection,
        invocation: ToolInvocation,
        *,
        expected_state_version: int,
        worker_instance_hmac_sha256: str | None,
        worker_nonce: bytes | None,
    ) -> DispatchClaim:
        """Reconstruct and fence the invocation's sole immutable claim."""

        if (
            invocation.state is not ToolInvocationState.DISPATCHING
            or invocation.state_version != expected_state_version
            or invocation.current_transition_ordinal != expected_state_version
        ):
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
        row = connection.execute(
            """
            SELECT claim.*, transition.transition_sha256
                   AS dispatch_transition_sha256
            FROM tool_dispatch_claims AS claim
            JOIN tool_invocation_transitions AS transition
              ON transition.transition_id = claim.dispatch_transition_id
            WHERE claim.invocation_id = ?
            """,
            (invocation.invocation_id,),
        ).fetchone()
        if row is None:
            raise StorageError("dispatching Tool invocation lacks its claim")
        claim = SQLiteStorage._schema7_dispatch_claim_from_row(row)
        if claim.released_at is not None:
            raise StorageError("dispatching Tool claim is already released")
        transition_row = connection.execute(
            """
            SELECT transition_id, transition_sha256, ordinal, to_state
            FROM tool_invocation_transitions
            WHERE invocation_id = ? AND ordinal = ?
            """,
            (invocation.invocation_id, invocation.current_transition_ordinal),
        ).fetchone()
        if transition_row is None or (
            str(transition_row["transition_id"]) != claim.dispatch_transition_id
            or str(transition_row["transition_sha256"])
            != claim.dispatch_transition_sha256
            or int(transition_row["ordinal"])
            != invocation.current_transition_ordinal
            or str(transition_row["to_state"])
            != ToolInvocationState.DISPATCHING.value
        ):
            raise StorageError("DispatchClaim does not own the current transition")
        if worker_instance_hmac_sha256 is not None or worker_nonce is not None:
            if (
                type(worker_instance_hmac_sha256) is not str
                or re.fullmatch(r"[0-9a-f]{64}", worker_instance_hmac_sha256)
                is None
                or type(worker_nonce) is not bytes
                or len(worker_nonce) < 32
            ):
                raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
            nonce_sha256 = hashlib.sha256(worker_nonce).hexdigest()
            if not hmac.compare_digest(
                claim.worker_instance_hmac_sha256, worker_instance_hmac_sha256
            ) or not hmac.compare_digest(claim.nonce_sha256, nonce_sha256):
                raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
        return claim

    def _schema7_terminalize_dispatched_tool(
        self,
        connection: sqlite3.Connection,
        invocation: ToolInvocation,
        claim: DispatchClaim,
        *,
        authority_time: AuthorityTime,
        terminal_state: ToolInvocationState,
        reason: ToolTransitionReason,
        dispatch_proof: AdapterDispatchProof,
        release_kind: DispatchClaimReleaseKind,
        digest_kind: ToolOutcomeDigestKind,
        failure_code: ToolFailureCode | None,
        tool_is_error: bool | None,
        result_schema_version: int | None = None,
        complete_response_sha256: str | None = None,
        complete_response_byte_count: int | None = None,
        complete_response_item_count: int | None = None,
        untrusted_fragment_sha256: str | None = None,
        untrusted_fragment_byte_count: int | None = None,
        protocol_code: int | None = None,
        unknown_reason: ToolUnknownReason | None = None,
        http_status_class: int | None = None,
        upstream_session_id_sha256: str | None = None,
        json_rpc_id_sha256: str | None = None,
    ) -> ToolDispatchResponse:
        """Append one terminal edge, release its claim, and advance time."""

        completed_at = authority_time.effective_authority_at
        transition_id = str(uuid4())
        outcome = self._schema7_make_tool_outcome(
            invocation,
            transition_id=transition_id,
            claim=claim,
            terminal_state=terminal_state,
            completed_at=completed_at,
            digest_kind=digest_kind,
            failure_code=failure_code,
            tool_is_error=tool_is_error,
            result_schema_version=result_schema_version,
            complete_response_sha256=complete_response_sha256,
            complete_response_byte_count=complete_response_byte_count,
            complete_response_item_count=complete_response_item_count,
            untrusted_fragment_sha256=untrusted_fragment_sha256,
            untrusted_fragment_byte_count=untrusted_fragment_byte_count,
            protocol_code=protocol_code,
            unknown_reason=unknown_reason,
            http_status_class=http_status_class,
            upstream_session_id_sha256=upstream_session_id_sha256,
            json_rpc_id_sha256=json_rpc_id_sha256,
        )
        transition = self._schema7_build_tool_transition(
            connection,
            invocation,
            transition_id=transition_id,
            event_id=str(uuid4()),
            to_state=terminal_state,
            reason=reason,
            dispatch_proof=dispatch_proof,
            occurred_at=completed_at,
            authorization=None,
            admission=None,
            authority_time=authority_time,
            outcome=outcome,
        )
        # Exact order: event -> terminal transition -> outcome -> claim release
        # -> invocation projection -> authority-time high-water projection.
        self._schema7_insert_tool_transition(
            connection, invocation, transition, outcome
        )
        self._schema7_insert_tool_outcome(connection, outcome)
        claim_cursor = connection.execute(
            """
            UPDATE tool_dispatch_claims
            SET released_at = ?, release_kind = ?, release_transition_id = ?,
                release_transition_sha256 = ?
            WHERE claim_id = ? AND invocation_id = ? AND claim_sha256 = ?
              AND released_at IS NULL
            """,
            (
                completed_at,
                release_kind.value,
                transition.transition_id,
                transition.transition_sha256,
                claim.claim_id,
                invocation.invocation_id,
                claim.claim_sha256,
            ),
        )
        if claim_cursor.rowcount != 1:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
        invocation_cursor = connection.execute(
            """
            UPDATE tool_invocations
            SET state = ?, state_version = state_version + 1,
                current_transition_ordinal = current_transition_ordinal + 1,
                updated_at = ?, terminal_at = ?
            WHERE invocation_id = ? AND state = 'dispatching'
              AND state_version = ? AND current_transition_ordinal = ?
            """,
            (
                terminal_state.value,
                completed_at,
                completed_at,
                invocation.invocation_id,
                invocation.state_version,
                invocation.current_transition_ordinal,
            ),
        )
        if invocation_cursor.rowcount != 1:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
        self._schema7_advance_authority_time(
            connection,
            authority_time,
            last_fact_kind="tool_transition",
            last_fact_id=transition.transition_id,
            last_fact_sha256=transition.transition_sha256,
        )
        containment_row = connection.execute(
            """
            SELECT * FROM containment_requests
            WHERE operation_id = ? AND dispatch_claim_sha256 = ?
            """,
            (invocation.invocation_id, claim.claim_sha256),
        ).fetchone()
        if containment_row is not None:
            self._schema7_reconcile_containment_attempt(
                connection,
                self._schema7_containment_request_from_row(containment_row),
            )
        response = self._schema7_load_tool_response(
            connection, invocation.invocation_id
        )
        if response is None or response.outcome != outcome:
            raise StorageError("terminal Tool reconstruction differs")
        return response

    def _schema7_expire_dispatched_tool(
        self,
        connection: sqlite3.Connection,
        invocation: ToolInvocation,
        claim: DispatchClaim,
        authority_time: AuthorityTime,
    ) -> ToolDispatchResponse:
        if authority_time.effective_authority_at < claim.dispatch_claim_expires_at:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
        response = self._schema7_terminalize_dispatched_tool(
            connection,
            invocation,
            claim,
            authority_time=authority_time,
            terminal_state=ToolInvocationState.OUTCOME_UNKNOWN,
            reason=ToolTransitionReason.DISPATCH_OUTCOME_AMBIGUOUS,
            dispatch_proof=AdapterDispatchProof.AMBIGUOUS,
            release_kind=DispatchClaimReleaseKind.DISPATCH_CLAIM_EXPIRED,
            digest_kind=ToolOutcomeDigestKind.NONE,
            failure_code=ToolFailureCode.INTERNAL_BOUNDED_ERROR,
            tool_is_error=None,
            unknown_reason=ToolUnknownReason.DISPATCH_CLAIM_EXPIRED,
        )
        if response.outcome is None:
            raise StorageError("expired dispatch lacks its terminal outcome")
        transition_row = connection.execute(
            """
            SELECT transition_sha256
            FROM tool_invocation_transitions WHERE transition_id = ?
            """,
            (response.outcome.terminal_transition_id,),
        ).fetchone()
        if transition_row is None:
            raise StorageError("expired dispatch transition is unavailable")
        self._schema7_insert_containment_request(
            connection,
            operation_id=invocation.invocation_id,
            trigger_kind=ContainmentTriggerKind.DISPATCH_CLAIM_EXPIRED,
            source_fact_kind=ContainmentSourceFactKind.TOOL_TRANSITION,
            source_fact_id=response.outcome.terminal_transition_id,
            source_fact_sha256=str(transition_row["transition_sha256"]),
            authority_time=authority_time,
            advance_high_water=False,
        )
        return response

    def commit_tool_invocation_result(
        self,
        *,
        invocation_id: str,
        expected_state_version: int,
        worker_instance_hmac_sha256: str,
        worker_nonce: bytes,
        result_sha256: str,
        result_byte_count: int,
        result_item_count: int,
        tool_is_error: bool,
        http_status_class: int | None = None,
        upstream_session_id_sha256: str | None = None,
        json_rpc_id_sha256: str | None = None,
        trusted_clock: Callable[[], str],
        **_: object,
    ) -> tuple[ToolDispatchResponse, bool]:
        """Persist only normalized result facts for one matching live claim."""

        self._require_schema7_ready()
        if (
            type(invocation_id) is not str
            or type(expected_state_version) is not int
            or expected_state_version < 0
            or re.fullmatch(r"[0-9a-f]{64}", result_sha256) is None
            or type(result_byte_count) is not int
            or not 1 <= result_byte_count <= MAX_TOOL_RESULT_BYTES
            or type(result_item_count) is not int
            or not 0 <= result_item_count <= MAX_TOOL_RESULT_ITEMS
            or type(tool_is_error) is not bool
            or (
                http_status_class is not None
                and (
                    type(http_status_class) is not int
                    or not 1 <= http_status_class <= 5
                )
            )
            or (
                upstream_session_id_sha256 is not None
                and re.fullmatch(r"[0-9a-f]{64}", upstream_session_id_sha256)
                is None
            )
            or (
                json_rpc_id_sha256 is not None
                and re.fullmatch(r"[0-9a-f]{64}", json_rpc_id_sha256) is None
            )
            or not callable(trusted_clock)
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        try:
            with self._transaction() as connection:
                response = self._schema7_load_tool_response(connection, invocation_id)
                if response is None:
                    raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
                if response.invocation.state in _SCHEMA7_TOOL_TERMINAL_STATES:
                    return response, False
                claim = self._schema7_require_matching_tool_claim(
                    connection,
                    response.invocation,
                    expected_state_version=expected_state_version,
                    worker_instance_hmac_sha256=worker_instance_hmac_sha256,
                    worker_nonce=worker_nonce,
                )
                source_now = self._schema7_read_trusted_clock(
                    trusted_clock=trusted_clock, source_now=None
                )
                authority_time = self._schema7_capture_authority_time(
                    connection, source_now
                )
                if authority_time.effective_authority_at >= claim.dispatch_claim_expires_at:
                    terminal = self._schema7_expire_dispatched_tool(
                        connection, response.invocation, claim, authority_time
                    )
                    return terminal, False
                terminal_state = (
                    ToolInvocationState.TOOL_ERROR
                    if tool_is_error
                    else ToolInvocationState.SUCCEEDED
                )
                terminal = self._schema7_terminalize_dispatched_tool(
                    connection,
                    response.invocation,
                    claim,
                    authority_time=authority_time,
                    terminal_state=terminal_state,
                    reason=(
                        ToolTransitionReason.RESULT_TOOL_ERROR
                        if tool_is_error
                        else ToolTransitionReason.RESULT_SUCCEEDED
                    ),
                    dispatch_proof=AdapterDispatchProof.COMPLETE_RESULT,
                    release_kind=DispatchClaimReleaseKind.WORKER_RESULT,
                    digest_kind=ToolOutcomeDigestKind.NORMALIZED_RESULT,
                    failure_code=(
                        ToolFailureCode.TOOL_ERROR if tool_is_error else None
                    ),
                    tool_is_error=tool_is_error,
                    result_schema_version=TOOL_RESULT_SCHEMA_VERSION,
                    complete_response_sha256=result_sha256,
                    complete_response_byte_count=result_byte_count,
                    complete_response_item_count=result_item_count,
                    http_status_class=http_status_class,
                    upstream_session_id_sha256=upstream_session_id_sha256,
                    json_rpc_id_sha256=json_rpc_id_sha256,
                )
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise StorageError("Tool result foreign-key check failed")
                return terminal, True
        except (ToolBrokerError, StorageError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT) from exc
        except sqlite3.Error as exc:
            raise StorageError("Tool result transaction failed") from exc

    def commit_tool_invocation_nonexecution(
        self,
        *,
        invocation_id: str,
        expected_state_version: int,
        worker_instance_hmac_sha256: str,
        worker_nonce: bytes,
        failure_code: ToolFailureCode,
        digest_kind: ToolOutcomeDigestKind,
        complete_response_sha256: str,
        complete_response_byte_count: int,
        protocol_code: int | None,
        http_status_class: int,
        upstream_session_id_sha256: str | None,
        json_rpc_id_sha256: str | None,
        trusted_clock: Callable[[], str],
        **_: object,
    ) -> tuple[ToolDispatchResponse, bool]:
        """Persist one complete response that proves the target did not execute."""

        self._require_schema7_ready()
        try:
            failure_value = ToolFailureCode(failure_code)
            digest_value = ToolOutcomeDigestKind(digest_kind)
        except (TypeError, ValueError) as exc:
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT) from exc
        if (
            type(invocation_id) is not str
            or type(expected_state_version) is not int
            or expected_state_version < 0
            or digest_value
            not in {
                ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR,
                ToolOutcomeDigestKind.NORMALIZED_HTTP_NONEXECUTION,
            }
            or re.fullmatch(r"[0-9a-f]{64}", complete_response_sha256) is None
            or type(complete_response_byte_count) is not int
            or not 1 <= complete_response_byte_count <= MAX_TOOL_RESULT_BYTES
            or type(http_status_class) is not int
            or not 1 <= http_status_class <= 5
            or (
                protocol_code is not None
                and type(protocol_code) is not int
            )
            or (
                upstream_session_id_sha256 is not None
                and re.fullmatch(r"[0-9a-f]{64}", upstream_session_id_sha256)
                is None
            )
            or (
                json_rpc_id_sha256 is not None
                and re.fullmatch(r"[0-9a-f]{64}", json_rpc_id_sha256) is None
            )
            or not callable(trusted_clock)
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        try:
            with self._transaction() as connection:
                response = self._schema7_load_tool_response(connection, invocation_id)
                if response is None:
                    raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
                if response.invocation.state in _SCHEMA7_TOOL_TERMINAL_STATES:
                    return response, False
                claim = self._schema7_require_matching_tool_claim(
                    connection,
                    response.invocation,
                    expected_state_version=expected_state_version,
                    worker_instance_hmac_sha256=worker_instance_hmac_sha256,
                    worker_nonce=worker_nonce,
                )
                source_now = self._schema7_read_trusted_clock(
                    trusted_clock=trusted_clock, source_now=None
                )
                authority_time = self._schema7_capture_authority_time(
                    connection, source_now
                )
                if authority_time.effective_authority_at >= claim.dispatch_claim_expires_at:
                    terminal = self._schema7_expire_dispatched_tool(
                        connection, response.invocation, claim, authority_time
                    )
                    return terminal, False
                terminal = self._schema7_terminalize_dispatched_tool(
                    connection,
                    response.invocation,
                    claim,
                    authority_time=authority_time,
                    terminal_state=ToolInvocationState.PROTOCOL_ERROR,
                    reason=ToolTransitionReason.PROTOCOL_NONEXECUTION,
                    dispatch_proof=AdapterDispatchProof.COMPLETE_NONEXECUTION,
                    release_kind=DispatchClaimReleaseKind.WORKER_RESULT,
                    digest_kind=digest_value,
                    failure_code=failure_value,
                    tool_is_error=None,
                    complete_response_sha256=complete_response_sha256,
                    complete_response_byte_count=complete_response_byte_count,
                    protocol_code=protocol_code,
                    http_status_class=http_status_class,
                    upstream_session_id_sha256=upstream_session_id_sha256,
                    json_rpc_id_sha256=json_rpc_id_sha256,
                )
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise StorageError("Tool nonexecution foreign-key check failed")
                return terminal, True
        except (ToolBrokerError, StorageError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT) from exc
        except sqlite3.Error as exc:
            raise StorageError("Tool nonexecution transaction failed") from exc

    def commit_tool_invocation_unknown(
        self,
        *,
        invocation_id: str,
        expected_state_version: int,
        worker_instance_hmac_sha256: str,
        worker_nonce: bytes,
        unknown_reason: ToolUnknownReason,
        failure_code: ToolFailureCode,
        digest_kind: ToolOutcomeDigestKind = ToolOutcomeDigestKind.NONE,
        complete_response_sha256: str | None = None,
        complete_response_byte_count: int | None = None,
        complete_response_item_count: int | None = None,
        untrusted_fragment_sha256: str | None = None,
        untrusted_fragment_byte_count: int | None = None,
        http_status_class: int | None = None,
        json_rpc_id_sha256: str | None = None,
        trusted_clock: Callable[[], str],
        **_: object,
    ) -> tuple[ToolDispatchResponse, bool]:
        """Persist one facts-only ambiguous post-dispatch observation."""

        self._require_schema7_ready()
        try:
            reason_value = ToolUnknownReason(unknown_reason)
            failure_value = ToolFailureCode(failure_code)
            digest_value = ToolOutcomeDigestKind(digest_kind)
        except (TypeError, ValueError) as exc:
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT) from exc
        if (
            type(invocation_id) is not str
            or type(expected_state_version) is not int
            or expected_state_version < 0
            or _SCHEMA7_TOOL_UNKNOWN_FAILURES.get(reason_value) is not failure_value
            or digest_value
            not in {
                ToolOutcomeDigestKind.NONE,
                ToolOutcomeDigestKind.UNSUPPORTED_COMPLETE_RESULT,
                ToolOutcomeDigestKind.UNTRUSTED_RESPONSE_FRAGMENT,
            }
            or not callable(trusted_clock)
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        try:
            with self._transaction() as connection:
                response = self._schema7_load_tool_response(connection, invocation_id)
                if response is None:
                    raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
                if response.invocation.state in _SCHEMA7_TOOL_TERMINAL_STATES:
                    return response, False
                claim = self._schema7_require_matching_tool_claim(
                    connection,
                    response.invocation,
                    expected_state_version=expected_state_version,
                    worker_instance_hmac_sha256=worker_instance_hmac_sha256,
                    worker_nonce=worker_nonce,
                )
                source_now = self._schema7_read_trusted_clock(
                    trusted_clock=trusted_clock, source_now=None
                )
                authority_time = self._schema7_capture_authority_time(
                    connection, source_now
                )
                if authority_time.effective_authority_at >= claim.dispatch_claim_expires_at:
                    terminal = self._schema7_expire_dispatched_tool(
                        connection, response.invocation, claim, authority_time
                    )
                    return terminal, False
                terminal = self._schema7_terminalize_dispatched_tool(
                    connection,
                    response.invocation,
                    claim,
                    authority_time=authority_time,
                    terminal_state=ToolInvocationState.OUTCOME_UNKNOWN,
                    reason=ToolTransitionReason.DISPATCH_OUTCOME_AMBIGUOUS,
                    dispatch_proof=AdapterDispatchProof.AMBIGUOUS,
                    release_kind=DispatchClaimReleaseKind.WORKER_RESULT,
                    digest_kind=digest_value,
                    failure_code=failure_value,
                    tool_is_error=None,
                    complete_response_sha256=complete_response_sha256,
                    complete_response_byte_count=complete_response_byte_count,
                    complete_response_item_count=complete_response_item_count,
                    untrusted_fragment_sha256=untrusted_fragment_sha256,
                    untrusted_fragment_byte_count=untrusted_fragment_byte_count,
                    unknown_reason=reason_value,
                    http_status_class=http_status_class,
                    json_rpc_id_sha256=json_rpc_id_sha256,
                )
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise StorageError("Tool unknown foreign-key check failed")
                return terminal, True
        except (ToolBrokerError, StorageError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT) from exc
        except sqlite3.Error as exc:
            raise StorageError("Tool unknown transaction failed") from exc

    def recover_expired_tool_invocations(
        self,
        *,
        trusted_clock: Callable[[], str],
        limit: int = 100,
        **_: object,
    ) -> tuple[ToolDispatchResponse, ...]:
        """Terminalize bounded expired prepared/claimed rows without replay."""

        self._require_schema7_ready()
        if (
            not callable(trusted_clock)
            or type(limit) is not int
            or not 1 <= limit <= 100
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        recovered: list[ToolDispatchResponse] = []
        try:
            for _index in range(limit):
                with self._transaction() as connection:
                    source_now = self._schema7_read_trusted_clock(
                        trusted_clock=trusted_clock, source_now=None
                    )
                    effective_at = self._schema7_tool_operational_time(
                        connection, source_now, floor_at=source_now
                    )
                    candidate = connection.execute(
                        """
                        SELECT invocation_id, due_at, recovery_kind
                        FROM (
                            SELECT invocation_id, prepared_expires_at AS due_at,
                                   'prepared' AS recovery_kind
                            FROM tool_invocations
                            WHERE state = 'prepared' AND prepared_expires_at <= ?
                            UNION ALL
                            SELECT invocation.invocation_id,
                                   claim.dispatch_claim_expires_at AS due_at,
                                   'dispatching' AS recovery_kind
                            FROM tool_invocations AS invocation
                            JOIN tool_dispatch_claims AS claim
                              ON claim.invocation_id = invocation.invocation_id
                            WHERE invocation.state = 'dispatching'
                              AND claim.released_at IS NULL
                              AND claim.dispatch_claim_expires_at <= ?
                        )
                        ORDER BY due_at ASC, invocation_id ASC
                        LIMIT 1
                        """,
                        (effective_at, effective_at),
                    ).fetchone()
                    if candidate is None:
                        break
                    response = self._schema7_load_tool_response(
                        connection, str(candidate["invocation_id"])
                    )
                    if response is None:
                        raise StorageError("Tool recovery candidate disappeared")
                    if str(candidate["recovery_kind"]) == "prepared":
                        if response.invocation.state is not ToolInvocationState.PREPARED:
                            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT)
                        completed_at = self._schema7_tool_operational_time(
                            connection,
                            source_now,
                            floor_at=response.invocation.updated_at,
                        )
                        terminal = self._schema7_predispatch_terminal(
                            connection,
                            response.invocation,
                            failure_code=ToolFailureCode.REQUEST_TIMEOUT_BEFORE_DISPATCH,
                            completed_at=completed_at,
                        )
                    else:
                        authority_time = self._schema7_capture_authority_time(
                            connection, source_now
                        )
                        claim = self._schema7_require_matching_tool_claim(
                            connection,
                            response.invocation,
                            expected_state_version=response.invocation.state_version,
                            worker_instance_hmac_sha256=None,
                            worker_nonce=None,
                        )
                        terminal = self._schema7_expire_dispatched_tool(
                            connection, response.invocation, claim, authority_time
                        )
                    if connection.execute("PRAGMA foreign_key_check").fetchall():
                        raise StorageError("Tool recovery foreign-key check failed")
                    recovered.append(terminal)
            return tuple(recovered)
        except (ToolBrokerError, StorageError, ValidationError):
            raise
        except sqlite3.IntegrityError as exc:
            raise ToolBrokerError(ToolFailureCode.CONCURRENCY_CONFLICT) from exc
        except sqlite3.Error as exc:
            raise StorageError("Tool recovery transaction failed") from exc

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
            connection.create_function(
                "harness_add_seconds",
                2,
                _harness_add_seconds,
                deterministic=True,
            )
            # This intentionally remains connection-local and non-deterministic.
            # Schema-7 reserved Harness events are accepted only while the
            # repository has opened its narrow private write gate around one
            # owned insert.  Other connections do not have the function and
            # therefore fail closed in the migration trigger.
            connection.create_function(
                "harness_schema7_event_write_allowed",
                0,
                self._schema7_event_write_allowed,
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
            time_probe = connection.execute(
                "SELECT harness_add_seconds(?, ?) AS value",
                ("2026-08-14T00:00:00.123456Z", 660),
            ).fetchone()
            if (
                time_probe is None
                or time_probe["value"] != "2026-08-14T00:11:00.123456Z"
            ):
                raise StorageError("deterministic timestamp SQLite function is unavailable")
            gate_probe = connection.execute(
                "SELECT harness_schema7_event_write_allowed() AS allowed"
            ).fetchone()
            if gate_probe is None or gate_probe["allowed"] != 0:
                raise StorageError("schema-7 event write gate is unavailable")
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

    def _verify_schema7_readiness(
        self,
        connection: sqlite3.Connection,
        expected_definitions: dict[str, str],
        *,
        verify_persisted_rows: bool = True,
    ) -> None:
        """Verify the exact additive schema-7 object and integrity surface."""

        required_names = (
            _SCHEMA7_REQUIRED_TABLE_NAMES
            | _SCHEMA7_REQUIRED_INDEX_NAMES
            | _SCHEMA7_REQUIRED_TRIGGER_NAMES
        )
        if frozenset(expected_definitions) != required_names:
            raise MigrationError("schema-7 definition set is invalid")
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
            objects: dict[str, sqlite3.Row] = {}
            for row in rows:
                name = row["name"]
                if type(name) is not str or name in objects:
                    raise MigrationError("schema-7 object set is invalid")
                objects[name] = row
            if frozenset(objects) != required_names:
                raise MigrationError("schema-7 object set is incomplete")

            for name, row in objects.items():
                expected_type = (
                    "table"
                    if name in _SCHEMA7_REQUIRED_TABLE_NAMES
                    else "index"
                    if name in _SCHEMA7_REQUIRED_INDEX_NAMES
                    else "trigger"
                )
                definition = row["sql"]
                if (
                    row["type"] != expected_type
                    or type(row["tbl_name"]) is not str
                    or type(definition) is not str
                    or _canonical_schema_sql(definition)
                    != expected_definitions[name]
                ):
                    raise MigrationError("schema-7 schema object differs")

            reserved_event_trigger = objects[
                "trg_harness_events_schema7_reserved_insert_guard"
            ]["sql"]
            if (
                type(reserved_event_trigger) is not str
                or re.search(
                    r"\bharness_schema7_event_write_allowed\s*\(\s*\)",
                    reserved_event_trigger,
                    re.IGNORECASE,
                )
                is None
            ):
                raise MigrationError("schema-7 reserved event write gate is absent")

            owned_rows = connection.execute(
                """
                SELECT name, type, tbl_name, sql
                FROM sqlite_schema
                WHERE (type = 'table' AND (
                        name GLOB 'task_capability_*'
                     OR name GLOB 'task_authorization_*'
                     OR name GLOB 'authority_*'
                     OR name GLOB 'principal_binding_*'
                     OR name GLOB 'containment_*'
                     OR name GLOB 'tool_*'))
                   OR (type IN ('index','trigger','view') AND (
                        name GLOB 'idx_task_capability_*'
                     OR name GLOB 'ux_task_capability_*'
                     OR name GLOB 'trg_task_capability_*'
                     OR name GLOB 'idx_task_authorization_*'
                     OR name GLOB 'ux_task_authorization_*'
                     OR name GLOB 'trg_task_authorization_*'
                     OR name GLOB 'idx_authority_*'
                     OR name GLOB 'ux_authority_*'
                     OR name GLOB 'trg_authority_*'
                     OR name GLOB 'idx_principal_binding_*'
                     OR name GLOB 'ux_principal_binding_*'
                     OR name GLOB 'trg_principal_binding_*'
                     OR name GLOB 'idx_containment_*'
                     OR name GLOB 'ux_containment_*'
                     OR name GLOB 'trg_containment_*'
                     OR name GLOB 'idx_tool_*'
                     OR name GLOB 'ux_tool_*'
                     OR name GLOB 'trg_tool_*'
                     OR name = 'trg_harness_events_schema7_reserved_insert_guard'))
                """
            ).fetchall()
            for row in owned_rows:
                name = row["name"]
                if type(name) is not str:
                    raise MigrationError("schema-7 owned object name is invalid")
                if name.startswith("sqlite_autoindex_"):
                    continue
                if name not in required_names:
                    raise MigrationError("schema-7 has an unexpected owned object")

            gate_probe = connection.execute(
                "SELECT harness_schema7_event_write_allowed() AS allowed"
            ).fetchone()
            if gate_probe is None or gate_probe["allowed"] != 0:
                raise MigrationError("schema-7 reserved event write gate is open")

            if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                raise MigrationError("schema-7 foreign-key enforcement is disabled")
            if verify_persisted_rows:
                if connection.execute("PRAGMA foreign_key_check").fetchall():
                    raise MigrationError("schema-7 foreign-key readiness failed")
                self._verify_schema7_persisted_rows(connection)
            else:
                for table_name in sorted(_SCHEMA7_REQUIRED_TABLE_NAMES):
                    if connection.execute(
                        f'PRAGMA foreign_key_check("{table_name}")'
                    ).fetchall():
                        raise MigrationError("schema-7 migration foreign-key check failed")
        except MigrationError:
            raise
        except (KeyError, IndexError, TypeError, ValueError, sqlite3.Error) as exc:
            raise MigrationError("schema-7 readiness inspection failed") from exc

    def _verify_schema7_persisted_rows(
        self,
        connection: sqlite3.Connection,
    ) -> None:
        """Perform bounded cross-row checks not expressible by SQLite FKs."""

        # Every schema-7 source event has exactly one same-task source row.
        source_queries = {
            "authority.lifecycle_transitioned": """
                SELECT event_id FROM task_capability_transitions
                WHERE event_id = event.event_id AND event_sequence = event.sequence
                  AND operation_task_id = event.task_id
            """,
            "authority.principal_binding_observed": """
                SELECT event_id FROM principal_binding_observations
                WHERE event_id = event.event_id AND event_sequence = event.sequence
                  AND operation_task_id = event.task_id
            """,
            "authority.evidence_observed": """
                SELECT event_id FROM authority_evidence_observations
                WHERE event_id = event.event_id AND event_sequence = event.sequence
                  AND operation_task_id = event.task_id
            """,
            "authority.block_recorded": """
                SELECT event_id FROM authority_block_audits
                WHERE event_id = event.event_id AND event_sequence = event.sequence
            """,
            "authority.containment_requested": """
                SELECT event_id FROM containment_requests
                WHERE event_id = event.event_id AND event_sequence = event.sequence
                  AND operation_task_id = event.task_id
            """,
            "tool.invocation_transitioned": """
                SELECT harness_event_id FROM tool_invocation_transitions
                WHERE harness_event_id = event.event_id
                  AND harness_event_sequence = event.sequence
                  AND operation_task_id = event.task_id
            """,
        }
        for event_type, source_query in source_queries.items():
            if connection.execute(
                f"""
                SELECT 1
                FROM harness_events AS event
                WHERE event.event_type = ?
                  AND NOT EXISTS ({source_query})
                LIMIT 1
                """,
                (event_type,),
            ).fetchone() is not None:
                raise MigrationError("schema-7 reserved event is orphaned")

        # The append-only families must retain contiguous zero-based ordinals.
        ordinal_families = (
            ("task_capability_transitions", "lease_family_id", "head_ordinal"),
            ("authority_expiry_observations", "lease_family_id", "observation_ordinal"),
            ("authority_evidence_observations", "evidence_id_sha256", "evidence_ordinal"),
            ("principal_binding_observations", "lease_family_id", "observation_ordinal"),
            ("tool_invocation_transitions", "invocation_id", "ordinal"),
        )
        for table, family, ordinal in ordinal_families:
            if connection.execute(
                f"""
                SELECT 1 FROM {table}
                GROUP BY {family}
                HAVING min({ordinal}) <> 0
                    OR max({ordinal}) <> count(*) - 1
                LIMIT 1
                """
            ).fetchone() is not None:
                raise MigrationError("schema-7 append-only ordinal chain differs")

        # Tool transition parent_event_id is the immutable Harness-event
        # envelope field (the transition table intentionally has no duplicate
        # column).  Reconstruct and verify the contiguous same-invocation
        # event chain on every reopen.
        if connection.execute(
            """
            WITH ordered AS (
                SELECT
                    transition.invocation_id,
                    transition.ordinal,
                    event.event_id,
                    event.parent_event_id,
                    lag(event.event_id) OVER (
                        PARTITION BY transition.invocation_id
                        ORDER BY transition.ordinal
                    ) AS previous_event_id
                FROM tool_invocation_transitions AS transition
                JOIN harness_events AS event
                  ON event.event_id = transition.harness_event_id
                 AND event.sequence = transition.harness_event_sequence
                 AND event.task_id = transition.operation_task_id
            )
            SELECT 1 FROM ordered
            WHERE (ordinal = 0 AND parent_event_id IS NOT NULL)
               OR (ordinal > 0 AND (
                    parent_event_id IS NULL OR previous_event_id IS NULL
                    OR parent_event_id <> previous_event_id
               ))
            LIMIT 1
            """
        ).fetchone() is not None:
            raise MigrationError("schema-7 Tool event parent chain differs")

        # Readers accept the frozen 1..1260 compatibility window and the exact
        # per-row equation.  The replacement-E1 writer remains fixed at 660.
        if connection.execute(
            """
            SELECT 1 FROM tool_dispatch_claims
            WHERE claim_seconds < 1 OR claim_seconds > 1260
               OR dispatch_claim_expires_at
                    <> harness_add_seconds(claimed_at, claim_seconds)
            LIMIT 1
            """
        ).fetchone() is not None:
            raise MigrationError("schema-7 dispatch claim equation differs")

        # Reconstruct the monotonic trusted-time chain from every persisted
        # authority-time-bearing fact.  Several subordinate facts may share a
        # version, but their complete four-tuple must be byte-identical.
        time_sources = (
            (
                "task_capability_transitions",
                "source_now",
                "authority_time_high_water_before",
                "effective_authority_at",
                "authority_time_high_water_after",
                "authority_time_version",
                None,
            ),
            (
                "authority_receipts",
                "source_now",
                "authority_time_high_water_before",
                "effective_authority_at",
                "authority_time_high_water_after",
                "authority_time_version",
                None,
            ),
            (
                "authority_expiry_observations",
                "source_now",
                "authority_time_high_water_before",
                "effective_authority_at",
                "authority_time_high_water_after",
                "authority_time_version",
                None,
            ),
            (
                "authority_evidence_observations",
                "source_now",
                "authority_time_high_water_before",
                "effective_authority_at",
                "authority_time_high_water_after",
                "authority_time_version",
                None,
            ),
            (
                "principal_binding_observations",
                "source_now",
                "authority_time_high_water_before",
                "effective_authority_at",
                "authority_time_high_water_after",
                "authority_time_version",
                None,
            ),
            (
                "task_authorization_decisions",
                "source_now",
                "authority_time_high_water_before",
                "effective_authority_at",
                "authority_time_high_water_after",
                "authority_time_version",
                None,
            ),
            (
                "authority_block_audits",
                "source_now",
                "authority_time_high_water_before",
                "effective_authority_at",
                "authority_time_high_water_after",
                "authority_time_version",
                None,
            ),
            (
                "containment_requests",
                "source_now",
                "authority_time_high_water_before",
                "effective_authority_at",
                "authority_time_high_water_after",
                "authority_time_version",
                None,
            ),
            (
                "tool_invocation_transitions",
                "claim_source_now",
                "claim_high_water_before",
                "claim_effective_at",
                "claim_high_water_after",
                "claim_authority_time_version",
                "claim_authority_time_version IS NOT NULL",
            ),
        )
        tuples_by_version: dict[int, tuple[str, str, str, str]] = {}
        for (
            table,
            source_column,
            before_column,
            effective_column,
            after_column,
            version_column,
            predicate,
        ) in time_sources:
            where = "" if predicate is None else f" WHERE {predicate}"
            rows = connection.execute(
                f"""
                SELECT {source_column} AS source_now,
                       {before_column} AS high_water_before,
                       {effective_column} AS effective_at,
                       {after_column} AS high_water_after,
                       {version_column} AS authority_version
                FROM {table}{where}
                """
            ).fetchall()
            for row in rows:
                if (
                    type(row["source_now"]) is not str
                    or type(row["high_water_before"]) is not str
                    or type(row["effective_at"]) is not str
                    or type(row["high_water_after"]) is not str
                    or type(row["authority_version"]) is not int
                    or row["authority_version"] < 1
                ):
                    raise MigrationError("schema-7 authority-time tuple is invalid")
                value = (
                    row["source_now"],
                    row["high_water_before"],
                    row["effective_at"],
                    row["high_water_after"],
                )
                prior = tuples_by_version.setdefault(row["authority_version"], value)
                if prior != value:
                    raise MigrationError("schema-7 authority-time version forked")

        high_water_row = connection.execute(
            """
            SELECT high_water_at, last_fact_kind, last_fact_id,
                   last_fact_sha256, version
            FROM authority_time_high_water WHERE singleton = 1
            """
        ).fetchone()
        if not tuples_by_version:
            if high_water_row is not None:
                raise MigrationError("schema-7 high-water mark has no source fact")
        else:
            versions = sorted(tuples_by_version)
            if versions != list(range(1, versions[-1] + 1)):
                raise MigrationError("schema-7 authority-time version chain has a gap")
            previous_after: str | None = None
            for version in versions:
                source, before, effective, after = tuples_by_version[version]
                try:
                    expected = capture_authority_time(
                        source,
                        high_water_before=previous_after,
                        previous_version=version - 1,
                    )
                except ValidationError as exc:
                    raise MigrationError(
                        "schema-7 authority-time edge is invalid"
                    ) from exc
                if (
                    expected.authority_time_high_water_before != before
                    or expected.effective_authority_at != effective
                    or expected.authority_time_high_water_after != after
                    or expected.authority_time_version != version
                ):
                    raise MigrationError("schema-7 authority-time edge differs")
                previous_after = after
            if (
                high_water_row is None
                or high_water_row["version"] != versions[-1]
                or high_water_row["high_water_at"] != previous_after
            ):
                raise MigrationError("schema-7 high-water projection differs")
            fact_sources = {
                "receipt": (
                    "authority_receipts", "receipt_id", "receipt_sha256",
                    "authority_time_version",
                ),
                "expiry_observation": (
                    "authority_expiry_observations",
                    "observation_id",
                    "observation_sha256",
                    "authority_time_version",
                ),
                "authorization_decision": (
                    "task_authorization_decisions",
                    "authorization_id",
                    "authorization_sha256",
                    "authority_time_version",
                ),
                "evidence_observation": (
                    "authority_evidence_observations",
                    "observation_id",
                    "observation_sha256",
                    "authority_time_version",
                ),
                "principal_binding_observation": (
                    "principal_binding_observations",
                    "observation_id",
                    "observation_sha256",
                    "authority_time_version",
                ),
                "authority_block_audit": (
                    "authority_block_audits",
                    "audit_id",
                    "record_sha256",
                    "authority_time_version",
                ),
                "containment_request": (
                    "containment_requests",
                    "request_id",
                    "request_sha256",
                    "authority_time_version",
                ),
                "tool_transition": (
                    "tool_invocation_transitions",
                    "transition_id",
                    "transition_sha256",
                    "claim_authority_time_version",
                ),
            }
            source = fact_sources.get(str(high_water_row["last_fact_kind"]))
            if source is None:
                raise MigrationError("schema-7 high-water fact kind is invalid")
            fact_table, fact_id_column, fact_sha_column, fact_version_column = source
            if connection.execute(
                f"""
                SELECT 1 FROM {fact_table}
                WHERE {fact_id_column} = ? AND {fact_sha_column} = ?
                  AND {fact_version_column} = ?
                LIMIT 1
                """,
                (
                    high_water_row["last_fact_id"],
                    high_water_row["last_fact_sha256"],
                    high_water_row["version"],
                ),
            ).fetchone() is None:
                raise MigrationError("schema-7 high-water fact is unreachable")

        # Reconstruct the authority lease/receipt/transition/head DAG before
        # validating subordinate observations.  Keeping this call in the
        # reopen path is important: SQLite triggers enforce shape and FK
        # ownership, while the typed reconstruction enforces digest, CAS,
        # classifier, result-head, and lifecycle-event parity.
        self._verify_schema7_lifecycle_rows(connection)
        self._verify_schema7_observation_rows(connection)
        self._verify_schema7_block_rows(connection)

        self._verify_schema7_containment_rows(connection)

        # Reconstruct every Tool projection from its immutable transition/event,
        # authorization/admission, outcome, and claim rows.  This is intentionally
        # last: all generic ordinal/time-chain checks above provide the bounded
        # prerequisites used by the typed reconstruction.
        invocation_rows = connection.execute(
            "SELECT invocation_id FROM tool_invocations ORDER BY invocation_id"
        ).fetchall()
        for invocation_row in invocation_rows:
            try:
                response = self._schema7_load_tool_response(
                    connection, str(invocation_row["invocation_id"])
                )
            except (StorageError, ValidationError, KeyError, TypeError, ValueError) as exc:
                raise MigrationError(
                    "schema-7 Tool history reconstruction failed"
                ) from exc
            if response is None:
                raise MigrationError("schema-7 Tool invocation disappeared")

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
        schema7_schema_definitions: dict[str, str] | None,
    ) -> tuple[bool, bool, bool, bool, bool]:
        discovered = {migration.version: migration for migration in migrations}
        memory_migration_applied = False
        skill_migration_applied = False
        code_migration_applied = False
        code_graph_migration_applied = False
        schema7_migration_applied = False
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
                    _SCHEMA7_MIGRATION_VERSION in applied_versions
                    and schema7_schema_definitions is not None
                ):
                    # Full semantic history validation runs after the migration
                    # checksum transaction releases its write lock.
                    schema7_migration_applied = False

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
                        migration.version == _SCHEMA7_MIGRATION_VERSION
                        and migration.name == _SCHEMA7_MIGRATION_NAME
                    ):
                        if schema7_schema_definitions is None:
                            raise MigrationError(
                                "schema-7 migration definitions are unavailable"
                            )
                        self._verify_schema7_readiness(
                            transaction,
                            schema7_schema_definitions,
                            verify_persisted_rows=False,
                        )
                        schema7_migration_applied = True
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
            schema7_migration_applied,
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
        if len(ordered) >= _SCHEMA7_MIGRATION_VERSION and (
            ordered[_SCHEMA7_MIGRATION_VERSION - 1].name != _SCHEMA7_MIGRATION_NAME
        ):
            raise MigrationError(
                f"migration version {_SCHEMA7_MIGRATION_VERSION:04d} must be "
                f"named {_SCHEMA7_MIGRATION_NAME}"
            )
        return ordered

    @staticmethod
    def _execute_sql_script(connection: sqlite3.Connection, script: str) -> None:
        for statement in _sql_statements(script):
            connection.execute(statement)

    def _schema7_event_write_allowed(self) -> int:
        """Return the private connection's fail-closed reserved-event gate."""

        connection = self._connection
        if not self._schema7_event_write_gate_active or connection is None:
            return 0
        try:
            return 1 if connection.in_transaction else 0
        except sqlite3.Error:
            return 0

    @contextmanager
    def _schema7_event_write_gate(
        self,
        connection: sqlite3.Connection,
    ) -> Iterator[None]:
        """Narrowly admit one repository-owned schema-7 event insert."""

        owned_connection = self._require_connection()
        if connection is not owned_connection:
            raise StorageError("schema-7 event write gate requires the owned connection")
        if not connection.in_transaction:
            raise StorageError("schema-7 event write gate requires an active transaction")
        if self._schema7_event_write_gate_active:
            raise StorageError("schema-7 event write gate is already active")
        self._schema7_event_write_gate_active = True
        try:
            yield
        finally:
            self._schema7_event_write_gate_active = False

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

    def _insert_schema7_event(
        self,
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
        """Insert one reserved schema-7 event through the private write gate."""

        owned_connection = self._require_schema7_ready()
        if connection is not owned_connection:
            raise StorageError("schema-7 event insert requires the owned connection")
        if event_type not in _SCHEMA7_RESERVED_EVENT_TYPES:
            raise StorageError("schema-7 event insert requires a reserved event type")
        with self._schema7_event_write_gate(connection):
            return self._insert_event(
                connection,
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

    def _require_schema7_ready(self) -> sqlite3.Connection:
        connection = self._require_connection()
        if not self._schema7_repository_ready:
            raise StorageError("schema-7 repository is not initialized")
        return connection
