"""Pure, shared ContextItem materializers for Context and Recovery."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone

from .contracts import (
    ContextContentType,
    ContextItem,
    ContextOmission,
    ContextOmissionReason,
    ContextProvenance,
    ContextSourceKind,
    HarnessEvent,
    MemoryContextRevision,
    SkillRegistryEntry,
    TaskRecord,
    TaskStatus,
    ValidationError,
    canonicalize_context_json,
    canonicalize_skill_context_entry,
)
from .events import (
    MAX_ACTOR_BYTES,
    MAX_EVENT_TYPE_BYTES,
    MAX_TRACE_ID_BYTES,
    validate_event_text,
    validate_uuid,
)
from .tasks import MAX_OBJECTIVE_BYTES, MAX_TITLE_BYTES, MAX_WORKSPACE_ROOT_BYTES


MAX_TIMESTAMP_BYTES = 32


def _bounded_text(value: object, field: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(field, "must be nonempty text")
    if "\x00" in value:
        raise ValidationError(field, "must not contain NUL characters")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(field, "must be valid UTF-8 text") from exc
    if len(encoded) > maximum:
        raise ValidationError(field, f"must be at most {maximum} UTF-8 bytes")
    return value


def _timestamp(value: object, field: str) -> str:
    text = _bounded_text(value, field, MAX_TIMESTAMP_BYTES)
    if not text.endswith("Z"):
        raise ValidationError(field, "must be RFC 3339 UTC text")
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError as exc:
        raise ValidationError(field, "must be valid RFC 3339 UTC text") from exc
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValidationError(field, "must be UTC")
    return text


def _workspace_root(value: object) -> str:
    text = _bounded_text(value, "workspace_root", MAX_WORKSPACE_ROOT_BYTES)
    if not os.path.isabs(text) or os.path.normpath(text) != text:
        raise ValidationError("workspace_root", "must be a normalized absolute path")
    return text


def _item(source_kind: ContextSourceKind, source_id: str, source_version: int, value: dict[str, object], *, locator: str | None = None) -> ContextItem:
    content = canonicalize_context_json(value)
    return ContextItem(
        provenance=ContextProvenance(
            source_kind=source_kind,
            source_id=source_id,
            source_version=source_version,
            source_locator=locator,
            content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        ),
        content_type=ContextContentType.CANONICAL_JSON,
        content=content,
    )


def task_context_item(task: TaskRecord) -> ContextItem:
    """Materialize the canonical task item used by all packet schemas."""

    if not isinstance(task, TaskRecord):
        raise ValidationError("task", "must be a TaskRecord")
    task_id = validate_uuid(task.task_id, "task_id")
    root = _workspace_root(task.workspace_root)
    if not isinstance(task.status, TaskStatus):
        raise ValidationError("status", "must be a TaskStatus")
    if isinstance(task.version, bool) or not isinstance(task.version, int) or task.version < 0:
        raise ValidationError("version", "must be a nonnegative integer")
    return _item(
        ContextSourceKind.TASK,
        task_id,
        task.version,
        {
            "created_at": _timestamp(task.created_at, "created_at"),
            "objective": _bounded_text(task.objective, "objective", MAX_OBJECTIVE_BYTES),
            "parent_task_id": (None if task.parent_task_id is None else validate_uuid(task.parent_task_id, "parent_task_id")),
            "status": task.status.value,
            "task_id": task_id,
            "title": _bounded_text(task.title, "title", MAX_TITLE_BYTES),
            "updated_at": _timestamp(task.updated_at, "updated_at"),
            "version": task.version,
            "workspace_root": root,
        },
    )


def event_context_item(event: HarnessEvent, requested_task_id: str) -> ContextItem:
    """Materialize one canonical event item without selecting or fitting."""

    if not isinstance(event, HarnessEvent):
        raise ValidationError("event", "must be a HarnessEvent")
    task_id = validate_uuid(requested_task_id, "task_id")
    if validate_uuid(event.task_id, "event.task_id") != task_id:
        raise ValidationError("event.task_id", "must match the requested task")
    if isinstance(event.sequence, bool) or not isinstance(event.sequence, int) or event.sequence < 1:
        raise ValidationError("event.sequence", "must be positive")
    event_id = validate_uuid(event.event_id, "event_id")
    event_type = validate_event_text(event.event_type, "event_type", MAX_EVENT_TYPE_BYTES)
    actor = validate_event_text(event.actor, "actor", MAX_ACTOR_BYTES)
    trace_id = validate_event_text(event.trace_id, "trace_id", MAX_TRACE_ID_BYTES)
    parent = None if event.parent_event_id is None else validate_uuid(event.parent_event_id, "parent_event_id")
    payload = event.payload
    occurred_at = _timestamp(event.occurred_at, "occurred_at")
    if isinstance(event.schema_version, bool) or not isinstance(event.schema_version, int) or event.schema_version < 1:
        raise ValidationError("schema_version", "must be a positive integer")
    return _item(
        ContextSourceKind.EVENT,
        event_id,
        event.sequence,
        {
            "actor": actor,
            "event_id": event_id,
            "event_type": event_type,
            "occurred_at": occurred_at,
            "parent_event_id": parent,
            "payload": payload,
            "schema_version": event.schema_version,
            "sequence": event.sequence,
            "task_id": task_id,
            "trace_id": trace_id,
        },
    )


def memory_context_item(revision: MemoryContextRevision) -> ContextItem:
    if not isinstance(revision, MemoryContextRevision):
        raise ValidationError("revision", "must be a MemoryContextRevision")
    content = revision.canonical_json
    return _item(ContextSourceKind.MEMORY, revision.memory_id, revision.version, json_value(content),)


def json_value(canonical_json: str) -> dict[str, object]:
    """Decode an already validated canonical object for the shared item helper."""

    import json

    value = json.loads(canonical_json)
    if not isinstance(value, dict):
        raise ValidationError("context_json", "must be a canonical object")
    return value


def skill_context_item(entry: SkillRegistryEntry) -> ContextItem:
    if not isinstance(entry, SkillRegistryEntry):
        raise ValidationError("entry", "must be a SkillRegistryEntry")
    descriptor = entry.descriptor
    return _item(
        ContextSourceKind.SKILL,
        entry.source_observation_id,
        descriptor.metadata_schema_version,
        json_value(canonicalize_skill_context_entry(entry)),
        locator=descriptor.source_relative_path,
    )


def event_omission(reason: ContextOmissionReason, count: int, event: HarnessEvent, *, position: int | None = None) -> ContextOmission:
    return ContextOmission(
        source_kind=ContextSourceKind.EVENT,
        reason=reason,
        omitted_item_count=count,
        first_omitted_source_id=event.event_id,
        first_omitted_source_version=event.sequence,
        first_omitted_position=position,
    )


def memory_omission(reason: ContextOmissionReason, count: int, revision: MemoryContextRevision, position: int) -> ContextOmission:
    return ContextOmission(
        source_kind=ContextSourceKind.MEMORY,
        reason=reason,
        omitted_item_count=count,
        first_omitted_source_id=revision.memory_id,
        first_omitted_source_version=revision.version,
        first_omitted_position=position,
    )


def skill_omission(reason: ContextOmissionReason, count: int, entry: SkillRegistryEntry, position: int) -> ContextOmission:
    return ContextOmission(
        source_kind=ContextSourceKind.SKILL,
        reason=reason,
        omitted_item_count=count,
        first_omitted_source_id=entry.source_observation_id,
        first_omitted_source_version=entry.descriptor.metadata_schema_version,
        first_omitted_position=position,
    )


__all__ = [
    "event_context_item",
    "event_omission",
    "memory_context_item",
    "memory_omission",
    "skill_context_item",
    "skill_omission",
    "task_context_item",
]
