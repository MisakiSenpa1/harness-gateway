"""Deterministic bounded schema-1/2 and explicit schema-3 context assembly."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from typing import Protocol

from .contracts import (
    CONTEXT_PACKET_SCHEMA_VERSION,
    MAX_CONTEXT_EVENT_CANDIDATES,
    MAX_CONTEXT_ITEMS,
    MAX_CONTEXT_PACKET_BYTES,
    ContextContentType,
    ContextItem,
    ContextOmission,
    ContextOmissionReason,
    ContextPacket,
    ContextPacketTooLargeError,
    ContextProvenance,
    ContextSnapshot,
    ContextSnapshotError,
    ContextSnapshotFailure,
    ContextSourceKind,
    HarnessEvent,
    MemoryContextBuildRequest,
    MemoryContextRevision,
    MemoryContextSnapshot,
    SKILL_CONTEXT_PACKET_SCHEMA_VERSION,
    SkillContextBuildRequest,
    SkillContextSnapshot,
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
    canonicalize_event_payload,
    validate_event_text,
    validate_uuid,
)
from .tasks import (
    MAX_OBJECTIVE_BYTES,
    MAX_TITLE_BYTES,
    MAX_WORKSPACE_ROOT_BYTES,
)


MAX_TIMESTAMP_BYTES = 32

_OMISSION_REASON_ORDER = {
    ContextOmissionReason.ITEM_LIMIT: 0,
    ContextOmissionReason.BYTE_LIMIT: 1,
    ContextOmissionReason.CANDIDATE_LIMIT: 2,
}


class _ContextRepository(Protocol):
    def read_context_snapshot(self, task_id: str) -> ContextSnapshot: ...

    def read_memory_context_snapshot(
        self,
        request: MemoryContextBuildRequest,
    ) -> MemoryContextSnapshot: ...

    def read_skill_context_snapshot(
        self,
        request: SkillContextBuildRequest,
    ) -> SkillContextSnapshot: ...


def _raise_snapshot_error(
    task_id: str,
    reason: ContextSnapshotFailure,
    cause: BaseException | None = None,
) -> None:
    error = ContextSnapshotError(task_id, reason)
    if cause is None:
        raise error
    raise error from cause


def _validate_bounded_text(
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


def _validate_timestamp(value: object, field: str) -> str:
    timestamp = _validate_bounded_text(value, field, MAX_TIMESTAMP_BYTES)
    if not timestamp.endswith("Z"):
        raise ValidationError(field, "must be RFC 3339 UTC text ending in Z")
    try:
        parsed = datetime.fromisoformat(timestamp[:-1] + "+00:00")
    except ValueError as exc:
        raise ValidationError(field, "must be valid RFC 3339 UTC text") from exc
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValidationError(field, "must use UTC")
    return timestamp


def _validate_workspace_root(value: object) -> str:
    workspace_root = _validate_bounded_text(
        value,
        "workspace_root",
        MAX_WORKSPACE_ROOT_BYTES,
    )
    if (
        not os.path.isabs(workspace_root)
        or os.path.normpath(workspace_root) != workspace_root
    ):
        raise ValidationError(
            "workspace_root", "must be normalized absolute path text"
        )
    return workspace_root


def _task_value(task: object, requested_task_id: str) -> dict[str, object]:
    if not isinstance(task, TaskRecord):
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.MALFORMED_TASK,
        )
    try:
        task_id = validate_uuid(task.task_id, "task_id")
        if task_id != requested_task_id:
            raise ValidationError("task_id", "must match the requested task")
        normalized_root = _validate_workspace_root(task.workspace_root)
        title = _validate_bounded_text(task.title, "title", MAX_TITLE_BYTES)
        objective = _validate_bounded_text(
            task.objective,
            "objective",
            MAX_OBJECTIVE_BYTES,
        )
        if task.parent_task_id is not None:
            validate_uuid(task.parent_task_id, "parent_task_id")
        if not isinstance(task.status, TaskStatus):
            raise ValidationError("status", "must be a TaskStatus")
        if (
            isinstance(task.version, bool)
            or not isinstance(task.version, int)
            or task.version < 0
        ):
            raise ValidationError("version", "must be a nonnegative integer")
        created_at = _validate_timestamp(task.created_at, "created_at")
        updated_at = _validate_timestamp(task.updated_at, "updated_at")
    except ValidationError as exc:
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.MALFORMED_TASK,
            exc,
        )
    return {
        "created_at": created_at,
        "objective": objective,
        "parent_task_id": task.parent_task_id,
        "status": task.status.value,
        "task_id": task_id,
        "title": title,
        "updated_at": updated_at,
        "version": task.version,
        "workspace_root": normalized_root,
    }


def _event_reference(
    event: object,
    requested_task_id: str,
) -> tuple[str, int]:
    if not isinstance(event, HarnessEvent):
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.MALFORMED_EVENT,
        )
    try:
        event_id = validate_uuid(event.event_id, "event_id")
        event_task_id = validate_uuid(event.task_id, "event task_id")
        if event_task_id != requested_task_id:
            raise ValidationError(
                "event task_id", "must match the requested task"
            )
        if (
            isinstance(event.sequence, bool)
            or not isinstance(event.sequence, int)
            or event.sequence < 1
        ):
            raise ValidationError("event sequence", "must be a positive integer")
    except ValidationError as exc:
        reason = (
            ContextSnapshotFailure.INCONSISTENT_TASK_REFERENCE
            if isinstance(event, HarnessEvent)
            and isinstance(event.task_id, str)
            and event.task_id != requested_task_id
            else ContextSnapshotFailure.MALFORMED_EVENT
        )
        _raise_snapshot_error(requested_task_id, reason, exc)
    return event_id, event.sequence


def _event_value(event: HarnessEvent, requested_task_id: str) -> dict[str, object]:
    event_id, sequence = _event_reference(event, requested_task_id)
    try:
        event_type = validate_event_text(
            event.event_type,
            "event_type",
            MAX_EVENT_TYPE_BYTES,
        )
        actor = validate_event_text(event.actor, "actor", MAX_ACTOR_BYTES)
        trace_id = validate_event_text(
            event.trace_id,
            "trace_id",
            MAX_TRACE_ID_BYTES,
        )
        if event.parent_event_id is not None:
            validate_uuid(event.parent_event_id, "parent_event_id")
        payload = event.payload
        if canonicalize_event_payload(payload) != event.payload_json:
            raise ValidationError("payload_json", "must use canonical event JSON")
        occurred_at = _validate_timestamp(event.occurred_at, "occurred_at")
        if (
            isinstance(event.schema_version, bool)
            or not isinstance(event.schema_version, int)
            or event.schema_version < 1
            or event.schema_version > 2_147_483_647
        ):
            raise ValidationError(
                "schema_version", "must be an integer between 1 and 2147483647"
            )
    except (ValidationError, ValueError, TypeError) as exc:
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.MALFORMED_EVENT,
            exc,
        )
    return {
        "actor": actor,
        "event_id": event_id,
        "event_type": event_type,
        "occurred_at": occurred_at,
        "parent_event_id": event.parent_event_id,
        "payload": payload,
        "schema_version": event.schema_version,
        "sequence": sequence,
        "task_id": requested_task_id,
        "trace_id": trace_id,
    }


def _validate_snapshot(
    snapshot: object,
    requested_task_id: str,
) -> ContextSnapshot:
    if not isinstance(snapshot, ContextSnapshot):
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.INCONSISTENT_EVENT_ROWS,
        )
    _task_value(snapshot.task, requested_task_id)
    total = snapshot.total_event_count
    watermark = snapshot.event_watermark
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.INCONSISTENT_TOTAL,
        )
    if isinstance(watermark, bool) or not isinstance(watermark, int) or watermark < 0:
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.INCONSISTENT_WATERMARK,
        )
    if total > watermark:
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.INCONSISTENT_TOTAL,
        )
    expected_rows = min(total, MAX_CONTEXT_EVENT_CANDIDATES + 1)
    if len(snapshot.events) != expected_rows:
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.INCONSISTENT_EVENT_ROWS,
        )
    if total == 0:
        if watermark != 0:
            _raise_snapshot_error(
                requested_task_id,
                ContextSnapshotFailure.INCONSISTENT_WATERMARK,
            )
        return snapshot

    previous_sequence = 0
    for event in snapshot.events:
        _, sequence = _event_reference(event, requested_task_id)
        if sequence <= previous_sequence:
            _raise_snapshot_error(
                requested_task_id,
                ContextSnapshotFailure.INCONSISTENT_EVENT_ORDER,
            )
        previous_sequence = sequence
    if total <= MAX_CONTEXT_EVENT_CANDIDATES + 1:
        if previous_sequence != watermark:
            _raise_snapshot_error(
                requested_task_id,
                ContextSnapshotFailure.INCONSISTENT_WATERMARK,
            )
    elif previous_sequence >= watermark:
        _raise_snapshot_error(
            requested_task_id,
            ContextSnapshotFailure.INCONSISTENT_WATERMARK,
        )
    if len(snapshot.events) < total:
        remaining_count = total - len(snapshot.events)
        if previous_sequence + remaining_count > watermark:
            _raise_snapshot_error(
                requested_task_id,
                ContextSnapshotFailure.INCONSISTENT_WATERMARK,
            )
    if total > MAX_CONTEXT_EVENT_CANDIDATES:
        _event_value(
            snapshot.events[MAX_CONTEXT_EVENT_CANDIDATES],
            requested_task_id,
        )
    return snapshot


def _item(
    source_kind: ContextSourceKind,
    source_id: str,
    source_version: int,
    value: dict[str, object],
) -> ContextItem:
    content = canonicalize_context_json(value)
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return ContextItem(
        provenance=ContextProvenance(
            source_kind=source_kind,
            source_id=source_id,
            source_version=source_version,
            source_locator=None,
            content_sha256=digest,
        ),
        content_type=ContextContentType.CANONICAL_JSON,
        content=content,
    )


def _omission(
    reason: ContextOmissionReason,
    omitted_count: int,
    first_event: HarnessEvent,
    *,
    first_omitted_position: int | None = None,
) -> ContextOmission:
    return ContextOmission(
        source_kind=ContextSourceKind.EVENT,
        reason=reason,
        omitted_item_count=omitted_count,
        first_omitted_source_id=first_event.event_id,
        first_omitted_source_version=first_event.sequence,
        first_omitted_position=first_omitted_position,
    )


def _memory_item(revision: MemoryContextRevision) -> ContextItem:
    content = revision.canonical_json
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return ContextItem(
        provenance=ContextProvenance(
            source_kind=ContextSourceKind.MEMORY,
            source_id=revision.memory_id,
            source_version=revision.version,
            source_locator=None,
            content_sha256=digest,
        ),
        content_type=ContextContentType.CANONICAL_JSON,
        content=content,
    )


def _memory_omission(
    reason: ContextOmissionReason,
    omitted_count: int,
    first_revision: MemoryContextRevision,
    first_omitted_position: int,
) -> ContextOmission:
    return ContextOmission(
        source_kind=ContextSourceKind.MEMORY,
        reason=reason,
        omitted_item_count=omitted_count,
        first_omitted_source_id=first_revision.memory_id,
        first_omitted_source_version=first_revision.version,
        first_omitted_position=first_omitted_position,
    )


def _skill_item(entry: SkillRegistryEntry) -> ContextItem:
    content = canonicalize_skill_context_entry(entry)
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    descriptor = entry.descriptor
    return ContextItem(
        provenance=ContextProvenance(
            source_kind=ContextSourceKind.SKILL,
            source_id=entry.source_observation_id,
            source_version=descriptor.metadata_schema_version,
            source_locator=descriptor.source_relative_path,
            content_sha256=digest,
        ),
        content_type=ContextContentType.CANONICAL_JSON,
        content=content,
    )


def _skill_omission(
    reason: ContextOmissionReason,
    omitted_count: int,
    first_entry: SkillRegistryEntry,
    first_omitted_position: int,
) -> ContextOmission:
    return ContextOmission(
        source_kind=ContextSourceKind.SKILL,
        reason=reason,
        omitted_item_count=omitted_count,
        first_omitted_source_id=first_entry.source_observation_id,
        first_omitted_source_version=(
            first_entry.descriptor.metadata_schema_version
        ),
        first_omitted_position=first_omitted_position,
    )


def _serialized_context_item_bytes(item: ContextItem) -> int:
    value = {
        "content": item.content,
        "content_type": item.content_type.value,
        "provenance": {
            "content_sha256": item.provenance.content_sha256,
            "source_id": item.provenance.source_id,
            "source_kind": item.provenance.source_kind.value,
            "source_locator": item.provenance.source_locator,
            "source_version": item.provenance.source_version,
        },
    }
    return len(canonicalize_context_json(value).encode("utf-8"))


def _serialized_schema3_omission_bytes(omission: ContextOmission) -> int:
    value = {
        "first_omitted_position": omission.first_omitted_position,
        "first_omitted_source_id": omission.first_omitted_source_id,
        "first_omitted_source_version": omission.first_omitted_source_version,
        "omitted_item_count": omission.omitted_item_count,
        "reason": omission.reason.value,
        "source_kind": omission.source_kind.value,
    }
    return len(canonicalize_context_json(value).encode("utf-8"))


def _schema3_empty_packet_bytes(
    *,
    task_id: str,
    task_version: int,
    event_watermark: int,
) -> int:
    value = {
        "event_watermark": event_watermark,
        "items": [],
        "omissions": [],
        "packet_schema_version": SKILL_CONTEXT_PACKET_SCHEMA_VERSION,
        "packet_sha256": "0" * 64,
        "task_id": task_id,
        "task_version": task_version,
    }
    return len(canonicalize_context_json(value).encode("utf-8"))


def _array_delta(lengths: tuple[int, ...]) -> int:
    if not lengths:
        return 0
    return sum(lengths) + len(lengths) - 1


def _schema3_omissions(
    *,
    snapshot: ContextSnapshot,
    examined_events: tuple[HarnessEvent, ...],
    included_event_count: int,
    memory_revisions: tuple[MemoryContextRevision, ...],
    included_memory_count: int,
    skill_entries: tuple[SkillRegistryEntry, ...],
    included_skill_count: int,
) -> tuple[ContextOmission, ...]:
    omissions: list[ContextOmission] = []
    if included_event_count < len(examined_events):
        event_reason = (
            ContextOmissionReason.ITEM_LIMIT
            if included_event_count == MAX_CONTEXT_ITEMS - 1
            else ContextOmissionReason.BYTE_LIMIT
        )
        omissions.append(
            _omission(
                event_reason,
                len(examined_events) - included_event_count,
                examined_events[included_event_count],
                first_omitted_position=included_event_count,
            )
        )
    if snapshot.total_event_count > MAX_CONTEXT_EVENT_CANDIDATES:
        omissions.append(
            _omission(
                ContextOmissionReason.CANDIDATE_LIMIT,
                snapshot.total_event_count - MAX_CONTEXT_EVENT_CANDIDATES,
                snapshot.events[MAX_CONTEXT_EVENT_CANDIDATES],
                first_omitted_position=MAX_CONTEXT_EVENT_CANDIDATES,
            )
        )
    if included_memory_count < len(memory_revisions):
        memory_capacity = MAX_CONTEXT_ITEMS - 1 - included_event_count
        memory_reason = (
            ContextOmissionReason.ITEM_LIMIT
            if included_memory_count == memory_capacity
            else ContextOmissionReason.BYTE_LIMIT
        )
        omissions.append(
            _memory_omission(
                memory_reason,
                len(memory_revisions) - included_memory_count,
                memory_revisions[included_memory_count],
                included_memory_count,
            )
        )
    if included_skill_count < len(skill_entries):
        skill_capacity = (
            MAX_CONTEXT_ITEMS
            - 1
            - included_event_count
            - included_memory_count
        )
        skill_reason = (
            ContextOmissionReason.ITEM_LIMIT
            if included_skill_count == skill_capacity
            else ContextOmissionReason.BYTE_LIMIT
        )
        omissions.append(
            _skill_omission(
                skill_reason,
                len(skill_entries) - included_skill_count,
                skill_entries[included_skill_count],
                included_skill_count,
            )
        )
    return tuple(omissions)


def _schema3_skill_tail_tables(
    *,
    skill_items: tuple[ContextItem, ...],
    skill_entries: tuple[SkillRegistryEntry, ...],
) -> dict[tuple[int, bool], tuple[tuple[int, ...], tuple[int, ...]]]:
    """Precompute monotone exact-cost thresholds for every skill capacity."""

    item_prefix = [0]
    for item in skill_items:
        item_prefix.append(
            item_prefix[-1] + 1 + _serialized_context_item_bytes(item)
        )
    tables: dict[tuple[int, bool], tuple[tuple[int, ...], tuple[int, ...]]] = {}
    total = len(skill_items)
    for capacity in range(MAX_CONTEXT_ITEMS):
        maximum = min(total, capacity)
        for earlier_omission in (False, True):
            costs: list[int] = []
            for included in range(maximum + 1):
                cost = item_prefix[included]
                if included < total:
                    reason = (
                        ContextOmissionReason.ITEM_LIMIT
                        if included == capacity
                        else ContextOmissionReason.BYTE_LIMIT
                    )
                    omission = _skill_omission(
                        reason,
                        total - included,
                        skill_entries[included],
                        included,
                    )
                    cost += _serialized_schema3_omission_bytes(omission)
                    if earlier_omission:
                        cost += 1
                costs.append(cost)
            minimum_at_or_above: list[int] = [0] * len(costs)
            best = 2**63 - 1
            for index in range(len(costs) - 1, -1, -1):
                best = min(best, costs[index])
                minimum_at_or_above[index] = best
            tables[(capacity, earlier_omission)] = (
                tuple(costs),
                tuple(minimum_at_or_above),
            )
    return tables


def _maximum_feasible_skill_count(
    *,
    capacity: int,
    earlier_omission: bool,
    remaining_bytes: int,
    tables: dict[tuple[int, bool], tuple[tuple[int, ...], tuple[int, ...]]],
) -> int | None:
    costs, thresholds = tables[(capacity, earlier_omission)]
    low = 0
    high = len(costs) - 1
    answer: int | None = None
    while low <= high:
        middle = (low + high) // 2
        if thresholds[middle] <= remaining_bytes:
            answer = middle
            low = middle + 1
        else:
            high = middle - 1
    if answer is None:
        return None
    for included in range(len(costs) - 1, answer - 1, -1):
        if costs[included] <= remaining_bytes:
            return included
    raise AssertionError("schema-3 skill threshold lost its feasible witness")


def _ordered_omissions(
    omissions: list[ContextOmission],
) -> tuple[ContextOmission, ...]:
    return tuple(
        sorted(
            omissions,
            key=lambda omission: (
                omission.first_omitted_source_version,
                _OMISSION_REASON_ORDER[omission.reason],
            ),
        )
    )


class ContextService:
    """Build immutable task/event packets from one repository snapshot."""

    def __init__(self, repository: _ContextRepository) -> None:
        self._repository = repository

    def build_context(self, task_id: str) -> ContextPacket:
        """Return the deterministic V2.0 packet for one canonical task ID."""

        task_id = validate_uuid(task_id, "task_id")
        snapshot = _validate_snapshot(
            self._repository.read_context_snapshot(task_id),
            task_id,
        )

        task_item = _item(
            ContextSourceKind.TASK,
            task_id,
            snapshot.task.version,
            _task_value(snapshot.task, task_id),
        )
        examined_count = min(
            snapshot.total_event_count,
            MAX_CONTEXT_EVENT_CANDIDATES,
        )
        examined_events = snapshot.events[:examined_count]
        event_items = tuple(
            _item(
                ContextSourceKind.EVENT,
                event.event_id,
                event.sequence,
                _event_value(event, task_id),
            )
            for event in examined_events
        )

        initial_event_count = min(len(event_items), MAX_CONTEXT_ITEMS - 1)
        included_event_count = initial_event_count
        byte_trimmed = False

        while True:
            omissions: list[ContextOmission] = []
            if included_event_count < examined_count:
                reason = (
                    ContextOmissionReason.BYTE_LIMIT
                    if byte_trimmed
                    else ContextOmissionReason.ITEM_LIMIT
                )
                omissions.append(
                    _omission(
                        reason,
                        examined_count - included_event_count,
                        examined_events[included_event_count],
                    )
                )
            if snapshot.total_event_count > MAX_CONTEXT_EVENT_CANDIDATES:
                first_excess_event = snapshot.events[MAX_CONTEXT_EVENT_CANDIDATES]
                omissions.append(
                    _omission(
                        ContextOmissionReason.CANDIDATE_LIMIT,
                        snapshot.total_event_count - MAX_CONTEXT_EVENT_CANDIDATES,
                        first_excess_event,
                    )
                )

            try:
                return ContextPacket.create(
                    task_id=task_id,
                    task_version=snapshot.task.version,
                    event_watermark=snapshot.event_watermark,
                    items=(task_item, *event_items[:included_event_count]),
                    omissions=_ordered_omissions(omissions),
                )
            except ContextPacketTooLargeError:
                if included_event_count == 0:
                    raise
                included_event_count -= 1
                byte_trimmed = True

    def build_context_with_memory(
        self,
        request: MemoryContextBuildRequest,
    ) -> ContextPacket:
        """Return an explicit schema-2 packet from one repository snapshot."""

        if not isinstance(request, MemoryContextBuildRequest):
            raise ValidationError(
                "request", "must be MemoryContextBuildRequest"
            )
        raw_snapshot = self._repository.read_memory_context_snapshot(request)
        if not isinstance(raw_snapshot, MemoryContextSnapshot):
            raise ValidationError(
                "snapshot", "must be MemoryContextSnapshot"
            )
        if (
            raw_snapshot.operation != request.operation
            or raw_snapshot.selection != request.selection
        ):
            raise ValidationError(
                "snapshot", "must match the requested operation and selection"
            )

        task_id = request.operation.operation_task_id
        snapshot = _validate_snapshot(raw_snapshot.context, task_id)
        task_item = _item(
            ContextSourceKind.TASK,
            task_id,
            snapshot.task.version,
            _task_value(snapshot.task, task_id),
        )
        examined_event_count = min(
            snapshot.total_event_count,
            MAX_CONTEXT_EVENT_CANDIDATES,
        )
        examined_events = snapshot.events[:examined_event_count]
        event_items = tuple(
            _item(
                ContextSourceKind.EVENT,
                event.event_id,
                event.sequence,
                _event_value(event, task_id),
            )
            for event in examined_events
        )
        memory_revisions = raw_snapshot.selected_revisions
        memory_items = tuple(
            _memory_item(revision) for revision in memory_revisions
        )

        initial_event_count = min(
            examined_event_count,
            MAX_CONTEXT_ITEMS - 1,
        )
        for included_event_count in range(initial_event_count, -1, -1):
            maximum_memory_count = min(
                len(memory_items),
                MAX_CONTEXT_ITEMS - 1 - included_event_count,
            )
            for included_memory_count in range(
                maximum_memory_count,
                -1,
                -1,
            ):
                omissions: list[ContextOmission] = []
                if included_event_count < examined_event_count:
                    event_reason = (
                        ContextOmissionReason.ITEM_LIMIT
                        if (
                            included_event_count == initial_event_count
                            and initial_event_count < examined_event_count
                        )
                        else ContextOmissionReason.BYTE_LIMIT
                    )
                    omissions.append(
                        _omission(
                            event_reason,
                            examined_event_count - included_event_count,
                            examined_events[included_event_count],
                            first_omitted_position=included_event_count,
                        )
                    )
                if snapshot.total_event_count > MAX_CONTEXT_EVENT_CANDIDATES:
                    omissions.append(
                        _omission(
                            ContextOmissionReason.CANDIDATE_LIMIT,
                            snapshot.total_event_count
                            - MAX_CONTEXT_EVENT_CANDIDATES,
                            snapshot.events[MAX_CONTEXT_EVENT_CANDIDATES],
                            first_omitted_position=MAX_CONTEXT_EVENT_CANDIDATES,
                        )
                    )
                if included_memory_count < len(memory_items):
                    memory_reason = (
                        ContextOmissionReason.ITEM_LIMIT
                        if (
                            included_memory_count == maximum_memory_count
                            and maximum_memory_count < len(memory_items)
                        )
                        else ContextOmissionReason.BYTE_LIMIT
                    )
                    omissions.append(
                        _memory_omission(
                            memory_reason,
                            len(memory_items) - included_memory_count,
                            memory_revisions[included_memory_count],
                            included_memory_count,
                        )
                    )
                try:
                    return ContextPacket.create_memory_context(
                        task_id=task_id,
                        task_version=snapshot.task.version,
                        event_watermark=snapshot.event_watermark,
                        items=(
                            task_item,
                            *event_items[:included_event_count],
                            *memory_items[:included_memory_count],
                        ),
                        omissions=tuple(omissions),
                    )
                except ContextPacketTooLargeError:
                    if included_event_count == 0 and included_memory_count == 0:
                        raise

    def build_context_with_skills(
        self,
        request: SkillContextBuildRequest,
    ) -> ContextPacket:
        """Return an explicit schema-3 packet from one repository snapshot."""

        if not isinstance(request, SkillContextBuildRequest):
            raise ValidationError(
                "request",
                "must be SkillContextBuildRequest",
            )
        raw_snapshot = self._repository.read_skill_context_snapshot(request)
        if not isinstance(raw_snapshot, SkillContextSnapshot):
            raise ValidationError(
                "snapshot",
                "must be SkillContextSnapshot",
            )
        if (
            raw_snapshot.operation != request.operation
            or raw_snapshot.memory_selection != request.memory_selection
            or raw_snapshot.build_id != request.build_id
            or raw_snapshot.enabled_skill_scopes
            != request.enabled_skill_scopes
            or raw_snapshot.skill_references != request.skill_references
        ):
            raise ValidationError(
                "snapshot",
                "must match the complete schema-3 request",
            )

        task_id = request.operation.operation_task_id
        snapshot = _validate_snapshot(raw_snapshot.context, task_id)
        task_item = _item(
            ContextSourceKind.TASK,
            task_id,
            snapshot.task.version,
            _task_value(snapshot.task, task_id),
        )
        examined_event_count = min(
            snapshot.total_event_count,
            MAX_CONTEXT_EVENT_CANDIDATES,
        )
        examined_events = snapshot.events[:examined_event_count]
        event_items = tuple(
            _item(
                ContextSourceKind.EVENT,
                event.event_id,
                event.sequence,
                _event_value(event, task_id),
            )
            for event in examined_events
        )
        memory_revisions = raw_snapshot.selected_memory_revisions
        memory_items = tuple(_memory_item(revision) for revision in memory_revisions)
        skill_entries = raw_snapshot.selected_skill_entries
        skill_items = tuple(_skill_item(entry) for entry in skill_entries)

        empty_packet_bytes = _schema3_empty_packet_bytes(
            task_id=task_id,
            task_version=snapshot.task.version,
            event_watermark=snapshot.event_watermark,
        )
        task_bytes = _serialized_context_item_bytes(task_item)
        event_prefix_bytes = [0]
        for item in event_items:
            event_prefix_bytes.append(
                event_prefix_bytes[-1] + _serialized_context_item_bytes(item)
            )
        memory_prefix_bytes = [0]
        for item in memory_items:
            memory_prefix_bytes.append(
                memory_prefix_bytes[-1] + _serialized_context_item_bytes(item)
            )
        skill_tables = _schema3_skill_tail_tables(
            skill_items=skill_items,
            skill_entries=skill_entries,
        )

        maximum_event_count = min(
            examined_event_count,
            MAX_CONTEXT_ITEMS - 1,
        )
        for included_event_count in range(maximum_event_count, -1, -1):
            maximum_memory_count = min(
                len(memory_items),
                MAX_CONTEXT_ITEMS - 1 - included_event_count,
            )
            for included_memory_count in range(maximum_memory_count, -1, -1):
                prefix_items = (
                    task_item,
                    *event_items[:included_event_count],
                    *memory_items[:included_memory_count],
                )
                prefix_item_delta = (
                    task_bytes
                    + event_prefix_bytes[included_event_count]
                    + memory_prefix_bytes[included_memory_count]
                    + len(prefix_items)
                    - 1
                )
                prefix_omissions = _schema3_omissions(
                    snapshot=snapshot,
                    examined_events=examined_events,
                    included_event_count=included_event_count,
                    memory_revisions=memory_revisions,
                    included_memory_count=included_memory_count,
                    skill_entries=skill_entries,
                    included_skill_count=len(skill_entries),
                )
                prefix_omission_delta = _array_delta(
                    tuple(
                        _serialized_schema3_omission_bytes(omission)
                        for omission in prefix_omissions
                    )
                )
                remaining = (
                    MAX_CONTEXT_PACKET_BYTES
                    - empty_packet_bytes
                    - prefix_item_delta
                    - prefix_omission_delta
                )
                skill_capacity = (
                    MAX_CONTEXT_ITEMS
                    - 1
                    - included_event_count
                    - included_memory_count
                )
                included_skill_count = _maximum_feasible_skill_count(
                    capacity=skill_capacity,
                    earlier_omission=bool(prefix_omissions),
                    remaining_bytes=remaining,
                    tables=skill_tables,
                )
                if included_skill_count is None:
                    continue
                omissions = _schema3_omissions(
                    snapshot=snapshot,
                    examined_events=examined_events,
                    included_event_count=included_event_count,
                    memory_revisions=memory_revisions,
                    included_memory_count=included_memory_count,
                    skill_entries=skill_entries,
                    included_skill_count=included_skill_count,
                )
                packet = ContextPacket.create_skill_context(
                    task_id=task_id,
                    task_version=snapshot.task.version,
                    event_watermark=snapshot.event_watermark,
                    items=(
                        *prefix_items,
                        *skill_items[:included_skill_count],
                    ),
                    omissions=omissions,
                )
                expected_size = (
                    empty_packet_bytes
                    + prefix_item_delta
                    + prefix_omission_delta
                    + skill_tables[
                        (skill_capacity, bool(prefix_omissions))
                    ][0][included_skill_count]
                )
                actual_size = len(packet.canonical_json.encode("utf-8"))
                if actual_size != expected_size:
                    raise ValidationError(
                        "context_size_oracle",
                        "must match final canonical schema-3 bytes",
                    )
                return packet

        omissions = _schema3_omissions(
            snapshot=snapshot,
            examined_events=examined_events,
            included_event_count=0,
            memory_revisions=memory_revisions,
            included_memory_count=0,
            skill_entries=skill_entries,
            included_skill_count=0,
        )
        return ContextPacket.create_skill_context(
            task_id=task_id,
            task_version=snapshot.task.version,
            event_watermark=snapshot.event_watermark,
            items=(task_item,),
            omissions=omissions,
        )


__all__ = [
    "CONTEXT_PACKET_SCHEMA_VERSION",
    "ContextService",
    "MAX_CONTEXT_EVENT_CANDIDATES",
    "MAX_CONTEXT_ITEMS",
    "SKILL_CONTEXT_PACKET_SCHEMA_VERSION",
]
