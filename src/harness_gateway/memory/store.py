"""Explicit deterministic Memory Service backed by a narrow repository."""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol
from uuid import UUID, uuid4

from harness_gateway.core.contracts import (
    INITIAL_MEMORY_REVISION_VERSION,
    MAX_MEMORY_AUDIT_PAYLOAD_BYTES,
    CreateMemoryRequest,
    MemoryLookupRequest,
    MemoryProvenance,
    MemoryRecord,
    MemoryRevision,
    MemoryRevisionLookupRequest,
    MemorySearchRequest,
    MemorySearchResult,
    UpdateMemoryRequest,
    ValidationError,
    memory_content_sha256,
    memory_revision_sha256,
)
from harness_gateway.core.events import canonicalize_event_payload, utc_timestamp
from harness_gateway.memory.search import derive_memory_search_tokens


class _MemoryRepository(Protocol):
    def _create_memory_record(
        self,
        *,
        request: CreateMemoryRequest,
        record: MemoryRecord,
        revision: MemoryRevision,
        search_tokens: tuple[str, str, str, str],
        event_id: str,
        payload_json: str,
    ) -> MemoryRecord: ...

    def read_memory_record(self, request: MemoryLookupRequest) -> MemoryRecord: ...

    def read_memory_revision(
        self,
        request: MemoryRevisionLookupRequest,
    ) -> MemoryRevision: ...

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
    ) -> MemoryRecord: ...

    def search_memory_records(
        self,
        request: MemorySearchRequest,
    ) -> MemorySearchResult: ...


def _factory_uuid(factory: Callable[[], UUID | str], field: str) -> str:
    value = str(factory())
    try:
        parsed = UUID(value)
    except (AttributeError, ValueError):
        raise ValidationError(field, "factory must return a UUID") from None
    canonical = str(parsed)
    if value != canonical:
        raise ValidationError(field, "factory must return canonical UUID text")
    return canonical


def _memory_audit_payload(
    record: MemoryRecord,
    *,
    old_version: int,
    new_version: int,
    content_sha256: str,
    revision_sha256: str,
) -> str:
    payload_json = canonicalize_event_payload(
        {
            "content_sha256": content_sha256,
            "memory_id": record.memory_id,
            "new_version": new_version,
            "old_version": old_version,
            "revision_sha256": revision_sha256,
            "scope": record.scope.value,
            "scope_task_id": record.scope_task_id,
        }
    )
    if len(payload_json.encode("utf-8")) > MAX_MEMORY_AUDIT_PAYLOAD_BYTES:
        raise ValidationError(
            "memory_audit_payload",
            f"must be at most {MAX_MEMORY_AUDIT_PAYLOAD_BYTES} UTF-8 bytes",
        )
    return payload_json


class MemoryService:
    """Validated explicit create/read/update/search API for durable memory."""

    def __init__(
        self,
        repository: _MemoryRepository,
        *,
        uuid_factory: Callable[[], UUID | str] | None = None,
        clock: Callable[[], str] | None = None,
    ) -> None:
        if uuid_factory is not None and not callable(uuid_factory):
            raise ValidationError("uuid_factory", "must be callable")
        if clock is not None and not callable(clock):
            raise ValidationError("clock", "must be callable")
        self._repository = repository
        self._uuid_factory = uuid_factory
        self._clock = clock

    def _new_uuid(self, field: str) -> str:
        factory = uuid4 if self._uuid_factory is None else self._uuid_factory
        return _factory_uuid(factory, field)

    def _timestamp(self) -> str:
        clock = utc_timestamp if self._clock is None else self._clock
        return clock()

    def create_memory(self, request: CreateMemoryRequest) -> MemoryRecord:
        if not isinstance(request, CreateMemoryRequest):
            raise ValidationError("request", "must be CreateMemoryRequest")
        memory_id = self._new_uuid("memory_id")
        event_id = self._new_uuid("event_id")
        timestamp = self._timestamp()
        content_sha256 = memory_content_sha256(
            request.title,
            request.body,
            request.tags,
        )
        revision_sha256 = memory_revision_sha256(
            memory_id,
            INITIAL_MEMORY_REVISION_VERSION,
            content_sha256,
        )
        provenance = MemoryProvenance(
            origin_task_id=request.operation.operation_task_id,
            origin_event_id=request.origin_event_id,
            actor=request.operation.actor,
            source_label=request.source_label,
            created_at=timestamp,
        )
        revision = MemoryRevision(
            memory_id=memory_id,
            version=INITIAL_MEMORY_REVISION_VERSION,
            title=request.title,
            body=request.body,
            tags=request.tags,
            content_sha256=content_sha256,
            revision_sha256=revision_sha256,
            revision_created_at=timestamp,
        )
        record = MemoryRecord(
            memory_id=memory_id,
            project_root=request.operation.project_root,
            scope=request.scope,
            scope_task_id=request.scope_task_id,
            provenance=provenance,
            current_version=revision.version,
            current_title=revision.title,
            current_body=revision.body,
            current_tags=revision.tags,
            current_content_sha256=revision.content_sha256,
            current_revision_sha256=revision.revision_sha256,
            _updated_at=revision.revision_created_at,
        )
        search_tokens = derive_memory_search_tokens(
            revision.title,
            revision.body,
            revision.tags,
        )
        payload_json = _memory_audit_payload(
            record,
            old_version=0,
            new_version=revision.version,
            content_sha256=revision.content_sha256,
            revision_sha256=revision.revision_sha256,
        )
        return self._repository._create_memory_record(
            request=request,
            record=record,
            revision=revision,
            search_tokens=search_tokens,
            event_id=event_id,
            payload_json=payload_json,
        )

    def get_memory(self, request: MemoryLookupRequest) -> MemoryRecord:
        if not isinstance(request, MemoryLookupRequest):
            raise ValidationError("request", "must be MemoryLookupRequest")
        return self._repository.read_memory_record(request)

    def get_memory_revision(
        self,
        request: MemoryRevisionLookupRequest,
    ) -> MemoryRevision:
        if not isinstance(request, MemoryRevisionLookupRequest):
            raise ValidationError(
                "request",
                "must be MemoryRevisionLookupRequest",
            )
        return self._repository.read_memory_revision(request)

    def update_memory(self, request: UpdateMemoryRequest) -> MemoryRecord:
        if not isinstance(request, UpdateMemoryRequest):
            raise ValidationError("request", "must be UpdateMemoryRequest")
        new_version = request.expected_version + 1
        content_sha256 = memory_content_sha256(
            request.title,
            request.body,
            request.tags,
        )
        search_tokens = derive_memory_search_tokens(
            request.title,
            request.body,
            request.tags,
        )
        revision_sha256 = memory_revision_sha256(
            request.memory_id,
            new_version,
            content_sha256,
        )

        def audit_payload(
            current: MemoryRecord,
            revision: MemoryRevision,
        ) -> str:
            return _memory_audit_payload(
                current,
                old_version=request.expected_version,
                new_version=new_version,
                content_sha256=revision.content_sha256,
                revision_sha256=revision.revision_sha256,
            )

        return self._repository._update_memory_record(
            request=request,
            content_sha256=content_sha256,
            revision_sha256=revision_sha256,
            search_tokens=search_tokens,
            event_id_factory=lambda: self._new_uuid("event_id"),
            timestamp_factory=self._timestamp,
            audit_payload_factory=audit_payload,
        )

    def search_memory(self, request: MemorySearchRequest) -> MemorySearchResult:
        if not isinstance(request, MemorySearchRequest):
            raise ValidationError("request", "must be MemorySearchRequest")
        return self._repository.search_memory_records(request)


__all__ = ["MemoryService"]
