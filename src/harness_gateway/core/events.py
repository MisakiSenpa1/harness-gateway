"""Append-only event service and bounded canonical JSON validation."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Protocol
from uuid import UUID, uuid4

from .contracts import (
    EVENT_SCHEMA_VERSION,
    HarnessEvent,
    JsonObject,
    JsonValue,
    ValidationError,
)


MAX_EVENT_TYPE_BYTES = 128
MAX_ACTOR_BYTES = 256
MAX_TRACE_ID_BYTES = 256
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_JSON_KEY_BYTES = 512
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 4096
MAX_EVENT_QUERY_LIMIT = 1000


class _EventRepository(Protocol):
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
    ) -> HarnessEvent: ...

    def query_events(
        self,
        *,
        task_id: str | None,
        event_type: str | None,
        trace_id: str | None,
        after_sequence: int,
        limit: int,
    ) -> list[HarnessEvent]: ...


def utc_timestamp() -> str:
    """Return an RFC 3339 UTC timestamp with fixed microsecond precision."""

    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def validate_uuid(value: object, field: str) -> str:
    """Validate and return the canonical lowercase text form of a UUID."""

    if not isinstance(value, str):
        raise ValidationError(field, "must be a UUID string")
    if "\x00" in value:
        raise ValidationError(field, "must not contain NUL characters")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ValidationError(field, "must be a valid UUID") from exc
    canonical = str(parsed)
    if value.lower() != canonical:
        raise ValidationError(field, "must use canonical UUID text")
    return canonical


def validate_event_text(value: object, field: str, maximum_bytes: int) -> str:
    """Validate one nonempty, NUL-free, UTF-8-bounded event text field."""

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


def canonicalize_event_payload(payload: object) -> str:
    """Validate an event payload and serialize it as bounded canonical JSON."""

    if not isinstance(payload, Mapping):
        raise ValidationError("payload", "must be a JSON object")

    active_container_ids: set[int] = set()
    node_count = [0]

    def normalize(value: object, depth: int) -> JsonValue:
        node_count[0] += 1
        if node_count[0] > MAX_JSON_NODES:
            raise ValidationError(
                "payload", f"must contain at most {MAX_JSON_NODES} JSON values"
            )
        if depth > MAX_JSON_DEPTH:
            raise ValidationError(
                "payload", f"must be nested at most {MAX_JSON_DEPTH} levels"
            )

        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, str):
            if "\x00" in value:
                raise ValidationError(
                    "payload", "strings must not contain NUL characters"
                )
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValidationError(
                    "payload", "strings must be valid UTF-8 text"
                ) from exc
            return value
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValidationError("payload", "numbers must be finite")
            return value

        if isinstance(value, Mapping):
            identity = id(value)
            if identity in active_container_ids:
                raise ValidationError("payload", "must not contain cycles")
            active_container_ids.add(identity)
            try:
                normalized: JsonObject = {}
                for key, nested_value in value.items():
                    if not isinstance(key, str):
                        raise ValidationError("payload", "object keys must be text")
                    validate_event_text(key, "payload key", MAX_JSON_KEY_BYTES)
                    normalized[key] = normalize(nested_value, depth + 1)
                return normalized
            finally:
                active_container_ids.remove(identity)

        if isinstance(value, (list, tuple)):
            identity = id(value)
            if identity in active_container_ids:
                raise ValidationError("payload", "must not contain cycles")
            active_container_ids.add(identity)
            try:
                return [normalize(item, depth + 1) for item in value]
            finally:
                active_container_ids.remove(identity)

        raise ValidationError(
            "payload",
            "values must be JSON null, booleans, numbers, strings, arrays, or objects",
        )

    normalized_payload = normalize(payload, 0)
    try:
        payload_json = json.dumps(
            normalized_payload,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        payload_size = len(payload_json.encode("utf-8"))
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValidationError("payload", "must be serializable UTF-8 JSON") from exc
    if payload_size > MAX_PAYLOAD_BYTES:
        raise ValidationError(
            "payload", f"must serialize to at most {MAX_PAYLOAD_BYTES} UTF-8 bytes"
        )
    return payload_json


class EventLog:
    """Validated append and ordered-query API for immutable harness events."""

    def __init__(self, repository: _EventRepository) -> None:
        self._repository = repository

    def append_event(
        self,
        task_id: str,
        event_type: str,
        *,
        actor: str,
        trace_id: str,
        payload: Mapping[str, object],
        parent_event_id: str | None = None,
        schema_version: int = EVENT_SCHEMA_VERSION,
    ) -> HarnessEvent:
        task_id = validate_uuid(task_id, "task_id")
        event_type = validate_event_text(
            event_type, "event_type", MAX_EVENT_TYPE_BYTES
        )
        actor = validate_event_text(actor, "actor", MAX_ACTOR_BYTES)
        trace_id = validate_event_text(trace_id, "trace_id", MAX_TRACE_ID_BYTES)
        if parent_event_id is not None:
            parent_event_id = validate_uuid(parent_event_id, "parent_event_id")
        if (
            isinstance(schema_version, bool)
            or not isinstance(schema_version, int)
            or schema_version < 1
            or schema_version > 2_147_483_647
        ):
            raise ValidationError(
                "schema_version", "must be an integer between 1 and 2147483647"
            )
        payload_json = canonicalize_event_payload(payload)
        return self._repository.append_event(
            event_id=str(uuid4()),
            task_id=task_id,
            event_type=event_type,
            actor=actor,
            trace_id=trace_id,
            parent_event_id=parent_event_id,
            payload_json=payload_json,
            occurred_at=utc_timestamp(),
            schema_version=schema_version,
        )

    def query_events(
        self,
        *,
        task_id: str | None = None,
        event_type: str | None = None,
        trace_id: str | None = None,
        after_sequence: int = 0,
        limit: int = 100,
    ) -> list[HarnessEvent]:
        """Return events in ascending database-sequence order."""

        if task_id is not None:
            task_id = validate_uuid(task_id, "task_id")
        if event_type is not None:
            event_type = validate_event_text(
                event_type, "event_type", MAX_EVENT_TYPE_BYTES
            )
        if trace_id is not None:
            trace_id = validate_event_text(
                trace_id, "trace_id", MAX_TRACE_ID_BYTES
            )
        if (
            isinstance(after_sequence, bool)
            or not isinstance(after_sequence, int)
            or after_sequence < 0
        ):
            raise ValidationError(
                "after_sequence", "must be a nonnegative integer"
            )
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit < 1
            or limit > MAX_EVENT_QUERY_LIMIT
        ):
            raise ValidationError(
                "limit", f"must be an integer from 1 to {MAX_EVENT_QUERY_LIMIT}"
            )
        return self._repository.query_events(
            task_id=task_id,
            event_type=event_type,
            trace_id=trace_id,
            after_sequence=after_sequence,
            limit=limit,
        )
