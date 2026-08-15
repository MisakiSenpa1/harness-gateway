"""Append-only event service and bounded canonical JSON validation."""

from __future__ import annotations

import json
import math
import re
import unicodedata
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Protocol
from uuid import UUID, uuid4

from .contracts import (
    AdapterDispatchProof,
    AuthorityTime,
    EVENT_SCHEMA_VERSION,
    HarnessEvent,
    JsonObject,
    JsonValue,
    MAX_TASK_CAPABILITY_GRANTS,
    MAX_TOOL_ARGUMENT_BYTES,
    MAX_TOOL_ARGUMENT_VALUES,
    MAX_TOOL_NAME_BYTES,
    MAX_TOOL_RESULT_BYTES,
    MAX_TOOL_RESULT_ITEMS,
    ToolAdapterId,
    ToolEffect,
    ToolFailureCode,
    ToolInvocationState,
    ToolOutcomeDigestKind,
    ToolTransitionReason,
    ToolUnknownReason,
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


SCHEMA7_RESERVED_EVENT_TYPES = frozenset(
    {
        "authority.lifecycle_transitioned",
        "authority.principal_binding_observed",
        "authority.evidence_observed",
        "authority.block_recorded",
        "authority.containment_requested",
        "tool.invocation_transitioned",
    }
)

TOOL_TRANSITION_EVENT_TYPE = "tool.invocation_transitioned"
TOOL_TRANSITION_EVENT_SOURCE_KIND = "tool_invocation_transition"
TOOL_TRANSITION_EVENT_PAYLOAD_KEYS = frozenset(
    {
        "payload_schema_version",
        "event_type",
        "source_kind",
        "invocation_id",
        "operation_task_id",
        "ordinal",
        "from_state",
        "to_state",
        "reason",
        "dispatch_proof",
        "adapter_id",
        "tool_name",
        "effect",
        "arguments_sha256",
        "arguments_byte_count",
        "arguments_item_count",
        "request_sha256",
        "tool_binding_sha256",
        "required_grants_sha256",
        "required_grants_count",
        "authorization_id",
        "authorization_sha256",
        "admission_id",
        "admission_sha256",
        "outcome_sha256",
        "outcome_digest_kind",
        "outcome_schema_version",
        "result_schema_version",
        "complete_response_sha256",
        "complete_response_byte_count",
        "complete_response_item_count",
        "untrusted_fragment_sha256",
        "untrusted_fragment_byte_count",
        "protocol_code",
        "failure_code",
        "unknown_reason",
        "http_status_class",
        "upstream_session_id_sha256",
        "json_rpc_id_sha256",
        "transition_sha256",
        "claim_source_now",
        "claim_high_water_before",
        "claim_effective_at",
        "claim_high_water_after",
        "claim_authority_time_version",
    }
)

_LOWERCASE_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_FIXED_UTC_TIMESTAMP_PATTERN = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z\Z"
)
_TOOL_TERMINAL_STATES = frozenset(
    {
        ToolInvocationState.REJECTED.value,
        ToolInvocationState.CANCELLED.value,
        ToolInvocationState.TIMED_OUT.value,
        ToolInvocationState.SUCCEEDED.value,
        ToolInvocationState.TOOL_ERROR.value,
        ToolInvocationState.PROTOCOL_ERROR.value,
        ToolInvocationState.OUTCOME_UNKNOWN.value,
    }
)
_TOOL_EVENT_OUTCOME_FIELDS = frozenset(
    {
        "outcome_sha256",
        "outcome_digest_kind",
        "outcome_schema_version",
        "result_schema_version",
        "complete_response_sha256",
        "complete_response_byte_count",
        "complete_response_item_count",
        "untrusted_fragment_sha256",
        "untrusted_fragment_byte_count",
        "protocol_code",
        "failure_code",
        "unknown_reason",
        "http_status_class",
        "upstream_session_id_sha256",
        "json_rpc_id_sha256",
    }
)
_TOOL_EVENT_OBSERVATION_FIELDS = frozenset(
    {
        "result_schema_version",
        "complete_response_sha256",
        "complete_response_byte_count",
        "complete_response_item_count",
        "untrusted_fragment_sha256",
        "untrusted_fragment_byte_count",
        "protocol_code",
        "http_status_class",
        "upstream_session_id_sha256",
        "json_rpc_id_sha256",
    }
)
_TOOL_EVENT_EDGE_MATRIX = {
    (None, ToolInvocationState.PREPARED.value): (
        0,
        frozenset(
            {(ToolTransitionReason.INVOCATION_PREPARED.value, None)}
        ),
    ),
    (ToolInvocationState.PREPARED.value, ToolInvocationState.DISPATCHING.value): (
        1,
        frozenset({(ToolTransitionReason.DISPATCH_CLAIMED.value, None)}),
    ),
    (ToolInvocationState.PREPARED.value, ToolInvocationState.REJECTED.value): (
        1,
        frozenset(
            {
                (
                    ToolTransitionReason.PREDISPATCH_REJECTED.value,
                    AdapterDispatchProof.NOT_SENT.value,
                )
            }
        ),
    ),
    (ToolInvocationState.PREPARED.value, ToolInvocationState.CANCELLED.value): (
        1,
        frozenset(
            {
                (
                    ToolTransitionReason.PREDISPATCH_CANCELLED.value,
                    AdapterDispatchProof.NOT_SENT.value,
                )
            }
        ),
    ),
    (ToolInvocationState.PREPARED.value, ToolInvocationState.TIMED_OUT.value): (
        1,
        frozenset(
            {
                (
                    ToolTransitionReason.PREDISPATCH_TIMED_OUT.value,
                    AdapterDispatchProof.NOT_SENT.value,
                )
            }
        ),
    ),
    (ToolInvocationState.DISPATCHING.value, ToolInvocationState.SUCCEEDED.value): (
        2,
        frozenset(
            {
                (
                    ToolTransitionReason.RESULT_SUCCEEDED.value,
                    AdapterDispatchProof.COMPLETE_RESULT.value,
                ),
                (
                    ToolTransitionReason.SESSION_EXITED.value,
                    AdapterDispatchProof.COMPLETE_SESSION_TERMINAL.value,
                ),
            }
        ),
    ),
    (ToolInvocationState.DISPATCHING.value, ToolInvocationState.TOOL_ERROR.value): (
        2,
        frozenset(
            {
                (
                    ToolTransitionReason.RESULT_TOOL_ERROR.value,
                    AdapterDispatchProof.COMPLETE_RESULT.value,
                ),
                (
                    ToolTransitionReason.SESSION_KILLED.value,
                    AdapterDispatchProof.COMPLETE_SESSION_TERMINAL.value,
                ),
            }
        ),
    ),
    (ToolInvocationState.DISPATCHING.value, ToolInvocationState.PROTOCOL_ERROR.value): (
        2,
        frozenset(
            {
                (
                    ToolTransitionReason.PROTOCOL_NONEXECUTION.value,
                    AdapterDispatchProof.COMPLETE_NONEXECUTION.value,
                )
            }
        ),
    ),
    (ToolInvocationState.DISPATCHING.value, ToolInvocationState.OUTCOME_UNKNOWN.value): (
        2,
        frozenset(
            {
                (
                    ToolTransitionReason.DISPATCH_OUTCOME_AMBIGUOUS.value,
                    AdapterDispatchProof.AMBIGUOUS.value,
                )
            }
        ),
    ),
}

_TOOL_EVENT_UNKNOWN_FAILURE_MATRIX = {
    ToolUnknownReason.CRASH_AFTER_DISPATCH.value: (
        ToolFailureCode.INTERNAL_BOUNDED_ERROR.value
    ),
    ToolUnknownReason.CONNECTION_LOST_AFTER_DISPATCH.value: (
        ToolFailureCode.PROTOCOL_ERROR.value
    ),
    ToolUnknownReason.RESPONSE_TIMEOUT.value: ToolFailureCode.PROTOCOL_ERROR.value,
    ToolUnknownReason.CANCEL_UNCONFIRMED.value: ToolFailureCode.PROTOCOL_ERROR.value,
    ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH.value: (
        ToolFailureCode.RESPONSE_MALFORMED.value
    ),
    ToolUnknownReason.RESPONSE_OVERSIZE_AFTER_DISPATCH.value: (
        ToolFailureCode.RESULT_TOO_LARGE.value
    ),
    ToolUnknownReason.UPSTREAM_AMBIGUOUS_ERROR.value: (
        ToolFailureCode.PROTOCOL_ERROR.value
    ),
    ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH.value: (
        ToolFailureCode.SESSION_INVALID.value
    ),
    ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH.value: (
        ToolFailureCode.CATALOG_DRIFT.value
    ),
    ToolUnknownReason.TERMINAL_PERSISTENCE_FAILED.value: (
        ToolFailureCode.STORAGE_UNAVAILABLE.value
    ),
    ToolUnknownReason.DISPATCH_CLAIM_EXPIRED.value: (
        ToolFailureCode.INTERNAL_BOUNDED_ERROR.value
    ),
    ToolUnknownReason.INPUT_REQUIRED_UNSUPPORTED.value: (
        ToolFailureCode.INPUT_REQUIRED_UNSUPPORTED.value
    ),
}

_TOOL_EVENT_DIGEST_KIND_FIELDS = {
    ToolOutcomeDigestKind.NONE.value: (frozenset(), frozenset()),
    ToolOutcomeDigestKind.NORMALIZED_RESULT.value: (
        frozenset(
            {
                "result_schema_version",
                "complete_response_sha256",
                "complete_response_byte_count",
                "complete_response_item_count",
            }
        ),
        frozenset(
            {
                "http_status_class",
                "upstream_session_id_sha256",
                "json_rpc_id_sha256",
            }
        ),
    ),
    ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR.value: (
        frozenset(
            {
                "complete_response_sha256",
                "complete_response_byte_count",
                "protocol_code",
                "http_status_class",
                "json_rpc_id_sha256",
            }
        ),
        frozenset({"upstream_session_id_sha256"}),
    ),
    ToolOutcomeDigestKind.NORMALIZED_HTTP_NONEXECUTION.value: (
        frozenset(
            {
                "complete_response_sha256",
                "complete_response_byte_count",
                "http_status_class",
            }
        ),
        frozenset(),
    ),
    ToolOutcomeDigestKind.UNSUPPORTED_COMPLETE_RESULT.value: (
        frozenset(
            {
                "complete_response_sha256",
                "complete_response_byte_count",
                "complete_response_item_count",
                "http_status_class",
                "json_rpc_id_sha256",
            }
        ),
        frozenset({"upstream_session_id_sha256"}),
    ),
    ToolOutcomeDigestKind.UNTRUSTED_RESPONSE_FRAGMENT.value: (
        frozenset(
            {
                "untrusted_fragment_sha256",
                "untrusted_fragment_byte_count",
            }
        ),
        frozenset(),
    ),
    ToolOutcomeDigestKind.SESSION_TERMINAL.value: (
        frozenset(
            {
                "complete_response_sha256",
                "complete_response_byte_count",
                "upstream_session_id_sha256",
            }
        ),
        frozenset(),
    ),
}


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
    if value != canonical:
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


def _tool_event_text(
    payload: Mapping[str, object],
    key: str,
    *,
    maximum_bytes: int,
) -> str:
    value = payload[key]
    if (
        type(value) is not str
        or not value.strip()
        or "\x00" in value
        or unicodedata.normalize("NFC", value) != value
    ):
        raise ValidationError(f"payload.{key}", "must be canonical nonempty text")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValidationError(
            f"payload.{key}", "must be valid UTF-8 text"
        ) from exc
    if size > maximum_bytes:
        raise ValidationError(
            f"payload.{key}", f"must be at most {maximum_bytes} UTF-8 bytes"
        )
    return value


def _tool_event_uuid(
    payload: Mapping[str, object], key: str, *, nullable: bool = False
) -> str | None:
    value = payload[key]
    if value is None and nullable:
        return None
    return validate_uuid(value, f"payload.{key}")


def _tool_event_sha256(
    payload: Mapping[str, object], key: str, *, nullable: bool = False
) -> str | None:
    value = payload[key]
    if value is None and nullable:
        return None
    if type(value) is not str or _LOWERCASE_SHA256_PATTERN.fullmatch(value) is None:
        raise ValidationError(
            f"payload.{key}", "must be a lowercase SHA-256 digest"
        )
    return value


def _tool_event_integer(
    payload: Mapping[str, object],
    key: str,
    *,
    minimum: int,
    maximum: int | None = None,
    nullable: bool = False,
) -> int | None:
    value = payload[key]
    if value is None and nullable:
        return None
    if type(value) is not int or value < minimum or (
        maximum is not None and value > maximum
    ):
        upper = "" if maximum is None else f" and at most {maximum}"
        raise ValidationError(
            f"payload.{key}", f"must be an integer of at least {minimum}{upper}"
        )
    return value


def _tool_event_enum(
    payload: Mapping[str, object],
    key: str,
    enum_type: type[ToolAdapterId]
    | type[ToolEffect]
    | type[ToolInvocationState]
    | type[ToolTransitionReason]
    | type[AdapterDispatchProof]
    | type[ToolOutcomeDigestKind]
    | type[ToolFailureCode]
    | type[ToolUnknownReason],
    *,
    nullable: bool = False,
) -> str | None:
    value = payload[key]
    if value is None and nullable:
        return None
    if type(value) is not str:
        raise ValidationError(f"payload.{key}", "must be a finite string value")
    try:
        enum_type(value)
    except ValueError as exc:
        raise ValidationError(
            f"payload.{key}", "must be a finite string value"
        ) from exc
    return value


def _validate_tool_event_observation_fields(
    payload: Mapping[str, object],
    *,
    adapter_id: str,
    digest_kind: str,
) -> None:
    required, optional = _TOOL_EVENT_DIGEST_KIND_FIELDS[digest_kind]
    if digest_kind == ToolOutcomeDigestKind.NORMALIZED_RESULT.value:
        if adapter_id == ToolAdapterId.OFFLINE_FAKE.value:
            optional = frozenset()
        else:
            required = required | frozenset(
                {"http_status_class", "json_rpc_id_sha256"}
            )
            optional = frozenset({"upstream_session_id_sha256"})

    for key in _TOOL_EVENT_OBSERVATION_FIELDS:
        value = payload[key]
        if key in required and value is None:
            raise ValidationError(
                f"payload.{key}", f"is required for digest kind {digest_kind}"
            )
        if key not in required and key not in optional and value is not None:
            raise ValidationError(
                f"payload.{key}", f"must be null for digest kind {digest_kind}"
            )

    if payload["result_schema_version"] is not None:
        if type(payload["result_schema_version"]) is not int or (
            payload["result_schema_version"] != 1
        ):
            raise ValidationError(
                "payload.result_schema_version", "must equal 1 when present"
            )
    for key in (
        "complete_response_sha256",
        "untrusted_fragment_sha256",
        "upstream_session_id_sha256",
        "json_rpc_id_sha256",
    ):
        _tool_event_sha256(payload, key, nullable=True)
    _tool_event_integer(
        payload,
        "complete_response_byte_count",
        minimum=1,
        maximum=MAX_TOOL_RESULT_BYTES,
        nullable=True,
    )
    _tool_event_integer(
        payload,
        "complete_response_item_count",
        minimum=0,
        maximum=MAX_TOOL_RESULT_ITEMS,
        nullable=True,
    )
    _tool_event_integer(
        payload,
        "untrusted_fragment_byte_count",
        minimum=1,
        maximum=MAX_TOOL_RESULT_BYTES,
        nullable=True,
    )
    _tool_event_integer(
        payload,
        "protocol_code",
        minimum=-(2**63),
        maximum=(2**63) - 1,
        nullable=True,
    )
    _tool_event_integer(
        payload,
        "http_status_class",
        minimum=1,
        maximum=5,
        nullable=True,
    )


def canonicalize_tool_transition_event_payload(
    payload: Mapping[str, object],
) -> str:
    """Validate and serialize the exact schema-7 Tool transition payload.

    Every one of the 45 registry keys must be present.  Nullable fields remain
    explicit JSON nulls; edge, authorization/admission, outcome, and trusted-
    time groups are checked before the generic bounded event serializer runs.
    """

    if not isinstance(payload, Mapping):
        raise ValidationError("payload", "must be a JSON object")
    keys = tuple(payload.keys())
    if any(type(key) is not str for key in keys):
        raise ValidationError("payload", "object keys must be text")
    if frozenset(keys) != TOOL_TRANSITION_EVENT_PAYLOAD_KEYS or len(keys) != len(
        TOOL_TRANSITION_EVENT_PAYLOAD_KEYS
    ):
        raise ValidationError(
            "payload", "must contain the exact schema-7 Tool transition keys"
        )
    if type(payload["payload_schema_version"]) is not int or (
        payload["payload_schema_version"] != 1
    ):
        raise ValidationError("payload.payload_schema_version", "must equal 1")
    if payload["event_type"] != TOOL_TRANSITION_EVENT_TYPE:
        raise ValidationError(
            "payload.event_type", f"must equal {TOOL_TRANSITION_EVENT_TYPE}"
        )
    if payload["source_kind"] != TOOL_TRANSITION_EVENT_SOURCE_KIND:
        raise ValidationError(
            "payload.source_kind",
            f"must equal {TOOL_TRANSITION_EVENT_SOURCE_KIND}",
        )

    _tool_event_uuid(payload, "invocation_id")
    _tool_event_uuid(payload, "operation_task_id")
    ordinal = _tool_event_integer(payload, "ordinal", minimum=0, maximum=2)
    from_state = _tool_event_enum(
        payload, "from_state", ToolInvocationState, nullable=True
    )
    to_state = _tool_event_enum(payload, "to_state", ToolInvocationState)
    reason = _tool_event_enum(payload, "reason", ToolTransitionReason)
    dispatch_proof = _tool_event_enum(
        payload, "dispatch_proof", AdapterDispatchProof, nullable=True
    )
    edge = _TOOL_EVENT_EDGE_MATRIX.get((from_state, to_state))
    if edge is None or ordinal != edge[0] or (reason, dispatch_proof) not in edge[1]:
        raise ValidationError(
            "payload.transition", "uses an invalid ordinal/state/reason/proof edge"
        )

    adapter_id = _tool_event_enum(payload, "adapter_id", ToolAdapterId)
    _tool_event_text(payload, "tool_name", maximum_bytes=MAX_TOOL_NAME_BYTES)
    _tool_event_enum(payload, "effect", ToolEffect)
    _tool_event_sha256(payload, "arguments_sha256")
    _tool_event_integer(
        payload,
        "arguments_byte_count",
        minimum=2,
        maximum=MAX_TOOL_ARGUMENT_BYTES,
    )
    _tool_event_integer(
        payload,
        "arguments_item_count",
        minimum=1,
        maximum=MAX_TOOL_ARGUMENT_VALUES,
    )
    _tool_event_sha256(payload, "request_sha256")
    _tool_event_sha256(payload, "tool_binding_sha256")
    _tool_event_sha256(payload, "required_grants_sha256")
    _tool_event_integer(
        payload,
        "required_grants_count",
        minimum=1,
        maximum=MAX_TASK_CAPABILITY_GRANTS,
    )
    _tool_event_sha256(payload, "transition_sha256")

    authorization_group = (
        payload["authorization_id"],
        payload["authorization_sha256"],
        payload["admission_id"],
        payload["admission_sha256"],
    )
    allow_edge = to_state in {
        ToolInvocationState.PREPARED.value,
        ToolInvocationState.DISPATCHING.value,
    }
    if allow_edge != all(value is not None for value in authorization_group) or (
        any(value is not None for value in authorization_group)
        and not all(value is not None for value in authorization_group)
    ):
        raise ValidationError(
            "payload.authorization_id",
            "authorization and admission pairs differ from the transition edge",
        )
    _tool_event_uuid(payload, "authorization_id", nullable=True)
    _tool_event_sha256(payload, "authorization_sha256", nullable=True)
    _tool_event_uuid(payload, "admission_id", nullable=True)
    _tool_event_sha256(payload, "admission_sha256", nullable=True)

    postdispatch_terminal = (
        from_state == ToolInvocationState.DISPATCHING.value
        and to_state in _TOOL_TERMINAL_STATES
    )
    claim_keys = (
        "claim_source_now",
        "claim_high_water_before",
        "claim_effective_at",
        "claim_high_water_after",
        "claim_authority_time_version",
    )
    claim_values = tuple(payload[key] for key in claim_keys)
    if postdispatch_terminal != all(value is not None for value in claim_values) or (
        any(value is not None for value in claim_values)
        and not all(value is not None for value in claim_values)
    ):
        raise ValidationError(
            "payload.claim_source_now",
            "claim-time fields differ from the transition edge",
        )
    if postdispatch_terminal:
        for key in claim_keys[:-1]:
            value = payload[key]
            if type(value) is not str or _FIXED_UTC_TIMESTAMP_PATTERN.fullmatch(
                value
            ) is None:
                raise ValidationError(
                    f"payload.{key}", "must be a fixed-precision UTC timestamp"
                )
        version = _tool_event_integer(
            payload, "claim_authority_time_version", minimum=1
        )
        AuthorityTime(
            source_now=payload["claim_source_now"],
            authority_time_high_water_before=payload["claim_high_water_before"],
            effective_authority_at=payload["claim_effective_at"],
            authority_time_high_water_after=payload["claim_high_water_after"],
            authority_time_version=version,
        )

    terminal = to_state in _TOOL_TERMINAL_STATES
    if not terminal:
        if any(payload[key] is not None for key in _TOOL_EVENT_OUTCOME_FIELDS):
            raise ValidationError(
                "payload.outcome_sha256",
                "outcome fields must be null for nonterminal transitions",
            )
        return canonicalize_event_payload(payload)

    _tool_event_sha256(payload, "outcome_sha256")
    digest_kind = _tool_event_enum(
        payload, "outcome_digest_kind", ToolOutcomeDigestKind
    )
    if type(payload["outcome_schema_version"]) is not int or (
        payload["outcome_schema_version"] != 1
    ):
        raise ValidationError("payload.outcome_schema_version", "must equal 1")
    failure_code = _tool_event_enum(
        payload, "failure_code", ToolFailureCode, nullable=True
    )
    unknown_reason = _tool_event_enum(
        payload, "unknown_reason", ToolUnknownReason, nullable=True
    )
    if adapter_id == ToolAdapterId.OFFLINE_FAKE.value and digest_kind not in {
        ToolOutcomeDigestKind.NONE.value,
        ToolOutcomeDigestKind.NORMALIZED_RESULT.value,
    }:
        raise ValidationError(
            "payload.outcome_digest_kind",
            "offline_fake may emit only none or normalized_result",
        )
    _validate_tool_event_observation_fields(
        payload, adapter_id=adapter_id, digest_kind=digest_kind
    )

    if from_state == ToolInvocationState.PREPARED.value:
        if (
            digest_kind != ToolOutcomeDigestKind.NONE.value
            or failure_code is None
            or unknown_reason is not None
        ):
            raise ValidationError(
                "payload.outcome_digest_kind",
                "pre-dispatch terminal outcome fields are inconsistent",
            )
        expected_failure = {
            ToolInvocationState.CANCELLED.value: (
                ToolFailureCode.REQUEST_CANCELLED_BEFORE_DISPATCH.value
            ),
            ToolInvocationState.TIMED_OUT.value: (
                ToolFailureCode.REQUEST_TIMEOUT_BEFORE_DISPATCH.value
            ),
        }.get(to_state)
        if expected_failure is not None and failure_code != expected_failure:
            raise ValidationError(
                "payload.failure_code", "does not match the pre-dispatch edge"
            )
    elif to_state == ToolInvocationState.SUCCEEDED.value:
        expected_kind = (
            ToolOutcomeDigestKind.NORMALIZED_RESULT.value
            if reason == ToolTransitionReason.RESULT_SUCCEEDED.value
            else ToolOutcomeDigestKind.SESSION_TERMINAL.value
        )
        if (
            digest_kind != expected_kind
            or failure_code is not None
            or unknown_reason is not None
        ):
            raise ValidationError(
                "payload.outcome_digest_kind", "does not match the success edge"
            )
    elif to_state == ToolInvocationState.TOOL_ERROR.value:
        expected_kind = (
            ToolOutcomeDigestKind.NORMALIZED_RESULT.value
            if reason == ToolTransitionReason.RESULT_TOOL_ERROR.value
            else ToolOutcomeDigestKind.SESSION_TERMINAL.value
        )
        expected_failure = (
            ToolFailureCode.TOOL_ERROR.value
            if reason == ToolTransitionReason.RESULT_TOOL_ERROR.value
            else ToolFailureCode.SESSION_KILLED.value
        )
        if (
            digest_kind != expected_kind
            or failure_code != expected_failure
            or unknown_reason is not None
        ):
            raise ValidationError(
                "payload.outcome_digest_kind", "does not match the Tool-error edge"
            )
    elif to_state == ToolInvocationState.PROTOCOL_ERROR.value:
        if (
            digest_kind
            not in {
                ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR.value,
                ToolOutcomeDigestKind.NORMALIZED_HTTP_NONEXECUTION.value,
            }
            or failure_code is None
            or unknown_reason is not None
        ):
            raise ValidationError(
                "payload.outcome_digest_kind", "does not match the protocol edge"
            )
    else:
        if (
            digest_kind
            not in {
                ToolOutcomeDigestKind.NONE.value,
                ToolOutcomeDigestKind.UNSUPPORTED_COMPLETE_RESULT.value,
                ToolOutcomeDigestKind.UNTRUSTED_RESPONSE_FRAGMENT.value,
            }
            or unknown_reason is None
            or failure_code != _TOOL_EVENT_UNKNOWN_FAILURE_MATRIX[unknown_reason]
        ):
            raise ValidationError(
                "payload.unknown_reason", "does not match the unknown-outcome edge"
            )

    return canonicalize_event_payload(payload)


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
        if event_type in SCHEMA7_RESERVED_EVENT_TYPES:
            raise ValidationError(
                "event_type",
                "is reserved for its storage-owned schema-7 transaction",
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
