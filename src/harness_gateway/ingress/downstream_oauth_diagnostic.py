"""Temporary bounded diagnostics for rejected downstream OAuth DCR metadata.

Candidate B invokes this pure formatter only after its actual
``POST /oauth/register`` path has rejected a request.  It neither parses for
admission nor changes a validation outcome.  The formatter deliberately
projects a fixed, non-secret subset of metadata: no raw body, URI path/query,
client identifier, client-name content, headers, tokens, codes, PKCE values,
or unknown field values can enter its result.

The deployment-only hook using this module is removed once one real DCR
rejection has identified the compatibility fix.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from urllib.parse import urlsplit


_MISSING = object()
_RELEVANT_FIELDS = (
    "redirect_uris",
    "grant_types",
    "response_types",
    "token_endpoint_auth_method",
    "client_name",
)
_MAX_TOP_LEVEL_FIELD_NAMES = 16
_MAX_FIELD_NAME_BYTES = 96
_MAX_LIST_VALUES = 8
_MAX_LITERAL_BYTES = 96
_MAX_URI_SCHEME_BYTES = 32
_MAX_URI_HOSTNAME_BYTES = 255

# Reasons are constants selected by the executed retained-parser throw site;
# they are never derived from exception text or from arbitrary request values.
_ALLOWED_REASON_IDS = frozenset(
    {
        "dcr_body_empty_or_oversize",
        "dcr_body_invalid_json_or_duplicate_field",
        "dcr_top_level_not_object",
        "redirect_uris_not_list_or_count_out_of_range",
        "redirect_uri_not_string",
        "redirect_uri_not_ascii",
        "redirect_uri_ascii_bytes_exceeded",
        "redirect_uri_invalid_port",
        "redirect_uri_policy_rejected",
        "redirect_uris_not_unique",
        "token_endpoint_auth_method_not_none",
        "grant_types_not_list",
        "grant_types_contains_unsupported_value",
        "grant_types_missing_authorization_code",
        "response_types_not_exact_code",
        "client_name_not_string",
        "client_name_empty",
        "client_name_utf8_bytes_exceeded",
        "client_name_contains_nul",
        "retained_dcr_transient_capacity_exceeded",
        "durable_registration_profile_rejected",
        "durable_registration_storage_unavailable",
        "retained_dcr_parser_rejected",
    }
)


def _json_type(value: object) -> str:
    if value is _MISSING:
        return "missing"
    if value is None:
        return "null"
    if type(value) is bool:
        return "boolean"
    if type(value) in {int, float}:
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return "non_json"


def _bounded_text(value: str, maximum_bytes: int) -> str | dict[str, int]:
    try:
        length = len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError:
        return {"utf8_bytes": -1}
    if length > maximum_bytes:
        return {"utf8_bytes": length}
    return value


def _top_level_field_names(value: Mapping[object, object]) -> list[object]:
    names: list[object] = []
    for key in value:
        if isinstance(key, str):
            names.append(_bounded_text(key, _MAX_FIELD_NAME_BYTES))
        else:
            names.append({"json_type": _json_type(key)})
    names.sort(key=lambda item: json.dumps(item, ensure_ascii=True, sort_keys=True))
    if len(names) > _MAX_TOP_LEVEL_FIELD_NAMES:
        return names[:_MAX_TOP_LEVEL_FIELD_NAMES] + [
            {"additional_field_count": len(names) - _MAX_TOP_LEVEL_FIELD_NAMES}
        ]
    return names


def _safe_literal(value: object) -> object:
    if isinstance(value, str):
        return _bounded_text(value, _MAX_LITERAL_BYTES)
    return {"json_type": _json_type(value)}


def _safe_literals(value: object) -> list[object]:
    if isinstance(value, list):
        items = [_safe_literal(item) for item in value[:_MAX_LIST_VALUES]]
        if len(value) > _MAX_LIST_VALUES:
            items.append({"additional_value_count": len(value) - _MAX_LIST_VALUES})
        return items
    if value is _MISSING:
        return []
    return [_safe_literal(value)]


def _safe_uri_origins(value: object) -> list[object]:
    if not isinstance(value, list):
        return []
    origins: list[object] = []
    for item in value[:_MAX_LIST_VALUES]:
        if not isinstance(item, str):
            origins.append({"json_type": _json_type(item)})
            continue
        try:
            parsed = urlsplit(item)
            hostname = parsed.hostname
        except ValueError:
            origins.append({"parse": "invalid"})
            continue
        origins.append(
            {
                "hostname": (
                    _bounded_text(hostname, _MAX_URI_HOSTNAME_BYTES)
                    if isinstance(hostname, str)
                    else None
                ),
                "scheme": _bounded_text(parsed.scheme, _MAX_URI_SCHEME_BYTES),
            }
        )
    if len(value) > _MAX_LIST_VALUES:
        origins.append({"additional_uri_count": len(value) - _MAX_LIST_VALUES})
    return origins


def _client_name_utf8_bytes(value: object) -> int | None:
    if not isinstance(value, str):
        return None
    try:
        return len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError:
        return -1


def format_dcr_rejection_diagnostic(value: object, reason_id: str) -> str:
    """Return one canonical, allowlisted, non-secret DCR rejection record.

    ``reason_id`` must be a trusted fixed identifier.  An unknown value is
    normalized instead of being emitted, so exception text can never leak.
    """

    metadata: Mapping[object, object]
    if isinstance(value, Mapping):
        metadata = value
    else:
        metadata = {}
    redirect_uris = metadata.get("redirect_uris", _MISSING)
    grant_types = metadata.get("grant_types", _MISSING)
    response_types = metadata.get("response_types", _MISSING)
    token_endpoint_auth_method = metadata.get(
        "token_endpoint_auth_method", _MISSING
    )
    client_name = metadata.get("client_name", _MISSING)
    reason = (
        reason_id
        if reason_id in _ALLOWED_REASON_IDS
        else "retained_dcr_parser_rejected"
    )
    record = {
        "client_name_utf8_bytes": _client_name_utf8_bytes(client_name),
        "field_types": {
            field: _json_type(metadata.get(field, _MISSING))
            for field in _RELEVANT_FIELDS
        },
        "grant_types": _safe_literals(grant_types),
        "redirect_uri_count": (
            len(redirect_uris) if isinstance(redirect_uris, list) else None
        ),
        "redirect_uri_origins": _safe_uri_origins(redirect_uris),
        "response_types": _safe_literals(response_types),
        "token_endpoint_auth_method": _safe_literal(
            token_endpoint_auth_method
        ),
        "top_level_field_names": _top_level_field_names(metadata),
    }
    return "DCR_REJECT_REASON=" + reason + " DCR_REJECT_METADATA=" + json.dumps(
        record,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
