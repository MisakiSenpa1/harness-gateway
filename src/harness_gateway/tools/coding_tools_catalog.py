"""Strict, inert Coding Tools catalog and reviewed local policy gate."""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import dataclass, field
from decimal import Decimal, DecimalException
from enum import Enum
from importlib import resources
from types import MappingProxyType
from typing import Callable, Mapping, Protocol, Sequence, cast

from jsonschema.exceptions import SchemaError as JSONSchemaSchemaError
from jsonschema.exceptions import ValidationError as JSONSchemaValidationError
from jsonschema.validators import validator_for

from harness_gateway.core.contracts import (
    MAX_TOOL_ARGUMENT_BYTES,
    MAX_TOOL_ARGUMENT_DEPTH,
    MAX_TOOL_ARGUMENT_KEYS,
    MAX_TOOL_ARGUMENT_VALUES,
    DISPATCH_CLAIM_SECONDS,
    AuthorityResourceKind,
    TaskCapability,
    TaskCapabilityGrant,
    ToolAdapterId,
    ToolBinding,
    ToolBrokerError,
    ToolEffect,
    ToolFailureCode,
    execution_target_resource_sha256,
    operation_task_resource_sha256,
)


CODING_TOOLS_MCP_ENDPOINT = "https://mcp.oceanode.space/mcp"
CODING_TOOLS_ADAPTER_ID = "coding_tools_vps"
CODING_TOOLS_EXECUTION_TARGET_ID = "coding-tools-vps"
LEGACY_PROFILE_ID = "legacy_2025_11_25"
LEGACY_PROTOCOL_VERSION = "2025-11-25"
MODERN_PROFILE_ID = "modern_2026_07_28"
MODERN_PROTOCOL_VERSION = "2026-07-28"
REVIEWED_CODING_TOOLS_POLICY_SHA256 = (
    "e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717"
)

MAX_CATALOG_TOOLS = 256
MAX_CATALOG_PAGES = 32
MAX_CATALOG_BYTES = 4_194_304
MAX_TOOL_SCHEMA_BYTES = 262_144
MAX_SCHEMA_DEPTH = 32
MAX_SCHEMA_NODES = 16_384
MAX_CATALOG_CURSOR_BYTES = 4_096
LEGACY_CATALOG_TTL_SECONDS = 0
MAX_CATALOG_TTL_SECONDS = 300
MAX_OUTBOUND_SCOPES = 64
MAX_OUTBOUND_SCOPE_BYTES = 256

_POLICY_RESOURCE = "coding-tools-vps.policy.json"
_LOCK_RESOURCE = "coding-tools-vps.catalog.lock.json"
_TOOL_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_SERVER_INFO_META_KEY = "io.modelcontextprotocol/serverInfo"
_PROFILE_PROTOCOLS = MappingProxyType(
    {
        LEGACY_PROFILE_ID: LEGACY_PROTOCOL_VERSION,
        MODERN_PROFILE_ID: MODERN_PROTOCOL_VERSION,
    }
)
_SCHEMA_RESOLUTION_KEYS = frozenset(
    {
        "$anchor",
        "$dynamicAnchor",
        "$dynamicRef",
        "$id",
        "$recursiveAnchor",
        "$recursiveRef",
        "$ref",
        "$schema",
        "$vocabulary",
    }
)
_ANNOTATION_KEYS = frozenset(
    {
        "destructiveHint",
        "idempotentHint",
        "openWorldHint",
        "readOnlyHint",
        "title",
    }
)
_ICON_KEYS = frozenset({"mimeType", "sizes", "src", "theme"})
_PAGE_KEYS = frozenset(
    {"_meta", "cacheScope", "nextCursor", "resultType", "tools", "ttlMs"}
)
_TOOL_KEYS = frozenset(
    {
        "_meta",
        "annotations",
        "description",
        "execution",
        "icons",
        "inputSchema",
        "name",
        "outputSchema",
        "title",
    }
)


class CatalogFailure(str, Enum):
    CATALOG_UNAVAILABLE = "catalog_unavailable"
    CATALOG_MALFORMED = "catalog_malformed"
    CATALOG_DRIFT = "catalog_drift"
    CATALOG_PAGINATION_LOOP = "catalog_pagination_loop"


class CatalogGateError(ValueError):
    """Finite, redacted catalog gate failure."""

    def __init__(self, code: CatalogFailure, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code.value}: {detail}")


class CatalogLockState(str, Enum):
    UNOBSERVED_FAIL_CLOSED = "unobserved_fail_closed"
    OBSERVED = "observed"


class PolicyActivation(str, Enum):
    E2_ACTIVE = "e2_active"
    E4_RESERVED = "e4_reserved"


class PolicyPhase(str, Enum):
    E3_READ_ONLY = "e3_read_only"
    E4_MUTATING_ALPHA = "e4_mutating_alpha"


class ArgumentTransform(str, Enum):
    IDENTITY = "identity"
    SESSION_HANDLE_TO_UPSTREAM_SESSION_ID = (
        "session_handle_to_upstream_session_id"
    )
    SESSION_HANDLE_TO_UPSTREAM_OUTPUT_REF = (
        "session_handle_to_upstream_output_ref"
    )
    GIT_DIFF_MODE_TO_FLAGS = "git_diff_mode_to_flags"


def _malformed(detail: str) -> CatalogGateError:
    return CatalogGateError(CatalogFailure.CATALOG_MALFORMED, detail)


def _canonical_decimal(value: Decimal) -> str:
    if not value.is_finite():
        raise _malformed("value contains a non-finite number")
    if value.is_zero():
        return "0"
    parts = value.as_tuple()
    digits = list(parts.digits)
    exponent = parts.exponent
    if not isinstance(exponent, int):  # finite Decimal values always use int
        raise _malformed("value has an invalid decimal exponent")
    while len(digits) > 1 and digits[-1] == 0:
        digits.pop()
        exponent += 1
    coefficient = "".join(str(digit) for digit in digits)
    scientific_exponent = len(coefficient) + exponent - 1
    if -6 <= scientific_exponent < 21:
        decimal_point = len(coefficient) + exponent
        if decimal_point <= 0:
            text = "0." + ("0" * -decimal_point) + coefficient
        elif decimal_point >= len(coefficient):
            text = coefficient + ("0" * (decimal_point - len(coefficient)))
        else:
            text = coefficient[:decimal_point] + "." + coefficient[decimal_point:]
    else:
        mantissa = coefficient[0]
        if len(coefficient) > 1:
            mantissa += "." + coefficient[1:]
        text = f"{mantissa}e{scientific_exponent}"
    return "-" + text if parts.sign else text


def _canonical_json(value: object) -> str:
    def encode(current: object) -> str:
        if current is None:
            return "null"
        if type(current) is bool:
            return "true" if current else "false"
        if type(current) is int:
            return str(current)
        if isinstance(current, Decimal):
            return _canonical_decimal(current)
        if type(current) is float:
            if not math.isfinite(current):
                raise _malformed("value contains a non-finite number")
            return _canonical_decimal(Decimal(repr(current)))
        if isinstance(current, str):
            return json.dumps(current, ensure_ascii=False)
        if isinstance(current, list):
            return "[" + ",".join(encode(item) for item in current) + "]"
        if isinstance(current, dict):
            if any(not isinstance(key, str) for key in current):
                raise _malformed("value has a non-text member name")
            return "{" + ",".join(
                f"{json.dumps(key, ensure_ascii=False)}:{encode(current[key])}"
                for key in sorted(current)
            ) + "}"
        raise _malformed("value contains an unsupported JSON value")

    try:
        result = encode(value)
        result.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise _malformed("value is not finite UTF-8 JSON") from exc
    return result


def canonicalize_strict_json(value: object) -> str:
    """Return the catalog boundary's exact finite JSON representation."""

    return _canonical_json(value)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _finite_decimal(token: str) -> Decimal:
    try:
        value = Decimal(token)
    except DecimalException as exc:
        raise ValueError("invalid JSON number") from exc
    if not value.is_finite():
        raise ValueError("non-finite JSON number")
    return value


def _reject_constant(_token: str) -> object:
    raise ValueError("non-finite JSON constant")


def _json_shape(
    value: object, *, maximum_depth: int, maximum_nodes: int, detail: str
) -> tuple[int, int]:
    nodes = 0
    deepest = 0
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        nodes += 1
        deepest = max(deepest, depth)
        if nodes > maximum_nodes or depth > maximum_depth:
            raise _malformed(f"{detail} exceeds its shape bound")
        if isinstance(current, dict):
            for key, child in current.items():
                nodes += 1
                if nodes > maximum_nodes:
                    raise _malformed(f"{detail} exceeds its shape bound")
                if not isinstance(key, str):
                    raise _malformed(f"{detail} has a non-text member name")
                try:
                    key.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise _malformed(f"{detail} has invalid UTF-8") from exc
                stack.append((child, depth + 1))
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)
        elif current is None or type(current) in {bool, int, float, str} or isinstance(current, Decimal):
            if isinstance(current, float) and not math.isfinite(current):
                raise _malformed(f"{detail} contains a non-finite number")
            if isinstance(current, Decimal) and not current.is_finite():
                raise _malformed(f"{detail} contains a non-finite number")
            if isinstance(current, str):
                try:
                    current.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise _malformed(f"{detail} has invalid UTF-8") from exc
        else:
            raise _malformed(f"{detail} contains an unsupported JSON value")
    return deepest, nodes


def parse_strict_json(
    raw: bytes,
    *,
    maximum_bytes: int,
    maximum_depth: int,
    maximum_nodes: int,
    detail: str,
) -> object:
    """Parse bounded strict UTF-8 JSON without normalizing hostile input."""

    if type(raw) is not bytes or not raw or len(raw) > maximum_bytes:
        raise _malformed(f"{detail} exceeds its byte bound")
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_finite_decimal,
        )
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise _malformed(f"{detail} is not strict UTF-8 JSON") from exc
    _json_shape(
        value,
        maximum_depth=maximum_depth,
        maximum_nodes=maximum_nodes,
        detail=detail,
    )
    return value


def _parse_canonical_json(text: str) -> object:
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_finite_decimal,
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise _malformed("stored canonical JSON is invalid") from exc


def _exact_object(value: object, keys: frozenset[str], detail: str) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != keys:
        raise _malformed(f"{detail} has an invalid member set")
    return value


def _subset_object(
    value: object, *, required: frozenset[str], allowed: frozenset[str], detail: str
) -> dict[str, object]:
    if (
        not isinstance(value, dict)
        or not required.issubset(value)
        or not set(value).issubset(allowed)
    ):
        raise _malformed(f"{detail} has an invalid member set")
    return value


def _bounded_text(
    value: object,
    detail: str,
    maximum_bytes: int,
    *,
    optional: bool = False,
) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str) or not value or "\x00" in value:
        raise _malformed(f"{detail} is not bounded text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _malformed(f"{detail} is not valid UTF-8") from exc
    if len(encoded) > maximum_bytes:
        raise _malformed(f"{detail} exceeds its byte bound")
    return value


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True, order=True)
class RequiredCapability:
    capability: TaskCapability
    resource_kind: AuthorityResourceKind


@dataclass(frozen=True, slots=True, order=True)
class ArgumentProjection:
    local_name: str
    upstream_name: str
    transform: ArgumentTransform = ArgumentTransform.IDENTITY


@dataclass(frozen=True, slots=True)
class WrapperPolicy:
    wrapper_name: str
    upstream_tool_name: str
    delivery_phase: PolicyPhase
    activation: PolicyActivation
    effect: ToolEffect
    required_scope: str
    required_capabilities: tuple[RequiredCapability, ...]
    argument_projection: tuple[ArgumentProjection, ...]

    @property
    def local_argument_fields(self) -> tuple[str, ...]:
        return tuple(item.local_name for item in self.argument_projection)

    @property
    def upstream_argument_fields(self) -> tuple[str, ...]:
        return tuple(item.upstream_name for item in self.argument_projection)


def _projected_upstream_fields(
    projection: ArgumentProjection,
) -> tuple[str, ...]:
    """Return every upstream field emitted by one closed local projection."""

    if projection.transform is ArgumentTransform.GIT_DIFF_MODE_TO_FLAGS:
        return ("staged", "unstaged")
    return (projection.upstream_name,)


@dataclass(frozen=True, slots=True)
class CompleteNonexecutionRule:
    effect: ToolEffect
    allow_any_correlated_jsonrpc_error: bool
    jsonrpc_error_codes: frozenset[int]
    http_statuses: frozenset[int]

    def allows_jsonrpc_error(self, code: int) -> bool:
        return type(code) is int and (
            self.allow_any_correlated_jsonrpc_error
            or code in self.jsonrpc_error_codes
        )

    def allows_http_status(self, status: int) -> bool:
        return type(status) is int and status in self.http_statuses


@dataclass(frozen=True, slots=True)
class CatalogPolicy:
    profile_id: str
    protocol_version: str
    execution_target_id: str
    wrappers: tuple[WrapperPolicy, ...]
    complete_nonexecution_rules: tuple[CompleteNonexecutionRule, ...]
    file_sha256: str
    canonical_json: str = field(repr=False)
    adapter_id: str = CODING_TOOLS_ADAPTER_ID
    endpoint: str = CODING_TOOLS_MCP_ENDPOINT
    policy_schema_version: int = 1

    @property
    def policy_sha256(self) -> str:
        return self.file_sha256

    @property
    def active_wrappers(self) -> tuple[WrapperPolicy, ...]:
        return tuple(
            item for item in self.wrappers if item.activation is PolicyActivation.E2_ACTIVE
        )

    @property
    def reserved_wrappers(self) -> tuple[WrapperPolicy, ...]:
        return tuple(
            item
            for item in self.wrappers
            if item.activation is PolicyActivation.E4_RESERVED
        )

    def wrapper(self, wrapper_name: str) -> WrapperPolicy:
        for item in self.wrappers:
            if item.wrapper_name == wrapper_name:
                return item
        raise KeyError(wrapper_name)

    def wrapper_for_upstream_tool(self, upstream_tool_name: str) -> WrapperPolicy:
        for item in self.wrappers:
            if item.upstream_tool_name == upstream_tool_name:
                return item
        raise KeyError(upstream_tool_name)

    @property
    def active_upstream_tool_names(self) -> tuple[str, ...]:
        return tuple(item.upstream_tool_name for item in self.active_wrappers)

    def complete_nonexecution_rule(self, effect: ToolEffect) -> CompleteNonexecutionRule:
        effect = ToolEffect(effect)
        for rule in self.complete_nonexecution_rules:
            if rule.effect is effect:
                return rule
        raise KeyError(effect.value)


@dataclass(frozen=True, slots=True)
class CatalogIcon:
    src: str
    mime_type: str | None
    sizes: tuple[str, ...] | None
    theme: str | None

    @property
    def canonical_value(self) -> dict[str, object]:
        return {
            "mimeType": self.mime_type,
            "sizes": None if self.sizes is None else list(self.sizes),
            "src": self.src,
            "theme": self.theme,
        }


@dataclass(frozen=True, slots=True)
class CatalogTool:
    name: str
    title: str | None
    description: str | None
    input_schema_json: str = field(repr=False)
    wire_json: str = field(repr=False)
    output_schema_json: str | None = field(default=None, repr=False)
    annotations_json: str | None = field(default=None, repr=False)
    icons: tuple[CatalogIcon, ...] = ()
    execution_json: str | None = field(default=None, repr=False)
    meta_json: str | None = field(default=None, repr=False)

    @property
    def canonical_value(self) -> dict[str, object]:
        return {
            "_meta": None if self.meta_json is None else _parse_canonical_json(self.meta_json),
            "annotations": (
                None
                if self.annotations_json is None
                else _parse_canonical_json(self.annotations_json)
            ),
            "description": self.description,
            "execution": (
                None
                if self.execution_json is None
                else _parse_canonical_json(self.execution_json)
            ),
            "icons": [icon.canonical_value for icon in self.icons],
            "inputSchema": _parse_canonical_json(self.input_schema_json),
            "name": self.name,
            "outputSchema": (
                None
                if self.output_schema_json is None
                else _parse_canonical_json(self.output_schema_json)
            ),
            "title": self.title,
        }


@dataclass(frozen=True, slots=True)
class CodingToolsDispatchPlan:
    """One verified catalog/binding/argument projection for a dispatch edge."""

    binding: ToolBinding
    wrapper: WrapperPolicy
    catalog_tool: CatalogTool
    projected_arguments_json: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.binding, ToolBinding):
            raise ValueError("dispatch plan binding is invalid")
        if not isinstance(self.wrapper, WrapperPolicy):
            raise ValueError("dispatch plan wrapper is invalid")
        if not isinstance(self.catalog_tool, CatalogTool):
            raise ValueError("dispatch plan catalog tool is invalid")
        projected = parse_strict_json(
            self.projected_arguments_json.encode("utf-8"),
            maximum_bytes=MAX_TOOL_ARGUMENT_BYTES,
            maximum_depth=MAX_TOOL_ARGUMENT_DEPTH + 1,
            maximum_nodes=MAX_TOOL_ARGUMENT_VALUES + MAX_TOOL_ARGUMENT_KEYS,
            detail="projected tool arguments",
        )
        if not isinstance(projected, dict):
            raise ValueError("dispatch plan arguments must be an object")
        if canonicalize_strict_json(projected) != self.projected_arguments_json:
            raise ValueError("dispatch plan arguments must be canonical")


@dataclass(frozen=True, slots=True)
class CatalogPage:
    tools: tuple[CatalogTool, ...]
    next_cursor: str | None
    result_type: str | None
    ttl_ms: int | None
    cache_scope: str | None
    raw_byte_count: int


@dataclass(frozen=True, slots=True)
class CatalogObservation:
    profile_id: str
    protocol_version: str
    execution_target_id: str
    server_name: str
    server_version: str
    tools_capability_json: str = field(repr=False)
    policy_sha256: str
    tools: tuple[CatalogTool, ...]
    page_count: int
    raw_byte_count: int
    effective_ttl_ms: int
    cache_scope: str | None
    catalog_sha256: str = field(init=False)
    canonical_json: str = field(init=False, repr=False)
    adapter_id: str = CODING_TOOLS_ADAPTER_ID
    endpoint: str = CODING_TOOLS_MCP_ENDPOINT

    def __post_init__(self) -> None:
        value = {
            "adapter_id": self.adapter_id,
            "catalog_schema_version": 1,
            "endpoint": self.endpoint,
            "execution_target_id": self.execution_target_id,
            "policy_sha256": self.policy_sha256,
            "profile_id": self.profile_id,
            "protocol_version": self.protocol_version,
            "server": {
                "name": self.server_name,
                "tools_capability": _parse_canonical_json(self.tools_capability_json),
                "version": self.server_version,
            },
            "tools": [tool.canonical_value for tool in self.tools],
        }
        canonical = _canonical_json(value)
        object.__setattr__(self, "canonical_json", canonical)
        object.__setattr__(self, "catalog_sha256", _sha256(canonical.encode("utf-8")))

    @property
    def tool_names(self) -> tuple[str, ...]:
        return tuple(tool.name for tool in self.tools)


def parse_catalog_connection_identity(
    canonical_json: str, *, profile_id: str
) -> tuple[str, str, Mapping[str, object]]:
    """Read the bounded server identity needed for one catalog observation.

    The caller supplies only an already-canonical ``initialize``/discovery
    result.  No transport, credential, or session state participates in this
    parser, so an owner can reproduce the same identity offline from a saved
    raw result value.
    """

    if not isinstance(canonical_json, str):
        raise _malformed("connection metadata is invalid")
    if not isinstance(profile_id, str) or profile_id not in _PROFILE_PROTOCOLS:
        raise _malformed("connection profile is unknown")
    value = parse_strict_json(
        canonical_json.encode("utf-8"),
        maximum_bytes=MAX_CATALOG_BYTES,
        maximum_depth=MAX_SCHEMA_DEPTH + 8,
        maximum_nodes=MAX_SCHEMA_NODES,
        detail="connection metadata",
    )
    if _canonical_json(value) != canonical_json:
        raise _malformed("connection metadata must be canonical")
    if not isinstance(value, dict):
        raise _malformed("connection metadata must be an object")
    capabilities = value.get("capabilities")
    if not isinstance(capabilities, dict) or not isinstance(
        capabilities.get("tools"), dict
    ):
        raise _malformed("connection tools capability is missing")
    if profile_id == LEGACY_PROFILE_ID:
        server = value.get("serverInfo")
    else:
        meta = value.get("_meta")
        server = meta.get(_SERVER_INFO_META_KEY) if isinstance(meta, dict) else None
    if not isinstance(server, dict):
        raise _malformed("connection server identity is missing")
    name = server.get("name")
    version = server.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise _malformed("connection server identity is invalid")
    return name, version, cast(Mapping[str, object], capabilities["tools"])


@dataclass(frozen=True, slots=True)
class CatalogSessionBinding:
    """Ephemeral authentication/session identity for one catalog gate."""

    profile_id: str
    resource_audience: str
    credential_generation: int
    outbound_principal_hmac_sha256: str
    granted_scopes: tuple[str, ...]
    credential_expires_at_monotonic: float
    session_generation: int
    list_changed_generation: int

    def __post_init__(self) -> None:
        if self.profile_id not in _PROFILE_PROTOCOLS:
            raise ValueError("catalog session profile is invalid")
        if self.resource_audience != CODING_TOOLS_MCP_ENDPOINT:
            raise ValueError("catalog session audience is invalid")
        if type(self.credential_generation) is not int or self.credential_generation <= 0:
            raise ValueError("catalog credential generation is invalid")
        if (
            not isinstance(self.outbound_principal_hmac_sha256, str)
            or re.fullmatch(
                r"[0-9a-f]{64}", self.outbound_principal_hmac_sha256
            )
            is None
        ):
            raise ValueError("catalog principal identity is invalid")
        if (
            not isinstance(self.granted_scopes, tuple)
            or tuple(sorted(set(self.granted_scopes))) != self.granted_scopes
            or len(self.granted_scopes) > MAX_OUTBOUND_SCOPES
            or any(
                not isinstance(scope, str)
                or not scope
                or "\x00" in scope
                or len(scope.encode("utf-8")) > MAX_OUTBOUND_SCOPE_BYTES
                for scope in self.granted_scopes
            )
        ):
            raise ValueError("catalog outbound scopes are invalid")
        if (
            type(self.credential_expires_at_monotonic) not in {int, float}
            or isinstance(self.credential_expires_at_monotonic, bool)
            or not math.isfinite(float(self.credential_expires_at_monotonic))
        ):
            raise ValueError("catalog credential expiry is invalid")
        if type(self.session_generation) is not int or self.session_generation <= 0:
            raise ValueError("catalog session generation is invalid")
        if (
            type(self.list_changed_generation) is not int
            or self.list_changed_generation < 0
        ):
            raise ValueError("catalog list-changed generation is invalid")


@dataclass(frozen=True, slots=True)
class CatalogLock:
    profile_id: str
    protocol_version: str
    execution_target_id: str
    policy_sha256: str
    observation_state: CatalogLockState
    catalog_sha256: str | None
    server_json: str | None = field(repr=False)
    tools_json: str | None = field(repr=False)
    file_sha256: str
    canonical_json: str = field(repr=False)
    adapter_id: str = CODING_TOOLS_ADAPTER_ID
    endpoint: str = CODING_TOOLS_MCP_ENDPOINT
    catalog_lock_schema_version: int = 1

    @property
    def catalog_lock_sha256(self) -> str:
        return self.file_sha256


def serialize_observed_catalog_lock(observation: CatalogObservation) -> bytes:
    """Return one canonical observed-lock file for an exact observation.

    This is deliberately an offline serialization boundary: callers must
    obtain the initialize and complete ``tools/list`` values independently,
    then feed those values through :class:`CatalogAccumulator`.  Credentials,
    headers, and transport/session identifiers are neither accepted nor
    represented in the resulting lock.
    """

    if not isinstance(observation, CatalogObservation):
        raise ValueError("catalog observation is invalid")
    value = {
        "adapter_id": observation.adapter_id,
        "catalog_lock_schema_version": 1,
        "catalog_sha256": observation.catalog_sha256,
        "endpoint": observation.endpoint,
        "execution_target_id": observation.execution_target_id,
        "observation_state": CatalogLockState.OBSERVED.value,
        "policy_sha256": observation.policy_sha256,
        "profile_id": observation.profile_id,
        "protocol_version": observation.protocol_version,
        "server": {
            "name": observation.server_name,
            "tools_capability": _parse_canonical_json(
                observation.tools_capability_json
            ),
            "version": observation.server_version,
        },
        "tools": [tool.canonical_value for tool in observation.tools],
    }
    raw = _canonical_json(value).encode("utf-8") + b"\n"
    lock = parse_catalog_lock(raw)
    verify_catalog_lock(observation, lock)
    return raw


def _schema_json(value: object, *, detail: str, require_object_type: bool) -> str:
    if not isinstance(value, dict):
        raise _malformed(f"{detail} root must be an object")
    if require_object_type and value.get("type") != "object":
        raise _malformed(f"{detail} root type must be object")
    _json_shape(
        value,
        maximum_depth=MAX_SCHEMA_DEPTH,
        maximum_nodes=MAX_SCHEMA_NODES,
        detail=detail,
    )
    stack: list[object] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            for key, child in current.items():
                if key in _SCHEMA_RESOLUTION_KEYS:
                    raise _malformed(f"{detail} contains schema resolution metadata")
                if key.casefold() == "x-mcp-header":
                    raise _malformed(f"{detail} contains x-mcp-header")
                stack.append(child)
        elif isinstance(current, list):
            stack.extend(current)
    canonical = _canonical_json(value)
    if len(canonical.encode("utf-8")) > MAX_TOOL_SCHEMA_BYTES:
        raise _malformed(f"{detail} exceeds its byte bound")
    return canonical


def _optional_json_object(value: object, detail: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise _malformed(f"{detail} must be an object")
    _json_shape(
        value,
        maximum_depth=MAX_SCHEMA_DEPTH,
        maximum_nodes=MAX_SCHEMA_NODES,
        detail=detail,
    )
    canonical = _canonical_json(value)
    if len(canonical.encode("utf-8")) > MAX_TOOL_SCHEMA_BYTES:
        raise _malformed(f"{detail} exceeds its byte bound")
    return canonical


def _catalog_icon(value: object) -> CatalogIcon:
    icon = _subset_object(
        value, required=frozenset({"src"}), allowed=_ICON_KEYS, detail="icon"
    )
    src = cast(str, _bounded_text(icon["src"], "icon src", 8_192))
    mime_type = cast(
        str | None,
        _bounded_text(icon.get("mimeType"), "icon MIME type", 256, optional=True),
    )
    raw_sizes = icon.get("sizes")
    sizes: tuple[str, ...] | None
    if raw_sizes is None:
        sizes = None
    elif (
        not isinstance(raw_sizes, list)
        or len(raw_sizes) > 32
        or any(not isinstance(item, str) for item in raw_sizes)
    ):
        raise _malformed("icon sizes are invalid")
    else:
        sizes = tuple(
            cast(str, _bounded_text(item, "icon size", 64)) for item in raw_sizes
        )
        if len(set(sizes)) != len(sizes):
            raise _malformed("icon sizes contain duplicates")
    theme_value = icon.get("theme")
    if theme_value is not None and theme_value not in {"light", "dark"}:
        raise _malformed("icon theme is invalid")
    return CatalogIcon(src, mime_type, sizes, cast(str | None, theme_value))


def _catalog_tool(value: object, profile_id: str) -> CatalogTool:
    tool = _subset_object(
        value,
        required=frozenset({"inputSchema", "name"}),
        allowed=_TOOL_KEYS,
        detail="tool",
    )
    name = tool["name"]
    if not isinstance(name, str) or _TOOL_NAME.fullmatch(name) is None:
        raise _malformed("tool name is invalid")
    title = cast(
        str | None,
        _bounded_text(tool.get("title"), "tool title", 8_192, optional=True),
    )
    description = cast(
        str | None,
        _bounded_text(
            tool.get("description"), "tool description", 65_536, optional=True
        ),
    )
    input_schema = _schema_json(
        tool["inputSchema"], detail=f"{name} input schema", require_object_type=True
    )
    output_value = tool.get("outputSchema")
    output_schema = (
        None
        if output_value is None
        else _schema_json(
            output_value,
            detail=f"{name} output schema",
            require_object_type=profile_id == LEGACY_PROFILE_ID,
        )
    )
    annotations_value = tool.get("annotations")
    annotations_json: str | None = None
    if annotations_value is not None:
        annotations = _subset_object(
            annotations_value,
            required=frozenset(),
            allowed=_ANNOTATION_KEYS,
            detail="tool annotations",
        )
        for key, annotation in annotations.items():
            if key == "title":
                _bounded_text(annotation, "annotation title", 8_192)
            elif type(annotation) is not bool:
                raise _malformed("tool annotation hint must be boolean")
        annotations_json = _canonical_json(annotations)
    raw_icons = tool.get("icons")
    if raw_icons is None:
        icons: tuple[CatalogIcon, ...] = ()
    elif not isinstance(raw_icons, list) or len(raw_icons) > 32:
        raise _malformed("tool icons are invalid")
    else:
        icons = tuple(_catalog_icon(icon) for icon in raw_icons)
    execution_value = tool.get("execution")
    if execution_value is not None:
        if profile_id != LEGACY_PROFILE_ID:
            raise _malformed("modern tool cannot contain execution metadata")
        execution = _exact_object(
            execution_value, frozenset({"taskSupport"}), "tool execution"
        )
        if execution["taskSupport"] not in {"forbidden", "optional", "required"}:
            raise _malformed("tool execution taskSupport is invalid")
        execution_json = _canonical_json(execution)
    else:
        execution_json = None
    meta_json = _optional_json_object(tool.get("_meta"), "tool _meta")
    return CatalogTool(
        name=name,
        title=title,
        description=description,
        input_schema_json=input_schema,
        wire_json=_canonical_json(tool),
        output_schema_json=output_schema,
        annotations_json=annotations_json,
        icons=icons,
        execution_json=execution_json,
        meta_json=meta_json,
    )


def parse_catalog_page(raw: bytes, *, profile_id: str) -> CatalogPage:
    protocol = _PROFILE_PROTOCOLS.get(profile_id) if isinstance(profile_id, str) else None
    if protocol is None:
        raise _malformed("catalog profile is unknown")
    value = parse_strict_json(
        raw,
        maximum_bytes=MAX_CATALOG_BYTES,
        maximum_depth=MAX_SCHEMA_DEPTH + 8,
        maximum_nodes=MAX_CATALOG_BYTES,
        detail="catalog page",
    )
    required = {"tools"}
    if profile_id == MODERN_PROFILE_ID:
        required.update({"cacheScope", "resultType", "ttlMs"})
    page = _subset_object(
        value,
        required=frozenset(required),
        allowed=_PAGE_KEYS,
        detail="catalog page",
    )
    raw_tools = page["tools"]
    if not isinstance(raw_tools, list):
        raise _malformed("catalog tools must be an array")
    tools = tuple(_catalog_tool(tool, profile_id) for tool in raw_tools)
    if len(tools) > MAX_CATALOG_TOOLS:
        raise _malformed("catalog page exceeds the tool bound")
    names = tuple(tool.name for tool in tools)
    if len(set(names)) != len(names):
        raise _malformed("catalog page contains duplicate tool names")
    cursor_value = page.get("nextCursor")
    if cursor_value is None:
        cursor = None
    else:
        cursor = cast(
            str,
            _bounded_text(
                cursor_value, "catalog cursor", MAX_CATALOG_CURSOR_BYTES
            ),
        )
    result_type = page.get("resultType")
    ttl_value = page.get("ttlMs")
    scope_value = page.get("cacheScope")
    if profile_id == MODERN_PROFILE_ID:
        if result_type != "complete":
            raise _malformed("modern catalog resultType must be complete")
        if type(ttl_value) is not int or ttl_value < 0:
            raise _malformed("modern catalog ttlMs is invalid")
        if scope_value not in {"public", "private"}:
            raise _malformed("modern catalog cacheScope is invalid")
    else:
        if result_type is not None and result_type != "complete":
            raise _malformed("catalog resultType must be complete")
        if ttl_value is not None and (type(ttl_value) is not int or ttl_value < 0):
            raise _malformed("catalog ttlMs is invalid")
        if scope_value is not None and scope_value not in {"public", "private"}:
            raise _malformed("catalog cacheScope is invalid")
    _optional_json_object(page.get("_meta"), "catalog page _meta")
    return CatalogPage(
        tools=tools,
        next_cursor=cursor,
        result_type=cast(str | None, result_type),
        ttl_ms=cast(int | None, ttl_value),
        cache_scope=cast(str | None, scope_value),
        raw_byte_count=len(raw),
    )


class CatalogAccumulator:
    """Accumulate one exact, finite tools/list traversal."""

    def __init__(
        self,
        *,
        profile_id: str,
        protocol_version: str,
        server_name: str,
        server_version: str,
        tools_capability: Mapping[str, object],
        policy: CatalogPolicy,
        local_ttl_seconds: int = MAX_CATALOG_TTL_SECONDS,
    ) -> None:
        if (
            not isinstance(profile_id, str)
            or not isinstance(protocol_version, str)
            or _PROFILE_PROTOCOLS.get(profile_id) != protocol_version
            or policy.profile_id != profile_id
            or policy.protocol_version != protocol_version
        ):
            raise _malformed("profile, protocol, and policy do not match")
        if type(local_ttl_seconds) is not int or not 0 <= local_ttl_seconds <= 300:
            raise _malformed("local catalog TTL is invalid")
        self.profile_id = profile_id
        self.protocol_version = protocol_version
        self.server_name = cast(str, _bounded_text(server_name, "server name", 1_024))
        self.server_version = cast(
            str, _bounded_text(server_version, "server version", 1_024)
        )
        if not isinstance(tools_capability, Mapping):
            raise _malformed("tools capability must be an object")
        capability_value = dict(tools_capability)
        list_changed = capability_value.get("listChanged", False)
        if type(list_changed) is not bool:
            raise _malformed("tools listChanged capability is invalid")
        if list_changed:
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "tools listChanged requires an unsupported notification channel",
            )
        _json_shape(
            capability_value,
            maximum_depth=MAX_SCHEMA_DEPTH,
            maximum_nodes=MAX_SCHEMA_NODES,
            detail="tools capability",
        )
        self.tools_capability_json = _canonical_json(capability_value)
        self.policy = policy
        self.local_ttl_ms = local_ttl_seconds * 1_000
        self._pages: list[CatalogPage] = []
        self._tools: dict[str, CatalogTool] = {}
        self._requested_cursors: set[str] = set()
        self._expected_cursor: str | None = None
        self._raw_bytes = 0
        self._complete = False
        self._cache_scope: str | None = None
        self._minimum_ttl_ms: int | None = None

    @property
    def raw_byte_count(self) -> int:
        return self._raw_bytes

    def add_page(self, raw: bytes, *, request_cursor: str | None = None) -> CatalogPage:
        if self._complete or len(self._pages) >= MAX_CATALOG_PAGES:
            raise _malformed("catalog has too many pages or is already complete")
        if request_cursor != self._expected_cursor:
            raise CatalogGateError(
                CatalogFailure.CATALOG_PAGINATION_LOOP,
                "catalog cursor does not match the expected traversal",
            )
        if request_cursor is not None:
            if request_cursor in self._requested_cursors:
                raise CatalogGateError(
                    CatalogFailure.CATALOG_PAGINATION_LOOP,
                    "catalog cursor was requested more than once",
                )
            self._requested_cursors.add(request_cursor)
        page = parse_catalog_page(raw, profile_id=self.profile_id)
        self._raw_bytes += page.raw_byte_count
        if self._raw_bytes > MAX_CATALOG_BYTES:
            raise _malformed("complete catalog exceeds its byte bound")
        for tool in page.tools:
            if tool.name in self._tools:
                raise _malformed("complete catalog contains duplicate tool names")
            self._tools[tool.name] = tool
        if len(self._tools) > MAX_CATALOG_TOOLS:
            raise _malformed("complete catalog exceeds its tool bound")
        next_cursor = page.next_cursor
        if next_cursor is not None and next_cursor in self._requested_cursors:
            raise CatalogGateError(
                CatalogFailure.CATALOG_PAGINATION_LOOP,
                "catalog cursor loops to an earlier request",
            )
        if self.profile_id == MODERN_PROFILE_ID:
            if self._cache_scope is None:
                self._cache_scope = page.cache_scope
            elif page.cache_scope != self._cache_scope:
                raise _malformed("modern catalog pages mix cacheScope values")
            ttl = cast(int, page.ttl_ms)
            self._minimum_ttl_ms = (
                ttl if self._minimum_ttl_ms is None else min(self._minimum_ttl_ms, ttl)
            )
        self._pages.append(page)
        self._expected_cursor = next_cursor
        self._complete = next_cursor is None
        return page

    def finish(self) -> CatalogObservation:
        if not self._pages or not self._complete:
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "catalog traversal is incomplete",
            )
        missing = {
            wrapper.upstream_tool_name for wrapper in self.policy.active_wrappers
        }.difference(self._tools)
        if missing:
            raise CatalogGateError(
                CatalogFailure.CATALOG_DRIFT,
                "reviewed active tools are absent from the observed catalog",
            )
        if self.profile_id == LEGACY_PROFILE_ID:
            effective_ttl_ms = LEGACY_CATALOG_TTL_SECONDS * 1_000
            cache_scope = None
        else:
            effective_ttl_ms = min(
                cast(int, self._minimum_ttl_ms),
                self.local_ttl_ms,
                MAX_CATALOG_TTL_SECONDS * 1_000,
            )
            cache_scope = self._cache_scope
        return CatalogObservation(
            profile_id=self.profile_id,
            protocol_version=self.protocol_version,
            execution_target_id=self.policy.execution_target_id,
            server_name=self.server_name,
            server_version=self.server_version,
            tools_capability_json=self.tools_capability_json,
            policy_sha256=self.policy.file_sha256,
            tools=tuple(self._tools[name] for name in sorted(self._tools)),
            page_count=len(self._pages),
            raw_byte_count=self._raw_bytes,
            effective_ttl_ms=effective_ttl_ms,
            cache_scope=cache_scope,
        )


def verify_catalog_lock(observation: CatalogObservation, lock: CatalogLock) -> None:
    if lock.observation_state is not CatalogLockState.OBSERVED:
        raise CatalogGateError(
            CatalogFailure.CATALOG_UNAVAILABLE,
            "reviewed catalog lock has no raw production observation",
        )
    expected_server = _canonical_json(
        {
            "name": observation.server_name,
            "tools_capability": _parse_canonical_json(
                observation.tools_capability_json
            ),
            "version": observation.server_version,
        }
    )
    expected_tools = _canonical_json(
        [tool.canonical_value for tool in observation.tools]
    )
    if (
        lock.profile_id != observation.profile_id
        or lock.protocol_version != observation.protocol_version
        or lock.execution_target_id != observation.execution_target_id
        or lock.policy_sha256 != observation.policy_sha256
        or lock.catalog_sha256 != observation.catalog_sha256
        or lock.server_json != expected_server
        or lock.tools_json != expected_tools
    ):
        raise CatalogGateError(
            CatalogFailure.CATALOG_DRIFT,
            "observed catalog does not match the reviewed lock",
        )


def _resource_bytes(name: str) -> bytes:
    return resources.files("harness_gateway.tools.data").joinpath(name).read_bytes()


def _load_canonical_resource(name: str) -> tuple[bytes, dict[str, object]]:
    raw = _resource_bytes(name)
    value = parse_strict_json(
        raw,
        maximum_bytes=MAX_CATALOG_BYTES,
        maximum_depth=MAX_SCHEMA_DEPTH + 8,
        maximum_nodes=MAX_CATALOG_BYTES,
        detail=name,
    )
    if not isinstance(value, dict) or raw != _canonical_json(value).encode("utf-8") + b"\n":
        raise _malformed(f"{name} must contain canonical JSON plus one LF")
    return raw, cast(dict[str, object], value)


def _enum(value: object, enum_type: type[Enum], detail: str) -> Enum:
    try:
        return enum_type(value)
    except (TypeError, ValueError) as exc:
        raise _malformed(f"{detail} is invalid") from exc


def _parse_capabilities(value: object) -> tuple[RequiredCapability, ...]:
    if not isinstance(value, list):
        raise _malformed("required_capabilities must be an array")
    result: list[RequiredCapability] = []
    for item in value:
        entry = _exact_object(
            item, frozenset({"capability", "resource_kind"}), "required capability"
        )
        result.append(
            RequiredCapability(
                cast(TaskCapability, _enum(entry["capability"], TaskCapability, "capability")),
                cast(
                    AuthorityResourceKind,
                    _enum(entry["resource_kind"], AuthorityResourceKind, "resource kind"),
                ),
            )
        )
    projection = tuple(result)
    if projection != tuple(sorted(projection)) or len(set(projection)) != len(projection):
        raise _malformed("required capabilities must be sorted and unique")
    return projection


def _parse_projection(value: object) -> tuple[ArgumentProjection, ...]:
    if not isinstance(value, list):
        raise _malformed("argument_projection must be an array")
    result: list[ArgumentProjection] = []
    for item in value:
        entry = _exact_object(
            item,
            frozenset({"local_name", "transform", "upstream_name"}),
            "argument projection",
        )
        local = cast(str, _bounded_text(entry["local_name"], "local argument", 128))
        upstream = cast(
            str, _bounded_text(entry["upstream_name"], "upstream argument", 128)
        )
        if _TOOL_NAME.fullmatch(local) is None or _TOOL_NAME.fullmatch(upstream) is None:
            raise _malformed("argument projection name is invalid")
        result.append(
            ArgumentProjection(
                local,
                upstream,
                cast(
                    ArgumentTransform,
                    _enum(entry["transform"], ArgumentTransform, "argument transform"),
                ),
            )
        )
    projection = tuple(result)
    if tuple(item.local_name for item in projection) != tuple(
        sorted(item.local_name for item in projection)
    ) or len({item.local_name for item in projection}) != len(projection):
        raise _malformed("argument projection must be sorted and unique")
    if len({item.upstream_name for item in projection}) != len(projection):
        raise _malformed("argument projection has duplicate upstream fields")
    return projection


def _parse_nonexecution(value: object) -> tuple[CompleteNonexecutionRule, ...]:
    policy = _exact_object(
        value,
        frozenset({"mutating", "read_only", "session_control"}),
        "complete nonexecution policy",
    )
    result: list[CompleteNonexecutionRule] = []
    for effect in ToolEffect:
        rule = _exact_object(
            policy[effect.value],
            frozenset(
                {
                    "allow_any_correlated_jsonrpc_error",
                    "http_statuses",
                    "jsonrpc_error_codes",
                }
            ),
            "complete nonexecution rule",
        )
        allow_any = rule["allow_any_correlated_jsonrpc_error"]
        rpc_codes = rule["jsonrpc_error_codes"]
        statuses = rule["http_statuses"]
        if type(allow_any) is not bool or not isinstance(rpc_codes, list) or not isinstance(statuses, list):
            raise _malformed("complete nonexecution rule is invalid")
        if any(type(item) is not int for item in rpc_codes + statuses):
            raise _malformed("complete nonexecution code is invalid")
        if any(not 100 <= item <= 599 for item in statuses):
            raise _malformed("complete nonexecution HTTP status is invalid")
        result.append(
            CompleteNonexecutionRule(
                effect,
                allow_any,
                frozenset(rpc_codes),
                frozenset(statuses),
            )
        )
    rules = tuple(result)
    read_rule = next(rule for rule in rules if rule.effect is ToolEffect.READ_ONLY)
    if not read_rule.allow_any_correlated_jsonrpc_error:
        raise _malformed("read-only JSON-RPC nonexecution rule must remain enabled")
    for rule in rules:
        if rule.effect is not ToolEffect.READ_ONLY and (
            rule.allow_any_correlated_jsonrpc_error
            or rule.jsonrpc_error_codes
            or rule.http_statuses
        ):
            raise _malformed("mutation nonexecution allowlists must remain empty")
    return rules


def load_catalog_policy() -> CatalogPolicy:
    raw, value = _load_canonical_resource(_POLICY_RESOURCE)
    if _sha256(raw) != REVIEWED_CODING_TOOLS_POLICY_SHA256:
        raise CatalogGateError(
            CatalogFailure.CATALOG_DRIFT,
            "local Coding Tools policy differs from the reviewed file",
        )
    policy = _exact_object(
        value,
        frozenset(
            {
                "adapter_id",
                "complete_nonexecution_policy",
                "endpoint",
                "execution_target_id",
                "policy_schema_version",
                "profile_id",
                "protocol_version",
                "wrappers",
            }
        ),
        "catalog policy",
    )
    if (
        policy["policy_schema_version"] != 1
        or policy["adapter_id"] != CODING_TOOLS_ADAPTER_ID
        or policy["endpoint"] != CODING_TOOLS_MCP_ENDPOINT
        or policy["execution_target_id"] != CODING_TOOLS_EXECUTION_TARGET_ID
        or not isinstance(policy["profile_id"], str)
        or not isinstance(policy["protocol_version"], str)
        or _PROFILE_PROTOCOLS.get(policy["profile_id"]) != policy["protocol_version"]
    ):
        raise _malformed("catalog policy identity is invalid")
    raw_wrappers = policy["wrappers"]
    if not isinstance(raw_wrappers, list):
        raise _malformed("catalog policy wrappers must be an array")
    wrappers: list[WrapperPolicy] = []
    for item in raw_wrappers:
        entry = _exact_object(
            item,
            frozenset(
                {
                    "activation",
                    "argument_projection",
                    "delivery_phase",
                    "effect",
                    "required_capabilities",
                    "required_scope",
                    "upstream_tool_name",
                    "wrapper_name",
                }
            ),
            "wrapper policy",
        )
        wrapper_name = cast(
            str, _bounded_text(entry["wrapper_name"], "wrapper name", 128)
        )
        upstream_name = cast(
            str, _bounded_text(entry["upstream_tool_name"], "upstream tool name", 128)
        )
        if _TOOL_NAME.fullmatch(wrapper_name) is None or _TOOL_NAME.fullmatch(upstream_name) is None:
            raise _malformed("wrapper tool name is invalid")
        required_scope = cast(
            str, _bounded_text(entry["required_scope"], "required scope", 128)
        )
        wrappers.append(
            WrapperPolicy(
                wrapper_name,
                upstream_name,
                cast(PolicyPhase, _enum(entry["delivery_phase"], PolicyPhase, "phase")),
                cast(
                    PolicyActivation,
                    _enum(entry["activation"], PolicyActivation, "activation"),
                ),
                cast(ToolEffect, _enum(entry["effect"], ToolEffect, "effect")),
                required_scope,
                _parse_capabilities(entry["required_capabilities"]),
                _parse_projection(entry["argument_projection"]),
            )
        )
    wrapper_tuple = tuple(wrappers)
    if tuple(item.wrapper_name for item in wrapper_tuple) != tuple(
        sorted(item.wrapper_name for item in wrapper_tuple)
    ) or len({item.wrapper_name for item in wrapper_tuple}) != len(wrapper_tuple):
        raise _malformed("wrapper policies must be sorted and unique")
    expected_active = frozenset(
        {
            "coding_server_info",
            "coding_check_exec_environment",
            "coding_read_file",
            "coding_list_dir",
            "coding_list_files",
            "coding_search_text",
            "coding_git_status",
            "coding_git_diff",
            "coding_git_log",
            "coding_git_show",
            "coding_git_blame",
            "coding_view_image",
        }
    )
    expected_reserved = frozenset(
        {
            "coding_apply_patch",
            "coding_exec_command",
            "coding_read_output",
            "coding_kill_session",
        }
    )
    if (
        {item.wrapper_name for item in wrapper_tuple if item.activation is PolicyActivation.E2_ACTIVE}
        != expected_active
        or {item.wrapper_name for item in wrapper_tuple if item.activation is PolicyActivation.E4_RESERVED}
        != expected_reserved
        or any(
            item.delivery_phase is not PolicyPhase.E3_READ_ONLY
            or item.effect is not ToolEffect.READ_ONLY
            or item.required_scope != "coding.read"
            for item in wrapper_tuple
            if item.wrapper_name in expected_active
        )
        or any(
            item.delivery_phase is not PolicyPhase.E4_MUTATING_ALPHA
            for item in wrapper_tuple
            if item.wrapper_name in expected_reserved
        )
    ):
        raise _malformed("wrapper activation matrix is invalid")
    if any(
        grant.capability is TaskCapability.NETWORK_OUTBOUND
        for wrapper in wrapper_tuple
        for grant in wrapper.required_capabilities
    ):
        raise _malformed("fixed Coding Tools transport is not task network authority")
    return CatalogPolicy(
        profile_id=cast(str, policy["profile_id"]),
        protocol_version=cast(str, policy["protocol_version"]),
        execution_target_id=cast(str, policy["execution_target_id"]),
        wrappers=wrapper_tuple,
        complete_nonexecution_rules=_parse_nonexecution(
            policy["complete_nonexecution_policy"]
        ),
        file_sha256=_sha256(raw),
        canonical_json=raw[:-1].decode("utf-8"),
    )


def parse_catalog_lock(raw: bytes) -> CatalogLock:
    """Parse one canonical lock file without reading a package resource."""

    value = parse_strict_json(
        raw,
        maximum_bytes=MAX_CATALOG_BYTES,
        maximum_depth=MAX_SCHEMA_DEPTH + 8,
        maximum_nodes=MAX_CATALOG_BYTES,
        detail="catalog lock",
    )
    if not isinstance(value, dict) or raw != _canonical_json(value).encode("utf-8") + b"\n":
        raise _malformed("catalog lock must contain canonical JSON plus one LF")
    lock = _exact_object(
        value,
        frozenset(
            {
                "adapter_id",
                "catalog_lock_schema_version",
                "catalog_sha256",
                "endpoint",
                "execution_target_id",
                "observation_state",
                "policy_sha256",
                "profile_id",
                "protocol_version",
                "server",
                "tools",
            }
        ),
        "catalog lock",
    )
    state = cast(
        CatalogLockState,
        _enum(lock["observation_state"], CatalogLockState, "lock state"),
    )
    if (
        lock["catalog_lock_schema_version"] != 1
        or lock["adapter_id"] != CODING_TOOLS_ADAPTER_ID
        or lock["endpoint"] != CODING_TOOLS_MCP_ENDPOINT
        or lock["execution_target_id"] != CODING_TOOLS_EXECUTION_TARGET_ID
        or not isinstance(lock["profile_id"], str)
        or not isinstance(lock["protocol_version"], str)
        or _PROFILE_PROTOCOLS.get(lock["profile_id"]) != lock["protocol_version"]
        or not isinstance(lock["policy_sha256"], str)
        or re.fullmatch(r"[0-9a-f]{64}", cast(str, lock["policy_sha256"])) is None
    ):
        raise _malformed("catalog lock identity is invalid")
    catalog_sha = lock["catalog_sha256"]
    server = lock["server"]
    tools = lock["tools"]
    if state is CatalogLockState.UNOBSERVED_FAIL_CLOSED:
        if catalog_sha is not None or server is not None or tools is not None:
            raise _malformed("unobserved lock cannot contain a catalog capture")
        server_json = None
        tools_json = None
    else:
        if (
            not isinstance(catalog_sha, str)
            or re.fullmatch(r"[0-9a-f]{64}", catalog_sha) is None
            or not isinstance(server, dict)
            or not isinstance(tools, list)
        ):
            raise _malformed("observed lock capture is incomplete")
        server_json = _canonical_json(server)
        tools_json = _canonical_json(tools)
    return CatalogLock(
        profile_id=cast(str, lock["profile_id"]),
        protocol_version=cast(str, lock["protocol_version"]),
        execution_target_id=cast(str, lock["execution_target_id"]),
        policy_sha256=cast(str, lock["policy_sha256"]),
        observation_state=state,
        catalog_sha256=cast(str | None, catalog_sha),
        server_json=server_json,
        tools_json=tools_json,
        file_sha256=_sha256(raw),
        canonical_json=raw[:-1].decode("utf-8"),
    )


def load_catalog_lock() -> CatalogLock:
    return parse_catalog_lock(_resource_bytes(_LOCK_RESOURCE))


class _ToolListLike(Protocol):
    canonical_json: str
    tools: Sequence[object]
    next_cursor: str | None
    ttl_ms: int
    cache_scope: str


class CatalogObservationProvider(Protocol):
    def observe_catalog(self) -> CatalogObservation: ...


class CodingToolsCatalogGate:
    """Duck-typed gate for the SDK-isolated CodingToolsMCPClient facade."""

    def __init__(
        self,
        accumulator: CatalogAccumulator,
        lock: CatalogLock,
        *,
        session_binding: CatalogSessionBinding | None = None,
        observation_started_at_monotonic: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not callable(clock):
            raise _malformed("catalog clock is unavailable")
        if session_binding is not None and not isinstance(
            session_binding, CatalogSessionBinding
        ):
            raise _malformed("catalog session binding is invalid")
        started_at = clock() if observation_started_at_monotonic is None else (
            observation_started_at_monotonic
        )
        if (
            type(started_at) not in {int, float}
            or isinstance(started_at, bool)
            or not math.isfinite(float(started_at))
        ):
            raise _malformed("catalog observation start is invalid")
        self._accumulator = accumulator
        self._lock = lock
        self._session_binding = session_binding
        self._observation_started_at_monotonic = float(started_at)
        self._clock = clock
        self._expected_cursor: str | None = None
        self._observation: CatalogObservation | None = None
        self._list_changed_invalidated = False
        self._tool_call_started = False
        self._tool_call_completed = False

    @property
    def observation(self) -> CatalogObservation | None:
        return self._observation

    @property
    def catalog_deadline_monotonic(self) -> float | None:
        observation = self._observation
        if observation is None or observation.effective_ttl_ms == 0:
            return None
        return self._observation_started_at_monotonic + (
            observation.effective_ttl_ms / 1_000
        )

    def invalidate_list_changed(self) -> None:
        self._list_changed_invalidated = True

    def _runtime_deadline(self, session_binding: CatalogSessionBinding) -> float:
        observation = self._observation
        if observation is None:
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "tool call has no verified catalog observation",
            )
        expected = self._session_binding
        if expected is None or session_binding != expected:
            raise CatalogGateError(
                CatalogFailure.CATALOG_DRIFT,
                "catalog authentication or session binding changed",
            )
        if session_binding.profile_id != observation.profile_id:
            raise CatalogGateError(
                CatalogFailure.CATALOG_DRIFT,
                "catalog profile changed",
            )
        if self._list_changed_invalidated:
            raise CatalogGateError(
                CatalogFailure.CATALOG_DRIFT,
                "catalog listChanged invalidated the observation",
            )
        now = self._clock()
        if (
            type(now) not in {int, float}
            or isinstance(now, bool)
            or not math.isfinite(float(now))
        ):
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "catalog clock is unavailable",
            )
        now = float(now)
        credential_deadline = float(
            session_binding.credential_expires_at_monotonic
        )
        if now >= credential_deadline:
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "catalog credential snapshot expired",
            )
        catalog_deadline = self.catalog_deadline_monotonic
        if catalog_deadline is not None and now >= catalog_deadline:
            raise CatalogGateError(
                CatalogFailure.CATALOG_DRIFT,
                "catalog observation expired",
            )
        if self._tool_call_completed:
            raise CatalogGateError(
                CatalogFailure.CATALOG_DRIFT,
                "catalog observation was already consumed",
            )
        return (
            credential_deadline
            if catalog_deadline is None
            else min(credential_deadline, catalog_deadline)
        )

    def validate_tool_call_preflight(
        self, session_binding: CatalogSessionBinding
    ) -> float:
        deadline = self._runtime_deadline(session_binding)
        self._tool_call_started = True
        return deadline

    def validate_discovery(self, result: object) -> object:
        if getattr(result, "protocol_version", None) != self._accumulator.protocol_version:
            raise _malformed("discovery protocol does not match configured profile")
        return result

    def validate_tool_list(self, result: _ToolListLike) -> _ToolListLike:
        if not isinstance(result.canonical_json, str):
            raise _malformed("tools/list capture is unavailable")
        try:
            raw = result.canonical_json.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise _malformed("tools/list capture is not UTF-8") from exc
        page = self._accumulator.add_page(raw, request_cursor=self._expected_cursor)
        projected_tools = tuple(result.tools)
        if len(projected_tools) != len(page.tools):
            raise _malformed("SDK tool projection differs from the raw tools/list capture")
        for projected, observed in zip(projected_tools, page.tools, strict=True):
            projected_json = getattr(projected, "canonical_json", None)
            projected_sha = getattr(projected, "sha256", None)
            if (
                getattr(projected, "name", None) != observed.name
                or projected_json != observed.wire_json
                or projected_sha != _sha256(observed.wire_json.encode("utf-8"))
            ):
                raise _malformed(
                    "SDK tool projection differs from the raw tools/list capture"
                )
        if (
            page.next_cursor != result.next_cursor
            or (page.ttl_ms if page.ttl_ms is not None else 0) != result.ttl_ms
            or (page.cache_scope if page.cache_scope is not None else result.cache_scope)
            != result.cache_scope
        ):
            raise _malformed("SDK projection differs from the raw tools/list capture")
        self._expected_cursor = page.next_cursor
        if page.next_cursor is None:
            observation = self._accumulator.finish()
            verify_catalog_lock(observation, self._lock)
            self._observation = observation
        return result

    def validate_tool_call(
        self,
        result: object,
        *,
        session_binding: CatalogSessionBinding | None = None,
    ) -> object:
        selected_binding = self._session_binding if session_binding is None else (
            session_binding
        )
        if selected_binding is None:
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "tool call has no catalog session binding",
            )
        self._runtime_deadline(selected_binding)
        if not self._tool_call_started:
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "tool call did not pass catalog preflight",
            )
        self._tool_call_completed = True
        return result


class CodingToolsBindingProvider:
    """Project reviewed E2 wrappers into task-bound schema-2 Tool bindings."""

    def __init__(
        self,
        *,
        policy: CatalogPolicy,
        lock: CatalogLock,
        catalog_observer: CatalogObservationProvider,
        workspace_root_sha256: str,
        enable_e4_apply_patch: bool = False,
        enable_e4_session_tools: bool = False,
    ) -> None:
        if (
            not isinstance(workspace_root_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", workspace_root_sha256) is None
        ):
            raise _malformed("workspace root digest is invalid")
        if type(enable_e4_apply_patch) is not bool:
            raise _malformed("E4 apply-patch activation must be boolean")
        if type(enable_e4_session_tools) is not bool:
            raise _malformed("E4 session-tool activation must be boolean")
        if (
            policy.profile_id != lock.profile_id
            or policy.protocol_version != lock.protocol_version
            or policy.execution_target_id != lock.execution_target_id
            or policy.policy_sha256 != lock.policy_sha256
        ):
            raise CatalogGateError(
                CatalogFailure.CATALOG_DRIFT,
                "policy and catalog lock identities do not match",
            )
        self._policy = policy
        self._lock = lock
        observer = getattr(catalog_observer, "observe_catalog", None)
        if not callable(observer):
            raise _malformed("catalog observer is unavailable")
        self._catalog_observer = catalog_observer
        self._workspace_root_sha256 = workspace_root_sha256
        self._enable_e4_apply_patch = enable_e4_apply_patch
        self._enable_e4_session_tools = enable_e4_session_tools

    def configure_e4_session_tools(self, enabled: bool) -> None:
        if type(enabled) is not bool:
            raise _malformed("E4 session-tool activation must be boolean")
        self._enable_e4_session_tools = enabled

    @property
    def policy(self) -> CatalogPolicy:
        return self._policy

    @property
    def catalog_lock_sha256(self) -> str:
        return self._lock.catalog_lock_sha256

    @property
    def catalog_lock(self) -> CatalogLock:
        return self._lock

    def _wrapper(self, tool_name: str) -> WrapperPolicy:
        try:
            return self._policy.wrapper(tool_name)
        except KeyError:
            try:
                return self._policy.wrapper_for_upstream_tool(tool_name)
            except KeyError as exc:
                raise ToolBrokerError(ToolFailureCode.INVALID_TOOL) from exc

    def _require_enabled_wrapper(self, wrapper: WrapperPolicy) -> None:
        if (
            wrapper.activation is PolicyActivation.E2_ACTIVE
            and wrapper.effect is ToolEffect.READ_ONLY
        ):
            return
        if (
            self._enable_e4_apply_patch
            and wrapper.activation is PolicyActivation.E4_RESERVED
            and wrapper.wrapper_name == "coding_apply_patch"
            and wrapper.upstream_tool_name == "apply_patch"
            and wrapper.effect is ToolEffect.MUTATING
        ):
            return
        if (
            self._enable_e4_session_tools
            and wrapper.activation is PolicyActivation.E4_RESERVED
            and wrapper.wrapper_name
            in {"coding_exec_command", "coding_read_output", "coding_kill_session"}
            and wrapper.upstream_tool_name
            in {"exec_command", "read_output", "kill_session"}
            and wrapper.effect
            in {ToolEffect.MUTATING, ToolEffect.READ_ONLY, ToolEffect.SESSION_CONTROL}
        ):
            return
        raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)

    @staticmethod
    def _input_schema(
        wrapper: WrapperPolicy, catalog_tool: CatalogTool
    ) -> tuple[dict[str, object], object]:
        try:
            schema = parse_strict_json(
                catalog_tool.input_schema_json.encode("utf-8"),
                maximum_bytes=MAX_TOOL_SCHEMA_BYTES,
                maximum_depth=MAX_SCHEMA_DEPTH,
                maximum_nodes=MAX_SCHEMA_NODES,
                detail="locked input schema",
            )
            if not isinstance(schema, dict) or schema.get("type") != "object":
                raise ValueError("input schema root must be an object")
            validator_class = validator_for(schema)
            validator_class.check_schema(schema)
            properties = schema.get("properties", {})
            if not isinstance(properties, dict):
                raise ValueError("input schema properties must be an object")
            projected = frozenset(
                field_name
                for projection in wrapper.argument_projection
                for field_name in _projected_upstream_fields(projection)
            )
            if not projected.issubset(properties):
                raise ValueError("input schema omits a projected field")
            required = schema.get("required", ())
            if not isinstance(required, list) or any(
                not isinstance(item, str) for item in required
            ):
                if required != ():
                    raise ValueError("input schema required must be an array")
                required = []
            if not set(required).issubset(projected):
                raise ValueError("input schema requires an unprojected field")
            return schema, validator_class(schema)
        except (
            CatalogGateError,
            JSONSchemaSchemaError,
            TypeError,
            UnicodeEncodeError,
            ValueError,
        ) as exc:
            raise ToolBrokerError(ToolFailureCode.CATALOG_DRIFT) from exc

    def project_arguments(
        self,
        wrapper: WrapperPolicy,
        arguments_json: str,
        *,
        catalog_tool: CatalogTool | None = None,
    ) -> dict[str, object]:
        try:
            value = parse_strict_json(
                arguments_json.encode("utf-8"),
                maximum_bytes=MAX_TOOL_ARGUMENT_BYTES,
                maximum_depth=MAX_TOOL_ARGUMENT_DEPTH + 1,
                maximum_nodes=MAX_TOOL_ARGUMENT_VALUES + MAX_TOOL_ARGUMENT_KEYS,
                detail="tool arguments",
            )
        except (CatalogGateError, TypeError, UnicodeEncodeError) as exc:
            raise ToolBrokerError(ToolFailureCode.INVALID_ARGUMENTS) from exc
        if not isinstance(value, dict) or not set(value).issubset(
            wrapper.local_argument_fields
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_ARGUMENTS)
        supported_transforms = {
            ArgumentTransform.IDENTITY,
            ArgumentTransform.SESSION_HANDLE_TO_UPSTREAM_SESSION_ID,
            ArgumentTransform.SESSION_HANDLE_TO_UPSTREAM_OUTPUT_REF,
            ArgumentTransform.GIT_DIFF_MODE_TO_FLAGS,
        }
        if any(
            projection.transform not in supported_transforms
            for projection in wrapper.argument_projection
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        projected: dict[str, object] = {}
        for projection in wrapper.argument_projection:
            if projection.local_name not in value:
                continue
            item = value[projection.local_name]
            if projection.transform is ArgumentTransform.GIT_DIFF_MODE_TO_FLAGS:
                if not isinstance(item, str) or item not in {"staged", "worktree"}:
                    raise ToolBrokerError(ToolFailureCode.INVALID_ARGUMENTS)
                projected["staged"] = item == "staged"
                projected["unstaged"] = item == "worktree"
                continue
            projected[projection.upstream_name] = item
        if catalog_tool is not None:
            _schema, validator = self._input_schema(wrapper, catalog_tool)
            try:
                validator.validate(projected)
            except JSONSchemaValidationError as exc:
                raise ToolBrokerError(ToolFailureCode.INVALID_ARGUMENTS) from exc
        return projected

    @staticmethod
    def _catalog_tool(
        wrapper: WrapperPolicy, observation: CatalogObservation
    ) -> CatalogTool:
        selected = next(
            (
                item
                for item in observation.tools
                if item.name == wrapper.upstream_tool_name
            ),
            None,
        )
        if selected is None:
            raise ToolBrokerError(ToolFailureCode.CATALOG_DRIFT)
        return selected

    def _required_grants(
        self, wrapper: WrapperPolicy, operation_task_id: str
    ) -> tuple[TaskCapabilityGrant, ...]:
        task_digest = operation_task_resource_sha256(operation_task_id)
        target_digest = execution_target_resource_sha256(
            self._policy.execution_target_id
        )
        grants = [
            TaskCapabilityGrant(
                capability=TaskCapability.TASK_READ,
                resource_kind=AuthorityResourceKind.OPERATION_TASK,
                resource_identity_digest=task_digest,
            )
        ]
        for required in wrapper.required_capabilities:
            if required.resource_kind is AuthorityResourceKind.OPERATION_TASK:
                resource_digest = task_digest
            elif required.resource_kind is AuthorityResourceKind.EXECUTION_TARGET:
                resource_digest = target_digest
            elif required.resource_kind is AuthorityResourceKind.WORKSPACE_ROOT:
                resource_digest = self._workspace_root_sha256
            else:  # pragma: no cover - enum exhaustiveness
                raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
            grants.append(
                TaskCapabilityGrant(
                    capability=required.capability,
                    resource_kind=required.resource_kind,
                    resource_identity_digest=resource_digest,
                )
            )
        unique = {
            (
                grant.capability.value,
                grant.resource_kind.value,
                grant.resource_identity_digest,
            ): grant
            for grant in grants
        }
        return tuple(unique[key] for key in sorted(unique))

    def resolve(
        self,
        tool_name: str,
        *,
        operation_task_id: str | None = None,
        request: object | None = None,
    ) -> ToolBinding:
        if operation_task_id is None and request is not None:
            operation_task_id = getattr(request, "operation_task_id", None)
        if not isinstance(operation_task_id, str):
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        wrapper = self._wrapper(tool_name)
        self._require_enabled_wrapper(wrapper)
        arguments_json: str | None = None
        if request is not None:
            if getattr(request, "tool_name", None) != tool_name or not isinstance(
                getattr(request, "arguments_json", None), str
            ):
                raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
            arguments_json = request.arguments_json
        try:
            observation = self._catalog_observer.observe_catalog()
            if not isinstance(observation, CatalogObservation):
                raise CatalogGateError(
                    CatalogFailure.CATALOG_UNAVAILABLE,
                    "catalog observer returned no verified observation",
                )
            verify_catalog_lock(observation, self._lock)
        except CatalogGateError as exc:
            failure = (
                ToolFailureCode.CATALOG_UNAVAILABLE
                if exc.code is CatalogFailure.CATALOG_UNAVAILABLE
                else ToolFailureCode.CATALOG_DRIFT
            )
            raise ToolBrokerError(failure) from exc
        if arguments_json is None:
            return self.binding_for_observation(
                tool_name,
                operation_task_id=operation_task_id,
                observation=observation,
            )
        return self.resolve_dispatch_plan(
            tool_name,
            operation_task_id=operation_task_id,
            arguments_json=arguments_json,
            observation=observation,
        ).binding

    def resolve_dispatch_plan(
        self,
        tool_name: str,
        *,
        operation_task_id: str,
        arguments_json: str,
        observation: CatalogObservation,
    ) -> CodingToolsDispatchPlan:
        wrapper = self._wrapper(tool_name)
        self._require_enabled_wrapper(wrapper)
        binding = self.binding_for_observation(
            tool_name,
            operation_task_id=operation_task_id,
            observation=observation,
        )
        catalog_tool = self._catalog_tool(wrapper, observation)
        projected = self.project_arguments(
            wrapper,
            arguments_json,
            catalog_tool=catalog_tool,
        )
        return CodingToolsDispatchPlan(
            binding=binding,
            wrapper=wrapper,
            catalog_tool=catalog_tool,
            projected_arguments_json=canonicalize_strict_json(projected),
        )

    def binding_for_observation(
        self,
        tool_name: str,
        *,
        operation_task_id: str,
        observation: CatalogObservation,
    ) -> ToolBinding:
        wrapper = self._wrapper(tool_name)
        self._require_enabled_wrapper(wrapper)
        try:
            verify_catalog_lock(observation, self._lock)
        except CatalogGateError as exc:
            raise ToolBrokerError(ToolFailureCode.CATALOG_DRIFT) from exc
        if (
            observation.profile_id != self._policy.profile_id
            or observation.protocol_version != self._policy.protocol_version
            or observation.execution_target_id != self._policy.execution_target_id
            or observation.policy_sha256 != self._policy.policy_sha256
            or wrapper.upstream_tool_name not in observation.tool_names
        ):
            raise ToolBrokerError(ToolFailureCode.CATALOG_DRIFT)
        catalog_tool = self._catalog_tool(wrapper, observation)
        self._input_schema(wrapper, catalog_tool)
        return ToolBinding.create(
            adapter_id=ToolAdapterId.CODING_TOOLS_VPS.value,
            tool_name=tool_name,
            effect=wrapper.effect,
            execution_target_id=self._policy.execution_target_id,
            required_grants=self._required_grants(wrapper, operation_task_id),
            endpoint_sha256=_sha256(self._policy.endpoint.encode("utf-8")),
            profile_id=self._policy.profile_id,
            protocol_version=self._policy.protocol_version,
            catalog_lock_sha256=self._lock.catalog_lock_sha256,
            policy_sha256=self._policy.policy_sha256,
            dispatch_claim_seconds=DISPATCH_CLAIM_SECONDS,
        )


__all__ = [
    "ArgumentProjection",
    "ArgumentTransform",
    "CODING_TOOLS_ADAPTER_ID",
    "CODING_TOOLS_EXECUTION_TARGET_ID",
    "CODING_TOOLS_MCP_ENDPOINT",
    "CatalogAccumulator",
    "CatalogFailure",
    "CatalogGateError",
    "CatalogIcon",
    "CatalogLock",
    "CatalogLockState",
    "CatalogObservation",
    "CatalogObservationProvider",
    "CatalogPage",
    "CatalogPolicy",
    "CatalogSessionBinding",
    "CatalogTool",
    "canonicalize_strict_json",
    "parse_catalog_connection_identity",
    "parse_catalog_lock",
    "CodingToolsCatalogGate",
    "CodingToolsBindingProvider",
    "CodingToolsDispatchPlan",
    "CompleteNonexecutionRule",
    "LEGACY_CATALOG_TTL_SECONDS",
    "LEGACY_PROFILE_ID",
    "LEGACY_PROTOCOL_VERSION",
    "MAX_CATALOG_BYTES",
    "MAX_CATALOG_CURSOR_BYTES",
    "MAX_CATALOG_PAGES",
    "MAX_CATALOG_TOOLS",
    "MAX_CATALOG_TTL_SECONDS",
    "MAX_SCHEMA_DEPTH",
    "MAX_SCHEMA_NODES",
    "MAX_TOOL_SCHEMA_BYTES",
    "MODERN_PROFILE_ID",
    "MODERN_PROTOCOL_VERSION",
    "PolicyActivation",
    "PolicyPhase",
    "REVIEWED_CODING_TOOLS_POLICY_SHA256",
    "RequiredCapability",
    "WrapperPolicy",
    "load_catalog_lock",
    "load_catalog_policy",
    "parse_catalog_page",
    "parse_strict_json",
    "serialize_observed_catalog_lock",
    "verify_catalog_lock",
]
