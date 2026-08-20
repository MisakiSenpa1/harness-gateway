"""Policy-bound Coding Tools MCP binding provider and Tool Broker adapter."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import time
from collections.abc import Mapping
from typing import Callable, Protocol, cast

from jsonschema.exceptions import SchemaError as JSONSchemaSchemaError
from jsonschema.exceptions import ValidationError as JSONSchemaValidationError
from jsonschema.validators import validator_for

from harness_gateway.core.contracts import (
    MAX_TOOL_RESULT_BYTES,
    MAX_TOOL_RESULT_ITEMS,
    ToolAdapterId,
    ToolAudioContent,
    ToolEffect,
    ToolEmbeddedBlobResourceContent,
    ToolEmbeddedTextResourceContent,
    ToolFailureCode,
    ToolImageContent,
    ToolInvocation,
    ToolOutcomeDigestKind,
    ToolResourceLinkContent,
    ToolResult,
    ToolTextContent,
    ToolUnknownReason,
    ValidationError as ContractValidationError,
    tool_argument_facts,
)

from .broker import ToolAdapterNonExecution, ToolAdapterOutcomeUnknown, ToolAdapterResult
from .coding_tools_catalog import (
    MAX_CATALOG_BYTES,
    MAX_CATALOG_TTL_SECONDS,
    MAX_SCHEMA_DEPTH,
    MAX_SCHEMA_NODES,
    CatalogAccumulator,
    CatalogFailure,
    CatalogGateError,
    CatalogLock,
    CatalogObservation,
    CatalogPolicy,
    CatalogSessionBinding,
    CatalogTool,
    CodingToolsBindingProvider,
    CodingToolsCatalogGate,
    ArgumentTransform,
    LEGACY_PROFILE_ID,
    MODERN_PROFILE_ID,
    canonicalize_strict_json,
    load_catalog_lock,
    load_catalog_policy,
    parse_strict_json,
)
from .coding_tools_client import (
    LEGACY_MODE,
    MODERN_MODE,
    BearerProvider,
    CodingToolsClientError,
    CodingToolsClientFailure,
    CodingToolsMCPClient,
    HTTPXValidatedIPPostBackend,
    SystemDNSResolver,
    ValidatedIPPostBackend,
)


_SERVER_INFO_META_KEY = "io.modelcontextprotocol/serverInfo"
_HEX_DIGITS = frozenset("0123456789abcdef")


class CodingToolsClientFactory(Protocol):
    def __call__(self, mode: str) -> object: ...


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and set(value).issubset(_HEX_DIGITS)
    )


def _connection_identity(
    canonical_json: str, *, profile_id: str
) -> tuple[str, str, Mapping[str, object]]:
    value = parse_strict_json(
        canonical_json.encode("utf-8"),
        maximum_bytes=MAX_CATALOG_BYTES,
        maximum_depth=MAX_SCHEMA_DEPTH + 8,
        maximum_nodes=MAX_SCHEMA_NODES,
        detail="connection metadata",
    )
    if not isinstance(value, dict):
        raise CatalogGateError(
            CatalogFailure.CATALOG_MALFORMED,
            "connection metadata must be an object",
        )
    capabilities = value.get("capabilities")
    if not isinstance(capabilities, dict) or not isinstance(
        capabilities.get("tools"), dict
    ):
        raise CatalogGateError(
            CatalogFailure.CATALOG_MALFORMED,
            "connection tools capability is missing",
        )
    if profile_id == LEGACY_PROFILE_ID:
        server = value.get("serverInfo")
    else:
        meta = value.get("_meta")
        server = meta.get(_SERVER_INFO_META_KEY) if isinstance(meta, dict) else None
    if not isinstance(server, dict):
        raise CatalogGateError(
            CatalogFailure.CATALOG_MALFORMED,
            "connection server identity is missing",
        )
    name = server.get("name")
    version = server.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise CatalogGateError(
            CatalogFailure.CATALOG_MALFORMED,
            "connection server identity is invalid",
        )
    return name, version, cast(Mapping[str, object], capabilities["tools"])


def _exact_object(
    value: object,
    *,
    required: frozenset[str],
    allowed: frozenset[str],
) -> dict[str, object]:
    if (
        not isinstance(value, dict)
        or not required.issubset(value)
        or not set(value).issubset(allowed)
    ):
        raise ValueError("invalid result member set")
    return value


def _annotations_json(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("annotations must be an object")
    return canonicalize_strict_json(value)


def _optional_text(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("optional text is invalid")
    return value


def _content_item(value: object) -> object:
    if not isinstance(value, dict) or not isinstance(value.get("type"), str):
        raise ValueError("content item is invalid")
    kind = value["type"]
    if kind == "text":
        item = _exact_object(
            value,
            required=frozenset({"type", "text"}),
            allowed=frozenset({"type", "text", "annotations"}),
        )
        if not isinstance(item["text"], str):
            raise ValueError("text content is invalid")
        return ToolTextContent(
            item["text"], annotations_json=_annotations_json(item.get("annotations"))
        )
    if kind in {"image", "audio"}:
        item = _exact_object(
            value,
            required=frozenset({"type", "data", "mimeType"}),
            allowed=frozenset({"type", "data", "mimeType", "annotations"}),
        )
        if not isinstance(item["data"], str) or not isinstance(item["mimeType"], str):
            raise ValueError("binary content is invalid")
        kwargs = {
            "annotations_json": _annotations_json(item.get("annotations"))
        }
        if kind == "image":
            return ToolImageContent(item["data"], item["mimeType"], **kwargs)
        return ToolAudioContent(item["data"], item["mimeType"], **kwargs)
    if kind == "resource_link":
        item = _exact_object(
            value,
            required=frozenset({"type", "uri", "name"}),
            allowed=frozenset(
                {
                    "type",
                    "uri",
                    "name",
                    "title",
                    "description",
                    "mimeType",
                    "size",
                    "annotations",
                }
            ),
        )
        if not isinstance(item["uri"], str) or not isinstance(item["name"], str):
            raise ValueError("resource link is invalid")
        size = item.get("size")
        if size is not None and type(size) is not int:
            raise ValueError("resource size is invalid")
        return ToolResourceLinkContent(
            uri=item["uri"],
            name=item["name"],
            title=_optional_text(item.get("title")),
            description=_optional_text(item.get("description")),
            mime_type=_optional_text(item.get("mimeType")),
            size=cast(int | None, size),
            annotations_json=_annotations_json(item.get("annotations")),
        )
    if kind == "resource":
        item = _exact_object(
            value,
            required=frozenset({"type", "resource"}),
            allowed=frozenset({"type", "resource", "annotations"}),
        )
        resource = item["resource"]
        if not isinstance(resource, dict) or not isinstance(resource.get("uri"), str):
            raise ValueError("embedded resource is invalid")
        annotations = _annotations_json(item.get("annotations"))
        if "text" in resource:
            embedded = _exact_object(
                resource,
                required=frozenset({"uri", "text"}),
                allowed=frozenset({"uri", "text", "mimeType"}),
            )
            if not isinstance(embedded["text"], str):
                raise ValueError("embedded text resource is invalid")
            return ToolEmbeddedTextResourceContent(
                uri=embedded["uri"],
                text=embedded["text"],
                mime_type=_optional_text(embedded.get("mimeType")),
                annotations_json=annotations,
            )
        if "blob" in resource:
            embedded = _exact_object(
                resource,
                required=frozenset({"uri", "blob"}),
                allowed=frozenset({"uri", "blob", "mimeType"}),
            )
            if not isinstance(embedded["blob"], str):
                raise ValueError("embedded blob resource is invalid")
            return ToolEmbeddedBlobResourceContent(
                uri=embedded["uri"],
                blob_base64=embedded["blob"],
                mime_type=_optional_text(embedded.get("mimeType")),
                annotations_json=annotations,
            )
    raise ValueError("unsupported content item")


def _validate_output_schema(tool: CatalogTool, value: object) -> None:
    if tool.output_schema_json is None:
        return
    schema = parse_strict_json(
        tool.output_schema_json.encode("utf-8"),
        maximum_bytes=MAX_CATALOG_BYTES,
        maximum_depth=MAX_SCHEMA_DEPTH,
        maximum_nodes=MAX_SCHEMA_NODES,
        detail="locked output schema",
    )
    validator_class = validator_for(schema)
    validator_class.check_schema(schema)
    validator_class(schema).validate(value)


def _normalized_result(
    raw_json: str, *, profile_id: str, tool: CatalogTool
) -> ToolResult:
    value = parse_strict_json(
        raw_json.encode("utf-8"),
        maximum_bytes=MAX_TOOL_RESULT_BYTES,
        maximum_depth=MAX_SCHEMA_DEPTH + 8,
        maximum_nodes=MAX_TOOL_RESULT_BYTES,
        detail="tools/call result",
    )
    allowed = {"content", "isError", "structuredContent", "_meta"}
    if profile_id == MODERN_PROFILE_ID:
        allowed.add("resultType")
    result = _exact_object(
        value,
        required=frozenset({"content"}),
        allowed=frozenset(allowed),
    )
    if profile_id == MODERN_PROFILE_ID and result.get("resultType") != "complete":
        raise ValueError("modern resultType is not complete")
    content = result["content"]
    if not isinstance(content, list) or len(content) > MAX_TOOL_RESULT_ITEMS:
        raise ValueError("result content is invalid")
    is_error = result.get("isError", False)
    if type(is_error) is not bool:
        raise ValueError("result isError is invalid")
    structured_json: str | None = None
    if "structuredContent" in result:
        _validate_output_schema(tool, result["structuredContent"])
        structured_json = canonicalize_strict_json(result["structuredContent"])
    metadata_json = _annotations_json(result.get("_meta"))
    return ToolResult(
        content=tuple(cast(object, _content_item(item)) for item in content),
        is_error=is_error,
        structured_content_json=structured_json,
        metadata_json=metadata_json,
    )


def _protocol_failure(code: int) -> ToolFailureCode:
    return {
        -32700: ToolFailureCode.RESPONSE_MALFORMED,
        -32600: ToolFailureCode.INVALID_CONTRACT,
        -32601: ToolFailureCode.INVALID_TOOL,
        -32602: ToolFailureCode.INVALID_ARGUMENTS,
    }.get(code, ToolFailureCode.PROTOCOL_ERROR)


class CodingToolsAdapter:
    """Run one verified catalog traversal and one fixed upstream tool call."""

    adapter_id = ToolAdapterId.CODING_TOOLS_VPS

    def __init__(
        self,
        *,
        workspace_root_sha256: str,
        policy: CatalogPolicy | None = None,
        catalog_lock: CatalogLock | None = None,
        bearer_provider: BearerProvider | None = None,
        resolver: object | None = None,
        backend: ValidatedIPPostBackend | None = None,
        client_factory: CodingToolsClientFactory | None = None,
        local_catalog_ttl_seconds: int = MAX_CATALOG_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        enable_e4_apply_patch: bool = False,
        enable_e4_session_tools: bool = False,
    ) -> None:
        if type(local_catalog_ttl_seconds) is not int or not (
            0 <= local_catalog_ttl_seconds <= MAX_CATALOG_TTL_SECONDS
        ):
            raise ValueError("local catalog TTL is invalid")
        if not callable(clock):
            raise ValueError("clock is unavailable")
        if type(enable_e4_apply_patch) is not bool:
            raise ValueError("E4 apply-patch activation must be boolean")
        if type(enable_e4_session_tools) is not bool:
            raise ValueError("E4 session-tool activation must be boolean")
        self._clock = clock
        self._policy = load_catalog_policy() if policy is None else policy
        self._lock = load_catalog_lock() if catalog_lock is None else catalog_lock
        self._local_catalog_ttl_seconds = local_catalog_ttl_seconds
        self._enable_e4_apply_patch = enable_e4_apply_patch
        self._enable_e4_session_tools = enable_e4_session_tools
        self._session_resolver: Callable[[str, str], str] | None = None
        self._mode = (
            LEGACY_MODE if self._policy.profile_id == LEGACY_PROFILE_ID else MODERN_MODE
        )
        if self._policy.profile_id not in {LEGACY_PROFILE_ID, MODERN_PROFILE_ID}:
            raise ValueError("policy profile is invalid")
        if client_factory is None:
            if bearer_provider is None:
                raise ValueError("bearer_provider is required")
            selected_resolver = (
                SystemDNSResolver(clock=self._clock) if resolver is None else resolver
            )
            selected_backend = (
                HTTPXValidatedIPPostBackend() if backend is None else backend
            )

            def default_factory(mode: str) -> object:
                return CodingToolsMCPClient(
                    mode=mode,
                    resolver=cast(object, selected_resolver),
                    backend=selected_backend,
                    bearer_provider=bearer_provider,
                    clock=self._clock,
                )

            self._client_factory: CodingToolsClientFactory = default_factory
        else:
            self._client_factory = client_factory
        self.binding_provider = CodingToolsBindingProvider(
            policy=self._policy,
            lock=self._lock,
            catalog_observer=self,
            workspace_root_sha256=workspace_root_sha256,
            enable_e4_apply_patch=enable_e4_apply_patch,
            enable_e4_session_tools=enable_e4_session_tools,
        )

    def configure_e4_session_tools(
        self,
        *,
        enabled: bool,
        session_resolver: Callable[[str, str], str],
    ) -> None:
        """Install the single-worker opaque-handle resolver before dispatch."""

        if type(enabled) is not bool or not callable(session_resolver):
            raise ValueError("E4 session runtime configuration is invalid")
        self._enable_e4_session_tools = enabled
        self._session_resolver = session_resolver if enabled else None
        self.binding_provider.configure_e4_session_tools(enabled)

    async def _catalog_for_active_client(self, client: object) -> CatalogObservation:
        metadata = getattr(client, "connection_metadata", None)
        if (
            metadata is None
            or getattr(metadata, "mode", None) != self._mode
            or getattr(metadata, "protocol_version", None)
            != self._policy.protocol_version
            or not isinstance(getattr(metadata, "canonical_json", None), str)
        ):
            raise CatalogGateError(
                CatalogFailure.CATALOG_DRIFT,
                "connection metadata does not match policy",
            )
        server_name, server_version, tools_capability = _connection_identity(
            metadata.canonical_json,
            profile_id=self._policy.profile_id,
        )
        session_binding = getattr(client, "catalog_session_binding", None)
        if not isinstance(session_binding, CatalogSessionBinding):
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "client catalog session binding is unavailable",
            )
        observation_started_at = self._clock()
        accumulator = CatalogAccumulator(
            profile_id=self._policy.profile_id,
            protocol_version=self._policy.protocol_version,
            server_name=server_name,
            server_version=server_version,
            tools_capability=tools_capability,
            policy=self._policy,
            local_ttl_seconds=self._local_catalog_ttl_seconds,
        )
        gate = CodingToolsCatalogGate(
            accumulator,
            self._lock,
            session_binding=session_binding,
            observation_started_at_monotonic=observation_started_at,
            clock=self._clock,
        )
        install_gate = getattr(client, "install_catalog_gate", None)
        if not callable(install_gate):
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "client cannot install a catalog gate",
            )
        install_gate(gate)
        cursor: str | None = None
        while True:
            listed = await client.list_tools(cursor=cursor)
            cursor = getattr(listed, "next_cursor", None)
            if cursor is None:
                break
        observation = gate.observation
        if not isinstance(observation, CatalogObservation):
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "catalog observation is incomplete",
            )
        return observation

    async def _observe_catalog_async(self) -> CatalogObservation:
        async with asyncio.timeout(600.0):
            client = self._client_factory(self._mode)
            if self._mode == MODERN_MODE:
                discover = getattr(client, "discover", None)
                if not callable(discover):
                    raise CatalogGateError(
                        CatalogFailure.CATALOG_UNAVAILABLE,
                        "modern client has no discovery operation",
                    )
                await discover()
            async with client:
                return await self._catalog_for_active_client(client)

    def observe_catalog(self) -> CatalogObservation:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "synchronous catalog observation requires a worker thread",
            )
        try:
            return asyncio.run(self._observe_catalog_async())
        except CatalogGateError:
            raise
        except CodingToolsClientError as exc:
            failure = (
                CatalogFailure.CATALOG_MALFORMED
                if exc.code
                in {
                    CodingToolsClientFailure.RESPONSE_MALFORMED,
                    CodingToolsClientFailure.RESPONSE_ID_MISMATCH,
                }
                else CatalogFailure.CATALOG_UNAVAILABLE
            )
            raise CatalogGateError(failure, "catalog observation failed") from exc
        except Exception as exc:
            raise CatalogGateError(
                CatalogFailure.CATALOG_UNAVAILABLE,
                "catalog observation failed",
            ) from exc

    def _fragment_facts(self, sha256: object, byte_count: object) -> dict[str, object]:
        if (
            _is_sha256(sha256)
            and type(byte_count) is int
            and 1 <= byte_count <= MAX_TOOL_RESULT_BYTES
        ):
            return {
                "digest_kind": ToolOutcomeDigestKind.UNTRUSTED_RESPONSE_FRAGMENT,
                "untrusted_fragment_sha256": sha256,
                "untrusted_fragment_byte_count": byte_count,
            }
        return {}

    def _validate_call_result_facts(self, called: object, *, kind: str) -> None:
        canonical_json = getattr(called, "canonical_json", None)
        if not isinstance(canonical_json, str):
            raise ValueError("tools/call result capture is unavailable")
        try:
            encoded = canonical_json.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("tools/call result capture is not UTF-8") from exc
        if (
            not encoded
            or len(encoded) > MAX_TOOL_RESULT_BYTES
            or getattr(called, "kind", None) != kind
            or getattr(called, "sha256", None) != hashlib.sha256(encoded).hexdigest()
            or getattr(called, "byte_count", None) != len(encoded)
            or getattr(called, "http_status_class", None) != 2
            or not _is_sha256(getattr(called, "json_rpc_id_sha256", None))
        ):
            raise ValueError("tools/call result correlation facts are invalid")
        session_digest = getattr(called, "upstream_session_id_sha256", None)
        if session_digest is not None and not _is_sha256(session_digest):
            raise ValueError("tools/call session correlation is invalid")
        if self._policy.profile_id == MODERN_PROFILE_ID and session_digest is not None:
            raise ValueError("modern tools/call cannot carry a legacy session")
        is_error = getattr(called, "is_error", None)
        if kind == "tool_result" and type(is_error) is not bool:
            raise ValueError("tools/call error projection is invalid")
        if kind == "input_required" and is_error is not None:
            raise ValueError("input-required cannot carry isError")

    def _validated_wire_observation(self, observation: object) -> object | None:
        if (
            observation is None
            or getattr(observation, "method", None) != "tools/call"
            or getattr(observation, "transport_failed", None) is not False
        ):
            return None
        status = getattr(observation, "http_status", None)
        status_class = getattr(observation, "http_status_class", None)
        if status is not None and (
            type(status) is not int
            or status < 100
            or status > 599
            or status_class != status // 100
        ):
            return None
        if status is None and status_class is not None:
            return None
        response_sha256 = getattr(observation, "response_sha256", None)
        response_byte_count = getattr(observation, "response_byte_count", None)
        if (response_sha256 is None) != (response_byte_count is None):
            return None
        if response_sha256 is not None and (
            not _is_sha256(response_sha256)
            or type(response_byte_count) is not int
            or response_byte_count <= 0
        ):
            return None
        session_digest = getattr(observation, "upstream_session_id_sha256", None)
        if session_digest is not None and not _is_sha256(session_digest):
            return None
        if self._policy.profile_id == MODERN_PROFILE_ID and session_digest is not None:
            return None
        json_rpc_digest = getattr(observation, "json_rpc_id_sha256", None)
        if json_rpc_digest is not None and not _is_sha256(json_rpc_digest):
            return None
        protocol_code = getattr(observation, "protocol_code", None)
        if protocol_code is not None and type(protocol_code) is not int:
            return None
        return observation

    def _raise_client_failure(
        self,
        error: CodingToolsClientError,
        *,
        effect: ToolEffect = ToolEffect.READ_ONLY,
    ) -> None:
        observation = self._validated_wire_observation(error.observation)
        if observation is not None:
            rule = self._policy.complete_nonexecution_rule(effect)
            if (
                type(observation.protocol_code) is int
                and rule.allows_jsonrpc_error(observation.protocol_code)
                and _is_sha256(observation.response_sha256)
                and type(observation.response_byte_count) is int
                and observation.response_byte_count > 0
                and observation.http_status_class in {1, 2, 3, 4, 5}
                and _is_sha256(observation.json_rpc_id_sha256)
            ):
                raise ToolAdapterNonExecution(
                    _protocol_failure(observation.protocol_code),
                    digest_kind=ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR,
                    complete_response_sha256=observation.response_sha256,
                    complete_response_byte_count=observation.response_byte_count,
                    protocol_code=observation.protocol_code,
                    http_status_class=observation.http_status_class,
                    upstream_session_id_sha256=observation.upstream_session_id_sha256,
                    json_rpc_id_sha256=observation.json_rpc_id_sha256,
                ) from error
            if (
                type(observation.http_status) is int
                and rule.allows_http_status(observation.http_status)
                and _is_sha256(observation.response_sha256)
                and type(observation.response_byte_count) is int
                and observation.response_byte_count > 0
                and observation.http_status_class in {1, 2, 3, 4, 5}
                and observation.protocol_code is None
                and observation.upstream_session_id_sha256 is None
                and observation.json_rpc_id_sha256 is None
            ):
                raise ToolAdapterNonExecution(
                    ToolFailureCode.UPSTREAM_AUTH_FAILED,
                    digest_kind=ToolOutcomeDigestKind.NORMALIZED_HTTP_NONEXECUTION,
                    complete_response_sha256=observation.response_sha256,
                    complete_response_byte_count=observation.response_byte_count,
                    http_status_class=observation.http_status_class,
                ) from error
        if error.code is CodingToolsClientFailure.TIMEOUT:
            reason = ToolUnknownReason.RESPONSE_TIMEOUT
            failure = ToolFailureCode.PROTOCOL_ERROR
        elif error.code is CodingToolsClientFailure.RESPONSE_TOO_LARGE:
            reason = ToolUnknownReason.RESPONSE_OVERSIZE_AFTER_DISPATCH
            failure = ToolFailureCode.RESULT_TOO_LARGE
        elif error.code in {
            CodingToolsClientFailure.RESPONSE_MALFORMED,
            CodingToolsClientFailure.RESPONSE_ID_MISMATCH,
        }:
            reason = ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH
            failure = ToolFailureCode.RESPONSE_MALFORMED
        elif (
            error.code is CodingToolsClientFailure.HTTP_STATUS_REJECTED
            and observation is not None
            and observation.http_status == 404
            and observation.upstream_session_id_sha256 is not None
        ):
            reason = ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH
            failure = ToolFailureCode.SESSION_INVALID
        elif error.code in {
            CodingToolsClientFailure.DISCOVERY_REQUIRED,
            CodingToolsClientFailure.DISCOVERY_REJECTED,
        }:
            reason = ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH
            failure = ToolFailureCode.CATALOG_DRIFT
        elif error.code in {
            CodingToolsClientFailure.DNS_REJECTED,
            CodingToolsClientFailure.CONNECT_FAILED,
            CodingToolsClientFailure.TLS_FAILED,
            CodingToolsClientFailure.PEER_IP_MISMATCH,
            CodingToolsClientFailure.TRANSPORT_REJECTED,
        }:
            reason = ToolUnknownReason.CONNECTION_LOST_AFTER_DISPATCH
            failure = ToolFailureCode.PROTOCOL_ERROR
        elif error.code in {
            CodingToolsClientFailure.HTTP_STATUS_REJECTED,
            CodingToolsClientFailure.REDIRECT_REJECTED,
        }:
            reason = ToolUnknownReason.UPSTREAM_AMBIGUOUS_ERROR
            failure = ToolFailureCode.PROTOCOL_ERROR
        else:
            reason = ToolUnknownReason.CRASH_AFTER_DISPATCH
            failure = ToolFailureCode.INTERNAL_BOUNDED_ERROR
        fragment = (
            self._fragment_facts(
                observation.response_sha256, observation.response_byte_count
            )
            if (
                observation is not None
            )
            else {}
        )
        raise ToolAdapterOutcomeUnknown(reason, failure, **fragment) from error

    async def _dispatch_async(
        self,
        *,
        invocation: ToolInvocation,
        arguments_json: str,
        timeout_seconds: float,
    ) -> ToolAdapterResult:
        try:
            async with asyncio.timeout(timeout_seconds):
                client = self._client_factory(self._mode)
                if self._mode == MODERN_MODE:
                    discover = getattr(client, "discover", None)
                    if not callable(discover):
                        raise CatalogGateError(
                            CatalogFailure.CATALOG_UNAVAILABLE,
                            "modern client has no discovery operation",
                        )
                    await discover()
                async with client:
                    observation = await self._catalog_for_active_client(client)
                    try:
                        plan = self.binding_provider.resolve_dispatch_plan(
                            invocation.tool_name,
                            operation_task_id=invocation.operation_task_id,
                            arguments_json=arguments_json,
                            observation=observation,
                        )
                    except Exception as exc:
                        raise CatalogGateError(
                            CatalogFailure.CATALOG_DRIFT,
                            "live binding does not match the reviewed catalog",
                        ) from exc
                    binding = plan.binding
                    if (
                        invocation.tool_binding_sha256 != binding.tool_binding_sha256
                        or invocation.required_grants_sha256
                        != binding.required_grants_sha256
                        or invocation.required_grants_count
                        != binding.required_grants_count
                        or invocation.execution_target_id
                        != binding.execution_target_id
                    ):
                        raise CatalogGateError(
                            CatalogFailure.CATALOG_DRIFT,
                            "live binding differs from the durable invocation",
                        )
                    projected = parse_strict_json(
                        plan.projected_arguments_json.encode("utf-8"),
                        maximum_bytes=MAX_TOOL_RESULT_BYTES,
                        maximum_depth=MAX_SCHEMA_DEPTH + 8,
                        maximum_nodes=MAX_TOOL_RESULT_BYTES,
                        detail="projected tool arguments",
                    )
                    if not isinstance(projected, dict):
                        raise ValueError("projected arguments are invalid")
                    transformed = tuple(
                        item
                        for item in plan.wrapper.argument_projection
                        if item.transform
                        in {
                            ArgumentTransform.SESSION_HANDLE_TO_UPSTREAM_SESSION_ID,
                            ArgumentTransform.SESSION_HANDLE_TO_UPSTREAM_OUTPUT_REF,
                        }
                    )
                    if transformed:
                        if (
                            not self._enable_e4_session_tools
                            or self._session_resolver is None
                            or len(transformed) != 1
                        ):
                            raise ValueError("session runtime is unavailable")
                        projection = transformed[0]
                        handle = projected.get(projection.upstream_name)
                        if not isinstance(handle, str):
                            raise ValueError("session handle is unavailable")
                        raw_session_id = self._session_resolver(
                            handle,
                            invocation.operation_task_id,
                        )
                        if not isinstance(raw_session_id, str) or not raw_session_id:
                            raise ValueError("session runtime is unavailable")
                        projected[projection.upstream_name] = (
                            raw_session_id
                            if projection.transform
                            is ArgumentTransform.SESSION_HANDLE_TO_UPSTREAM_SESSION_ID
                            else f"session:{raw_session_id}:stdout"
                        )
                    called = await client.call_tool(
                        plan.wrapper.upstream_tool_name, projected
                    )
                    if getattr(called, "kind", None) == "input_required":
                        self._validate_call_result_facts(
                            called, kind="input_required"
                        )
                        value = parse_strict_json(
                            called.canonical_json.encode("utf-8"),
                            maximum_bytes=MAX_TOOL_RESULT_BYTES,
                            maximum_depth=MAX_SCHEMA_DEPTH + 8,
                            maximum_nodes=MAX_TOOL_RESULT_BYTES,
                            detail="input-required result",
                        )
                        requests = value.get("inputRequests") if isinstance(value, dict) else None
                        item_count = len(requests) if isinstance(requests, dict) else 0
                        if (
                            item_count > MAX_TOOL_RESULT_ITEMS
                            or getattr(called, "upstream_session_id_sha256", None)
                            is not None
                        ):
                            raise ValueError("input-required result facts are invalid")
                        raise ToolAdapterOutcomeUnknown(
                            ToolUnknownReason.INPUT_REQUIRED_UNSUPPORTED,
                            ToolFailureCode.INPUT_REQUIRED_UNSUPPORTED,
                            digest_kind=ToolOutcomeDigestKind.UNSUPPORTED_COMPLETE_RESULT,
                            complete_response_sha256=called.sha256,
                            complete_response_byte_count=called.byte_count,
                            complete_response_item_count=item_count,
                            http_status_class=called.http_status_class,
                            json_rpc_id_sha256=called.json_rpc_id_sha256,
                        )
                    if getattr(called, "kind", None) != "tool_result":
                        raise ValueError("unknown tools/call result kind")
                    self._validate_call_result_facts(called, kind="tool_result")
                    try:
                        result = _normalized_result(
                            called.canonical_json,
                            profile_id=self._policy.profile_id,
                            tool=plan.catalog_tool,
                        )
                    except (
                        CatalogGateError,
                        ContractValidationError,
                        JSONSchemaSchemaError,
                        JSONSchemaValidationError,
                        TypeError,
                        ValueError,
                    ) as exc:
                        fragment = self._fragment_facts(
                            getattr(called, "sha256", None),
                            getattr(called, "byte_count", None),
                        )
                        raise ToolAdapterOutcomeUnknown(
                            ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH,
                            ToolFailureCode.RESPONSE_MALFORMED,
                            **fragment,
                        ) from exc
                    if called.is_error is not result.is_error:
                        raise ValueError("result isError projection is inconsistent")
                    return ToolAdapterResult(
                        result,
                        http_status_class=called.http_status_class,
                        upstream_session_id_sha256=called.upstream_session_id_sha256,
                        json_rpc_id_sha256=called.json_rpc_id_sha256,
                    )
        except asyncio.CancelledError as exc:
            raise ToolAdapterOutcomeUnknown(
                ToolUnknownReason.CANCEL_UNCONFIRMED,
                ToolFailureCode.PROTOCOL_ERROR,
            ) from exc
        except TimeoutError as exc:
            raise ToolAdapterOutcomeUnknown(
                ToolUnknownReason.RESPONSE_TIMEOUT,
                ToolFailureCode.PROTOCOL_ERROR,
            ) from exc
        except CatalogGateError as exc:
            raise ToolAdapterOutcomeUnknown(
                ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH,
                ToolFailureCode.CATALOG_DRIFT,
            ) from exc
        except CodingToolsClientError as exc:
            self._raise_client_failure(exc, effect=invocation.effect)
        except (
            ContractValidationError,
            JSONSchemaSchemaError,
            JSONSchemaValidationError,
            TypeError,
            ValueError,
        ) as exc:
            raise ToolAdapterOutcomeUnknown(
                ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH,
                ToolFailureCode.RESPONSE_MALFORMED,
            ) from exc

    def dispatch(
        self,
        *,
        invocation: ToolInvocation,
        tool_name: str,
        arguments_json: str,
        timeout_seconds: float,
    ) -> ToolAdapterResult:
        if (
            not isinstance(invocation, ToolInvocation)
            or invocation.adapter_id is not ToolAdapterId.CODING_TOOLS_VPS
            or (
                invocation.effect is not ToolEffect.READ_ONLY
                and not (
                    self._enable_e4_apply_patch
                    and invocation.effect is ToolEffect.MUTATING
                    and invocation.tool_name == "coding_apply_patch"
                    and tool_name == "coding_apply_patch"
                )
                and not (
                    self._enable_e4_session_tools
                    and invocation.tool_name
                    in {
                        "coding_exec_command",
                        "coding_read_output",
                        "coding_kill_session",
                    }
                    and tool_name == invocation.tool_name
                    and invocation.effect
                    in {
                        ToolEffect.MUTATING,
                        ToolEffect.READ_ONLY,
                        ToolEffect.SESSION_CONTROL,
                    }
                )
            )
            or invocation.tool_name != tool_name
            or type(timeout_seconds) not in {int, float}
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(float(timeout_seconds))
            or timeout_seconds <= 0
        ):
            raise ToolAdapterOutcomeUnknown(
                ToolUnknownReason.CRASH_AFTER_DISPATCH,
                ToolFailureCode.INTERNAL_BOUNDED_ERROR,
            )
        try:
            _, argument_sha256, argument_bytes, argument_items = tool_argument_facts(
                arguments_json
            )
        except Exception as exc:
            raise ToolAdapterOutcomeUnknown(
                ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH,
                ToolFailureCode.CATALOG_DRIFT,
            ) from exc
        if (
            invocation.arguments_sha256 != argument_sha256
            or invocation.arguments_byte_count != argument_bytes
            or invocation.arguments_item_count != argument_items
        ):
            raise ToolAdapterOutcomeUnknown(
                ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH,
                ToolFailureCode.CATALOG_DRIFT,
            )
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise ToolAdapterOutcomeUnknown(
                ToolUnknownReason.CRASH_AFTER_DISPATCH,
                ToolFailureCode.INTERNAL_BOUNDED_ERROR,
            )
        try:
            return asyncio.run(
                self._dispatch_async(
                    invocation=invocation,
                    arguments_json=arguments_json,
                    timeout_seconds=float(timeout_seconds),
                )
            )
        except (ToolAdapterNonExecution, ToolAdapterOutcomeUnknown):
            raise
        except Exception as exc:
            raise ToolAdapterOutcomeUnknown(
                ToolUnknownReason.CRASH_AFTER_DISPATCH,
                ToolFailureCode.INTERNAL_BOUNDED_ERROR,
            ) from exc


__all__ = [
    "CodingToolsAdapter",
    "CodingToolsBindingProvider",
    "CodingToolsClientFactory",
]
