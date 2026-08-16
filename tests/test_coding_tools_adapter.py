from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import unittest
from dataclasses import replace

from jsonschema.exceptions import ValidationError as JSONSchemaValidationError

from harness_gateway.core.contracts import (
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
    ToolTextContent,
    ToolUnknownReason,
    tool_argument_facts,
)
from harness_gateway.tools.broker import (
    ToolAdapterNonExecution,
    ToolAdapterOutcomeUnknown,
)
from harness_gateway.tools.coding_tools_adapter import (
    CodingToolsAdapter,
    _normalized_result,
)
from harness_gateway.tools.coding_tools_catalog import (
    LEGACY_PROFILE_ID,
    MODERN_PROFILE_ID,
    MODERN_PROTOCOL_VERSION,
    CatalogAccumulator,
    CatalogLock,
    CatalogLockState,
    CatalogSessionBinding,
    CatalogTool,
    CodingToolsCatalogGate,
    load_catalog_lock,
    load_catalog_policy,
)
from harness_gateway.tools.coding_tools_client import (
    MODERN_MODE,
    CodingToolsClientError,
    CodingToolsClientFailure,
    CodingToolsConnectionMetadata,
    CodingToolsToolCallResult,
    CodingToolsToolDescriptor,
    CodingToolsToolListResult,
    CodingToolsWireObservation,
)


TASK_ID = "00000000-0000-4000-8000-000000000001"
SHA_A = "a" * 64
SHA_B = "b" * 64


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _catalog_tool(*, output_schema: object | None = None) -> CatalogTool:
    input_schema = _canonical(
        {
            "additionalProperties": False,
            "properties": {
                "max_bytes": {"type": "integer"},
                "path": {"type": "string"},
            },
            "required": ["path"],
            "type": "object",
        }
    )
    wire: dict[str, object] = {
        "inputSchema": json.loads(input_schema),
        "name": "read_file",
    }
    if output_schema is not None:
        wire["outputSchema"] = output_schema
    return CatalogTool(
        name="read_file",
        title=None,
        description=None,
        input_schema_json=input_schema,
        wire_json=_canonical(wire),
        output_schema_json=(
            None if output_schema is None else _canonical(output_schema)
        ),
    )


def _call_result(value: object, *, session: str | None = None) -> CodingToolsToolCallResult:
    canonical = _canonical(value)
    return CodingToolsToolCallResult(
        kind=(
            "input_required"
            if isinstance(value, dict) and value.get("resultType") == "input_required"
            else "tool_result"
        ),
        is_error=(
            None
            if isinstance(value, dict) and value.get("resultType") == "input_required"
            else value.get("isError", False)
            if isinstance(value, dict)
            else None
        ),
        canonical_json=canonical,
        sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        byte_count=len(canonical.encode("utf-8")),
        http_status_class=2,
        upstream_session_id_sha256=session,
        json_rpc_id_sha256=SHA_B,
    )


def _unsafe_invocation(binding, arguments_json: str) -> ToolInvocation:
    _, digest, byte_count, item_count = tool_argument_facts(arguments_json)
    invocation = object.__new__(ToolInvocation)
    for name, value in {
        "adapter_id": ToolAdapterId.CODING_TOOLS_VPS,
        "effect": ToolEffect.READ_ONLY,
        "tool_name": binding.tool_name,
        "operation_task_id": TASK_ID,
        "tool_binding_sha256": binding.tool_binding_sha256,
        "required_grants_sha256": binding.required_grants_sha256,
        "required_grants_count": binding.required_grants_count,
        "execution_target_id": binding.execution_target_id,
        "arguments_sha256": digest,
        "arguments_byte_count": byte_count,
        "arguments_item_count": item_count,
    }.items():
        object.__setattr__(invocation, name, value)
    return invocation


class CodingToolsResultNormalizationTests(unittest.TestCase):
    def test_all_frozen_content_variants_annotations_metadata_and_is_error(self) -> None:
        result = _normalized_result(
            _canonical(
                {
                    "_meta": {"trace": "bounded"},
                    "content": [
                        {
                            "annotations": {"audience": ["user"]},
                            "text": "ok",
                            "type": "text",
                        },
                        {
                            "data": base64.b64encode(b"image").decode("ascii"),
                            "mimeType": "image/png",
                            "type": "image",
                        },
                        {
                            "data": base64.b64encode(b"audio").decode("ascii"),
                            "mimeType": "audio/wav",
                            "type": "audio",
                        },
                        {
                            "description": "inert",
                            "mimeType": "text/plain",
                            "name": "report",
                            "size": 4,
                            "title": "Report",
                            "type": "resource_link",
                            "uri": "file:///workspace/report.txt",
                        },
                        {
                            "resource": {
                                "mimeType": "text/plain",
                                "text": "body",
                                "uri": "file:///workspace/body.txt",
                            },
                            "type": "resource",
                        },
                        {
                            "resource": {
                                "blob": base64.b64encode(b"blob").decode("ascii"),
                                "mimeType": "application/octet-stream",
                                "uri": "file:///workspace/blob.bin",
                            },
                            "type": "resource",
                        },
                    ],
                    "isError": True,
                    "structuredContent": None,
                }
            ),
            profile_id=LEGACY_PROFILE_ID,
            tool=_catalog_tool(),
        )
        self.assertTrue(result.is_error)
        self.assertEqual("null", result.structured_content_json)
        self.assertEqual('{"trace":"bounded"}', result.metadata_json)
        self.assertIsInstance(result.content[0], ToolTextContent)
        self.assertIsInstance(result.content[1], ToolImageContent)
        self.assertIsInstance(result.content[2], ToolAudioContent)
        self.assertIsInstance(result.content[3], ToolResourceLinkContent)
        self.assertIsInstance(result.content[4], ToolEmbeddedTextResourceContent)
        self.assertIsInstance(result.content[5], ToolEmbeddedBlobResourceContent)

    def test_every_json_structured_value_and_output_schema_pass_or_fail(self) -> None:
        for raw in ("null", "true", "1", '"text"', "[]", "{}"):
            with self.subTest(raw=raw):
                result = _normalized_result(
                    '{"content":[],"structuredContent":' + raw + "}",
                    profile_id=LEGACY_PROFILE_ID,
                    tool=_catalog_tool(),
                )
                self.assertEqual(raw, result.structured_content_json)

        schema = {
            "additionalProperties": False,
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "type": "object",
        }
        valid = _normalized_result(
            '{"content":[],"structuredContent":{"path":"README.md"}}',
            profile_id=LEGACY_PROFILE_ID,
            tool=_catalog_tool(output_schema=schema),
        )
        self.assertEqual('{"path":"README.md"}', valid.structured_content_json)
        with self.assertRaises(JSONSchemaValidationError):
            _normalized_result(
                '{"content":[],"structuredContent":{"path":1}}',
                profile_id=LEGACY_PROFILE_ID,
                tool=_catalog_tool(output_schema=schema),
            )

    def test_unknown_keys_invalid_binary_uri_and_empty_content_fail_closed(self) -> None:
        invalid_items = (
            {"text": "ok", "type": "text", "unknown": True},
            {"data": "not-base64", "mimeType": "image/png", "type": "image"},
            {
                "name": "bad",
                "type": "resource_link",
                "uri": "file:///workspace/a#fragment",
            },
            {"text": "", "type": "text"},
        )
        for item in invalid_items:
            with self.subTest(item=item):
                with self.assertRaises(Exception):
                    _normalized_result(
                        _canonical({"content": [item]}),
                        profile_id=LEGACY_PROFILE_ID,
                        tool=_catalog_tool(),
                    )


class CodingToolsFailureMappingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.adapter = CodingToolsAdapter(
            workspace_root_sha256="f" * 64,
            client_factory=lambda _mode: object(),
        )

    @staticmethod
    def _wire(
        *,
        status: int = 200,
        protocol_code: int | None = None,
        session: str | None = None,
        method: str = "tools/call",
        status_class: int | None = None,
    ) -> CodingToolsWireObservation:
        body = b'{"error":"bounded"}'
        return CodingToolsWireObservation(
            method=method,
            http_status=status,
            http_status_class=status // 100 if status_class is None else status_class,
            response_sha256=hashlib.sha256(body).hexdigest(),
            response_byte_count=len(body),
            protocol_code=protocol_code,
            upstream_session_id_sha256=session,
            json_rpc_id_sha256=SHA_B if protocol_code is not None else None,
            transport_failed=False,
        )

    def test_known_and_unknown_jsonrpc_errors_are_complete_nonexecution(self) -> None:
        for code, failure in (
            (-32601, ToolFailureCode.INVALID_TOOL),
            (-32099, ToolFailureCode.PROTOCOL_ERROR),
        ):
            with self.subTest(code=code):
                error = CodingToolsClientError(
                    CodingToolsClientFailure.TRANSPORT_REJECTED,
                    observation=self._wire(protocol_code=code, session=SHA_A),
                )
                with self.assertRaises(ToolAdapterNonExecution) as caught:
                    self.adapter._raise_client_failure(error)
                self.assertIs(failure, caught.exception.failure_code)
                self.assertIs(
                    ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR,
                    caught.exception.digest_kind,
                )

    def test_mutating_jsonrpc_error_is_ambiguous_without_backend_proof(self) -> None:
        error = CodingToolsClientError(
            CodingToolsClientFailure.TRANSPORT_REJECTED,
            observation=self._wire(protocol_code=-32602),
        )
        with self.assertRaises(ToolAdapterOutcomeUnknown) as caught:
            self.adapter._raise_client_failure(error, effect=ToolEffect.MUTATING)
        self.assertIs(
            ToolUnknownReason.CONNECTION_LOST_AFTER_DISPATCH,
            caught.exception.unknown_reason,
        )
        self.assertIs(
            ToolFailureCode.PROTOCOL_ERROR,
            caught.exception.failure_code,
        )

    def test_timeout_oversize_malformed_404_5xx_and_redirect_are_finite(self) -> None:
        cases = (
            (
                CodingToolsClientFailure.TIMEOUT,
                None,
                ToolUnknownReason.RESPONSE_TIMEOUT,
                ToolFailureCode.PROTOCOL_ERROR,
            ),
            (
                CodingToolsClientFailure.RESPONSE_TOO_LARGE,
                self._wire(),
                ToolUnknownReason.RESPONSE_OVERSIZE_AFTER_DISPATCH,
                ToolFailureCode.RESULT_TOO_LARGE,
            ),
            (
                CodingToolsClientFailure.RESPONSE_MALFORMED,
                self._wire(),
                ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH,
                ToolFailureCode.RESPONSE_MALFORMED,
            ),
            (
                CodingToolsClientFailure.HTTP_STATUS_REJECTED,
                self._wire(status=404, session=SHA_A),
                ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH,
                ToolFailureCode.SESSION_INVALID,
            ),
            (
                CodingToolsClientFailure.HTTP_STATUS_REJECTED,
                self._wire(status=500),
                ToolUnknownReason.UPSTREAM_AMBIGUOUS_ERROR,
                ToolFailureCode.PROTOCOL_ERROR,
            ),
            (
                CodingToolsClientFailure.REDIRECT_REJECTED,
                self._wire(status=302),
                ToolUnknownReason.UPSTREAM_AMBIGUOUS_ERROR,
                ToolFailureCode.PROTOCOL_ERROR,
            ),
        )
        for code, observation, reason, failure in cases:
            with self.subTest(code=code, reason=reason):
                with self.assertRaises(ToolAdapterOutcomeUnknown) as caught:
                    self.adapter._raise_client_failure(
                        CodingToolsClientError(code, observation=observation)
                    )
                self.assertIs(reason, caught.exception.unknown_reason)
                self.assertIs(failure, caught.exception.failure_code)

    def test_stale_or_forged_observation_cannot_be_persisted_as_evidence(self) -> None:
        for observation in (
            self._wire(method="tools/list"),
            self._wire(status=500, status_class=2),
        ):
            with self.subTest(observation=observation):
                with self.assertRaises(ToolAdapterOutcomeUnknown) as caught:
                    self.adapter._raise_client_failure(
                        CodingToolsClientError(
                            CodingToolsClientFailure.HTTP_STATUS_REJECTED,
                            observation=observation,
                        )
                    )
                self.assertIs(ToolOutcomeDigestKind.NONE, caught.exception.digest_kind)
                self.assertIsNone(caught.exception.untrusted_fragment_sha256)

    def test_facade_call_result_facts_recompute_sha_bytes_status_and_session(self) -> None:
        valid = _call_result({"content": [], "isError": False}, session=SHA_A)
        self.adapter._validate_call_result_facts(valid, kind="tool_result")
        for forged in (
            replace(valid, sha256="0" * 64),
            replace(valid, byte_count=valid.byte_count + 1),
            replace(valid, http_status_class=5),
            replace(valid, upstream_session_id_sha256="bad"),
        ):
            with self.subTest(forged=forged):
                with self.assertRaises(ValueError):
                    self.adapter._validate_call_result_facts(
                        forged, kind="tool_result"
                    )

    def test_timeout_and_external_cancellation_map_without_retry(self) -> None:
        class BlockingClient:
            async def __aenter__(self):
                await asyncio.sleep(60)

            async def __aexit__(self, *_args):
                return None

        adapter = CodingToolsAdapter(
            workspace_root_sha256="f" * 64,
            client_factory=lambda _mode: BlockingClient(),
        )

        async def timeout_case() -> None:
            with self.assertRaises(ToolAdapterOutcomeUnknown) as caught:
                await adapter._dispatch_async(
                    invocation=object(),
                    arguments_json="{}",
                    timeout_seconds=0.001,
                )
            self.assertIs(ToolUnknownReason.RESPONSE_TIMEOUT, caught.exception.unknown_reason)

        async def cancellation_case() -> None:
            task = asyncio.create_task(
                adapter._dispatch_async(
                    invocation=object(),
                    arguments_json="{}",
                    timeout_seconds=60,
                )
            )
            await asyncio.sleep(0)
            task.cancel()
            with self.assertRaises(ToolAdapterOutcomeUnknown) as caught:
                await task
            self.assertIs(
                ToolUnknownReason.CANCEL_UNCONFIRMED,
                caught.exception.unknown_reason,
            )

        asyncio.run(timeout_case())
        asyncio.run(cancellation_case())


class _ModernClient:
    def __init__(self, page_json: str, call_result: CodingToolsToolCallResult) -> None:
        self.page_json = page_json
        self.call_result = call_result
        self.discover_calls = 0
        self.list_calls = 0
        self.tool_calls = 0
        self._gate: CodingToolsCatalogGate | None = None
        self.catalog_session_binding = CatalogSessionBinding(
            profile_id=MODERN_PROFILE_ID,
            resource_audience="https://mcp.oceanode.space/mcp",
            credential_generation=1,
            outbound_principal_hmac_sha256="c" * 64,
            granted_scopes=(),
            credential_expires_at_monotonic=1_000_000_000.0,
            session_generation=1,
            list_changed_generation=0,
        )
        metadata_json = _canonical(
            {
                "_meta": {
                    "io.modelcontextprotocol/serverInfo": {
                        "name": "coding-tools",
                        "version": "2.0.0",
                    }
                },
                "capabilities": {"tools": {"listChanged": False}},
                "protocolVersion": MODERN_PROTOCOL_VERSION,
            }
        )
        self.connection_metadata = CodingToolsConnectionMetadata(
            mode=MODERN_MODE,
            protocol_version=MODERN_PROTOCOL_VERSION,
            canonical_json=metadata_json,
            sha256=hashlib.sha256(metadata_json.encode("utf-8")).hexdigest(),
        )

    async def discover(self):
        self.discover_calls += 1
        return object()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    def install_catalog_gate(self, gate: CodingToolsCatalogGate) -> None:
        self._gate = gate

    async def list_tools(self, *, cursor: str | None = None):
        if cursor is not None or self._gate is None:
            raise AssertionError("unexpected modern catalog traversal")
        self.list_calls += 1
        value = json.loads(self.page_json)
        descriptors = tuple(
            CodingToolsToolDescriptor(
                name=item["name"],
                canonical_json=(canonical := _canonical(item)),
                sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            )
            for item in value["tools"]
        )
        result = CodingToolsToolListResult(
            tools=descriptors,
            next_cursor=None,
            ttl_ms=value["ttlMs"],
            cache_scope=value["cacheScope"],
            canonical_json=self.page_json,
            sha256=hashlib.sha256(self.page_json.encode("utf-8")).hexdigest(),
        )
        return self._gate.validate_tool_list(result)

    async def call_tool(self, name: str, arguments: object):
        if self._gate is None or name != "read_file":
            raise AssertionError("unexpected modern tool call")
        self._gate.validate_tool_call_preflight(self.catalog_session_binding)
        self.tool_calls += 1
        self.arguments = arguments
        return self._gate.validate_tool_call(
            self.call_result,
            session_binding=self.catalog_session_binding,
        )


class CodingToolsModernVerticalTests(unittest.TestCase):
    def test_modern_dispatch_discovers_lists_and_calls_exactly_once(self) -> None:
        policy = replace(
            load_catalog_policy(),
            profile_id=MODERN_PROFILE_ID,
            protocol_version=MODERN_PROTOCOL_VERSION,
        )
        tools: list[dict[str, object]] = []
        integer_fields = {
            "end_line",
            "limit",
            "max_bytes",
            "max_decoded_bytes",
            "max_entries",
            "max_results",
            "start_line",
        }
        for wrapper in policy.active_wrappers:
            tools.append(
                {
                    "inputSchema": {
                        "properties": {
                            projection.upstream_name: {
                                "type": (
                                    "integer"
                                    if projection.upstream_name in integer_fields
                                    else "string"
                                )
                            }
                            for projection in wrapper.argument_projection
                        },
                        "type": "object",
                    },
                    "name": wrapper.upstream_tool_name,
                }
            )
        page_json = _canonical(
            {
                "cacheScope": "private",
                "resultType": "complete",
                "tools": tools,
                "ttlMs": 0,
            }
        )
        accumulator = CatalogAccumulator(
            profile_id=policy.profile_id,
            protocol_version=policy.protocol_version,
            server_name="coding-tools",
            server_version="2.0.0",
            tools_capability={"listChanged": False},
            policy=policy,
        )
        accumulator.add_page(page_json.encode("utf-8"))
        observation = accumulator.finish()
        packaged = load_catalog_lock()
        lock = CatalogLock(
            profile_id=observation.profile_id,
            protocol_version=observation.protocol_version,
            execution_target_id=observation.execution_target_id,
            policy_sha256=observation.policy_sha256,
            observation_state=CatalogLockState.OBSERVED,
            catalog_sha256=observation.catalog_sha256,
            server_json=_canonical(
                {
                    "name": observation.server_name,
                    "tools_capability": json.loads(observation.tools_capability_json),
                    "version": observation.server_version,
                }
            ),
            tools_json=_canonical([item.canonical_value for item in observation.tools]),
            file_sha256=packaged.file_sha256,
            canonical_json=packaged.canonical_json,
        )
        clients: list[_ModernClient] = []

        def factory(mode: str):
            self.assertEqual(MODERN_MODE, mode)
            client = _ModernClient(
                page_json,
                _call_result(
                    {
                        "content": [{"text": "ok", "type": "text"}],
                        "isError": False,
                        "resultType": "complete",
                    }
                ),
            )
            clients.append(client)
            return client

        adapter = CodingToolsAdapter(
            workspace_root_sha256="f" * 64,
            policy=policy,
            catalog_lock=lock,
            client_factory=factory,
        )
        arguments_json = '{"max_bytes":32,"path":"README.md"}'
        binding = adapter.binding_provider.binding_for_observation(
            "coding_read_file",
            operation_task_id=TASK_ID,
            observation=observation,
        )
        result = adapter.dispatch(
            invocation=_unsafe_invocation(binding, arguments_json),
            tool_name="coding_read_file",
            arguments_json=arguments_json,
            timeout_seconds=1,
        )
        self.assertEqual("ok", result.result.content[0].text)
        self.assertEqual(1, len(clients))
        self.assertEqual(1, clients[0].discover_calls)
        self.assertEqual(1, clients[0].list_calls)
        self.assertEqual(1, clients[0].tool_calls)
        self.assertEqual(
            {"max_bytes": 32, "path": "README.md"}, clients[0].arguments
        )


if __name__ == "__main__":
    unittest.main()
