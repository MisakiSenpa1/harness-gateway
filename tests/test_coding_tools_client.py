from __future__ import annotations

import json
import logging
import re
import unittest
from decimal import Decimal, localcontext
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from harness_gateway.tools import coding_tools_client as client_module
from harness_gateway.tools.coding_tools_client import (
    CODING_TOOLS_MCP_ENDPOINT,
    LEGACY_MODE,
    MODERN_MODE,
    CodingToolsClientError,
    CodingToolsClientFailure,
    CodingToolsMCPClient,
    DNSResolution,
    IPAddressClass,
    InMemoryBearerProvider,
    OutboundCredentialSnapshot,
    ValidatedPostRequest,
    ValidatedPostResponse,
    classify_ip_address,
)


class _Resolver:
    def __init__(self, *addresses: str) -> None:
        self.addresses = addresses
        self.calls: list[tuple[str, int]] = []

    async def resolve(self, hostname: str, port: int) -> tuple[str, ...]:
        self.calls.append((hostname, port))
        return tuple(self.addresses)


class _HangingResolver:
    async def resolve(self, hostname: str, port: int) -> tuple[str, ...]:
        del hostname, port
        await client_module.anyio.sleep_forever()


class _Clock:
    def __init__(self, value: float = 100.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


class _ExpiringResolver:
    def __init__(self, clock: _Clock, ttl_seconds: float) -> None:
        self.clock = clock
        self.ttl_seconds = ttl_seconds
        self.generation = 0

    async def resolve(self, hostname: str, port: int) -> DNSResolution:
        del hostname, port
        self.generation += 1
        return DNSResolution(
            addresses=("93.184.216.34",),
            generation=self.generation,
            expires_at_monotonic=self.clock() + self.ttl_seconds,
        )


class _MutableSnapshotProvider:
    def __init__(self, snapshot: OutboundCredentialSnapshot) -> None:
        self.snapshot = snapshot

    def get_snapshot(self) -> OutboundCredentialSnapshot:
        return self.snapshot


class _ScriptedBackend:
    def __init__(
        self,
        *,
        sse_method: str | None = None,
        duplicate_json_method: str | None = None,
        sse_id_method: str | None = None,
        peer_ip: str | None = None,
        fail_method: str | None = None,
        legacy_protocol_version: str = "2025-11-25",
        session_id: str | None = None,
        redirect_method: str | None = None,
        location_method: str | None = None,
        content_encoding_method: str | None = None,
        unterminated_sse_method: str | None = None,
        status_method: str | None = None,
        status_code: int = 200,
        wrong_id_method: str | None = None,
        wrong_id_value: object = "wrong-id",
        tool_extra_fields: dict[str, object] | None = None,
        input_schema_extra: dict[str, object] | None = None,
        input_schema_number_token: str | None = None,
        result_text: str = "ok",
        discover_ttl: object = 1000,
        list_ttl: object = 0,
        call_is_error: object = False,
        response_session_method: str | None = None,
        response_session_id: str | None = None,
        input_required: bool = False,
        client_failure_method: str | None = None,
        client_failure_code: CodingToolsClientFailure = CodingToolsClientFailure.TIMEOUT,
        tools_list_changed: object | None = None,
    ) -> None:
        self.sse_method = sse_method
        self.duplicate_json_method = duplicate_json_method
        self.sse_id_method = sse_id_method
        self.peer_ip = peer_ip
        self.fail_method = fail_method
        self.legacy_protocol_version = legacy_protocol_version
        self.session_id = session_id
        self.redirect_method = redirect_method
        self.location_method = location_method
        self.content_encoding_method = content_encoding_method
        self.unterminated_sse_method = unterminated_sse_method
        self.status_method = status_method
        self.status_code = status_code
        self.wrong_id_method = wrong_id_method
        self.wrong_id_value = wrong_id_value
        self.tool_extra_fields = dict(tool_extra_fields or {})
        self.input_schema_extra = dict(input_schema_extra or {})
        self.input_schema_number_token = input_schema_number_token
        self.result_text = result_text
        self.discover_ttl = discover_ttl
        self.list_ttl = list_ttl
        self.call_is_error = call_is_error
        self.response_session_method = response_session_method
        self.response_session_id = response_session_id
        self.input_required = input_required
        self.client_failure_method = client_failure_method
        self.client_failure_code = client_failure_code
        self.tools_list_changed = tools_list_changed
        self.requests: list[ValidatedPostRequest] = []

    @staticmethod
    def _json_response(
        request: ValidatedPostRequest,
        payload: object,
        *,
        status: int = 200,
    ) -> ValidatedPostResponse:
        return ValidatedPostResponse(
            status_code=status,
            headers=(("Content-Type", "application/json"),),
            body=json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8"),
            peer_ip=request.connect_ip,
        )

    async def post(self, request: ValidatedPostRequest) -> ValidatedPostResponse:
        self.requests.append(request)
        payload = json.loads(request.body)
        method = payload.get("method")
        if method == self.fail_method:
            raise RuntimeError("backend failure must not be retried")
        if method == self.client_failure_method:
            raise CodingToolsClientError(self.client_failure_code)
        if not isinstance(method, str):
            raise AssertionError("test backend received a non-method payload")
        request_id = payload.get("id")
        if method.startswith("notifications/"):
            return ValidatedPostResponse(
                status_code=202,
                headers=(),
                body=b"",
                peer_ip=request.connect_ip,
            )
        if method == "initialize":
            result: object = {
                "protocolVersion": self.legacy_protocol_version,
                "capabilities": {
                    "tools": (
                        {}
                        if self.tools_list_changed is None
                        else {"listChanged": self.tools_list_changed}
                    )
                },
                "serverInfo": {"name": "fake-coding-tools", "version": "1"},
            }
        elif method == "server/discover":
            result = {
                "supportedVersions": [MODERN_MODE],
                "capabilities": {
                    "tools": {
                        "listChanged": (
                            False
                            if self.tools_list_changed is None
                            else self.tools_list_changed
                        )
                    }
                },
                "ttlMs": self.discover_ttl,
                "cacheScope": "private",
            }
        elif method == "tools/list":
            input_schema = {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                **self.input_schema_extra,
            }
            result = {
                "tools": [
                    {
                        "name": "read_file",
                        "description": "read one file",
                        "inputSchema": input_schema,
                        **self.tool_extra_fields,
                    }
                ],
                "ttlMs": self.list_ttl,
                "cacheScope": "private",
            }
        elif method == "tools/call":
            if self.input_required:
                result = {
                    "resultType": "input_required",
                    "requestState": "state-1",
                    "inputRequests": {
                        "request-1": {"method": "roots/list", "params": {}}
                    },
                }
            else:
                result = {
                    "content": [{"type": "text", "text": self.result_text}],
                    "isError": self.call_is_error,
                }
        else:
            raise AssertionError(f"unexpected MCP method: {method}")

        if method == self.duplicate_json_method:
            body = (
                '{"jsonrpc":"2.0","id":'
                + json.dumps(request_id)
                + ',"result":{},"result":{}}'
            ).encode("utf-8")
            return ValidatedPostResponse(
                status_code=200,
                headers=(("Content-Type", "application/json"),),
                body=body,
                peer_ip=request.connect_ip,
            )

        response_payload = {
            "jsonrpc": "2.0",
            "id": self.wrong_id_value if method == self.wrong_id_method else request_id,
            "result": result,
        }
        request_headers = {name.lower(): value for name, value in request.headers}
        if (
            request_headers.get("mcp-protocol-version") == MODERN_MODE
            and isinstance(result, dict)
        ):
            result.setdefault("resultType", "complete")
        if method in {
            self.sse_method,
            self.sse_id_method,
            self.unterminated_sse_method,
        }:
            data = json.dumps(
                response_payload,
                sort_keys=True,
                separators=(",", ":"),
            )
            prefix = "id: forbidden\n" if method == self.sse_id_method else ""
            body = f"{prefix}event: message\ndata: {data}\n\n"
            if method == self.unterminated_sse_method:
                body = body.rstrip("\n")
            return ValidatedPostResponse(
                status_code=200,
                headers=(("Content-Type", "text/event-stream; charset=utf-8"),),
                body=body.encode("utf-8"),
                peer_ip=request.connect_ip,
            )

        response = self._json_response(request, response_payload)
        if method == "tools/list" and self.input_schema_number_token is not None:
            response = replace(
                response,
                body=response.body.replace(
                    b'"__RAW_SCHEMA_NUMBER__"',
                    self.input_schema_number_token.encode("ascii"),
                    1,
                ),
            )
        response_headers = list(response.headers)
        if method == "initialize" and self.session_id is not None:
            response_headers.append(("Mcp-Session-Id", self.session_id))
        if method == self.response_session_method and self.response_session_id is not None:
            response_headers.append(("Mcp-Session-Id", self.response_session_id))
        if method == self.location_method:
            response_headers.append(("Location", "https://example.invalid/elsewhere"))
        if method == self.content_encoding_method:
            response_headers.append(("Content-Encoding", "gzip"))
        response = ValidatedPostResponse(
            status_code=(
                302
                if method == self.redirect_method
                else self.status_code
                if method == self.status_method
                else response.status_code
            ),
            headers=tuple(response_headers),
            body=response.body,
            peer_ip=response.peer_ip,
        )
        if self.peer_ip is None:
            return response
        return ValidatedPostResponse(
            status_code=response.status_code,
            headers=response.headers,
            body=response.body,
            peer_ip=self.peer_ip,
        )


class _CatalogGate:
    def __init__(self, *, deadline_monotonic: float = 1_000_000_000.0) -> None:
        self.calls: list[str] = []
        self.invalidated = False
        self.deadline_monotonic = deadline_monotonic

    def validate_discovery(self, result):
        self.calls.append("discover")
        return result

    def validate_tool_list(self, result):
        self.calls.append("list")
        return result

    def validate_tool_call_preflight(self, session_binding):
        del session_binding
        if self.invalidated:
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REQUIRED)
        if "preflight" not in self.calls:
            self.calls.append("preflight")
        return self.deadline_monotonic

    def validate_tool_call(self, result, *, session_binding=None):
        del session_binding
        self.calls.append("call")
        return result

    def invalidate_list_changed(self):
        self.invalidated = True


def _client(
    *,
    mode: str,
    backend: _ScriptedBackend,
    resolver: _Resolver | None = None,
    gate: _CatalogGate | None = None,
) -> CodingToolsMCPClient:
    return CodingToolsMCPClient(
        mode=mode,
        resolver=resolver or _Resolver("93.184.216.34"),
        backend=backend,
        bearer_provider=InMemoryBearerProvider("test-token"),
        catalog_gate=gate,
    )


class CodingToolsClientContractTests(unittest.TestCase):
    def test_raw_decimal_values_remain_distinct_before_catalog_gate(self) -> None:
        first = client_module._parse_json_bytes(
            b'{"value":9007199254740992.1}', maximum_bytes=1_024
        )
        second = client_module._parse_json_bytes(
            b'{"value":9007199254740992.2}', maximum_bytes=1_024
        )
        first_json = client_module._canonical_json(first, maximum_bytes=1_024)
        second_json = client_module._canonical_json(second, maximum_bytes=1_024)
        self.assertEqual('{"value":9007199254740992.1}', first_json)
        self.assertEqual('{"value":9007199254740992.2}', second_json)
        self.assertNotEqual(first_json, second_json)

    def test_fixed_endpoint_and_explicit_modes(self) -> None:
        backend = _ScriptedBackend()
        with self.assertRaises(CodingToolsClientError) as invalid_endpoint:
            CodingToolsMCPClient(
                mode=LEGACY_MODE,
                endpoint="https://example.com/mcp",
                resolver=_Resolver("93.184.216.34"),
                backend=backend,
                bearer_provider=InMemoryBearerProvider("token"),
            )
        self.assertEqual(
            CodingToolsClientFailure.INVALID_CONFIGURATION,
            invalid_endpoint.exception.code,
        )
        with self.assertRaises(CodingToolsClientError):
            _client(mode="auto", backend=backend)
        with self.assertRaises(CodingToolsClientError):
            _client(mode="2025-11-25", backend=backend)

    def test_bearer_is_memory_only_and_repr_is_redacted(self) -> None:
        provider = InMemoryBearerProvider("first-token")
        self.assertNotIn("first-token", repr(provider))
        provider.replace("second-token")
        self.assertEqual("second-token", provider.get_bearer())
        self.assertNotIn("second-token", repr(provider))
        with self.assertRaises(CodingToolsClientError):
            InMemoryBearerProvider("contains space")

    def test_credential_snapshots_are_immutable_versioned_and_identity_bound(self) -> None:
        clock = _Clock()
        provider = InMemoryBearerProvider(
            "first-token",
            granted_scopes=("coding.read",),
            lifetime_seconds=30,
            clock=clock,
        )
        first = provider.get_snapshot()
        clock.advance(1)
        provider.replace("second-token")
        second = provider.get_snapshot()

        self.assertEqual("first-token", first.bearer)
        self.assertEqual("second-token", second.bearer)
        self.assertEqual(first.generation + 1, second.generation)
        self.assertNotEqual(
            first.principal_hmac_sha256,
            second.principal_hmac_sha256,
        )
        self.assertEqual(("coding.read",), second.granted_scopes)
        self.assertEqual(131.0, second.expires_at_monotonic)
        for rendered in (repr(provider), repr(first), repr(second)):
            self.assertNotIn("first-token", rendered)
            self.assertNotIn("second-token", rendered)

    def test_ip_classifier_and_mapped_ipv4(self) -> None:
        self.assertEqual(IPAddressClass.GLOBAL, classify_ip_address("8.8.8.8"))
        self.assertEqual(IPAddressClass.LOOPBACK, classify_ip_address("127.0.0.1"))
        self.assertEqual(IPAddressClass.PRIVATE, classify_ip_address("10.0.0.1"))
        self.assertEqual(IPAddressClass.LINK_LOCAL, classify_ip_address("169.254.1.1"))
        self.assertEqual(IPAddressClass.MULTICAST, classify_ip_address("224.0.0.1"))
        self.assertEqual(IPAddressClass.UNSPECIFIED, classify_ip_address("::"))
        self.assertEqual(IPAddressClass.LOOPBACK, classify_ip_address("::ffff:127.0.0.1"))

    def test_external_packages_are_isolated_to_transport_boundaries(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        forbidden = re.compile(
            r"^\s*(?:from|import)\s+(?:mcp|httpx2|httpcore2|mcp_types|pydantic)\b",
            re.MULTILINE,
        )
        offenders: list[str] = []
        allowed = {
            (
                repository
                / "src"
                / "harness_gateway"
                / "ingress"
                / "introspection.py"
            ).resolve(),
            (
                repository
                / "src"
                / "harness_gateway"
                / "ingress"
                / "mcp_sdk.py"
            ).resolve(),
            (
                repository
                / "src"
                / "harness_gateway"
                / "tools"
                / "coding_tools_client.py"
            ).resolve(),
        }
        for path in (repository / "src").rglob("*.py"):
            if path.resolve() in allowed:
                continue
            if forbidden.search(path.read_text(encoding="utf-8")):
                offenders.append(str(path.relative_to(repository)))
        self.assertEqual([], offenders)

    def test_raw_json_duplicate_and_depth_bounds_precede_sdk_conversion(self) -> None:
        with self.assertRaises(CodingToolsClientError) as duplicate:
            client_module._parse_json_bytes(
                b'{"a":1,"a":2}', maximum_bytes=100
            )
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_MALFORMED,
            duplicate.exception.code,
        )
        nested: object = 0
        for _index in range(client_module.MAX_JSON_DEPTH + 2):
            nested = [nested]
        body = json.dumps(nested).encode("utf-8")
        with self.assertRaises(CodingToolsClientError):
            client_module._parse_json_bytes(body, maximum_bytes=len(body))

    def test_transport_fixtures_redact_headers_bodies_and_endpoint(self) -> None:
        request = ValidatedPostRequest(
            method="POST",
            endpoint=CODING_TOOLS_MCP_ENDPOINT,
            connect_ip="93.184.216.34",
            expected_peer_ips=("93.184.216.34",),
            host_header="mcp.oceanode.space",
            server_hostname="mcp.oceanode.space",
            headers=(("Authorization", "Bearer secret-token"),),
            body=b'{"secret":"value"}',
        )
        response = ValidatedPostResponse(
            status_code=200,
            headers=(("Mcp-Session-Id", "secret-session"),),
            body=b'{"secret":"result"}',
            peer_ip="93.184.216.34",
        )
        rendered = repr(request) + repr(response)
        for secret in (
            "secret-token",
            "secret-session",
            "secret",
            CODING_TOOLS_MCP_ENDPOINT,
        ):
            self.assertNotIn(secret, rendered)

    def test_sse_total_event_bound_is_independent_of_line_bound(self) -> None:
        data = (
            b"data: "
            + (b"a" * 600_000)
            + b"\ndata: "
            + (b"b" * 600_000)
            + b"\n\n"
        )
        with self.assertRaises(CodingToolsClientError) as too_large:
            client_module._sse_messages(data)
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_TOO_LARGE,
            too_large.exception.code,
        )


class CodingToolsClientAsyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_legacy_list_uses_initialize_and_post_only(self) -> None:
        backend = _ScriptedBackend()
        resolver = _Resolver("93.184.216.35", "93.184.216.34")
        client = _client(
            mode=LEGACY_MODE,
            backend=backend,
            resolver=resolver,
        )
        result = await client.list_tools()
        self.assertEqual(("read_file",), tuple(tool.name for tool in result.tools))
        methods = [json.loads(request.body)["method"] for request in backend.requests]
        self.assertEqual(
            ["initialize", "notifications/initialized", "tools/list"],
            methods,
        )
        for request in backend.requests:
            self.assertEqual("POST", request.method)
            self.assertEqual(CODING_TOOLS_MCP_ENDPOINT, request.endpoint)
            self.assertEqual("93.184.216.34", request.connect_ip)
            self.assertEqual("mcp.oceanode.space", request.host_header)
            self.assertEqual("mcp.oceanode.space", request.server_hostname)
            self.assertFalse(request.trust_env)
            self.assertFalse(request.follow_redirects)
            headers = {name.lower(): value for name, value in request.headers}
            self.assertNotIn("last-event-id", headers)
            self.assertEqual("Bearer test-token", headers["authorization"])
        self.assertEqual(
            [("mcp.oceanode.space", 443)] * len(backend.requests),
            resolver.calls,
        )
        self.assertEqual(LEGACY_MODE, client.connection_metadata.mode)
        self.assertEqual("2025-11-25", client.connection_metadata.protocol_version)
        self.assertEqual(
            "fake-coding-tools",
            json.loads(client.connection_metadata.canonical_json)["serverInfo"]["name"],
        )

    async def test_bearer_rotation_invalidates_catalog_before_tool_post(self) -> None:
        backend = _ScriptedBackend()
        provider = InMemoryBearerProvider("first-token")
        client = CodingToolsMCPClient(
            mode=LEGACY_MODE,
            resolver=_Resolver("93.184.216.34"),
            backend=backend,
            bearer_provider=provider,
        )
        async with client:
            await client.list_tools()
            provider.replace("second-token")
            with self.assertRaises(CodingToolsClientError) as rejected:
                await client.call_tool("read_file", {"path": "README.md"})
        self.assertEqual(
            CodingToolsClientFailure.DISCOVERY_REQUIRED,
            rejected.exception.code,
        )

        authorization_by_method = [
            (
                json.loads(request.body).get("method"),
                dict(request.headers)["Authorization"],
            )
            for request in backend.requests
        ]
        self.assertTrue(
            all(
                authorization == "Bearer first-token"
                for method, authorization in authorization_by_method
                if method != "tools/call"
            )
        )
        self.assertEqual([], [item for item in authorization_by_method if item[0] == "tools/call"])

    async def test_audience_or_secret_identity_change_fails_before_tool_post(self) -> None:
        for changed in (
            {"resource_audience": "https://example.invalid/mcp"},
            {"principal_hmac_sha256": "d" * 64},
        ):
            with self.subTest(changed=changed):
                clock = _Clock()
                initial = OutboundCredentialSnapshot(
                    bearer="test-token",
                    resource_audience=CODING_TOOLS_MCP_ENDPOINT,
                    generation=1,
                    principal_hmac_sha256="c" * 64,
                    granted_scopes=(),
                    expires_at_monotonic=clock() + 30,
                )
                provider = _MutableSnapshotProvider(initial)
                backend = _ScriptedBackend()
                client = CodingToolsMCPClient(
                    mode=LEGACY_MODE,
                    resolver=_Resolver("93.184.216.34"),
                    backend=backend,
                    bearer_provider=provider,
                    clock=clock,
                )
                async with client:
                    await client.list_tools()
                    provider.snapshot = replace(initial, **changed)
                    with self.assertRaises(CodingToolsClientError):
                        await client.call_tool("read_file", {"path": "README.md"})
                methods = [
                    json.loads(request.body).get("method")
                    for request in backend.requests
                ]
                self.assertNotIn("tools/call", methods)

    async def test_catalog_preflight_rejection_occurs_before_tool_post(self) -> None:
        backend = _ScriptedBackend()
        gate = _CatalogGate()
        client = _client(mode=LEGACY_MODE, backend=backend, gate=gate)
        async with client:
            await client.list_tools()
            gate.invalidate_list_changed()
            with self.assertRaises(CodingToolsClientError) as rejected:
                await client.call_tool("read_file", {"path": "README.md"})
        self.assertEqual(
            CodingToolsClientFailure.DISCOVERY_REQUIRED,
            rejected.exception.code,
        )
        self.assertNotIn(
            "tools/call",
            [json.loads(request.body).get("method") for request in backend.requests],
        )

    async def test_modern_requires_one_explicit_discover_then_uses_prior_result(self) -> None:
        backend = _ScriptedBackend()
        gate = _CatalogGate()
        client = _client(mode=MODERN_MODE, backend=backend, gate=gate)
        with self.assertRaises(CodingToolsClientError) as required:
            await client.list_tools()
        self.assertEqual(
            CodingToolsClientFailure.DISCOVERY_REQUIRED,
            required.exception.code,
        )
        first = await client.discover()
        second = await client.discover()
        self.assertIs(first, second)
        async with client:
            listed = await client.list_tools()
            called = await client.call_tool("read_file", {"path": "README.md"})
        self.assertEqual("tool_result", called.kind)
        self.assertFalse(called.is_error)
        self.assertEqual("read_file", listed.tools[0].name)
        methods = [json.loads(request.body)["method"] for request in backend.requests]
        self.assertEqual(1, methods.count("server/discover"))
        self.assertEqual(1, methods.count("tools/list"))
        self.assertEqual(1, methods.count("tools/call"))
        self.assertNotIn("initialize", methods)
        self.assertEqual(["discover", "list", "preflight", "call"], gate.calls)
        self.assertEqual(MODERN_MODE, client.connection_metadata.mode)
        self.assertEqual(MODERN_MODE, client.connection_metadata.protocol_version)
        for request in backend.requests:
            payload = json.loads(request.body)
            method = payload["method"]
            headers = {name.lower(): value for name, value in request.headers}
            self.assertEqual(MODERN_MODE, headers["mcp-protocol-version"])
            self.assertEqual(method, headers["mcp-method"])
            if method == "tools/call":
                self.assertEqual("read_file", headers["mcp-name"])

    async def test_advertised_list_changed_without_supported_channel_fails_closed(self) -> None:
        for mode in (LEGACY_MODE, MODERN_MODE):
            with self.subTest(mode=mode):
                backend = _ScriptedBackend(tools_list_changed=True)
                client = _client(mode=mode, backend=backend)
                with self.assertRaises(CodingToolsClientError) as rejected:
                    if mode == MODERN_MODE:
                        await client.discover()
                    else:
                        await client.list_tools()
                self.assertEqual(
                    CodingToolsClientFailure.DISCOVERY_REJECTED,
                    rejected.exception.code,
                )
                self.assertNotIn(
                    "tools/list",
                    [
                        json.loads(request.body).get("method")
                        for request in backend.requests
                    ],
                )

    async def test_discovery_and_catalog_reject_non_2xx_result_envelopes(self) -> None:
        for status in (201, 204, 206, 401, 403, 404, 500):
            with self.subTest(method="server/discover", status=status):
                backend = _ScriptedBackend(
                    status_method="server/discover",
                    status_code=status,
                )
                with self.assertRaises(CodingToolsClientError) as rejected:
                    await _client(mode=MODERN_MODE, backend=backend).discover()
                self.assertEqual(status // 100, rejected.exception.observation.http_status_class)

            with self.subTest(method="tools/list", status=status):
                backend = _ScriptedBackend(
                    status_method="tools/list",
                    status_code=status,
                )
                with self.assertRaises(CodingToolsClientError) as rejected:
                    await _client(mode=LEGACY_MODE, backend=backend).list_tools()
                self.assertEqual(status // 100, rejected.exception.observation.http_status_class)

    async def test_raw_result_types_are_not_coerced_by_sdk(self) -> None:
        backend = _ScriptedBackend(discover_ttl="0")
        with self.assertRaises(CodingToolsClientError) as discovery:
            await _client(mode=MODERN_MODE, backend=backend).discover()
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_MALFORMED,
            discovery.exception.code,
        )

        backend = _ScriptedBackend(list_ttl="0")
        with self.assertRaises(CodingToolsClientError) as catalog:
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_MALFORMED,
            catalog.exception.code,
        )

        backend = _ScriptedBackend(call_is_error="false")
        client = _client(mode=LEGACY_MODE, backend=backend)
        async with client:
            await client.list_tools()
            with self.assertRaises(CodingToolsClientError) as call:
                await client.call_tool("read_file", {})
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_MALFORMED,
            call.exception.code,
        )

    async def test_session_call_tool_occurs_once_and_allows_input_required(self) -> None:
        backend = _ScriptedBackend()
        client = _client(mode=LEGACY_MODE, backend=backend)
        async with client:
            await client.list_tools()
            result = await client.call_tool(
                "read_file", {"path": "README.md"}
            )
        self.assertEqual("tool_result", result.kind)
        calls = [
            json.loads(request.body)
            for request in backend.requests
            if json.loads(request.body).get("method") == "tools/call"
        ]
        self.assertEqual(1, len(calls))
        self.assertEqual("read_file", calls[0]["params"]["name"])
        self.assertEqual(
            {"path": "README.md"}, calls[0]["params"]["arguments"]
        )
        self.assertEqual(
            ["initialize", "notifications/initialized", "tools/list", "tools/call"],
            [json.loads(request.body).get("method") for request in backend.requests],
        )

    async def test_tool_call_wire_preserves_arbitrary_precision_json_numbers(self) -> None:
        backend = _ScriptedBackend()
        client = _client(mode=LEGACY_MODE, backend=backend)
        async with client:
            await client.list_tools()
            await client.call_tool(
                "read_file",
                {
                    "huge": Decimal("1e1000000"),
                    "precise": Decimal("1.23456789012345678901234567890123456789"),
                },
            )
        request = next(
            request
            for request in backend.requests
            if json.loads(request.body).get("method") == "tools/call"
        )
        body = request.body.decode("utf-8")
        self.assertIn('"huge":1e1000000', body)
        self.assertIn(
            '"precise":1.23456789012345678901234567890123456789',
            body,
        )
        self.assertNotIn('"huge":"', body)
        self.assertNotIn('"precise":"', body)

    async def test_legacy_session_id_is_scoped_to_one_client_lifecycle(self) -> None:
        backend = _ScriptedBackend(session_id="session-123")
        client = _client(mode=LEGACY_MODE, backend=backend)
        async with client:
            await client.list_tools()
            result = await client.call_tool("read_file", {"path": "README.md"})
        self.assertEqual("tool_result", result.kind)
        methods_and_headers = [
            (
                json.loads(request.body).get("method"),
                {name.lower(): value for name, value in request.headers},
            )
            for request in backend.requests
        ]
        initialize_headers = next(
            headers for method, headers in methods_and_headers if method == "initialize"
        )
        self.assertNotIn("mcp-session-id", initialize_headers)
        for method, headers in methods_and_headers:
            if method != "initialize":
                self.assertEqual("session-123", headers.get("mcp-session-id"))
        self.assertEqual(
            client_module.hashlib.sha256(b"session-123").hexdigest(),
            result.upstream_session_id_sha256,
        )

    async def test_legacy_response_session_must_match_the_initialized_session(self) -> None:
        matching = _ScriptedBackend(
            session_id="session-123",
            response_session_method="tools/list",
            response_session_id="session-123",
        )
        result = await _client(mode=LEGACY_MODE, backend=matching).list_tools()
        self.assertEqual(("read_file",), tuple(tool.name for tool in result.tools))

        changed = _ScriptedBackend(
            session_id="session-123",
            response_session_method="tools/list",
            response_session_id="session-456",
        )
        with self.assertRaises(CodingToolsClientError) as rejected:
            await _client(mode=LEGACY_MODE, backend=changed).list_tools()
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_MALFORMED,
            rejected.exception.code,
        )

    async def test_legacy_protocol_mismatch_stops_before_tool_request(self) -> None:
        backend = _ScriptedBackend(legacy_protocol_version="2025-06-18")
        with self.assertRaises(CodingToolsClientError) as rejected:
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(
            CodingToolsClientFailure.DISCOVERY_REJECTED,
            rejected.exception.code,
        )
        methods = [json.loads(request.body).get("method") for request in backend.requests]
        self.assertNotIn("tools/list", methods)

    async def test_redirect_location_and_content_encoding_are_rejected_once(self) -> None:
        cases = (
            {"redirect_method": "tools/list"},
            {"location_method": "tools/list"},
            {"content_encoding_method": "tools/list"},
        )
        for backend_options in cases:
            with self.subTest(backend_options=backend_options):
                backend = _ScriptedBackend(**backend_options)
                with self.assertRaises(CodingToolsClientError):
                    await _client(mode=LEGACY_MODE, backend=backend).list_tools()
                methods = [
                    json.loads(request.body).get("method")
                    for request in backend.requests
                ]
                self.assertEqual(1, methods.count("tools/list"))

    async def test_call_requires_complete_catalog_and_keeps_call_observation(self) -> None:
        backend = _ScriptedBackend(status_method="tools/call", status_code=500)
        client = _client(mode=LEGACY_MODE, backend=backend)
        with self.assertRaises(CodingToolsClientError) as required:
            await client.call_tool("read_file", {"path": "README.md"})
        self.assertEqual(
            CodingToolsClientFailure.DISCOVERY_REQUIRED,
            required.exception.code,
        )
        self.assertEqual([], backend.requests)

        async with client:
            await client.list_tools()
            with self.assertRaises(CodingToolsClientError) as failed:
                await client.call_tool("read_file", {"path": "README.md"})
            self.assertEqual("tools/call", failed.exception.observation.method)
            self.assertEqual(5, failed.exception.observation.http_status_class)
        self.assertEqual(
            ["initialize", "notifications/initialized", "tools/list", "tools/call"],
            [json.loads(request.body).get("method") for request in backend.requests],
        )

    async def test_call_rejects_name_outside_complete_catalog_without_post(self) -> None:
        backend = _ScriptedBackend()
        client = _client(mode=LEGACY_MODE, backend=backend)
        async with client:
            await client.list_tools()
            with self.assertRaises(CodingToolsClientError) as rejected:
                await client.call_tool("not_in_catalog", {})
        self.assertEqual(
            CodingToolsClientFailure.INVALID_REQUEST,
            rejected.exception.code,
        )
        self.assertEqual(
            ["initialize", "notifications/initialized", "tools/list"],
            [json.loads(request.body).get("method") for request in backend.requests],
        )

    async def test_modern_input_required_is_returned_once_without_continuation(self) -> None:
        backend = _ScriptedBackend(input_required=True)
        client = _client(mode=MODERN_MODE, backend=backend)
        await client.discover()
        async with client:
            await client.list_tools()
            result = await client.call_tool("read_file", {})
        self.assertEqual("input_required", result.kind)
        self.assertIsNone(result.is_error)
        methods = [json.loads(request.body).get("method") for request in backend.requests]
        self.assertEqual(1, methods.count("tools/call"))
        self.assertNotIn("inputResponses", json.dumps([json.loads(r.body) for r in backend.requests]))

    async def test_active_context_preserves_finite_call_failures_and_zero_retry(self) -> None:
        cases = (
            (
                {"redirect_method": "tools/call"},
                CodingToolsClientFailure.REDIRECT_REJECTED,
            ),
            (
                {"content_encoding_method": "tools/call"},
                CodingToolsClientFailure.RESPONSE_MALFORMED,
            ),
            (
                {
                    "client_failure_method": "tools/call",
                    "client_failure_code": CodingToolsClientFailure.TIMEOUT,
                },
                CodingToolsClientFailure.TIMEOUT,
            ),
            (
                {"status_method": "tools/call", "status_code": 404},
                CodingToolsClientFailure.HTTP_STATUS_REJECTED,
            ),
        )
        for backend_options, expected in cases:
            with self.subTest(expected=expected):
                backend = _ScriptedBackend(**backend_options)
                client = _client(mode=LEGACY_MODE, backend=backend)
                with self.assertRaises(CodingToolsClientError) as failed:
                    async with client:
                        await client.list_tools()
                        await client.call_tool("read_file", {})
                self.assertEqual(expected, failed.exception.code)
                methods = [
                    json.loads(request.body).get("method")
                    for request in backend.requests
                ]
                self.assertEqual(1, methods.count("tools/call"))

    async def test_dns_resolution_has_fixed_internal_timeout(self) -> None:
        backend = _ScriptedBackend()
        client = CodingToolsMCPClient(
            mode=LEGACY_MODE,
            resolver=_HangingResolver(),
            backend=backend,
            bearer_provider=InMemoryBearerProvider("test-token"),
        )
        with patch.object(client_module, "CONNECT_TIMEOUT_SECONDS", 0.01):
            with self.assertRaises(CodingToolsClientError) as timed_out:
                await client.list_tools()
        self.assertEqual(
            CodingToolsClientFailure.DNS_REJECTED,
            timed_out.exception.code,
        )
        self.assertEqual([], backend.requests)

    async def test_tool_post_deadline_is_earliest_catalog_dns_or_credential_expiry(self) -> None:
        clock = _Clock()
        backend = _ScriptedBackend()
        provider = InMemoryBearerProvider(
            "test-token",
            lifetime_seconds=10,
            clock=clock,
        )
        client = CodingToolsMCPClient(
            mode=LEGACY_MODE,
            resolver=_ExpiringResolver(clock, 4),
            backend=backend,
            bearer_provider=provider,
            catalog_gate=_CatalogGate(deadline_monotonic=103.0),
            clock=clock,
        )
        async with client:
            await client.list_tools()
            await client.call_tool("read_file", {"path": "README.md"})

        request = next(
            request
            for request in backend.requests
            if json.loads(request.body).get("method") == "tools/call"
        )
        self.assertEqual(103.0, request.deadline_monotonic)
        self.assertEqual(3.0, request.whole_operation_timeout_seconds)
        self.assertEqual(3.0, request.connect_timeout_seconds)
        self.assertEqual(3.0, request.write_timeout_seconds)
        self.assertEqual(3.0, request.read_timeout_seconds)
        self.assertEqual(provider.get_snapshot().generation, request.credential_generation)
        self.assertGreater(request.dns_generation, 0)

    async def test_active_tool_post_closes_at_dns_expiry_without_retry(self) -> None:
        clock = _Clock()

        class _ExpiryBackend(_ScriptedBackend):
            async def post(self, request: ValidatedPostRequest) -> ValidatedPostResponse:
                response = await super().post(request)
                if json.loads(request.body).get("method") == "tools/call":
                    clock.advance(2)
                return response

        backend = _ExpiryBackend()
        provider = InMemoryBearerProvider(
            "test-token",
            lifetime_seconds=10,
            clock=clock,
        )
        client = CodingToolsMCPClient(
            mode=LEGACY_MODE,
            resolver=_ExpiringResolver(clock, 2),
            backend=backend,
            bearer_provider=provider,
            catalog_gate=_CatalogGate(deadline_monotonic=105.0),
            clock=clock,
        )
        async with client:
            await client.list_tools()
            with self.assertRaises(CodingToolsClientError) as expired:
                await client.call_tool("read_file", {"path": "README.md"})
        self.assertEqual(CodingToolsClientFailure.TIMEOUT, expired.exception.code)
        self.assertEqual(
            1,
            sum(
                json.loads(request.body).get("method") == "tools/call"
                for request in backend.requests
            ),
        )

    async def test_debug_logging_never_contains_transport_secrets(self) -> None:
        records: list[str] = []

        class _Handler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record.getMessage())

        handler = _Handler()
        root = logging.getLogger()
        previous_level = root.level
        root.setLevel(logging.DEBUG)
        root.addHandler(handler)
        try:
            backend = _ScriptedBackend(
                session_id="session-secret",
                result_text="result-secret",
            )
            client = CodingToolsMCPClient(
                mode=LEGACY_MODE,
                resolver=_Resolver("93.184.216.34"),
                backend=backend,
                bearer_provider=InMemoryBearerProvider("token-secret"),
            )
            async with client:
                await client.list_tools()
                await client.call_tool(
                    "read_file",
                    {"path": "argument-secret"},
                )
        finally:
            root.removeHandler(handler)
            root.setLevel(previous_level)
        rendered = "\n".join(records)
        for secret in (
            "session-secret",
            "result-secret",
            "token-secret",
            "argument-secret",
            CODING_TOOLS_MCP_ENDPOINT,
        ):
            self.assertNotIn(secret, rendered)

    async def test_unterminated_sse_and_finite_transport_failures_are_preserved(self) -> None:
        backend = _ScriptedBackend(unterminated_sse_method="tools/list")
        with self.assertRaises(CodingToolsClientError) as malformed:
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_MALFORMED,
            malformed.exception.code,
        )

        backend = _ScriptedBackend(location_method="tools/list")
        with self.assertRaises(CodingToolsClientError) as redirected:
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(
            CodingToolsClientFailure.REDIRECT_REJECTED,
            redirected.exception.code,
        )

        backend = _ScriptedBackend(content_encoding_method="tools/list")
        with self.assertRaises(CodingToolsClientError) as encoded:
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_MALFORMED,
            encoded.exception.code,
        )

        backend = _ScriptedBackend(wrong_id_method="tools/list")
        with self.assertRaises(CodingToolsClientError) as mismatch:
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_ID_MISMATCH,
            mismatch.exception.code,
        )

        backend = _ScriptedBackend(
            wrong_id_method="tools/list",
            wrong_id_value=True,
        )
        with self.assertRaises(CodingToolsClientError) as type_mismatch:
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(
            CodingToolsClientFailure.RESPONSE_ID_MISMATCH,
            type_mismatch.exception.code,
        )

    async def test_concrete_backend_preserves_pinned_origin_and_fixed_bounds(self) -> None:
        seen: dict[str, object] = {}

        class _Stream(client_module.httpx2.AsyncByteStream):
            async def __aiter__(self):
                yield b"{}"

        class _Transport:
            def __init__(self, *, network_backend) -> None:
                self.network_backend = network_backend

            async def handle_async_request(self, request):
                seen["request"] = request
                self.network_backend.peer_ip = "93.184.216.34"
                return client_module.httpx2.Response(
                    200,
                    headers=(("Content-Type", "application/json"),),
                    stream=_Stream(),
                    request=request,
                )

            async def aclose(self) -> None:
                seen["closed"] = True

        request = ValidatedPostRequest(
            method="POST",
            endpoint=CODING_TOOLS_MCP_ENDPOINT,
            connect_ip="93.184.216.34",
            expected_peer_ips=("93.184.216.34",),
            host_header="mcp.oceanode.space",
            server_hostname="mcp.oceanode.space",
            headers=(("Host", "mcp.oceanode.space"),),
            body=b"{}",
            deadline_monotonic=client_module.time.monotonic() + 600.0,
        )
        with patch.object(client_module, "_PinnedHTTPTransport", _Transport):
            response = await client_module.HTTPXValidatedIPPostBackend().post(request)
        self.assertEqual(b"{}", response.body)
        self.assertEqual("93.184.216.34", response.peer_ip)
        sent = seen["request"]
        self.assertEqual("mcp.oceanode.space", sent.headers["Host"])
        self.assertEqual("identity", sent.headers["Accept-Encoding"])
        self.assertEqual("2", sent.headers["Content-Length"])
        self.assertEqual(
            client_module.CONNECT_TIMEOUT_SECONDS,
            sent.extensions["timeout"]["connect"],
        )
        self.assertTrue(seen["closed"])

        invalid = replace(request, connect_timeout_seconds=11.0)
        with self.assertRaises(CodingToolsClientError):
            await client_module.HTTPXValidatedIPPostBackend().post(invalid)

    async def test_concrete_backend_never_reuses_a_connection_pool(self) -> None:
        transports: list[object] = []

        class _Stream(client_module.httpx2.AsyncByteStream):
            async def __aiter__(self):
                yield b"{}"

        class _Transport:
            def __init__(self, *, network_backend) -> None:
                self.network_backend = network_backend
                self.closed = False
                self.request_count = 0
                transports.append(self)

            async def handle_async_request(self, request):
                self.request_count += 1
                self.network_backend.peer_ip = "93.184.216.34"
                return client_module.httpx2.Response(
                    200,
                    headers=(("Content-Type", "application/json"),),
                    stream=_Stream(),
                    request=request,
                )

            async def aclose(self) -> None:
                self.closed = True

        request = ValidatedPostRequest(
            method="POST",
            endpoint=CODING_TOOLS_MCP_ENDPOINT,
            connect_ip="93.184.216.34",
            expected_peer_ips=("93.184.216.34",),
            host_header="mcp.oceanode.space",
            server_hostname="mcp.oceanode.space",
            headers=(("Host", "mcp.oceanode.space"),),
            body=b"{}",
            deadline_monotonic=client_module.time.monotonic() + 600.0,
        )
        backend = client_module.HTTPXValidatedIPPostBackend()
        with patch.object(client_module, "_PinnedHTTPTransport", _Transport):
            await backend.post(request)
            await backend.post(request)

        self.assertEqual(2, len(transports))
        self.assertIsNot(transports[0], transports[1])
        self.assertEqual([1, 1], [transport.request_count for transport in transports])
        self.assertTrue(all(transport.closed for transport in transports))

    async def test_httpcore_path_connects_validated_ip_with_origin_tls_sni(self) -> None:
        seen: dict[str, object] = {"writes": []}

        class _NetworkStream(client_module.httpcore2.AsyncNetworkStream):
            def __init__(self) -> None:
                self._reads = [
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    b"",
                ]

            async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
                del max_bytes, timeout
                return self._reads.pop(0)

            async def write(self, buffer: bytes, timeout: float | None = None) -> None:
                del timeout
                seen["writes"].append(buffer)

            async def aclose(self) -> None:
                seen["stream_closed"] = True

            async def start_tls(
                self,
                ssl_context,
                server_hostname: str | None = None,
                timeout: float | None = None,
            ):
                del ssl_context, timeout
                seen["server_hostname"] = server_hostname
                return self

            def get_extra_info(self, info: str):
                if info == "server_addr":
                    return ("93.184.216.34", 443)
                return None

        stream = _NetworkStream()

        class _Dialer:
            async def connect_tcp(
                self,
                host: str,
                port: int,
                timeout: float | None = None,
                local_address: str | None = None,
                socket_options=None,
            ):
                del timeout, local_address, socket_options
                seen["connect"] = (host, port)
                return stream

        backend = client_module._PinnedNetworkBackend(
            origin_host="mcp.oceanode.space",
            connect_ip="93.184.216.34",
            expected_peer_ips=("93.184.216.34",),
        )
        backend._backend = _Dialer()
        transport = client_module._PinnedHTTPTransport(network_backend=backend)
        request = client_module.httpx2.Request(
            "POST",
            CODING_TOOLS_MCP_ENDPOINT,
            headers={"Host": "mcp.oceanode.space", "Content-Type": "application/json"},
            content=b"{}",
        )
        response = await transport.handle_async_request(request)
        try:
            self.assertEqual(b"{}", await response.aread())
        finally:
            await response.aclose()
            await transport.aclose()
        self.assertEqual(("93.184.216.34", 443), seen["connect"])
        self.assertEqual("mcp.oceanode.space", seen["server_hostname"])
        self.assertEqual("93.184.216.34", backend.peer_ip)
        self.assertTrue(seen["stream_closed"])

    async def test_concrete_backend_preserves_timeout_tls_and_connect_failures(self) -> None:
        request = ValidatedPostRequest(
            method="POST",
            endpoint=CODING_TOOLS_MCP_ENDPOINT,
            connect_ip="93.184.216.34",
            expected_peer_ips=("93.184.216.34",),
            host_header="mcp.oceanode.space",
            server_hostname="mcp.oceanode.space",
            headers=(("Host", "mcp.oceanode.space"),),
            body=b"{}",
            deadline_monotonic=client_module.time.monotonic() + 600.0,
        )

        class _Transport:
            failure: str = ""

            def __init__(self, *, network_backend) -> None:
                del network_backend

            async def handle_async_request(self, http_request):
                del http_request
                if self.failure == "timeout":
                    raise client_module.httpcore2.ConnectTimeout()
                if self.failure == "tls":
                    try:
                        raise client_module.ssl.SSLError("tls")
                    except client_module.ssl.SSLError as exc:
                        raise client_module.httpcore2.ConnectError() from exc
                raise client_module.httpcore2.ConnectError()

            async def aclose(self) -> None:
                return None

        for failure, expected in (
            ("timeout", CodingToolsClientFailure.TIMEOUT),
            ("tls", CodingToolsClientFailure.TLS_FAILED),
            ("connect", CodingToolsClientFailure.CONNECT_FAILED),
        ):
            with self.subTest(failure=failure):
                _Transport.failure = failure
                with patch.object(client_module, "_PinnedHTTPTransport", _Transport):
                    with self.assertRaises(CodingToolsClientError) as rejected:
                        await client_module.HTTPXValidatedIPPostBackend().post(request)
                self.assertEqual(expected, rejected.exception.code)

    async def test_sse_post_response_is_bounded_and_never_resumed(self) -> None:
        backend = _ScriptedBackend(sse_method="tools/list")
        result = await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual("read_file", result.tools[0].name)
        self.assertTrue(all(request.method == "POST" for request in backend.requests))
        self.assertTrue(
            all(
                "last-event-id"
                not in {name.lower() for name, _value in request.headers}
                for request in backend.requests
            )
        )

    async def test_sse_event_id_is_rejected_instead_of_reconnected(self) -> None:
        backend = _ScriptedBackend(sse_id_method="tools/list")
        with self.assertRaises(CodingToolsClientError):
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        methods = [json.loads(request.body)["method"] for request in backend.requests]
        self.assertEqual(1, methods.count("tools/list"))

    async def test_mixed_dns_answer_fails_before_backend(self) -> None:
        backend = _ScriptedBackend()
        resolver = _Resolver("93.184.216.34", "127.0.0.1")
        with self.assertRaises(CodingToolsClientError):
            await _client(
                mode=LEGACY_MODE,
                backend=backend,
                resolver=resolver,
            ).list_tools()
        self.assertEqual([], backend.requests)

    async def test_peer_ip_mismatch_fails_closed(self) -> None:
        backend = _ScriptedBackend(peer_ip="93.184.216.35")
        with self.assertRaises(CodingToolsClientError):
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(1, len(backend.requests))

    async def test_backend_failure_has_zero_retry(self) -> None:
        backend = _ScriptedBackend(fail_method="initialize")
        with self.assertRaises(CodingToolsClientError):
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(1, len(backend.requests))

    async def test_duplicate_json_response_is_rejected(self) -> None:
        backend = _ScriptedBackend(duplicate_json_method="tools/list")
        with self.assertRaises(CodingToolsClientError):
            await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        methods = [json.loads(request.body)["method"] for request in backend.requests]
        self.assertEqual(1, methods.count("tools/list"))

    async def test_raw_catalog_survives_sdk_field_filtering_before_gate(self) -> None:
        backend = _ScriptedBackend(
            tool_extra_fields={"unexpectedWireField": {"nested": True}},
        )
        result = await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(1, len(result.tools))
        self.assertEqual(
            {"nested": True},
            json.loads(result.tools[0].canonical_json)["unexpectedWireField"],
        )
        self.assertIn("unexpectedWireField", json.loads(result.canonical_json)["tools"][0])

        backend = _ScriptedBackend(
            input_schema_extra={
                "x-mcp-header": {"name": "X-Unsafe", "required": False}
            }
        )
        result = await _client(mode=LEGACY_MODE, backend=backend).list_tools()
        self.assertEqual(("read_file",), tuple(tool.name for tool in result.tools))
        self.assertIn(
            "x-mcp-header",
            json.loads(result.tools[0].canonical_json)["inputSchema"],
        )

    async def test_raw_catalog_decimal_canonicalization_is_context_free(self) -> None:
        number = "1.23456789012345678901234567890123456789"
        backend = _ScriptedBackend(
            input_schema_extra={"minimum": "__RAW_SCHEMA_NUMBER__"},
            input_schema_number_token=number,
        )
        with localcontext() as context:
            context.prec = 10
            low = await _client(mode=LEGACY_MODE, backend=backend).list_tools()

        backend = _ScriptedBackend(
            input_schema_extra={"minimum": "__RAW_SCHEMA_NUMBER__"},
            input_schema_number_token=number,
        )
        with localcontext() as context:
            context.prec = 80
            high = await _client(mode=LEGACY_MODE, backend=backend).list_tools()

        self.assertEqual(low.tools[0].canonical_json, high.tools[0].canonical_json)
        self.assertIn(number, low.tools[0].canonical_json)

        huge = _ScriptedBackend(
            input_schema_extra={"minimum": "__RAW_SCHEMA_NUMBER__"},
            input_schema_number_token="1e1000000",
        )
        result = await _client(mode=LEGACY_MODE, backend=huge).list_tools()
        self.assertIn("1e1000000", result.tools[0].canonical_json)


if __name__ == "__main__":
    unittest.main()
