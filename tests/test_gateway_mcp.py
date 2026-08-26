from __future__ import annotations

import asyncio
import json
import unittest
from collections.abc import Callable

from mcp.client import Client

from harness_gateway.core.contracts import (
    ToolResult,
    ToolTextContent,
    canonicalize_tool_json,
)
from harness_gateway.ingress.auth import RFC7662TokenVerifier
from harness_gateway.ingress.contracts import (
    MAX_INGRESS_BODY_BYTES,
    MAX_INGRESS_HEADER_COUNT,
    IngressDeploymentConfig,
)
from harness_gateway.ingress.mcp_sdk import (
    BoundedAuthenticatedASGI,
    GatewayMCPFacade,
    IngressHTTPConfig,
    MODERN_INBOUND_PROTOCOL_VERSION,
    _AUTHENTICATION,
    _IngressLimiter,
)
from harness_gateway.ingress.projection import GatewayResultProjector
from harness_gateway.ingress.service import GatewayService
from harness_gateway.ingress.wrappers import (
    E4_WRAPPER_NAMES,
    build_gateway_wrapper_registry,
)
from tests import test_gateway_service as service_fixtures


INVOCATION_ID = service_fixtures.INVOCATION_ID
TASK_ID = service_fixtures.TASK_ID


def _introspection() -> dict[str, object]:
    return {
        "active": True,
        "aud": "https://gateway.example/mcp",
        "client_id": "chatgpt-client",
        "exp": 1_100,
        "iat": 900,
        "iss": "https://issuer.example",
        "jti": "token-a",
        "nbf": 900,
        "project_id": "project-a",
        "scope": "coding.read harness.read",
        "sub": "subject-a",
        "task_ids": [TASK_ID],
    }


class _Introspector:
    def __init__(self, response: object | Callable[[], object]) -> None:
        self.response = response
        self.calls: list[bytes] = []

    def introspect(self, bearer: bytes, **_kwargs: object) -> object:
        self.calls.append(bearer)
        if callable(self.response):
            return self.response()
        return self.response


def _verifier(introspector: object) -> RFC7662TokenVerifier:
    return RFC7662TokenVerifier(
        config=IngressDeploymentConfig(
            issuer="https://issuer.example",
            introspection_uri="https://issuer.example/introspect",
            audience="https://gateway.example/mcp",
            client_id="chatgpt-client",
            project_id="project-a",
        ),
        introspector=introspector,  # type: ignore[arg-type]
        clock=lambda: 1_000.0,
    )


async def _asgi_call(
    app: object,
    *,
    path: str = "/mcp",
    method: str = "POST",
    body: bytes = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
    headers: list[tuple[bytes, bytes]] | None = None,
) -> list[dict[str, object]]:
    messages = [
        {"type": "http.request", "body": body, "more_body": False}
    ]
    sent: list[dict[str, object]] = []

    async def receive() -> dict[str, object]:
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    await app(  # type: ignore[operator]
        {
            "client": ("203.0.113.7", 50000),
            "headers": headers or [],
            "method": method,
            "path": path,
            "scheme": "https",
            "server": ("gateway.example", 443),
            "type": "http",
        },
        receive,
        send,
    )
    return sent


class GatewayMCPFacadeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.case = service_fixtures.GatewayServiceTests(
            "test_health_uses_a_worker_repository_without_task_authority"
        )
        self.case.setUp()
        self.introspector = _Introspector(_introspection())
        self.verifier = _verifier(self.introspector)
        self.facade = GatewayMCPFacade(
            service=self.case.service,
            verifier=self.verifier,
        )

    def tearDown(self) -> None:
        self.case.tearDown()

    def test_modern_in_memory_list_and_call_conformance(self) -> None:
        async def exercise() -> tuple[object, object]:
            with self.facade.bind_authentication(self.case.authentication()):
                async with Client(
                    self.facade.server,
                    mode=MODERN_INBOUND_PROTOCOL_VERSION,
                ) as client:
                    listed = await client.list_tools(cache_mode="refresh")
                    called = await client.call_tool("harness_health", {})
                    return listed, called

        listed, called = asyncio.run(exercise())

        self.assertEqual(15, len(listed.tools))
        self.assertEqual("harness_health", listed.tools[0].name)
        self.assertFalse(called.is_error)
        self.assertEqual(
            7, called.structured_content["data"]["database_schema_version"]
        )

    def test_git_status_success_projects_structured_data_to_mcp_result(self) -> None:
        head = "26ae3b8e4166a3b5367d138275808c196dc4c104"
        upstream = ToolResult(
            content=(ToolTextContent("## main\nWorking tree clean."),),
            structured_content_json=canonicalize_tool_json(
                {
                    "_meta": {"session_id": "hidden-upstream-session"},
                    "ahead": 0,
                    "authorization": "hidden-upstream-credential",
                    "behind": 0,
                    "branch": "main",
                    "clean": True,
                    "cwd": self.case.root,
                    "entries": [],
                    "head": head,
                    "session_id": "hidden-upstream-session",
                },
                maximum_bytes=1_048_576,
            ),
        )
        self.case.factory.facade.result = GatewayResultProjector(
            workspace_root=self.case.root,
            operation_task_id=TASK_ID,
        ).project("coding_git_status", upstream)

        async def exercise():
            with self.facade.bind_authentication(self.case.authentication()):
                async with Client(
                    self.facade.server,
                    mode=MODERN_INBOUND_PROTOCOL_VERSION,
                ) as client:
                    return await client.call_tool(
                        "coding_git_status",
                        {
                            "invocation_id": INVOCATION_ID,
                            "operation_task_id": TASK_ID,
                        },
                    )

        called = asyncio.run(exercise())

        self.assertFalse(called.is_error)
        self.assertEqual(1, called.structured_content["result_schema_version"])
        data = called.structured_content["data"]
        self.assertIsNotNone(data)
        self.assertEqual("main", data["branch"])
        self.assertEqual(head, data["head"])
        self.assertIs(True, data["clean"])
        self.assertEqual(0, data["ahead"])
        self.assertEqual(0, data["behind"])
        self.assertEqual([], data["entries"])
        serialized = json.dumps(
            {
                "content": [
                    item.model_dump(by_alias=True, exclude_none=True)
                    for item in called.content
                ],
                "data": data,
            },
            sort_keys=True,
        )
        for forbidden in (
            "_meta",
            "authorization",
            "cwd",
            "hidden-upstream-credential",
            "hidden-upstream-session",
            "session_id",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, serialized)

    def test_raw_tool_descriptors_have_both_security_scheme_locations(self) -> None:
        async def listed():
            with self.facade.bind_authentication(self.case.authentication()):
                return await self.facade._list_tools(None, None)  # type: ignore[arg-type]

        result = asyncio.run(listed())
        wire = result.model_dump(by_alias=True, exclude_none=True)

        self.assertEqual(15, len(wire["tools"]))
        for tool in wire["tools"]:
            self.assertEqual(tool["securitySchemes"], tool["_meta"]["securitySchemes"])
            self.assertEqual(True, tool["annotations"]["readOnlyHint"])
            self.assertEqual(False, tool["annotations"]["destructiveHint"])
            self.assertEqual(False, tool["annotations"]["openWorldHint"])

    def test_scope_step_up_returns_one_secret_free_mcp_challenge(self) -> None:
        async def exercise():
            authentication = self.case.authentication(scopes=("harness.read",))
            with self.facade.bind_authentication(authentication):
                async with Client(
                    self.facade.server,
                    mode=MODERN_INBOUND_PROTOCOL_VERSION,
                ) as client:
                    return await client.call_tool(
                        "coding_server_info",
                        {
                            "invocation_id": INVOCATION_ID,
                            "operation_task_id": TASK_ID,
                        },
                    )

        result = asyncio.run(exercise())

        self.assertTrue(result.is_error)
        challenge = result.meta["mcp/www_authenticate"]
        self.assertEqual(1, len(challenge))
        self.assertIn('error="insufficient_scope"', challenge[0])
        self.assertIn('scope="coding.read"', challenge[0])
        self.assertNotIn("token-a", json.dumps(result.model_dump(by_alias=True)))

    def test_e4_list_and_mutation_scope_step_up_are_exact(self) -> None:
        service = GatewayService(
            repository_factory=self.case._repository,
            project=self.case.project,
            broker_factory=self.case.factory,
            clock=lambda: "2026-08-16T00:02:00.000000Z",
            enable_e4=True,
        )
        facade = GatewayMCPFacade(service=service, verifier=self.verifier)
        self.assertEqual(
            (
                "coding.mutate",
                "coding.read",
                "coding.session",
                "harness.read",
            ),
            facade._required_scopes,
        )
        protected = facade.asgi_app(
            IngressHTTPConfig(allowed_origins=("https://chatgpt.com",))
        )
        self.assertEqual(facade._required_scopes, protected._required_scopes)

        async def exercise() -> tuple[object, object, object]:
            authentication = self.case.authentication()
            with facade.bind_authentication(authentication):
                async with Client(
                    facade.server,
                    mode=MODERN_INBOUND_PROTOCOL_VERSION,
                ) as client:
                    listed = await client.list_tools(cache_mode="refresh")
                    raw = await facade._list_tools(None, None)  # type: ignore[arg-type]
                    challenged = await client.call_tool(
                        "coding_apply_patch",
                        {
                            "expected_operation_task_version": 4,
                            "invocation_id": (
                                "00000000-0000-4000-8000-000000000799"
                            ),
                            "operation_task_id": TASK_ID,
                            "patch": "*** Begin Patch\n*** End Patch",
                        },
                    )
                    return listed, raw, challenged

        listed, raw, challenged = asyncio.run(exercise())

        self.assertEqual(E4_WRAPPER_NAMES, tuple(tool.name for tool in listed.tools))
        tools = {
            tool["name"]: tool
            for tool in raw.model_dump(by_alias=True, exclude_none=True)["tools"]
        }
        self.assertEqual(
            [
                {
                    "scopes": ["harness.task.create", "harness.write"],
                    "type": "oauth2",
                }
            ],
            tools["harness_task_create"]["securitySchemes"],
        )
        self.assertEqual(
            [{"scopes": ["harness.write"], "type": "oauth2"}],
            tools["harness_task_transition"]["securitySchemes"],
        )
        self.assertEqual(
            [{"scopes": ["coding.mutate"], "type": "oauth2"}],
            tools["coding_apply_patch"]["securitySchemes"],
        )
        self.assertFalse(
            tools["coding_apply_patch"]["annotations"]["readOnlyHint"]
        )
        self.assertTrue(
            tools["coding_apply_patch"]["annotations"]["destructiveHint"]
        )
        self.assertEqual(
            [{"scopes": ["coding.mutate"], "type": "oauth2"}],
            tools["coding_exec_command"]["securitySchemes"],
        )
        for name in ("coding_read_output", "coding_kill_session"):
            self.assertEqual(
                [{"scopes": ["coding.session"], "type": "oauth2"}],
                tools[name]["securitySchemes"],
            )
        self.assertTrue(
            tools["coding_read_output"]["annotations"]["readOnlyHint"]
        )
        self.assertFalse(
            tools["coding_kill_session"]["annotations"]["readOnlyHint"]
        )
        self.assertTrue(challenged.is_error)
        challenge = challenged.meta["mcp/www_authenticate"]
        self.assertEqual(1, len(challenge))
        self.assertIn('error="insufficient_scope"', challenge[0])
        self.assertIn('scope="coding.mutate"', challenge[0])
        self.assertEqual([], self.case.repositories)
        self.assertEqual(0, self.case.factory.build_calls)

    def test_e4_exec_safe_session_handle_reaches_mcp_structured_content(self) -> None:
        handle = "00000000-0000-4000-8000-000000000711"
        result = ToolResult(
            content=(ToolTextContent(f"session {handle}"),),
            structured_content_json=canonicalize_tool_json(
                {"data": {"running": True, "session_handle": handle},
                 "result_schema_version": 1},
                maximum_bytes=1_048_576,
            ),
        )

        class _Service(GatewayService):
            registry = build_gateway_wrapper_registry(enable_e4=True)

            def __init__(self) -> None:
                pass

            async def call(self, *_args: object, **_kwargs: object) -> ToolResult:
                return result

        facade = GatewayMCPFacade(service=_Service(), verifier=self.verifier)  # type: ignore[arg-type]

        async def exercise():
            authentication = self.case.authentication(scopes=("coding.mutate",))
            with facade.bind_authentication(authentication):
                async with Client(
                    facade.server, mode=MODERN_INBOUND_PROTOCOL_VERSION
                ) as client:
                    return await client.call_tool(
                        "coding_exec_command",
                        {
                            "command": "printf bounded",
                            "expected_operation_task_version": 4,
                            "invocation_id": "00000000-0000-4000-8000-000000000712",
                            "operation_task_id": TASK_ID,
                            "timeout_ms": 1_000,
                        },
                    )

        called = asyncio.run(exercise())
        self.assertFalse(called.is_error)
        self.assertEqual(handle, called.structured_content["data"]["session_handle"])
        self.assertNotIn("session_id", json.dumps(called.structured_content))

    def test_legacy_handshake_is_rejected(self) -> None:
        async def exercise() -> None:
            with self.facade.bind_authentication(self.case.authentication()):
                async with Client(self.facade.server, mode="legacy"):
                    pass

        with self.assertRaises(BaseException):
            asyncio.run(exercise())

    def test_asgi_app_freezes_exact_host_origin_and_metadata(self) -> None:
        app = self.facade.asgi_app(
            IngressHTTPConfig(allowed_origins=("https://chatgpt.com",))
        )

        self.assertIsInstance(app, BoundedAuthenticatedASGI)
        self.assertEqual("/mcp", app._mcp_path)
        self.assertEqual(frozenset({b"https://chatgpt.com"}), app._allowed_origins)


class BoundedAuthenticatedASGITests(unittest.TestCase):
    @staticmethod
    def _inner(observed: list[object]):
        async def app(_scope, receive, send) -> None:
            observed.append(_AUTHENTICATION.get())
            await receive()
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send({"type": "http.response.body", "body": b"{}"})

        return app

    def test_valid_request_is_introspected_once_and_context_is_ephemeral(self) -> None:
        introspector = _Introspector(_introspection())
        observed: list[object] = []
        app = BoundedAuthenticatedASGI(
            self._inner(observed), verifier=_verifier(introspector), mcp_path="/mcp"
        )

        sent = asyncio.run(
            _asgi_call(
                app,
                headers=[(b"authorization", b"Bearer opaque-token")],
            )
        )

        self.assertEqual(200, sent[0]["status"])
        self.assertEqual([b"opaque-token"], introspector.calls)
        self.assertIsNotNone(observed[0])
        self.assertIsNone(_AUTHENTICATION.get())

    def test_duplicate_json_and_header_overflow_precede_introspection(self) -> None:
        introspector = _Introspector(_introspection())
        app = BoundedAuthenticatedASGI(
            self._inner([]), verifier=_verifier(introspector), mcp_path="/mcp"
        )
        duplicate = asyncio.run(
            _asgi_call(
                app,
                body=b'{"id":1,"id":2}',
                headers=[(b"authorization", b"Bearer opaque")],
            )
        )
        overflow = asyncio.run(
            _asgi_call(
                app,
                headers=[(b"x", b"1")] * (MAX_INGRESS_HEADER_COUNT + 1),
            )
        )
        body_overflow = asyncio.run(
            _asgi_call(
                app,
                body=b" " * (MAX_INGRESS_BODY_BYTES + 1),
                headers=[(b"authorization", b"Bearer opaque")],
            )
        )

        self.assertEqual(400, duplicate[0]["status"])
        self.assertEqual(431, overflow[0]["status"])
        self.assertEqual(413, body_overflow[0]["status"])
        self.assertEqual([], introspector.calls)

    def test_missing_invalid_and_unavailable_auth_have_distinct_statuses(self) -> None:
        valid = _Introspector(_introspection())
        app = BoundedAuthenticatedASGI(
            self._inner([]), verifier=_verifier(valid), mcp_path="/mcp"
        )
        missing = asyncio.run(_asgi_call(app))
        invalid = asyncio.run(
            _asgi_call(
                app,
                headers=[(b"authorization", b"Bearer contains space")],
            )
        )

        def unavailable() -> object:
            raise OSError("offline")

        down = BoundedAuthenticatedASGI(
            self._inner([]),
            verifier=_verifier(_Introspector(unavailable)),
            mcp_path="/mcp",
        )
        unavailable_result = asyncio.run(
            _asgi_call(
                down,
                headers=[(b"authorization", b"Bearer opaque")],
            )
        )

        self.assertEqual(401, missing[0]["status"])
        self.assertEqual(401, invalid[0]["status"])
        self.assertEqual(503, unavailable_result[0]["status"])
        missing_headers = dict(missing[0]["headers"])
        self.assertIn(b"www-authenticate", missing_headers)
        self.assertNotIn(
            b"www-authenticate", dict(unavailable_result[0]["headers"])
        )
        self.assertEqual([], valid.calls)

    def test_metadata_path_is_public_but_still_bounded(self) -> None:
        introspector = _Introspector(_introspection())
        observed: list[object] = []
        app = BoundedAuthenticatedASGI(
            self._inner(observed), verifier=_verifier(introspector), mcp_path="/mcp"
        )

        result = asyncio.run(
            _asgi_call(
                app,
                path="/.well-known/oauth-protected-resource/mcp",
            )
        )

        self.assertEqual(200, result[0]["status"])
        self.assertEqual([None], observed)
        self.assertEqual([], introspector.calls)

    def test_exact_browser_preflight_and_unauthenticated_mcp_response_are_cors_enabled(
        self,
    ) -> None:
        introspector = _Introspector(_introspection())
        app = BoundedAuthenticatedASGI(
            self._inner([]),
            verifier=_verifier(introspector),
            mcp_path="/mcp",
            allowed_origins=("https://chatgpt.com",),
        )

        preflight = asyncio.run(
            _asgi_call(
                app,
                method="OPTIONS",
                body=b"",
                headers=[
                    (b"origin", b"https://chatgpt.com"),
                    (b"access-control-request-method", b"POST"),
                    (
                        b"access-control-request-headers",
                        b"authorization, content-type, mcp-protocol-version, "
                        b"mcp-method, mcp-name, mcp-session-id, last-event-id",
                    ),
                ],
            )
        )
        preflight_headers = dict(preflight[0]["headers"])
        self.assertEqual(204, preflight[0]["status"])
        self.assertEqual(b"https://chatgpt.com", preflight_headers[b"access-control-allow-origin"])
        self.assertEqual(b"POST", preflight_headers[b"access-control-allow-methods"])
        self.assertIn(b"mcp-session-id", preflight_headers[b"access-control-allow-headers"].lower())

        unauthenticated = asyncio.run(
            _asgi_call(
                app,
                headers=[(b"origin", b"https://chatgpt.com")],
            )
        )
        unauthenticated_headers = dict(unauthenticated[0]["headers"])
        self.assertEqual(401, unauthenticated[0]["status"])
        self.assertEqual(
            b"https://chatgpt.com",
            unauthenticated_headers[b"access-control-allow-origin"],
        )
        self.assertIn(b"www-authenticate", unauthenticated_headers)
        self.assertEqual([], introspector.calls)

    def test_preflight_rejects_unconfigured_origin_and_headers_without_introspection(
        self,
    ) -> None:
        introspector = _Introspector(_introspection())
        app = BoundedAuthenticatedASGI(
            self._inner([]),
            verifier=_verifier(introspector),
            mcp_path="/mcp",
            allowed_origins=("https://chatgpt.com",),
        )

        for headers in (
            [
                (b"origin", b"https://other.example"),
                (b"access-control-request-method", b"POST"),
            ],
            [
                (b"origin", b"https://chatgpt.com"),
                (b"access-control-request-method", b"POST"),
                (b"access-control-request-headers", b"x-unreviewed-header"),
            ],
        ):
            with self.subTest(headers=headers):
                result = asyncio.run(
                    _asgi_call(app, method="OPTIONS", body=b"", headers=headers)
                )
                self.assertEqual(403, result[0]["status"])
                self.assertNotIn(
                    b"access-control-allow-origin", dict(result[0]["headers"])
                )
        self.assertEqual([], introspector.calls)


    def test_authenticated_requests_do_not_consume_unauthenticated_per_ip_quota(self) -> None:
        introspector = _Introspector(_introspection())
        app = BoundedAuthenticatedASGI(
            self._inner([]), verifier=_verifier(introspector), mcp_path="/mcp"
        )

        statuses = [
            asyncio.run(
                _asgi_call(
                    app,
                    headers=[(b"authorization", b"Bearer opaque-token")],
                )
            )[0]["status"]
            for _ in range(31)
        ]

        self.assertEqual([200] * 31, statuses)
        self.assertEqual([b"opaque-token"] * 31, introspector.calls)

    def test_unauthenticated_requests_still_consume_per_ip_quota(self) -> None:
        introspector = _Introspector(_introspection())
        app = BoundedAuthenticatedASGI(
            self._inner([]), verifier=_verifier(introspector), mcp_path="/mcp"
        )

        statuses = [asyncio.run(_asgi_call(app))[0]["status"] for _ in range(31)]

        self.assertEqual([401] * 30 + [429], statuses)
        self.assertEqual([], introspector.calls)

    def test_authenticated_marker_removal_is_identity_exact_at_equal_timestamps(self) -> None:
        async def exercise() -> None:
            limiter = _IngressLimiter(clock=lambda: 100.0)
            first = await limiter.enter("203.0.113.7")
            second = await limiter.enter("203.0.113.7")
            self.assertIsNotNone(first)
            self.assertIsNotNone(second)
            assert first is not None and second is not None

            await limiter.authenticated(first)

            self.assertEqual([second], list(limiter._per_ip["203.0.113.7"]))
            await limiter.leave(first)
            await limiter.leave(second)
            self.assertEqual(0, limiter._active)
            self.assertEqual(0, limiter._preauth)

        asyncio.run(exercise())

    def test_delayed_auth_after_bucket_prune_leaves_counters_balanced(self) -> None:
        async def exercise() -> None:
            now = [0.0]
            limiter = _IngressLimiter(clock=lambda: now[0])
            first = await limiter.enter("203.0.113.7")
            self.assertIsNotNone(first)
            assert first is not None
            now[0] = 61.0
            second = await limiter.enter("203.0.113.7")
            self.assertIsNotNone(second)
            assert second is not None

            await limiter.authenticated(first)
            await limiter.leave(first)
            await limiter.leave(second)

            self.assertEqual(0, limiter._active)
            self.assertEqual(0, limiter._preauth)

        asyncio.run(exercise())


if __name__ == "__main__":
    unittest.main()
