from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from harness_gateway.authority import (
    AuthorityService,
    OfflineTrustedAuthorityProvider,
)
from harness_gateway.core.contracts import (
    ToolExecutionSessionState,
    workspace_root_resource_sha256,
)
from harness_gateway.ingress.contracts import (
    IngressAuthentication,
    IngressIdentity,
    IngressTokenObservation,
)
from harness_gateway.ingress.service import (
    DefaultGatewayBrokerFactory,
    GatewayProjectBinding,
    GatewayService,
    IngressPrincipalBindingHasher,
    IngressPrincipalBindingProvider,
)
from harness_gateway.storage import SQLiteStorage
from harness_gateway.tools import CodingToolsAdapter
from harness_gateway.tools.coding_tools_catalog import (
    CatalogAccumulator,
    load_catalog_policy,
)
from harness_gateway.tools.coding_tools_client import (
    LEGACY_MODE,
    CodingToolsClientFailure,
)
from tests.test_coding_tools_catalog import (
    _full_tools,
    _observed_lock,
    _tool,
)
from tests.test_coding_tools_client import _ScriptedBackend, _client
from tests.test_e2_integration import _read_file_catalog_fixture
from tests.test_tool_broker import (
    OFFLINE_VERIFY_KEY,
    _issue_presentation,
)


TASK_ID = "00000000-0000-4000-8000-000000000801"
INVOCATION_ID = "00000000-0000-4000-8000-000000000802"
MUTATION_INVOCATION_ID = "00000000-0000-4000-8000-000000000803"
UNKNOWN_MUTATION_INVOCATION_ID = "00000000-0000-4000-8000-000000000804"
EXEC_INVOCATION_ID = "00000000-0000-4000-8000-000000000805"
READ_INVOCATION_ID = "00000000-0000-4000-8000-000000000806"
KILL_INVOCATION_ID = "00000000-0000-4000-8000-000000000807"
RESTART_EXEC_INVOCATION_ID = "00000000-0000-4000-8000-000000000808"
RESTART_READ_INVOCATION_ID = "00000000-0000-4000-8000-000000000809"
TERMINAL_READ_INVOCATION_ID = "00000000-0000-4000-8000-000000000810"


class _IncrementingClock:
    def __init__(self) -> None:
        self._value = datetime(2026, 8, 16, tzinfo=timezone.utc)

    def __call__(self) -> str:
        value = self._value
        self._value += timedelta(seconds=1)
        return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


class _ObservedCatalogBackend(_ScriptedBackend):
    def __init__(self, tools: list[dict[str, object]], **kwargs: object) -> None:
        super().__init__(**kwargs)
        self._tools = tools

    async def post(self, request):
        response = await super().post(request)
        payload = json.loads(request.body)
        if payload.get("method") != "tools/list":
            return response
        result = {
            "cacheScope": "private",
            "tools": self._tools,
            "ttlMs": 0,
        }
        body = json.dumps(
            {
                "id": payload["id"],
                "jsonrpc": "2.0",
                "result": result,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return replace(response, body=body)


class _SessionCatalogBackend(_ObservedCatalogBackend):
    def __init__(
        self,
        tools: list[dict[str, object]],
        *,
        session_state: dict[str, object],
    ) -> None:
        super().__init__(tools)
        self._session_state = session_state

    async def post(self, request):
        payload = json.loads(request.body)
        if payload.get("method") != "tools/call":
            return await super().post(request)
        self.requests.append(request)
        params = payload.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if name == "exec_command":
            session_ids = self._session_state["ids"]
            assert isinstance(session_ids, list)
            index = int(self._session_state["next"])
            self._session_state["next"] = index + 1
            raw_session_id = session_ids[index]
            structured = {
                "running": True,
                "session_id": raw_session_id,
            }
            text = f"started {raw_session_id}"
        elif name == "read_output":
            raw_output_refs = {
                f"session:{session_id}:stdout"
                for session_id in self._session_state["ids"]
            }
            if (
                not isinstance(arguments, dict)
                or arguments.get("output_ref") not in raw_output_refs
                or arguments.get("limit") != 128
            ):
                raise AssertionError("read_output did not receive the owned output reference")
            structured = {
                "content": "bounded-output",
                "output_ref": arguments["output_ref"],
                "running": True,
                "stream": "stdout",
                "stream_output_ref": arguments["output_ref"],
            }
            text = "bounded-output"
        elif name == "kill_session":
            if not isinstance(arguments, dict) or arguments.get("session_id") not in self._session_state["ids"]:
                raise AssertionError("kill_session did not receive the raw owned session")
            structured = {"killed": True}
            text = "killed"
        else:
            raise AssertionError(f"unexpected session tool: {name}")
        return self._json_response(
            request,
            {
                "id": payload["id"],
                "jsonrpc": "2.0",
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                    "structuredContent": structured,
                },
            },
        )


class GatewayE3IntegrationTests(unittest.TestCase):
    def test_authenticated_gateway_to_catalog_broker_sqlite_vertical(self) -> None:
        policy, lock, properties = _read_file_catalog_fixture()
        clock = _IncrementingClock()
        backends: list[_ScriptedBackend] = []

        def client_factory(mode: str):
            self.assertEqual(LEGACY_MODE, mode)
            backend = _ScriptedBackend(
                input_schema_extra={"properties": properties},
                result_text="wire-e3-result-sentinel",
            )
            backends.append(backend)
            return _client(mode=mode, backend=backend)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir()
            database = root / "gateway.sqlite3"
            project = GatewayProjectBinding(
                project_id="project-a",
                workspace_root_id="root-a",
                workspace_root=str(workspace),
                execution_target_id=policy.execution_target_id,
            )
            identity = IngressIdentity(
                issuer="https://issuer.example",
                audience="https://gateway.example/mcp",
                client_id="chatgpt-client",
                project_id="project-a",
                subject="subject-a",
            )
            authentication = IngressAuthentication(
                identity,
                IngressTokenObservation(
                    token_id="token-a",
                    issued_at=1_000,
                    not_before=1_000,
                    expires_at=1_600,
                    current_oauth_scopes=("coding.read",),
                    current_task_scope_ids=(TASK_ID,),
                ),
            )
            principal_keys = {"ingress-key-1": b"i" * 32}
            hasher = IngressPrincipalBindingHasher(
                identity,
                active_key_id="ingress-key-1",
                keys=principal_keys,
            )
            principal = IngressPrincipalBindingProvider(identity, project, hasher)

            storage = SQLiteStorage(database)
            storage.initialize()
            storage._require_connection().execute(
                """
                INSERT INTO tasks (
                    task_id, workspace_root, title, objective, parent_task_id,
                    status, version, created_at, updated_at
                ) VALUES (?, ?, 'E3 vertical',
                          'Prove authenticated read dispatch', NULL,
                          'active', 3, ?, ?)
                """,
                (
                    TASK_ID,
                    str(workspace.resolve()),
                    "2026-08-16T00:00:00.000000Z",
                    "2026-08-16T00:00:00.000000Z",
                ),
            )

            setup_adapter = CodingToolsAdapter(
                workspace_root_sha256=workspace_root_resource_sha256(workspace),
                policy=policy,
                catalog_lock=lock,
                client_factory=client_factory,
            )
            binding = setup_adapter.binding_provider.resolve(
                "coding_read_file",
                operation_task_id=TASK_ID,
            )
            authority = AuthorityService(
                storage,
                clock=clock,
                authority_provider=OfflineTrustedAuthorityProvider(
                    "offline-provider",
                    {"offline-key-1": OFFLINE_VERIFY_KEY},
                ),
                project_id="project-a",
                principal_binding_resolver=principal.binding_for,
            )
            authority.apply_authority_change(
                _issue_presentation(
                    principal.binding_for(TASK_ID),
                    issued_at="2026-08-16T00:00:00.000000Z",
                    evidence_expires_at="2026-08-16T00:05:00.000000Z",
                    grants=binding.required_grants,
                ),
                requested_lease_expires_at="2026-08-16T00:30:00.000000Z",
                actor="test-authority",
                trace_id="e3-authority",
            )
            storage.close()

            def adapter_factory(_task: object) -> CodingToolsAdapter:
                return CodingToolsAdapter(
                    workspace_root_sha256=project.workspace_root_sha256,
                    policy=policy,
                    catalog_lock=lock,
                    client_factory=client_factory,
                )

            broker_factory = DefaultGatewayBrokerFactory(
                project=project,
                adapter_factory=adapter_factory,  # type: ignore[arg-type]
                principal_active_key_id="ingress-key-1",
                principal_keys=principal_keys,
                worker_instance_hmac_sha256="a" * 64,
                trusted_clock=clock,
            )
            service = GatewayService(
                repository_factory=lambda: SQLiteStorage(database),
                project=project,
                broker_factory=broker_factory,
                clock=clock,
            )
            arguments = {
                "expected_operation_task_version": 3,
                "invocation_id": INVOCATION_ID,
                "max_bytes": 128,
                "operation_task_id": TASK_ID,
                "path": "raw-e3-path-sentinel.txt",
            }

            result = asyncio.run(
                service.call(authentication, "coding_read_file", arguments)
            )
            duplicate = asyncio.run(
                service.call(authentication, "coding_read_file", arguments)
            )

            self.assertFalse(result.is_error)
            self.assertEqual("wire-e3-result-sentinel", result.content[0].text)
            self.assertTrue(duplicate.is_error)
            duplicate_data = json.loads(
                duplicate.structured_content_json or "null"
            )["data"]
            self.assertEqual("succeeded", duplicate_data["state"])
            methods = [
                json.loads(request.body).get("method")
                for backend in backends
                for request in backend.requests
            ]
            self.assertEqual(1, methods.count("tools/call"))

            reopened = SQLiteStorage(database)
            reopened.initialize()
            durable = reopened.read_tool_invocation(INVOCATION_ID)
            self.assertIsNotNone(durable)
            self.assertFalse(durable.result_available)
            reopened.close()
            database_bytes = database.read_bytes()
            self.assertNotIn(b"raw-e3-path-sentinel.txt", database_bytes)
            self.assertNotIn(b"wire-e3-result-sentinel", database_bytes)

    def test_e4_apply_patch_real_adapter_success_and_unknown_fence(self) -> None:
        policy = load_catalog_policy()
        tools = [*_full_tools(), _tool("apply_patch")]
        accumulator = CatalogAccumulator(
            profile_id=policy.profile_id,
            protocol_version=policy.protocol_version,
            server_name="fake-coding-tools",
            server_version="1",
            tools_capability={},
            policy=policy,
            local_ttl_seconds=300,
        )
        accumulator.add_page(
            json.dumps(
                {
                    "cacheScope": "private",
                    "tools": tools,
                    "ttlMs": 0,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        lock = _observed_lock(accumulator.finish())
        clock = _IncrementingClock()
        backends: list[_ObservedCatalogBackend] = []
        ambiguous = False

        def client_factory(mode: str):
            self.assertEqual(LEGACY_MODE, mode)
            backend = _ObservedCatalogBackend(
                tools,
                result_text="wire-e4-result-sentinel",
                client_failure_method=("tools/call" if ambiguous else None),
                client_failure_code=CodingToolsClientFailure.TIMEOUT,
            )
            backends.append(backend)
            return _client(mode=mode, backend=backend)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir()
            database = root / "gateway.sqlite3"
            project = GatewayProjectBinding(
                project_id="project-a",
                workspace_root_id="root-a",
                workspace_root=str(workspace),
                execution_target_id=policy.execution_target_id,
            )
            identity = IngressIdentity(
                issuer="https://issuer.example",
                audience="https://gateway.example/mcp",
                client_id="chatgpt-client",
                project_id="project-a",
                subject="subject-a",
            )
            authentication = IngressAuthentication(
                identity,
                IngressTokenObservation(
                    token_id="token-e4",
                    issued_at=1_000,
                    not_before=1_000,
                    expires_at=1_600,
                    current_oauth_scopes=("coding.mutate",),
                    current_task_scope_ids=(TASK_ID,),
                ),
            )
            principal_keys = {"ingress-key-1": b"i" * 32}
            hasher = IngressPrincipalBindingHasher(
                identity,
                active_key_id="ingress-key-1",
                keys=principal_keys,
            )
            principal = IngressPrincipalBindingProvider(identity, project, hasher)

            storage = SQLiteStorage(database)
            storage.initialize()
            storage._require_connection().execute(
                """
                INSERT INTO tasks (
                    task_id, workspace_root, title, objective, parent_task_id,
                    status, version, created_at, updated_at
                ) VALUES (?, ?, 'E4 vertical',
                          'Prove authenticated patch dispatch', NULL,
                          'active', 3, ?, ?)
                """,
                (
                    TASK_ID,
                    str(workspace.resolve()),
                    "2026-08-16T00:00:00.000000Z",
                    "2026-08-16T00:00:00.000000Z",
                ),
            )
            setup_adapter = CodingToolsAdapter(
                workspace_root_sha256=workspace_root_resource_sha256(workspace),
                policy=policy,
                catalog_lock=lock,
                client_factory=client_factory,
                enable_e4_apply_patch=True,
            )
            binding = setup_adapter.binding_provider.resolve(
                "coding_apply_patch",
                operation_task_id=TASK_ID,
            )
            AuthorityService(
                storage,
                clock=clock,
                authority_provider=OfflineTrustedAuthorityProvider(
                    "offline-provider",
                    {"offline-key-1": OFFLINE_VERIFY_KEY},
                ),
                project_id="project-a",
                principal_binding_resolver=principal.binding_for,
            ).apply_authority_change(
                _issue_presentation(
                    principal.binding_for(TASK_ID),
                    issued_at="2026-08-16T00:00:00.000000Z",
                    evidence_expires_at="2026-08-16T00:05:00.000000Z",
                    grants=binding.required_grants,
                ),
                requested_lease_expires_at="2026-08-16T00:30:00.000000Z",
                actor="test-authority",
                trace_id="e4-authority",
            )
            storage.close()

            def adapter_factory(_task: object) -> CodingToolsAdapter:
                return CodingToolsAdapter(
                    workspace_root_sha256=project.workspace_root_sha256,
                    policy=policy,
                    catalog_lock=lock,
                    client_factory=client_factory,
                    enable_e4_apply_patch=True,
                )

            broker_factory = DefaultGatewayBrokerFactory(
                project=project,
                adapter_factory=adapter_factory,  # type: ignore[arg-type]
                principal_active_key_id="ingress-key-1",
                principal_keys=principal_keys,
                worker_instance_hmac_sha256="a" * 64,
                trusted_clock=clock,
                enable_e4_apply_patch=True,
            )
            service = GatewayService(
                repository_factory=lambda: SQLiteStorage(database),
                project=project,
                broker_factory=broker_factory,
                clock=clock,
                enable_e4=True,
            )
            success_arguments = {
                "expected_operation_task_version": 3,
                "invocation_id": MUTATION_INVOCATION_ID,
                "operation_task_id": TASK_ID,
                "patch": "raw-e4-patch-success-sentinel",
            }
            succeeded = asyncio.run(
                service.call(
                    authentication,
                    "coding_apply_patch",
                    success_arguments,
                )
            )
            duplicate = asyncio.run(
                service.call(
                    authentication,
                    "coding_apply_patch",
                    success_arguments,
                )
            )
            self.assertFalse(succeeded.is_error)
            self.assertEqual("wire-e4-result-sentinel", succeeded.content[0].text)
            self.assertTrue(duplicate.is_error)
            self.assertEqual(
                "succeeded",
                json.loads(duplicate.structured_content_json or "null")["data"][
                    "state"
                ],
            )

            ambiguous = True
            unknown = asyncio.run(
                service.call(
                    authentication,
                    "coding_apply_patch",
                    {
                        "expected_operation_task_version": 3,
                        "invocation_id": UNKNOWN_MUTATION_INVOCATION_ID,
                        "operation_task_id": TASK_ID,
                        "patch": "raw-e4-patch-unknown-sentinel",
                    },
                )
            )
            self.assertTrue(unknown.is_error)
            unknown_data = json.loads(
                unknown.structured_content_json or "null"
            )["data"]
            self.assertEqual("outcome_unknown", unknown_data["state"])
            self.assertEqual("response_timeout", unknown_data["unknown_reason"])

            methods = [
                json.loads(request.body).get("method")
                for backend in backends
                for request in backend.requests
            ]
            self.assertEqual(2, methods.count("tools/call"))
            reopened = SQLiteStorage(database)
            reopened.initialize()
            self.assertIsNone(
                reopened.read_mutation_fence(MUTATION_INVOCATION_ID)
            )
            fence = reopened.read_mutation_fence(
                UNKNOWN_MUTATION_INVOCATION_ID
            )
            self.assertIsNotNone(fence)
            self.assertEqual(
                "response_timeout",
                None if fence is None else fence.unknown_reason.value,
            )
            self.assertEqual(
                1,
                reopened._require_connection()
                .execute("SELECT count(*) FROM tool_mutation_fences")
                .fetchone()[0],
            )
            reopened.close()
            database_bytes = database.read_bytes()
            self.assertNotIn(b"raw-e4-patch-success-sentinel", database_bytes)
            self.assertNotIn(b"raw-e4-patch-unknown-sentinel", database_bytes)
            self.assertNotIn(b"wire-e4-result-sentinel", database_bytes)

    def test_e4_exec_read_kill_and_restart_fail_closed_vertical(self) -> None:
        policy = load_catalog_policy()
        tools = [
            *_full_tools(),
            _tool("apply_patch"),
            _tool("exec_command"),
            _tool("read_output"),
            _tool("kill_session"),
        ]
        accumulator = CatalogAccumulator(
            profile_id=policy.profile_id,
            protocol_version=policy.protocol_version,
            server_name="fake-coding-tools",
            server_version="1",
            tools_capability={},
            policy=policy,
            local_ttl_seconds=300,
        )
        accumulator.add_page(
            json.dumps(
                {"cacheScope": "private", "tools": tools, "ttlMs": 0},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        lock = _observed_lock(accumulator.finish())
        clock = _IncrementingClock()
        raw_ids = ["upstream-process-session-secret-a", "upstream-process-session-secret-b"]
        session_state: dict[str, object] = {"ids": raw_ids, "next": 0}
        backends: list[_SessionCatalogBackend] = []

        def client_factory(mode: str):
            self.assertEqual(LEGACY_MODE, mode)
            backend = _SessionCatalogBackend(tools, session_state=session_state)
            backends.append(backend)
            return _client(mode=mode, backend=backend)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir()
            database = root / "gateway.sqlite3"
            project = GatewayProjectBinding(
                project_id="project-a",
                workspace_root_id="root-a",
                workspace_root=str(workspace),
                execution_target_id=policy.execution_target_id,
            )
            identity = IngressIdentity(
                issuer="https://issuer.example",
                audience="https://gateway.example/mcp",
                client_id="chatgpt-client",
                project_id="project-a",
                subject="subject-a",
            )
            authentication = IngressAuthentication(
                identity,
                IngressTokenObservation(
                    token_id="token-e4-session",
                    issued_at=1_000,
                    not_before=1_000,
                    expires_at=1_600,
                    current_oauth_scopes=("coding.mutate", "coding.session"),
                    current_task_scope_ids=(TASK_ID,),
                ),
            )
            principal_keys = {"ingress-key-1": b"i" * 32}
            hasher = IngressPrincipalBindingHasher(
                identity,
                active_key_id="ingress-key-1",
                keys=principal_keys,
            )
            principal = IngressPrincipalBindingProvider(identity, project, hasher)
            with SQLiteStorage(database) as storage:
                storage._require_connection().execute(
                    """
                    INSERT INTO tasks (
                        task_id, workspace_root, title, objective, parent_task_id,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, 'E4 session vertical',
                              'Prove bounded session ownership', NULL,
                              'active', 3, ?, ?)
                    """,
                    (
                        TASK_ID,
                        str(workspace.resolve()),
                        "2026-08-16T00:00:00.000000Z",
                        "2026-08-16T00:00:00.000000Z",
                    ),
                )
                setup = CodingToolsAdapter(
                    workspace_root_sha256=project.workspace_root_sha256,
                    policy=policy,
                    catalog_lock=lock,
                    client_factory=client_factory,
                    enable_e4_apply_patch=True,
                    enable_e4_session_tools=True,
                )
                grants = tuple(
                    sorted(
                        {
                            grant
                            for wrapper in (
                                "coding_exec_command",
                                "coding_read_output",
                                "coding_kill_session",
                            )
                            for grant in setup.binding_provider.resolve(
                                wrapper, operation_task_id=TASK_ID
                            ).required_grants
                        }
                    )
                )
                AuthorityService(
                    storage,
                    clock=clock,
                    authority_provider=OfflineTrustedAuthorityProvider(
                        "offline-provider",
                        {"offline-key-1": OFFLINE_VERIFY_KEY},
                    ),
                    project_id="project-a",
                    principal_binding_resolver=principal.binding_for,
                ).apply_authority_change(
                    _issue_presentation(
                        principal.binding_for(TASK_ID),
                        issued_at="2026-08-16T00:00:00.000000Z",
                        evidence_expires_at="2026-08-16T00:05:00.000000Z",
                        grants=grants,
                    ),
                    requested_lease_expires_at="2026-08-16T00:30:00.000000Z",
                    actor="test-authority",
                    trace_id="e4-session-authority",
                )

            def adapter_factory(_task: object) -> CodingToolsAdapter:
                return CodingToolsAdapter(
                    workspace_root_sha256=project.workspace_root_sha256,
                    policy=policy,
                    catalog_lock=lock,
                    client_factory=client_factory,
                    enable_e4_apply_patch=True,
                    enable_e4_session_tools=True,
                )

            def make_service(factory: DefaultGatewayBrokerFactory) -> GatewayService:
                return GatewayService(
                    repository_factory=lambda: SQLiteStorage(database),
                    project=project,
                    broker_factory=factory,
                    clock=clock,
                    enable_e4=True,
                )

            factory = DefaultGatewayBrokerFactory(
                project=project,
                adapter_factory=adapter_factory,  # type: ignore[arg-type]
                principal_active_key_id="ingress-key-1",
                principal_keys=principal_keys,
                worker_instance_hmac_sha256="a" * 64,
                trusted_clock=clock,
                enable_e4_apply_patch=True,
                enable_e4_session_tools=True,
            )
            service = make_service(factory)
            common = {
                "expected_operation_task_version": 3,
                "operation_task_id": TASK_ID,
            }
            started = asyncio.run(
                service.call(
                    authentication,
                    "coding_exec_command",
                    {
                        **common,
                        "command": "printf bounded-session",
                        "invocation_id": EXEC_INVOCATION_ID,
                        "timeout_ms": 1_000,
                    },
                )
            )
            self.assertFalse(started.is_error)
            started_data = json.loads(started.structured_content_json or "null")["data"]
            handle = started_data["session_handle"]
            self.assertNotEqual(raw_ids[0], handle)
            self.assertNotIn(raw_ids[0], started.content[0].text)

            read = asyncio.run(
                service.call(
                    authentication,
                    "coding_read_output",
                    {
                        **common,
                        "invocation_id": READ_INVOCATION_ID,
                        "max_bytes": 128,
                        "session_handle": handle,
                    },
                )
            )
            self.assertFalse(read.is_error)
            self.assertEqual("bounded-output", read.content[0].text)
            read_data = json.loads(read.structured_content_json or "null")["data"]
            self.assertEqual(
                {
                    "content": "bounded-output",
                    "running": True,
                    "stream": "stdout",
                    "stream_output_ref": f"session:{handle}:stdout",
                },
                read_data,
            )
            self.assertNotIn(raw_ids[0], json.dumps(read_data, sort_keys=True))
            killed = asyncio.run(
                service.call(
                    authentication,
                    "coding_kill_session",
                    {
                        **common,
                        "invocation_id": KILL_INVOCATION_ID,
                        "session_handle": handle,
                    },
                )
            )
            self.assertFalse(killed.is_error)
            duplicate_kill = asyncio.run(
                service.call(
                    authentication,
                    "coding_kill_session",
                    {
                        **common,
                        "invocation_id": KILL_INVOCATION_ID,
                        "session_handle": handle,
                    },
                )
            )
            self.assertTrue(duplicate_kill.is_error)
            terminal_read = asyncio.run(
                service.call(
                    authentication,
                    "coding_read_output",
                    {
                        **common,
                        "invocation_id": TERMINAL_READ_INVOCATION_ID,
                        "max_bytes": 128,
                        "session_handle": handle,
                    },
                )
            )
            self.assertTrue(terminal_read.is_error)
            self.assertEqual(
                "session_killed",
                json.loads(terminal_read.structured_content_json or "null")["data"]["failure_code"],
            )

            with SQLiteStorage(database) as storage:
                session = storage.read_tool_execution_session(handle)
                self.assertIsNotNone(session)
                self.assertIs(ToolExecutionSessionState.KILLED, session.state)
                event_kinds = [
                    row[0]
                    for row in storage._require_connection().execute(
                        """
                        SELECT event_kind FROM tool_execution_session_events
                        WHERE session_handle=? ORDER BY sequence
                        """,
                        (handle,),
                    ).fetchall()
                ]
                self.assertEqual(
                    [
                        "started",
                        "output_read",
                        "kill_confirmed",
                        "access_denied",
                    ],
                    event_kinds,
                )

            restarted = asyncio.run(
                service.call(
                    authentication,
                    "coding_exec_command",
                    {
                        **common,
                        "command": "printf restart-session",
                        "invocation_id": RESTART_EXEC_INVOCATION_ID,
                        "timeout_ms": 1_000,
                    },
                )
            )
            self.assertFalse(restarted.is_error)
            restart_handle = json.loads(
                restarted.structured_content_json or "null"
            )["data"]["session_handle"]
            fresh_factory = DefaultGatewayBrokerFactory(
                project=project,
                adapter_factory=adapter_factory,  # type: ignore[arg-type]
                principal_active_key_id="ingress-key-1",
                principal_keys=principal_keys,
                worker_instance_hmac_sha256="a" * 64,
                trusted_clock=clock,
                enable_e4_apply_patch=True,
                enable_e4_session_tools=True,
            )
            after_restart = asyncio.run(
                make_service(fresh_factory).call(
                    authentication,
                    "coding_read_output",
                    {
                        **common,
                        "invocation_id": RESTART_READ_INVOCATION_ID,
                        "max_bytes": 128,
                        "session_handle": restart_handle,
                    },
                )
            )
            self.assertTrue(after_restart.is_error)
            self.assertEqual(
                "session_invalid",
                json.loads(after_restart.structured_content_json or "null")["data"]["failure_code"],
            )
            with SQLiteStorage(database) as storage:
                lost = storage.read_tool_execution_session(restart_handle)
                self.assertIsNotNone(lost)
                self.assertIs(ToolExecutionSessionState.OUTCOME_UNKNOWN, lost.state)
                database_bytes = database.read_bytes()
            for raw_id in raw_ids:
                self.assertNotIn(raw_id.encode("utf-8"), database_bytes)

            calls = [
                json.loads(request.body)["params"]
                for backend in backends
                for request in backend.requests
                if json.loads(request.body).get("method") == "tools/call"
            ]
            self.assertEqual(
                ["exec_command", "read_output", "kill_session", "exec_command"],
                [call["name"] for call in calls],
            )
            self.assertEqual(
                f"session:{raw_ids[0]}:stdout",
                calls[1]["arguments"]["output_ref"],
            )
            self.assertEqual(128, calls[1]["arguments"]["limit"])
            self.assertEqual(raw_ids[0], calls[2]["arguments"]["session_id"])


if __name__ == "__main__":
    unittest.main()
