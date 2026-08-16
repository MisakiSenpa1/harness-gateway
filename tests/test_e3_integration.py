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
from harness_gateway.core.contracts import workspace_root_resource_sha256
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


if __name__ == "__main__":
    unittest.main()
