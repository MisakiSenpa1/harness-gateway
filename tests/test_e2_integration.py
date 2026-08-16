from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace

from harness_gateway.core.contracts import (
    ToolInvocationState,
    workspace_root_resource_sha256,
)
from harness_gateway.tools import CodingToolsAdapter
from harness_gateway.tools.coding_tools_catalog import (
    CatalogAccumulator,
    CatalogLock,
    CatalogLockState,
    load_catalog_policy,
)
from harness_gateway.tools.coding_tools_client import LEGACY_MODE
from tests.test_coding_tools_client import _ScriptedBackend, _client
from tests.test_tool_broker import (
    INVOCATION_ID,
    PREPARED_AT,
    TASK_ID,
    _SQLiteBrokerFixture,
)


def _canonical(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _read_file_catalog_fixture():
    base = load_catalog_policy()
    wrapper = base.wrapper("coding_read_file")
    policy = replace(base, wrappers=(wrapper,))
    properties = {
        "end_line": {"type": "integer"},
        "max_bytes": {"type": "integer"},
        "path": {"type": "string"},
        "start_line": {"type": "integer"},
    }
    tool = {
        "description": "read one file",
        "inputSchema": {"properties": properties, "type": "object"},
        "name": "read_file",
    }
    page = {
        "cacheScope": "private",
        "tools": [tool],
        "ttlMs": 0,
    }
    accumulator = CatalogAccumulator(
        profile_id=policy.profile_id,
        protocol_version=policy.protocol_version,
        server_name="fake-coding-tools",
        server_version="1",
        tools_capability={},
        policy=policy,
    )
    accumulator.add_page(_canonical(page).encode("utf-8"))
    observation = accumulator.finish()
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
                "tools_capability": {},
                "version": observation.server_version,
            }
        ),
        tools_json=_canonical(
            [item.canonical_value for item in observation.tools]
        ),
        file_sha256="f" * 64,
        canonical_json="{}",
    )
    return policy, lock, properties


class CodingToolsE2IntegrationTests(unittest.TestCase):
    def test_real_client_catalog_binding_broker_and_sqlite_call_once(self) -> None:
        policy, lock, properties = _read_file_catalog_fixture()
        backends: list[_ScriptedBackend] = []

        def client_factory(mode: str):
            self.assertEqual(LEGACY_MODE, mode)
            backend = _ScriptedBackend(
                input_schema_extra={"properties": properties},
                result_text="wire-result-sentinel",
            )
            backends.append(backend)
            return _client(mode=mode, backend=backend)

        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                execution_target_id=policy.execution_target_id,
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                ),
            )
            try:
                adapter = CodingToolsAdapter(
                    workspace_root_sha256=workspace_root_resource_sha256(
                        fixture.workspace_root
                    ),
                    policy=policy,
                    catalog_lock=lock,
                    client_factory=client_factory,
                )
                binding = adapter.binding_provider.resolve(
                    "coding_read_file",
                    operation_task_id=TASK_ID,
                )
                fixture.issue_grants(binding.required_grants)
                request = fixture.request(
                    tool_name="coding_read_file",
                    arguments_json=(
                        '{"max_bytes":32,"path":"raw-e2-sentinel.txt"}'
                    ),
                )
                broker = fixture.broker(
                    adapter,
                    binding_provider=adapter.binding_provider,
                )
                response = broker.dispatch(request)
                self.assertIs(
                    ToolInvocationState.SUCCEEDED,
                    response.invocation.state,
                )
                self.assertTrue(response.result_available)
                assert response.result is not None
                self.assertEqual(
                    "wire-result-sentinel",
                    response.result.content[0].text,
                )
                methods = [
                    json.loads(request.body).get("method")
                    for backend in backends
                    for request in backend.requests
                ]
                self.assertEqual(1, methods.count("tools/call"))
                self.assertEqual(len(backends), methods.count("tools/list"))
                self.assertTrue(
                    all(
                        sum(
                            json.loads(request.body).get("method")
                            == "tools/call"
                            for request in backend.requests
                        )
                        <= 1
                        for backend in backends
                    )
                )

                client_count = len(backends)
                duplicate = broker.dispatch(request)
                self.assertEqual(response.invocation, duplicate.invocation)
                self.assertFalse(duplicate.result_available)
                self.assertEqual(client_count, len(backends))

                fixture.storage.reopen_after_uncertain_tool_commit()
                durable = fixture.storage.read_tool_invocation(INVOCATION_ID)
                assert durable is not None
                self.assertIs(
                    ToolInvocationState.SUCCEEDED,
                    durable.invocation.state,
                )
                self.assertFalse(durable.result_available)
            finally:
                fixture.close()

            database_bytes = fixture.database_path.read_bytes()
            self.assertNotIn(b"raw-e2-sentinel.txt", database_bytes)
            self.assertNotIn(b"wire-result-sentinel", database_bytes)


if __name__ == "__main__":
    unittest.main()
