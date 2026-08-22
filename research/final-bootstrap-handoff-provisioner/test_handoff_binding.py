from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import handoff_binding as binding


_WORKSPACE_ROOT = (
    "/srv/chatgpt-mcp-workspace/harness-gateway-infra/worktrees/"
    "chatgpt-self-iteration-818d521"
)


def _value() -> dict[str, object]:
    value: dict[str, object] = {
        "backend_endpoint": binding.LOOPBACK_BACKEND_ENDPOINT,
        "backend_mode": binding.LOOPBACK_BACKEND_MODE,
        "backend_source_commit": "1" * 40,
        "backend_workspace_path": ".",
        "backend_workspace_root": _WORKSPACE_ROOT,
        "binding_schema_version": 1,
        "bootstrap_grants_count": 9,
        "bootstrap_grants_sha256": "2" * 64,
        "candidate_id": "candidate-final-818d521",
        "catalog_lock_sha256": "3" * 64,
        "catalog_sha256": "4" * 64,
        "execution_target_id": "coding-tools-vps",
        "gateway_project_id": "harness-gateway-e5-isolated",
        "gateway_source_commit": "5" * 40,
        "logical_resource_audience": binding.LOGICAL_RESOURCE_AUDIENCE,
        "policy_sha256": "6" * 64,
        "protocol_version": binding.EXPECTED_PROTOCOL_VERSION,
        "public_tool_count": 21,
        "runtime_required_grants_count": 8,
        "runtime_required_grants_sha256": "7" * 64,
        "server_name": binding.EXPECTED_SERVER_NAME,
        "server_version": binding.EXPECTED_SERVER_VERSION,
        "task_id": "11111111-1111-4111-8111-111111111111",
        "task_version": 1,
        "workspace_root": _WORKSPACE_ROOT,
        "workspace_root_id": "chatgpt-self-iteration",
        "workspace_root_sha256": binding.workspace_root_authority_sha256(
            _WORKSPACE_ROOT
        ),
        "worktree_branch": "task/chatgpt-self-iteration-handoff",
        "worktree_commit": "5" * 40,
    }
    value["binding_sha256"] = binding._binding_digest(value)
    return value


def _write(path: Path, value: object) -> None:
    path.write_bytes(binding._canonical_json(value))


class HandoffBindingTests(unittest.TestCase):
    def test_canonical_binding_loads_and_derives_only_fixed_runtime_environment(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "handoff-binding.json"
            _write(path, _value())
            loaded = binding.load_handoff_binding(path)
        self.assertEqual("candidate-final-818d521", loaded.candidate_id)
        self.assertEqual(".", loaded.backend_workspace_path)
        self.assertEqual(
            {
                "GATEWAY_PROJECT_ID": "harness-gateway-e5-isolated",
                "GATEWAY_TASK_ID": "11111111-1111-4111-8111-111111111111",
                "GATEWAY_WORKSPACE_ROOT_ID": "chatgpt-self-iteration",
                "WORKSPACE_ROOT": _WORKSPACE_ROOT,
            },
            loaded.runtime_environment(),
        )

    def test_conflicting_environment_is_rejected_not_overridden(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "handoff-binding.json"
            _write(path, _value())
            loaded = binding.load_handoff_binding(path)
        with self.assertRaises(binding.HandoffBindingError):
            loaded.runtime_environment({"WORKSPACE_ROOT": "/unbound"})

    def test_any_route_or_workspace_mutation_breaks_binding_digest(self) -> None:
        cases = []
        for field, replacement in (
            ("backend_endpoint", "http://127.0.0.1:28669/mcp"),
            ("backend_workspace_path", "nested"),
            ("backend_workspace_root", "/srv/chatgpt-mcp-workspace/other"),
            ("workspace_root", "/srv/chatgpt-mcp-workspace/other"),
        ):
            value = _value()
            value[field] = replacement
            # Recompute to prove validation rejects the semantic mutation too.
            value["binding_sha256"] = binding._binding_digest(value)
            cases.append(value)
        with tempfile.TemporaryDirectory() as temporary:
            for index, value in enumerate(cases):
                path = Path(temporary) / f"binding-{index}.json"
                _write(path, value)
                with self.subTest(index=index), self.assertRaises(binding.HandoffBindingError):
                    binding.load_handoff_binding(path)

    def test_noncanonical_or_duplicate_json_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "handoff-binding.json"
            value = _value()
            path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(binding.HandoffBindingError):
                binding.load_handoff_binding(path)
            path.write_text(
                '{"binding_schema_version":1,"binding_schema_version":1}\n',
                encoding="utf-8",
            )
            with self.assertRaises(binding.HandoffBindingError):
                binding.load_handoff_binding(path)

    def test_workspace_authority_digest_has_stable_schema_one_value(self) -> None:
        self.assertEqual(
            "f71119164f1981db7f5ad4c9992706497bbffb4e9d779c10e027b507c4b31c1e",
            binding.workspace_root_authority_sha256(_WORKSPACE_ROOT),
        )


if __name__ == "__main__":
    unittest.main()

