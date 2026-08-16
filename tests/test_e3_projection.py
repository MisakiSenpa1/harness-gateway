from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from harness_gateway.core.contracts import (
    ToolResourceLinkContent,
    ToolResult,
    ToolTextContent,
    canonicalize_tool_json,
)
from harness_gateway.ingress.projection import (
    GatewayResultProjector,
    ProjectingToolAdapter,
)
from harness_gateway.tools.broker import ToolAdapterResult


TASK_ID = "00000000-0000-4000-8000-000000000901"


def _canonical(value: object) -> str:
    return canonicalize_tool_json(value, maximum_bytes=1_048_576)


class GatewayResultProjectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name).resolve()
        self.projector = GatewayResultProjector(
            workspace_root=str(self.root),
            operation_task_id=TASK_ID,
        )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_server_info_uses_a_closed_safe_projection(self) -> None:
        original = ToolResult(
            content=(ToolTextContent("unredacted upstream summary"),),
            structured_content_json=_canonical(
                {
                    "auth_enabled": True,
                    "authorization": "secret",
                    "home": "C:/secret/home",
                    "network_allowed": False,
                    "ok": True,
                    "protocol_version": "2025-11-25",
                    "runtime_dir": "C:/secret/runtime",
                    "server": "coding-tools-mcp",
                    "tool_count": 20,
                    "tools": ["read_file"],
                    "version": "1.2.3",
                    "workspace": str(self.root),
                }
            ),
            metadata_json=_canonical({"upstream": "metadata"}),
        )

        projected = self.projector.project("coding_server_info", original)

        value = json.loads(projected.structured_content_json or "null")
        self.assertEqual(1, value["result_schema_version"])
        self.assertEqual(
            {
                "auth_enabled",
                "network_allowed",
                "ok",
                "protocol_version",
                "server",
                "tool_count",
                "tools",
                "version",
            },
            set(value["data"]),
        )
        self.assertIsNone(projected.metadata_json)
        self.assertNotIn("secret", projected.canonical_json)
        self.assertNotIn(str(self.root), projected.canonical_json)

    def test_environment_projection_omits_all_host_paths(self) -> None:
        original = ToolResult(
            content=(ToolTextContent("environment details"),),
            structured_content_json=_canonical(
                {
                    "cache_dir": "C:/cache",
                    "global_tmp_write": "blocked",
                    "home": "C:/home",
                    "landlock_abi": None,
                    "landlock_enabled": False,
                    "network_allowed": False,
                    "ok": True,
                    "permission_mode": "safe",
                    "runtime_dir": "C:/runtime",
                    "tmpdir": "C:/tmp",
                    "warnings": ["filesystem confinement unavailable"],
                    "workspace": str(self.root),
                }
            ),
        )

        projected = self.projector.project(
            "coding_check_exec_environment", original
        )

        data = json.loads(projected.structured_content_json or "null")["data"]
        self.assertEqual(
            {
                "global_tmp_write",
                "landlock_abi",
                "landlock_enabled",
                "network_allowed",
                "ok",
                "permission_mode",
                "warnings",
            },
            set(data),
        )
        self.assertNotIn("C:/", projected.canonical_json)

    def test_source_text_is_not_rewritten_by_a_path_regex(self) -> None:
        text = 'constant = "/etc/example"\nwindows = "C:\\\\source\\\\path"'
        original = ToolResult(content=(ToolTextContent(text),))

        projected = self.projector.project("coding_read_file", original)

        self.assertEqual(text, projected.content[0].text)
        self.assertEqual(
            {"data": None, "result_schema_version": 1},
            json.loads(projected.structured_content_json or "null"),
        )

    def test_structured_path_fields_and_resource_uris_are_confined(self) -> None:
        inside = self.root / "src" / "module.py"
        outside = self.root.parent / "foreign.txt"
        original = ToolResult(
            content=(
                ToolResourceLinkContent(
                    uri=inside.as_uri(),
                    name="module.py",
                ),
                ToolResourceLinkContent(
                    uri="https://example.invalid/private",
                    name="remote",
                ),
            ),
            structured_content_json=_canonical(
                {
                    "_meta": {"token": "secret"},
                    "items": [
                        {"path": str(inside)},
                        {"path": str(outside)},
                        {"path": "src/relative.py"},
                    ],
                    "token": "secret",
                }
            ),
        )

        projected = self.projector.project("coding_list_files", original)

        data = json.loads(projected.structured_content_json or "null")["data"]
        self.assertEqual("src/module.py", data["items"][0]["path"])
        self.assertEqual("[redacted-path]", data["items"][1]["path"])
        self.assertEqual("src/relative.py", data["items"][2]["path"])
        self.assertNotIn("_meta", data)
        self.assertNotIn("token", data)
        self.assertTrue(projected.content[0].uri.startswith("harness://task/"))
        self.assertEqual(
            "harness://redacted/resource", projected.content[1].uri
        )

    def test_adapter_decorator_projects_before_returning_correlation(self) -> None:
        class Adapter:
            adapter_id = "coding_tools_vps"

            def dispatch(self, **_kwargs: object) -> ToolAdapterResult:
                return ToolAdapterResult(
                    ToolResult(
                        content=(ToolTextContent("ok"),),
                        structured_content_json=_canonical(
                            {"path": str(self_path)}
                        ),
                    ),
                    http_status_class=2,
                    json_rpc_id_sha256="a" * 64,
                )

        self_path = self.root / "safe.txt"
        adapter = ProjectingToolAdapter(
            Adapter(),
            workspace_root=str(self.root),
            operation_task_id=TASK_ID,
        )

        result = adapter.dispatch(tool_name="coding_read_file")

        self.assertIsInstance(result, ToolAdapterResult)
        self.assertEqual(2, result.http_status_class)
        self.assertEqual("a" * 64, result.json_rpc_id_sha256)
        self.assertEqual(
            "safe.txt",
            json.loads(result.result.content[-1].text)["path"],
        )
        self.assertEqual(
            "safe.txt",
            json.loads(result.result.structured_content_json or "null")["data"][
                "path"
            ],
        )


if __name__ == "__main__":
    unittest.main()
