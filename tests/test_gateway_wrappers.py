from __future__ import annotations

import ast
import json
import unittest
from pathlib import Path

from harness_gateway.ingress import (
    E3_WRAPPER_NAMES,
    IngressError,
    IngressFailureCode,
    build_gateway_wrapper_registry,
    canonical_task_relative_path,
    validate_git_revision,
)
from harness_gateway.ingress.wrappers import E4_WRAPPER_NAMES


TASK_ID = "00000000-0000-4000-8000-000000000001"
INVOCATION_ID = "11111111-1111-4111-8111-111111111111"
SHA_A = "a" * 64
ROOT = Path(__file__).resolve().parents[1]


def _common() -> dict[str, object]:
    return {
        "invocation_id": INVOCATION_ID,
        "operation_task_id": TASK_ID,
        "expected_operation_task_version": 7,
        "expected_tool_binding_sha256": SHA_A,
        "retry_of_invocation_id": "22222222-2222-4222-8222-222222222222",
    }


class GatewayWrapperRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = build_gateway_wrapper_registry()

    def test_registry_is_the_exact_15_tool_allowlist(self) -> None:
        self.assertEqual(15, len(self.registry.descriptors))
        self.assertEqual(
            E3_WRAPPER_NAMES,
            tuple(item.name for item in self.registry.descriptors),
        )
        self.assertFalse(self.registry.descriptor("harness_health").task_bound)
        self.assertTrue(
            all(item.task_bound for item in self.registry.descriptors[1:])
        )
        for excluded in (
            "get_default_cwd",
            "read_output",
            "set_default_cwd",
            "apply_patch",
            "exec_command",
            "write_stdin",
            "kill_session",
            "request_permissions",
            "call_tool",
        ):
            with self.subTest(excluded=excluded):
                with self.assertRaises(IngressError) as caught:
                    self.registry.descriptor(excluded)
                self.assertIs(IngressFailureCode.INVALID_TOOL, caught.exception.code)

    def test_e4_allowlist_is_explicit_and_includes_bounded_process_sessions(self) -> None:
        enabled = build_gateway_wrapper_registry(enable_e4=True)
        self.assertEqual(
            E4_WRAPPER_NAMES,
            tuple(item.name for item in enabled.descriptors),
        )
        self.assertEqual(21, len(enabled.descriptors))
        self.assertEqual(
            16,
            sum(item.name.startswith("coding_") for item in enabled.descriptors),
        )
        self.assertEqual(
            5,
            sum(item.name.startswith("harness_") for item in enabled.descriptors),
        )
        for name in (
            "harness_task_create",
            "harness_task_transition",
            "coding_apply_patch",
            "coding_exec_command",
            "coding_kill_session",
        ):
            descriptor = enabled.descriptor(name)
            self.assertFalse(descriptor.annotations["readOnlyHint"])
            self.assertTrue(descriptor.annotations["destructiveHint"])
        read_output = enabled.descriptor("coding_read_output")
        self.assertTrue(read_output.annotations["readOnlyHint"])
        self.assertFalse(read_output.annotations["destructiveHint"])

    def test_e4_apply_patch_forbids_retry_and_local_write_shapes_are_closed(self) -> None:
        enabled = build_gateway_wrapper_registry(enable_e4=True)
        common = {
            "invocation_id": "00000000-0000-4000-8000-000000000101",
            "operation_task_id": "00000000-0000-4000-8000-000000000102",
        }
        call = enabled.validate(
            "coding_apply_patch",
            {**common, "patch": "*** Begin Patch\n*** End Patch"},
        )
        self.assertEqual(
            {"patch": "*** Begin Patch\n*** End Patch"},
            dict(call.upstream_arguments),
        )
        with self.assertRaises(IngressError):
            enabled.validate(
                "coding_apply_patch",
                {
                    **common,
                    "patch": "*** Begin Patch\n*** End Patch",
                    "retry_of_invocation_id": "00000000-0000-4000-8000-000000000103",
                },
            )
        created = enabled.validate(
            "harness_task_create",
            {
                "local_write_invocation_id": "00000000-0000-4000-8000-000000000104",
                "workspace_root_id": "project-root",
                "title": "Task",
                "objective": "Objective",
            },
        )
        self.assertIsNone(created.task_id)
        self.assertEqual(
            "00000000-0000-4000-8000-000000000104",
            created.local_write_invocation_id,
        )
        with self.assertRaises(IngressError):
            enabled.validate(
                "harness_task_create",
                {
                    "local_write_invocation_id": "00000000-0000-4000-8000-000000000105",
                    "workspace_root_id": "project-root",
                    "title": "Task",
                    "objective": "Objective",
                    "parent_expected_version": 0,
                },
            )

    def test_descriptors_use_only_local_security_and_read_only_annotations(self) -> None:
        for descriptor in self.registry.descriptors:
            with self.subTest(name=descriptor.name):
                value = descriptor.mcp_descriptor()
                self.assertEqual(
                    [{"scopes": list(descriptor.required_scopes), "type": "oauth2"}],
                    value["securitySchemes"],
                )
                self.assertEqual(
                    value["securitySchemes"], value["_meta"]["securitySchemes"]
                )
                self.assertEqual(
                    {
                        "destructiveHint": False,
                        "openWorldHint": False,
                        "readOnlyHint": True,
                    },
                    value["annotations"],
                )
                self.assertFalse(value["inputSchema"]["additionalProperties"])
                self.assertFalse(value["outputSchema"]["additionalProperties"])
                self.assertNotIn("icons", value)

    def test_read_only_coding_results_allow_projected_json_but_mutation_stays_null(
        self,
    ) -> None:
        json_types = {
            "array",
            "boolean",
            "integer",
            "null",
            "number",
            "object",
            "string",
        }
        for descriptor in self.registry.descriptors:
            if descriptor.upstream_tool_name is None:
                continue
            with self.subTest(name=descriptor.name):
                data_type = descriptor.output_schema["properties"]["data"][
                    "type"
                ]
                if descriptor.name in {
                    "coding_server_info",
                    "coding_check_exec_environment",
                }:
                    self.assertEqual("object", data_type)
                    continue
                self.assertIsInstance(data_type, list)
                self.assertEqual(
                    json_types,
                    set(data_type),
                )

        apply_patch = build_gateway_wrapper_registry(
            enable_e4=True
        ).descriptor("coding_apply_patch")
        self.assertEqual(
            "null",
            apply_patch.output_schema["properties"]["data"]["type"],
        )
        for name in (
            "coding_exec_command",
            "coding_read_output",
            "coding_kill_session",
        ):
            self.assertEqual(
                json_types,
                set(
                    build_gateway_wrapper_registry(enable_e4=True)
                    .descriptor(name)
                    .output_schema["properties"]["data"]["type"]
                ),
            )

    def test_coding_descriptors_match_policy_without_importing_sdk_modules(self) -> None:
        policy = json.loads(
            (
                ROOT
                / "src"
                / "harness_gateway"
                / "tools"
                / "data"
                / "coding-tools-vps.policy.json"
            ).read_text(encoding="utf-8")
        )
        active = {
            item["wrapper_name"]: item
            for item in policy["wrappers"]
            if item["activation"] == "e2_active"
        }
        coding = {
            item.name: item
            for item in self.registry.descriptors
            if item.upstream_tool_name is not None
        }
        self.assertEqual(set(active), set(coding))
        self.assertTrue(
            all(
                coding[name].upstream_tool_name == item["upstream_tool_name"]
                and coding[name].required_scopes == (item["required_scope"],)
                for name, item in active.items()
            )
        )

        source = (
            ROOT / "src" / "harness_gateway" / "ingress" / "wrappers.py"
        ).read_text(encoding="utf-8")
        imports = {
            node.module.split(".", 1)[0]
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.ImportFrom) and node.module
        }
        self.assertFalse({"mcp", "httpx", "starlette", "uvicorn"} & imports)

    def test_coding_common_fields_match_replacement_e1_request_contract(self) -> None:
        expected_common = {
            "expected_operation_task_version",
            "expected_tool_binding_sha256",
            "invocation_id",
            "operation_task_id",
            "retry_of_invocation_id",
        }
        for descriptor in self.registry.descriptors[3:]:
            with self.subTest(name=descriptor.name):
                schema = descriptor.input_schema
                properties = schema["properties"]
                self.assertTrue(expected_common.issubset(properties))
                self.assertNotIn("expected_catalog_sha256", properties)
                self.assertNotIn("expected_policy_sha256", properties)
                self.assertIn("invocation_id", schema["required"])
                self.assertIn("operation_task_id", schema["required"])
                self.assertNotIn(
                    "expected_tool_binding_sha256", schema["required"]
                )

    def test_read_file_projects_only_reviewed_upstream_arguments(self) -> None:
        call = self.registry.validate(
            "coding_read_file",
            _common()
            | {
                "path": "src/harness_gateway/server.py",
                "start_line": 1,
                "end_line": 50,
                "max_bytes": 4096,
            },
        )
        self.assertEqual(TASK_ID, call.task_id)
        self.assertEqual(TASK_ID, call.operation_task_id)
        self.assertEqual(INVOCATION_ID, call.invocation_id)
        self.assertEqual(7, call.expected_operation_task_version)
        self.assertEqual(SHA_A, call.expected_tool_binding_sha256)
        self.assertEqual(
            "22222222-2222-4222-8222-222222222222",
            call.retry_of_invocation_id,
        )
        self.assertEqual(
            {
                "path": "src/harness_gateway/server.py",
                "start_line": 1,
                "end_line": 50,
                "max_bytes": 4096,
            },
            dict(call.upstream_arguments),
        )
        self.assertNotIn("task_id", call.upstream_arguments)
        self.assertNotIn("operation_task_id", call.upstream_arguments)
        self.assertNotIn("invocation_id", call.upstream_arguments)
        self.assertEqual(dict(call.local_arguments), dict(call.upstream_arguments))
        self.assertEqual(
            dict(call.local_arguments), json.loads(call.arguments_json)
        )

    def test_ctm_022_local_field_names_translate_without_widening_gateway_api(self) -> None:
        session_handle = "33333333-3333-4333-8333-333333333333"
        cases = (
            (
                self.registry,
                "coding_list_files",
                {"max_results": 17, "pattern": "**/*.py", "root": "src"},
                {"glob": "**/*.py", "max_results": 17, "path": "src"},
            ),
            (
                self.registry,
                "coding_search_text",
                {"include_glob": "**/*.py", "max_results": 19, "query": "needle", "root": "src"},
                {"glob": "**/*.py", "max_results": 19, "path": "src", "query": "needle"},
            ),
            (
                self.registry,
                "coding_git_diff",
                {"mode": "staged", "path": "src"},
                {"path": "src", "staged": "staged"},
            ),
            (
                self.registry,
                "coding_git_log",
                {"limit": 7, "path": "src", "revision": "HEAD"},
                {"max_count": 7, "path": "src", "ref": "HEAD"},
            ),
            (
                self.registry,
                "coding_git_show",
                {"path": "src", "revision": "HEAD"},
                {"path": "src", "rev": "HEAD"},
            ),
            (
                self.registry,
                "coding_git_blame",
                {"end_line": 12, "path": "src/harness_gateway/server.py", "revision": "HEAD", "start_line": 1},
                {"end_line": 12, "path": "src/harness_gateway/server.py", "rev": "HEAD", "start_line": 1},
            ),
            (
                self.registry,
                "coding_view_image",
                {"max_decoded_bytes": 4096, "path": "assets/diagram.png"},
                {"max_bytes": 4096, "path": "assets/diagram.png"},
            ),
            (
                build_gateway_wrapper_registry(enable_e4=True),
                "coding_read_output",
                {"max_bytes": 128, "session_handle": session_handle},
                {"limit": 128, "output_ref": session_handle},
            ),
        )
        for registry, name, local, expected in cases:
            with self.subTest(name=name):
                common = (
                    _common()
                    if name != "coding_read_output"
                    else {
                        key: value
                        for key, value in _common().items()
                        if key != "retry_of_invocation_id"
                    }
                )
                call = registry.validate(name, common | local)
                self.assertEqual(expected, dict(call.upstream_arguments))

    def test_local_wrappers_reject_unknown_or_missing_fields(self) -> None:
        for arguments in (
            _common(),
            _common() | {"path": "README.md", "cwd": "C:/escape"},
            _common() | {"path": "README.md", "max_bytes": True},
            _common() | {"path": "README.md", "start_line": 10, "end_line": 9},
            _common()
            | {
                "path": "README.md",
                "retry_of_invocation_id": INVOCATION_ID,
            },
        ):
            with self.subTest(arguments=arguments):
                with self.assertRaises(IngressError) as caught:
                    self.registry.validate("coding_read_file", arguments)
                self.assertIs(
                    IngressFailureCode.INVALID_ARGUMENTS, caught.exception.code
                )

    def test_path_validation_rejects_escape_and_windows_aliases(self) -> None:
        rejected = (
            "",
            ".",
            "../secret",
            "src/../secret",
            "/etc/passwd",
            "//server/share",
            "C:/Windows/System32",
            "C:\\Windows\\System32",
            "file.txt:secret",
            "CON",
            "aux.txt",
            "dir//file",
            "dir/./file",
            "dir/file.",
            "dir/file ",
            "dir/new\nline",
            "nul\x00name",
        )
        for value in rejected:
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    canonical_task_relative_path(value)
        self.assertEqual(
            "src/harness_gateway/server.py",
            canonical_task_relative_path("src/harness_gateway/server.py"),
        )
        self.assertEqual(
            ".", canonical_task_relative_path(".", allow_workspace_root=True)
        )

    def test_git_revision_is_head_or_one_full_lowercase_object_id(self) -> None:
        self.assertEqual("HEAD", validate_git_revision("HEAD"))
        self.assertEqual("a" * 40, validate_git_revision("a" * 40))
        self.assertEqual("b" * 64, validate_git_revision("b" * 64))
        for value in (
            "head",
            "deadbeef",
            "A" * 40,
            "HEAD~1",
            "HEAD..main",
            "--all",
            "refs/heads/main",
        ):
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    validate_git_revision(value)

    def test_git_and_event_numeric_bounds_are_closed(self) -> None:
        valid = self.registry.validate(
            "coding_git_log",
            _common() | {"revision": "HEAD", "limit": 100, "path": "."},
        )
        self.assertEqual(
            {"max_count": 100, "path": ".", "ref": "HEAD"},
            dict(valid.upstream_arguments),
        )
        for limit in (0, 101, True):
            with self.subTest(limit=limit):
                with self.assertRaises(IngressError):
                    self.registry.validate(
                        "coding_git_log",
                        _common() | {"revision": "HEAD", "limit": limit},
                    )

        self.registry.validate(
            "harness_event_list",
            {"task_id": TASK_ID, "after_sequence": 0, "limit": 100},
        )
        with self.assertRaises(IngressError):
            self.registry.validate(
                "harness_event_list",
                {"task_id": TASK_ID, "after_sequence": -1, "limit": 100},
            )


if __name__ == "__main__":
    unittest.main()
