import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from harness_gateway.tools.catalog_lock_regeneration import (
    main,
    observation_from_catalog_capture,
    regenerate_catalog_lock_from_capture,
)
from harness_gateway.tools.coding_tools_catalog import (
    ArgumentTransform,
    CatalogFailure,
    CatalogGateError,
    LEGACY_PROTOCOL_VERSION,
    load_catalog_policy,
    parse_catalog_connection_identity,
    parse_catalog_lock,
    serialize_observed_catalog_lock,
    verify_catalog_lock,
)


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _tool(name: str) -> dict[str, object]:
    policy = load_catalog_policy()
    wrapper = policy.wrapper_for_upstream_tool(name)
    properties = {item.upstream_name: {} for item in wrapper.argument_projection}
    if any(
        item.transform is ArgumentTransform.GIT_DIFF_MODE_TO_FLAGS
        for item in wrapper.argument_projection
    ):
        properties["unstaged"] = {}
    return {
        "inputSchema": {"properties": properties, "type": "object"},
        "name": name,
    }


def _capture(*, protocol_version: str = LEGACY_PROTOCOL_VERSION) -> bytes:
    policy = load_catalog_policy()
    return _canonical_bytes(
        {
            "initialize_result": {
                "capabilities": {"tools": {"listChanged": False}},
                "protocolVersion": protocol_version,
                "serverInfo": {"name": "coding-tools-mcp", "version": "0.2.2"},
            },
            "tools_list_pages": [
                {
                    "request_cursor": None,
                    "result": {
                        "tools": [
                            _tool(wrapper.upstream_tool_name)
                            for wrapper in policy.active_wrappers
                        ]
                    },
                }
            ],
        }
    )


class CatalogLockRegenerationTests(unittest.TestCase):
    def test_capture_regenerates_and_verifies_the_complete_observed_lock(self) -> None:
        observation, raw = regenerate_catalog_lock_from_capture(_capture())
        lock = parse_catalog_lock(raw)

        self.assertEqual(raw, serialize_observed_catalog_lock(observation))
        self.assertEqual(hashlib.sha256(raw).hexdigest(), lock.catalog_lock_sha256)
        self.assertEqual(observation.catalog_sha256, lock.catalog_sha256)
        self.assertEqual(load_catalog_policy().file_sha256, lock.policy_sha256)
        self.assertEqual(
            tuple(sorted(wrapper.upstream_tool_name for wrapper in load_catalog_policy().active_wrappers)),
            observation.tool_names,
        )
        verify_catalog_lock(observation, lock)

    def test_capture_requires_only_result_values_and_rejects_extra_metadata(self) -> None:
        value = json.loads(_capture())
        value["headers"] = {}
        with self.assertRaises(CatalogGateError) as caught:
            observation_from_catalog_capture(_canonical_bytes(value))
        self.assertIs(CatalogFailure.CATALOG_MALFORMED, caught.exception.code)

    def test_capture_rejects_a_protocol_mismatch_before_lock_creation(self) -> None:
        with self.assertRaises(CatalogGateError) as caught:
            observation_from_catalog_capture(_capture(protocol_version="not-reviewed"))
        self.assertIs(CatalogFailure.CATALOG_MALFORMED, caught.exception.code)

    def test_cli_writes_a_new_canonical_lock_and_never_overwrites_it(self) -> None:
        observation, expected = regenerate_catalog_lock_from_capture(_capture())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture_path = root / "catalog-capture.json"
            output_path = root / "catalog.lock.json"
            capture_path.write_bytes(_capture())
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_status = main(
                    ["--capture", str(capture_path), "--output", str(output_path)]
                )
            self.assertEqual(0, exit_status)
            self.assertEqual("", stderr.getvalue())
            self.assertEqual(expected, output_path.read_bytes())
            self.assertIn("catalog_lock_sha256=", stdout.getvalue())
            self.assertIn(f"tool_count={len(observation.tools)}", stdout.getvalue())

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                second_status = main(
                    ["--capture", str(capture_path), "--output", str(output_path)]
                )
            self.assertEqual(2, second_status)
            self.assertEqual("catalog_lock_regeneration=failed\n", stderr.getvalue())

    def test_shared_connection_identity_parser_uses_the_legacy_initialize_shape(self) -> None:
        name, version, capability = parse_catalog_connection_identity(
            json.dumps(
                {
                    "capabilities": {"tools": {"listChanged": False}},
                    "protocolVersion": LEGACY_PROTOCOL_VERSION,
                    "serverInfo": {"name": "coding-tools-mcp", "version": "0.2.2"},
                },
                separators=(",", ":"),
                sort_keys=True,
            ),
            profile_id=load_catalog_policy().profile_id,
        )
        self.assertEqual(("coding-tools-mcp", "0.2.2"), (name, version))
        self.assertEqual({"listChanged": False}, dict(capability))


if __name__ == "__main__":
    unittest.main()
