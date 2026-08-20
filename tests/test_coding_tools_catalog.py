from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import replace
from decimal import localcontext
from types import SimpleNamespace

from harness_gateway.core.contracts import (
    AuthorityResourceKind,
    TaskCapability,
    ToolAdapterId,
    ToolBrokerError,
    ToolEffect,
    ToolFailureCode,
)
from harness_gateway.tools.coding_tools_catalog import (
    CODING_TOOLS_EXECUTION_TARGET_ID,
    CODING_TOOLS_MCP_ENDPOINT,
    LEGACY_CATALOG_TTL_SECONDS,
    LEGACY_PROFILE_ID,
    LEGACY_PROTOCOL_VERSION,
    MAX_CATALOG_BYTES,
    MAX_CATALOG_PAGES,
    MAX_CATALOG_TOOLS,
    MAX_SCHEMA_DEPTH,
    MAX_SCHEMA_NODES,
    MAX_TOOL_SCHEMA_BYTES,
    MODERN_PROFILE_ID,
    MODERN_PROTOCOL_VERSION,
    ArgumentTransform,
    CatalogAccumulator,
    CatalogFailure,
    CatalogGateError,
    CatalogLock,
    CatalogLockState,
    CatalogSessionBinding,
    CodingToolsBindingProvider,
    CodingToolsCatalogGate,
    PolicyActivation,
    PolicyPhase,
    REVIEWED_CODING_TOOLS_POLICY_SHA256,
    RequiredCapability,
    load_catalog_lock,
    load_catalog_policy,
    parse_catalog_page,
    parse_strict_json,
    verify_catalog_lock,
)


def _raw(value: object, *, pretty: bool = False) -> bytes:
    if pretty:
        return json.dumps(value, ensure_ascii=False, indent=2).encode("utf-8")
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _tool(name: str, **overrides: object) -> dict[str, object]:
    try:
        wrapper = load_catalog_policy().wrapper_for_upstream_tool(name)
    except KeyError:
        properties: dict[str, object] = {}
    else:
        properties = {
            field: {} for field in wrapper.upstream_argument_fields
        }
        if any(
            item.transform is ArgumentTransform.GIT_DIFF_MODE_TO_FLAGS
            for item in wrapper.argument_projection
        ):
            properties["unstaged"] = {}
    value: dict[str, object] = {
        "name": name,
        "inputSchema": {"type": "object", "properties": properties},
    }
    value.update(overrides)
    return value


def _full_tools() -> list[dict[str, object]]:
    policy = load_catalog_policy()
    return [_tool(item.upstream_tool_name) for item in policy.active_wrappers]


def _page(
    tools: list[dict[str, object]],
    *,
    next_cursor: str | None = None,
    modern: bool = False,
    ttl_ms: object = 1_000,
    cache_scope: object = "private",
    result_type: object = "complete",
) -> bytes:
    value: dict[str, object] = {"tools": tools}
    if next_cursor is not None:
        value["nextCursor"] = next_cursor
    if modern:
        value.update(
            {
                "cacheScope": cache_scope,
                "resultType": result_type,
                "ttlMs": ttl_ms,
            }
        )
    return _raw(value)


def _accumulator(
    *,
    profile_id: str = LEGACY_PROFILE_ID,
    protocol_version: str = LEGACY_PROTOCOL_VERSION,
    local_ttl_seconds: int = 300,
    policy=None,
) -> CatalogAccumulator:
    policy = load_catalog_policy() if policy is None else policy
    if profile_id != policy.profile_id or protocol_version != policy.protocol_version:
        policy = replace(
            policy,
            profile_id=profile_id,
            protocol_version=protocol_version,
        )
    return CatalogAccumulator(
        profile_id=profile_id,
        protocol_version=protocol_version,
        server_name="coding-tools",
        server_version="1.0.0",
        tools_capability={"listChanged": False},
        policy=policy,
        local_ttl_seconds=local_ttl_seconds,
    )


def _observed_lock(observation) -> CatalogLock:
    server_json = json.dumps(
        {
            "name": observation.server_name,
            "tools_capability": json.loads(observation.tools_capability_json),
            "version": observation.server_version,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    tools_json = json.dumps(
        [tool.canonical_value for tool in observation.tools],
        sort_keys=True,
        separators=(",", ":"),
    )
    packaged = load_catalog_lock()
    return CatalogLock(
        profile_id=observation.profile_id,
        protocol_version=observation.protocol_version,
        execution_target_id=observation.execution_target_id,
        policy_sha256=observation.policy_sha256,
        observation_state=CatalogLockState.OBSERVED,
        catalog_sha256=observation.catalog_sha256,
        server_json=server_json,
        tools_json=tools_json,
        file_sha256=packaged.file_sha256,
        canonical_json=packaged.canonical_json,
    )


class _Clock:
    def __init__(self, value: float = 10.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


def _session_binding(
    *,
    profile_id: str = MODERN_PROFILE_ID,
    credential_generation: int = 1,
    principal_hmac: str = "a" * 64,
    expires_at: float = 20.0,
    list_changed_generation: int = 0,
) -> CatalogSessionBinding:
    return CatalogSessionBinding(
        profile_id=profile_id,
        resource_audience=CODING_TOOLS_MCP_ENDPOINT,
        credential_generation=credential_generation,
        outbound_principal_hmac_sha256=principal_hmac,
        granted_scopes=("coding.read",),
        credential_expires_at_monotonic=expires_at,
        session_generation=1,
        list_changed_generation=list_changed_generation,
    )


class PackagedPolicyTests(unittest.TestCase):
    def test_policy_exposes_exact_integration_identity_and_wrapper_sets(self) -> None:
        policy = load_catalog_policy()
        self.assertEqual(LEGACY_PROFILE_ID, policy.profile_id)
        self.assertEqual(LEGACY_PROTOCOL_VERSION, policy.protocol_version)
        self.assertEqual(CODING_TOOLS_EXECUTION_TARGET_ID, policy.execution_target_id)
        self.assertEqual(CODING_TOOLS_MCP_ENDPOINT, policy.endpoint)
        self.assertEqual(64, len(policy.policy_sha256))
        self.assertEqual(REVIEWED_CODING_TOOLS_POLICY_SHA256, policy.policy_sha256)
        self.assertEqual(12, len(policy.active_wrappers))
        self.assertEqual(4, len(policy.reserved_wrappers))
        self.assertEqual(
            {
                "coding_apply_patch",
                "coding_exec_command",
                "coding_read_output",
                "coding_kill_session",
            },
            {item.wrapper_name for item in policy.reserved_wrappers},
        )
        self.assertTrue(
            all(
                item.activation is PolicyActivation.E2_ACTIVE
                and item.delivery_phase is PolicyPhase.E3_READ_ONLY
                and item.effect is ToolEffect.READ_ONLY
                and item.required_scope == "coding.read"
                for item in policy.active_wrappers
            )
        )

    def test_policy_exposes_capability_effect_and_argument_projection(self) -> None:
        policy = load_catalog_policy()
        read_file = policy.wrapper("coding_read_file")
        self.assertEqual("read_file", read_file.upstream_tool_name)
        self.assertEqual(
            (
                RequiredCapability(
                    TaskCapability.WORKSPACE_READ,
                    AuthorityResourceKind.WORKSPACE_ROOT,
                ),
            ),
            read_file.required_capabilities,
        )
        self.assertFalse(
            any(
                grant.capability is TaskCapability.NETWORK_OUTBOUND
                for wrapper in policy.wrappers
                for grant in wrapper.required_capabilities
            )
        )
        self.assertEqual(
            ("end_line", "max_bytes", "path", "start_line"),
            read_file.local_argument_fields,
        )
        self.assertIs(
            read_file,
            policy.wrapper_for_upstream_tool("read_file"),
        )
        self.assertIn("read_file", policy.active_upstream_tool_names)
        command = policy.wrapper("coding_exec_command")
        self.assertEqual(ToolEffect.MUTATING, command.effect)
        self.assertEqual("cmd", command.argument_projection[0].upstream_name)
        session = policy.wrapper("coding_read_output")
        self.assertEqual(
            ArgumentTransform.SESSION_HANDLE_TO_UPSTREAM_OUTPUT_REF,
            session.argument_projection[1].transform,
        )
        self.assertEqual("output_ref", session.argument_projection[1].upstream_name)

    def test_ctm_022_descriptor_field_sets_cover_every_closed_projection(self) -> None:
        # Captured from the live coding-tools-mcp 0.2.2 registry.  These are
        # descriptor field names only: Harness remains intentionally narrower.
        actual = {
            "apply_patch": {"dry_run", "patch"},
            "check_exec_environment": set(),
            "exec_command": {
                "cmd", "cwd", "env", "max_output_bytes", "preview_bytes",
                "stdin", "timeout_ms", "tty", "verbosity", "workdir",
                "yield_time_ms",
            },
            "git_blame": {"end_line", "max_lines", "path", "rev", "start_line"},
            "git_diff": {
                "context_lines", "max_bytes", "path", "paths", "staged", "unstaged",
            },
            "git_log": {"max_count", "path", "ref", "skip"},
            "git_show": {"context_lines", "include_diff", "max_bytes", "path", "paths", "rev"},
            "git_status": {"include_untracked", "max_entries", "path"},
            "kill_session": {
                "max_output_bytes", "preview_bytes", "session_id", "signal", "verbosity", "wait_ms",
            },
            "list_dir": {
                "include_hidden", "include_ignored", "max_depth", "max_entries", "path", "recursive", "sort",
            },
            "list_files": {
                "exclude_patterns", "glob", "include_hidden", "include_ignored", "max_results", "path", "patterns", "sort",
            },
            "read_file": {"encoding", "end_line", "max_bytes", "max_lines", "path", "start_line"},
            "read_output": {"limit", "offset", "output_ref", "stream"},
            "search_text": {
                "case_sensitive", "context_lines", "exclude_globs", "glob", "include_globs", "max_preview_bytes", "max_results", "path", "query", "regex",
            },
            "server_info": set(),
            "view_image": {"auto_resize", "max_bytes", "max_height", "max_width", "path"},
        }
        for wrapper in load_catalog_policy().wrappers:
            with self.subTest(wrapper=wrapper.wrapper_name):
                projected = set(wrapper.upstream_argument_fields)
                if wrapper.wrapper_name == "coding_git_diff":
                    self.assertIs(
                        ArgumentTransform.GIT_DIFF_MODE_TO_FLAGS,
                        wrapper.argument_projection[0].transform,
                    )
                    projected.add("unstaged")
                self.assertTrue(projected.issubset(actual[wrapper.upstream_tool_name]))

    def test_complete_nonexecution_policy_is_fail_closed_for_mutation(self) -> None:
        policy = load_catalog_policy()
        read_rule = policy.complete_nonexecution_rule(ToolEffect.READ_ONLY)
        self.assertTrue(read_rule.allows_jsonrpc_error(-32601))
        self.assertFalse(read_rule.allows_jsonrpc_error(True))
        self.assertFalse(read_rule.allows_http_status(401))
        for effect in (ToolEffect.MUTATING, ToolEffect.SESSION_CONTROL):
            rule = policy.complete_nonexecution_rule(effect)
            self.assertFalse(rule.allow_any_correlated_jsonrpc_error)
            self.assertEqual(frozenset(), rule.jsonrpc_error_codes)
            self.assertEqual(frozenset(), rule.http_statuses)

    def test_packaged_files_are_canonical_and_hashes_are_file_hashes(self) -> None:
        policy = load_catalog_policy()
        lock = load_catalog_lock()
        self.assertEqual(
            hashlib.sha256((policy.canonical_json + "\n").encode()).hexdigest(),
            policy.file_sha256,
        )
        self.assertEqual(
            hashlib.sha256((lock.canonical_json + "\n").encode()).hexdigest(),
            lock.file_sha256,
        )
        self.assertEqual(policy.file_sha256, lock.policy_sha256)

    def test_packaged_lock_is_explicitly_unobserved_and_fail_closed(self) -> None:
        lock = load_catalog_lock()
        self.assertIs(CatalogLockState.UNOBSERVED_FAIL_CLOSED, lock.observation_state)
        self.assertIsNone(lock.catalog_sha256)
        self.assertIsNone(lock.server_json)
        self.assertIsNone(lock.tools_json)
        accumulator = _accumulator()
        accumulator.add_page(_page(_full_tools()))
        with self.assertRaises(CatalogGateError) as caught:
            verify_catalog_lock(accumulator.finish(), lock)
        self.assertIs(CatalogFailure.CATALOG_UNAVAILABLE, caught.exception.code)


class StrictCatalogParserTests(unittest.TestCase):
    def test_legal_whitespace_and_object_order_normalize_identically(self) -> None:
        tools = _full_tools()
        first = _accumulator()
        first.add_page(_raw({"tools": tools}, pretty=True))
        second = _accumulator()
        second.add_page(_raw({"tools": list(reversed(tools))}))
        self.assertEqual(first.finish().catalog_sha256, second.finish().catalog_sha256)

    def test_duplicate_keys_nonfinite_numbers_and_invalid_utf8_are_rejected(self) -> None:
        cases = (
            b'{"tools":[],"tools":[]}',
            b'{"tools":[],"ttlMs":NaN}',
            b'{"tools":[],"ttlMs":1e9999}',
            b'\xff',
        )
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(CatalogGateError) as caught:
                    parse_catalog_page(raw, profile_id=LEGACY_PROFILE_ID)
                self.assertIs(CatalogFailure.CATALOG_MALFORMED, caught.exception.code)

    def test_decimal_schema_numbers_do_not_collapse_to_binary_float(self) -> None:
        template = (
            b'{"tools":[{"inputSchema":{"minimum":NUMBER,"type":"object"},'
            b'"name":"read_file"}]}'
        )
        first = parse_catalog_page(
            template.replace(b"NUMBER", b"9007199254740992.1"),
            profile_id=LEGACY_PROFILE_ID,
        )
        second = parse_catalog_page(
            template.replace(b"NUMBER", b"9007199254740992.2"),
            profile_id=LEGACY_PROFILE_ID,
        )
        self.assertNotEqual(
            first.tools[0].input_schema_json,
            second.tools[0].input_schema_json,
        )
        self.assertNotEqual(first.tools[0].wire_json, second.tools[0].wire_json)

    def test_decimal_canonicalization_is_context_free_and_handles_large_exponents(self) -> None:
        template = (
            b'{"tools":[{"inputSchema":{"minimum":NUMBER,"type":"object"},'
            b'"name":"read_file"}]}'
        )
        number = b"1.23456789012345678901234567890123456789"
        with localcontext() as context:
            context.prec = 10
            low_precision = parse_catalog_page(
                template.replace(b"NUMBER", number),
                profile_id=LEGACY_PROFILE_ID,
            ).tools[0].input_schema_json
        with localcontext() as context:
            context.prec = 80
            high_precision = parse_catalog_page(
                template.replace(b"NUMBER", number),
                profile_id=LEGACY_PROFILE_ID,
            ).tools[0].input_schema_json
        self.assertEqual(low_precision, high_precision)
        self.assertIn(number.decode(), low_precision)

        first = parse_catalog_page(
            template.replace(b"NUMBER", b"1.00000000000000000000000000001"),
            profile_id=LEGACY_PROFILE_ID,
        ).tools[0].input_schema_json
        second = parse_catalog_page(
            template.replace(b"NUMBER", b"1.00000000000000000000000000002"),
            profile_id=LEGACY_PROFILE_ID,
        ).tools[0].input_schema_json
        self.assertNotEqual(first, second)

        huge = parse_catalog_page(
            template.replace(b"NUMBER", b"1e1000000"),
            profile_id=LEGACY_PROFILE_ID,
        ).tools[0].input_schema_json
        self.assertIn("1e1000000", huge)

    def test_raw_parser_enforces_explicit_byte_depth_and_node_limits(self) -> None:
        with self.assertRaises(CatalogGateError):
            parse_strict_json(
                b"{}",
                maximum_bytes=1,
                maximum_depth=10,
                maximum_nodes=10,
                detail="fixture",
            )
        with self.assertRaises(CatalogGateError):
            CatalogAccumulator(
                profile_id=LEGACY_PROFILE_ID,
                protocol_version=LEGACY_PROTOCOL_VERSION,
                server_name="server",
                server_version="1",
                tools_capability={1: True},  # type: ignore[dict-item]
                policy=load_catalog_policy(),
            )
        with self.assertRaises(CatalogGateError):
            parse_strict_json(
                b'{"a":{"b":1}}',
                maximum_bytes=100,
                maximum_depth=2,
                maximum_nodes=100,
                detail="fixture",
            )
        with self.assertRaises(CatalogGateError):
            parse_strict_json(
                b'{"a":1,"b":2}',
                maximum_bytes=100,
                maximum_depth=10,
                maximum_nodes=4,
                detail="fixture",
            )

    def test_all_resolution_keys_and_x_mcp_header_are_rejected_anywhere(self) -> None:
        forbidden = (
            "$ref",
            "$dynamicRef",
            "$recursiveRef",
            "$id",
            "$schema",
            "$anchor",
            "$dynamicAnchor",
            "$recursiveAnchor",
            "$vocabulary",
            "x-mcp-header",
            "X-MCP-HEADER",
        )
        for key in forbidden:
            with self.subTest(key=key):
                schema = {
                    "type": "object",
                    "properties": {"value": {key: "https://invalid.example/schema"}},
                }
                with self.assertRaises(CatalogGateError):
                    parse_catalog_page(
                        _page([_tool("read_file", inputSchema=schema)]),
                        profile_id=LEGACY_PROFILE_ID,
                    )

    def test_input_root_and_legacy_output_root_must_declare_object(self) -> None:
        with self.assertRaises(CatalogGateError):
            parse_catalog_page(
                _page([_tool("read_file", inputSchema={"type": "array"})]),
                profile_id=LEGACY_PROFILE_ID,
            )
        with self.assertRaises(CatalogGateError):
            parse_catalog_page(
                _page([_tool("read_file", outputSchema={"type": "string"})]),
                profile_id=LEGACY_PROFILE_ID,
            )
        page = parse_catalog_page(
            _page(
                [_tool("read_file", outputSchema={"type": "string"})],
                modern=True,
            ),
            profile_id=MODERN_PROFILE_ID,
        )
        self.assertEqual(1, len(page.tools))

    def test_schema_depth_node_and_byte_bombs_are_rejected(self) -> None:
        nested: object = {"type": "string"}
        for _ in range(MAX_SCHEMA_DEPTH):
            nested = {"nested": nested}
        for schema in (
            {"type": "object", "properties": {"x": nested}},
            {
                "type": "object",
                "properties": {
                    f"p{index}": {"type": "string"}
                    for index in range(MAX_SCHEMA_NODES // 2)
                },
            },
            {"type": "object", "description": "x" * MAX_TOOL_SCHEMA_BYTES},
        ):
            with self.subTest(size=len(_raw(schema))):
                with self.assertRaises(CatalogGateError):
                    parse_catalog_page(
                        _page([_tool("read_file", inputSchema=schema)]),
                        profile_id=LEGACY_PROFILE_ID,
                    )

    def test_unknown_tool_fields_annotation_types_and_icon_variants_are_rejected(self) -> None:
        bad_tools = (
            _tool("read_file", unexpected=True),
            _tool("read_file", annotations={"readOnlyHint": "true"}),
            _tool("read_file", icons=[{"src": "data:image/png;base64,AA==", "script": True}]),
            _tool("read_file", icons=[{"src": "a", "sizes": ["any", "any"]}]),
        )
        for tool in bad_tools:
            with self.subTest(tool=tool):
                with self.assertRaises(CatalogGateError):
                    parse_catalog_page(
                        _page([tool]), profile_id=LEGACY_PROFILE_ID
                    )


class PaginationAndCacheTests(unittest.TestCase):
    def test_cursor_loop_and_cross_page_duplicate_tool_are_rejected(self) -> None:
        accumulator = _accumulator()
        accumulator.add_page(_page([_tool("read_file")], next_cursor="a"))
        with self.assertRaises(CatalogGateError) as caught:
            accumulator.add_page(
                _page([_tool("server_info")], next_cursor="a"),
                request_cursor="a",
            )
        self.assertIs(CatalogFailure.CATALOG_PAGINATION_LOOP, caught.exception.code)

        duplicate = _accumulator()
        duplicate.add_page(_page([_tool("read_file")], next_cursor="a"))
        with self.assertRaises(CatalogGateError) as caught:
            duplicate.add_page(_page([_tool("read_file")]), request_cursor="a")
        self.assertIs(CatalogFailure.CATALOG_MALFORMED, caught.exception.code)

    def test_page_tool_and_complete_byte_limits_are_enforced(self) -> None:
        with self.assertRaises(CatalogGateError):
            parse_catalog_page(
                _page([_tool(f"tool{index}") for index in range(MAX_CATALOG_TOOLS + 1)]),
                profile_id=LEGACY_PROFILE_ID,
            )
        accumulator = _accumulator()
        for index in range(MAX_CATALOG_PAGES):
            accumulator.add_page(
                _page([], next_cursor=f"c{index}"),
                request_cursor=None if index == 0 else f"c{index - 1}",
            )
        with self.assertRaises(CatalogGateError):
            accumulator.add_page(_page([]), request_cursor=f"c{MAX_CATALOG_PAGES - 1}")

        large = _accumulator()
        cursor: str | None = None
        with self.assertRaises(CatalogGateError):
            for index in range(20):
                next_cursor = f"large{index}"
                large.add_page(
                    _page(
                        [
                            _tool(
                                f"large{index}_{inner}",
                                description="x" * 60_000,
                            )
                            for inner in range(4)
                        ],
                        next_cursor=next_cursor,
                    ),
                    request_cursor=cursor,
                )
                cursor = next_cursor
        self.assertGreater(large.raw_byte_count, MAX_CATALOG_BYTES)

    def test_modern_requires_complete_result_ttl_and_scope(self) -> None:
        base = {"tools": [_tool("read_file")]}
        cases = (
            base,
            base | {"resultType": "complete", "ttlMs": 1},
            base | {"resultType": "complete", "cacheScope": "private"},
            base | {"resultType": "input_required", "ttlMs": 1, "cacheScope": "private"},
            base | {"resultType": "complete", "ttlMs": -1, "cacheScope": "private"},
            base | {"resultType": "complete", "ttlMs": True, "cacheScope": "private"},
            base | {"resultType": "complete", "ttlMs": 1, "cacheScope": "shared"},
            base | {"resultType": None, "ttlMs": 1, "cacheScope": "private"},
            base | {"resultType": "complete", "ttlMs": None, "cacheScope": "private"},
            base | {"resultType": "complete", "ttlMs": 1, "cacheScope": None},
        )
        for value in cases:
            with self.subTest(value=value):
                with self.assertRaises(CatalogGateError):
                    parse_catalog_page(_raw(value), profile_id=MODERN_PROFILE_ID)

    def test_modern_uses_consistent_scope_and_exact_minimum_ttl(self) -> None:
        tools = _full_tools()
        split = len(tools) // 2
        accumulator = _accumulator(
            profile_id=MODERN_PROFILE_ID,
            protocol_version=MODERN_PROTOCOL_VERSION,
            local_ttl_seconds=2,
        )
        accumulator.add_page(
            _page(
                tools[:split],
                next_cursor="next",
                modern=True,
                ttl_ms=5_000,
                cache_scope="private",
            )
        )
        accumulator.add_page(
            _page(
                tools[split:], modern=True, ttl_ms=3_000, cache_scope="private"
            ),
            request_cursor="next",
        )
        observation = accumulator.finish()
        self.assertEqual(2_000, observation.effective_ttl_ms)
        self.assertEqual("private", observation.cache_scope)

        zero = _accumulator(
            profile_id=MODERN_PROFILE_ID,
            protocol_version=MODERN_PROTOCOL_VERSION,
        )
        zero.add_page(_page(tools, modern=True, ttl_ms=0, cache_scope="public"))
        self.assertEqual(0, zero.finish().effective_ttl_ms)

        mixed = _accumulator(
            profile_id=MODERN_PROFILE_ID,
            protocol_version=MODERN_PROTOCOL_VERSION,
        )
        mixed.add_page(
            _page(tools[:1], next_cursor="n", modern=True, cache_scope="private")
        )
        with self.assertRaises(CatalogGateError):
            mixed.add_page(
                _page(tools[1:], modern=True, cache_scope="public"),
                request_cursor="n",
            )

    def test_legacy_never_caches_even_when_modern_hints_are_present(self) -> None:
        value = {
            "tools": _full_tools(),
            "resultType": "complete",
            "ttlMs": 999_999,
            "cacheScope": "public",
        }
        accumulator = _accumulator()
        accumulator.add_page(_raw(value))
        observation = accumulator.finish()
        self.assertEqual(LEGACY_CATALOG_TTL_SECONDS * 1_000, observation.effective_ttl_ms)
        self.assertIsNone(observation.cache_scope)

    def test_active_policy_tool_absence_fails_closed(self) -> None:
        accumulator = _accumulator()
        accumulator.add_page(_page(_full_tools()[:-1]))
        with self.assertRaises(CatalogGateError) as caught:
            accumulator.finish()
        self.assertIs(CatalogFailure.CATALOG_DRIFT, caught.exception.code)

    def test_accumulator_profile_must_match_selected_policy_profile(self) -> None:
        with self.assertRaises(CatalogGateError):
            CatalogAccumulator(
                profile_id=MODERN_PROFILE_ID,
                protocol_version=MODERN_PROTOCOL_VERSION,
                server_name="server",
                server_version="1",
                tools_capability={},
                policy=load_catalog_policy(),
            )


class ClientGateProjectionTests(unittest.TestCase):
    @staticmethod
    def _live_modern_gate(
        *,
        ttl_ms: int,
        clock: _Clock,
        binding: CatalogSessionBinding,
    ) -> CodingToolsCatalogGate:
        raw = _page(
            _full_tools(),
            modern=True,
            ttl_ms=ttl_ms,
            cache_scope="private",
        )
        preview = _accumulator(
            profile_id=MODERN_PROFILE_ID,
            protocol_version=MODERN_PROTOCOL_VERSION,
        )
        preview.add_page(raw)
        lock = _observed_lock(preview.finish())
        gate = CodingToolsCatalogGate(
            _accumulator(
                profile_id=MODERN_PROFILE_ID,
                protocol_version=MODERN_PROTOCOL_VERSION,
            ),
            lock,
            session_binding=binding,
            observation_started_at_monotonic=clock(),
            clock=clock,
        )
        value = json.loads(raw)
        descriptors = tuple(
            SimpleNamespace(
                name=tool["name"],
                canonical_json=(canonical := json.dumps(
                    tool,
                    sort_keys=True,
                    separators=(",", ":"),
                )),
                sha256=hashlib.sha256(canonical.encode()).hexdigest(),
            )
            for tool in value["tools"]
        )
        gate.validate_tool_list(
            SimpleNamespace(
                canonical_json=raw.decode(),
                tools=descriptors,
                next_cursor=None,
                ttl_ms=ttl_ms,
                cache_scope="private",
            )
        )
        return gate

    def test_discovery_protocol_must_match_legacy_or_modern_profile(self) -> None:
        legacy = CodingToolsCatalogGate(_accumulator(), load_catalog_lock())
        with self.assertRaises(CatalogGateError):
            legacy.validate_discovery(
                SimpleNamespace(protocol_version=MODERN_PROTOCOL_VERSION)
            )
        modern = CodingToolsCatalogGate(
            _accumulator(
                profile_id=MODERN_PROFILE_ID,
                protocol_version=MODERN_PROTOCOL_VERSION,
            ),
            load_catalog_lock(),
        )
        modern.validate_discovery(
            SimpleNamespace(protocol_version=MODERN_PROTOCOL_VERSION)
        )

    def test_sdk_tool_projection_must_equal_raw_page_tools(self) -> None:
        raw = _page(_full_tools())
        raw_value = json.loads(raw)
        descriptors = [
            SimpleNamespace(
                name=tool["name"],
                canonical_json=json.dumps(
                    tool, sort_keys=True, separators=(",", ":")
                ),
                sha256=hashlib.sha256(
                    json.dumps(tool, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest(),
            )
            for tool in raw_value["tools"]
        ]
        descriptors.append(
            SimpleNamespace(name="forged", canonical_json="{}", sha256="0" * 64)
        )
        result = SimpleNamespace(
            canonical_json=raw.decode(),
            tools=tuple(descriptors),
            next_cursor=None,
            ttl_ms=0,
            cache_scope="private",
        )
        gate = CodingToolsCatalogGate(_accumulator(), load_catalog_lock())
        with self.assertRaises(CatalogGateError) as caught:
            gate.validate_tool_list(result)
        self.assertIs(CatalogFailure.CATALOG_MALFORMED, caught.exception.code)

    def test_positive_ttl_expires_at_the_exact_observation_deadline(self) -> None:
        clock = _Clock()
        binding = _session_binding()
        gate = self._live_modern_gate(
            ttl_ms=1_000,
            clock=clock,
            binding=binding,
        )
        self.assertEqual(11.0, gate.validate_tool_call_preflight(binding))
        clock.value = 11.0
        with self.assertRaises(CatalogGateError) as expired:
            gate.validate_tool_call_preflight(binding)
        self.assertIs(CatalogFailure.CATALOG_DRIFT, expired.exception.code)

    def test_zero_ttl_is_one_current_gate_and_list_changed_invalidates_it(self) -> None:
        clock = _Clock()
        binding = _session_binding()
        gate = self._live_modern_gate(
            ttl_ms=0,
            clock=clock,
            binding=binding,
        )
        clock.value = 15.0
        self.assertEqual(20.0, gate.validate_tool_call_preflight(binding))
        marker = object()
        self.assertIs(
            marker,
            gate.validate_tool_call(marker, session_binding=binding),
        )
        with self.assertRaises(CatalogGateError):
            gate.validate_tool_call_preflight(binding)

        changed = self._live_modern_gate(
            ttl_ms=0,
            clock=clock,
            binding=binding,
        )
        changed.invalidate_list_changed()
        with self.assertRaises(CatalogGateError) as invalidated:
            changed.validate_tool_call_preflight(binding)
        self.assertIs(CatalogFailure.CATALOG_DRIFT, invalidated.exception.code)

    def test_authentication_or_session_binding_change_invalidates_gate(self) -> None:
        clock = _Clock()
        binding = _session_binding()
        for changed in (
            replace(binding, credential_generation=2),
            replace(binding, outbound_principal_hmac_sha256="b" * 64),
            replace(binding, list_changed_generation=1),
            replace(binding, profile_id=LEGACY_PROFILE_ID),
        ):
            with self.subTest(changed=changed):
                gate = self._live_modern_gate(
                    ttl_ms=1_000,
                    clock=clock,
                    binding=binding,
                )
                with self.assertRaises(CatalogGateError) as rejected:
                    gate.validate_tool_call_preflight(changed)
                self.assertIs(CatalogFailure.CATALOG_DRIFT, rejected.exception.code)

    def test_list_changed_capability_requires_a_supported_channel(self) -> None:
        for value, expected in (
            (True, CatalogFailure.CATALOG_UNAVAILABLE),
            ("true", CatalogFailure.CATALOG_MALFORMED),
        ):
            with self.subTest(value=value):
                with self.assertRaises(CatalogGateError) as rejected:
                    CatalogAccumulator(
                        profile_id=MODERN_PROFILE_ID,
                        protocol_version=MODERN_PROTOCOL_VERSION,
                        server_name="coding-tools",
                        server_version="1",
                        tools_capability={"listChanged": value},
                        policy=replace(
                            load_catalog_policy(),
                            profile_id=MODERN_PROFILE_ID,
                            protocol_version=MODERN_PROTOCOL_VERSION,
                        ),
                    )
                self.assertIs(expected, rejected.exception.code)


class LockVerificationTests(unittest.TestCase):
    def test_observed_lock_matches_exact_catalog_and_detects_drift(self) -> None:
        accumulator = _accumulator()
        accumulator.add_page(_page(_full_tools()))
        observation = accumulator.finish()
        observed = _observed_lock(observation)
        verify_catalog_lock(observation, observed)
        for drifted in (
            replace(observed, catalog_sha256="0" * 64),
            replace(observed, policy_sha256="1" * 64),
            replace(observed, server_json="{}"),
            replace(observed, tools_json="[]"),
        ):
            with self.subTest(drifted=drifted):
                with self.assertRaises(CatalogGateError) as caught:
                    verify_catalog_lock(observation, drifted)
                self.assertIs(CatalogFailure.CATALOG_DRIFT, caught.exception.code)


class CodingToolsBindingProviderTests(unittest.TestCase):
    class _Observer:
        def __init__(self, observation) -> None:
            self.observation = observation
            self.calls = 0

        def observe_catalog(self):
            self.calls += 1
            if isinstance(self.observation, Exception):
                raise self.observation
            return self.observation

    def _fixture(self):
        accumulator = _accumulator()
        accumulator.add_page(_page(_full_tools()))
        observation = accumulator.finish()
        lock = _observed_lock(observation)
        observer = self._Observer(observation)
        provider = CodingToolsBindingProvider(
            policy=load_catalog_policy(),
            lock=lock,
            catalog_observer=observer,
            workspace_root_sha256="f" * 64,
        )
        return provider, observation, lock, observer

    def test_active_wrapper_projects_exact_schema2_binding(self) -> None:
        provider, _observation, lock, observer = self._fixture()
        binding = provider.resolve(
            "coding_read_file",
            operation_task_id="00000000-0000-4000-8000-000000000001",
        )
        self.assertEqual(ToolAdapterId.CODING_TOOLS_VPS.value, binding.adapter_id)
        self.assertEqual(2, binding.binding_schema_version)
        self.assertEqual("coding_read_file", binding.tool_name)
        self.assertEqual(LEGACY_PROFILE_ID, binding.profile_id)
        self.assertEqual(LEGACY_PROTOCOL_VERSION, binding.protocol_version)
        self.assertEqual(lock.catalog_lock_sha256, binding.catalog_lock_sha256)
        self.assertEqual(load_catalog_policy().policy_sha256, binding.policy_sha256)
        self.assertEqual(
            {
                (TaskCapability.TASK_READ, AuthorityResourceKind.OPERATION_TASK),
                (TaskCapability.WORKSPACE_READ, AuthorityResourceKind.WORKSPACE_ROOT),
            },
            {(grant.capability, grant.resource_kind) for grant in binding.required_grants},
        )
        self.assertFalse(
            any(
                grant.capability is TaskCapability.NETWORK_OUTBOUND
                for grant in binding.required_grants
            )
        )

        upstream_binding = provider.resolve(
            "read_file",
            operation_task_id="00000000-0000-4000-8000-000000000001",
        )
        self.assertEqual("read_file", upstream_binding.tool_name)
        self.assertEqual(2, observer.calls)

    def test_argument_projection_preserves_arbitrary_precision_numbers(self) -> None:
        provider, _observation, _lock, _observer = self._fixture()
        wrapper = provider.policy.wrapper("coding_read_file")
        projected = provider.project_arguments(
            wrapper,
            '{"max_bytes":1e1000000,"path":"README.md"}',
        )
        self.assertEqual("1E+1000000", str(projected["max_bytes"]))
        self.assertEqual("README.md", projected["path"])

    def test_git_diff_mode_becomes_exact_ctm_022_boolean_flags(self) -> None:
        provider, _observation, _lock, _observer = self._fixture()
        wrapper = provider.policy.wrapper("coding_git_diff")
        self.assertEqual(
            {"path": "src", "staged": True, "unstaged": False},
            provider.project_arguments(wrapper, '{"mode":"staged","path":"src"}'),
        )
        self.assertEqual(
            {"path": "src", "staged": False, "unstaged": True},
            provider.project_arguments(wrapper, '{"mode":"worktree","path":"src"}'),
        )

    def test_git_diff_catalog_requires_both_generated_boolean_fields(self) -> None:
        policy = load_catalog_policy()
        tools = _full_tools()
        diff = next(item for item in tools if item["name"] == "git_diff")
        schema = diff["inputSchema"]
        assert isinstance(schema, dict)
        properties = schema["properties"]
        assert isinstance(properties, dict)
        del properties["unstaged"]
        accumulator = _accumulator(policy=policy)
        accumulator.add_page(_page(tools))
        observation = accumulator.finish()
        provider = CodingToolsBindingProvider(
            policy=policy,
            lock=_observed_lock(observation),
            catalog_observer=self._Observer(observation),
            workspace_root_sha256="f" * 64,
        )
        with self.assertRaises(ToolBrokerError) as rejected:
            provider.resolve(
                "coding_git_diff",
                operation_task_id="00000000-0000-4000-8000-000000000001",
            )
        self.assertIs(ToolFailureCode.CATALOG_DRIFT, rejected.exception.code)

    def test_binding_rejects_unprojected_required_upstream_field(self) -> None:
        policy = load_catalog_policy()
        tools = _full_tools()
        read_file = next(item for item in tools if item["name"] == "read_file")
        schema = read_file["inputSchema"]
        assert isinstance(schema, dict)
        properties = schema["properties"]
        assert isinstance(properties, dict)
        properties["unmapped_secret"] = {"type": "string"}
        schema["required"] = ["path", "unmapped_secret"]
        accumulator = _accumulator()
        accumulator.add_page(_page(tools))
        observation = accumulator.finish()
        provider = CodingToolsBindingProvider(
            policy=policy,
            lock=_observed_lock(observation),
            catalog_observer=self._Observer(observation),
            workspace_root_sha256="f" * 64,
        )
        with self.assertRaises(ToolBrokerError) as rejected:
            provider.resolve(
                "coding_read_file",
                operation_task_id="00000000-0000-4000-8000-000000000001",
            )
        self.assertIs(ToolFailureCode.CATALOG_DRIFT, rejected.exception.code)

    def test_dispatch_plan_rejects_projection_schema_and_argument_drift(self) -> None:
        policy = load_catalog_policy()
        tools = _full_tools()
        read_file = next(item for item in tools if item["name"] == "read_file")
        wrapper = policy.wrapper("coding_read_file")
        integer_fields = {"end_line", "max_bytes", "start_line"}
        read_file["inputSchema"] = {
            "additionalProperties": False,
            "properties": {
                name: {
                    "type": "integer" if name in integer_fields else "string"
                }
                for name in wrapper.upstream_argument_fields
            },
            "required": ["path"],
            "type": "object",
        }
        accumulator = _accumulator(policy=policy)
        accumulator.add_page(_page(tools))
        observation = accumulator.finish()
        provider = CodingToolsBindingProvider(
            policy=policy,
            lock=_observed_lock(observation),
            catalog_observer=self._Observer(observation),
            workspace_root_sha256="f" * 64,
        )
        plan = provider.resolve_dispatch_plan(
            "coding_read_file",
            operation_task_id="00000000-0000-4000-8000-000000000001",
            arguments_json='{"max_bytes":32,"path":"README.md"}',
            observation=observation,
        )
        self.assertEqual(
            '{"max_bytes":32,"path":"README.md"}',
            plan.projected_arguments_json,
        )

        for arguments in (
            '{"max_bytes":"32","path":"README.md"}',
            '{"path":"README.md","unexpected":true}',
        ):
            with self.subTest(arguments=arguments):
                with self.assertRaises(ToolBrokerError) as invalid:
                    provider.resolve_dispatch_plan(
                        "coding_read_file",
                        operation_task_id="00000000-0000-4000-8000-000000000001",
                        arguments_json=arguments,
                        observation=observation,
                    )
                self.assertIs(
                    ToolFailureCode.INVALID_ARGUMENTS, invalid.exception.code
                )

        drifted_tools = _full_tools()
        drifted_read_file = next(
            item for item in drifted_tools if item["name"] == "read_file"
        )
        drifted_read_file["inputSchema"] = {
            "additionalProperties": False,
            "properties": {"renamed_path": {"type": "string"}},
            "type": "object",
        }
        drifted_accumulator = _accumulator(policy=policy)
        drifted_accumulator.add_page(_page(drifted_tools))
        drifted_observation = drifted_accumulator.finish()
        drifted_provider = CodingToolsBindingProvider(
            policy=policy,
            lock=_observed_lock(drifted_observation),
            catalog_observer=self._Observer(drifted_observation),
            workspace_root_sha256="f" * 64,
        )
        with self.assertRaises(ToolBrokerError) as drifted:
            drifted_provider.binding_for_observation(
                "coding_read_file",
                operation_task_id="00000000-0000-4000-8000-000000000001",
                observation=drifted_observation,
            )
        self.assertIs(ToolFailureCode.CATALOG_DRIFT, drifted.exception.code)

    def test_unverified_catalog_reserved_wrapper_and_drift_fail_closed(self) -> None:
        policy = load_catalog_policy()
        with self.assertRaises(ToolBrokerError) as unavailable:
            CodingToolsBindingProvider(
                policy=policy,
                lock=load_catalog_lock(),
                catalog_observer=self._Observer(
                    CatalogGateError(
                        CatalogFailure.CATALOG_UNAVAILABLE,
                        "fixture unavailable",
                    )
                ),
                workspace_root_sha256="f" * 64,
            ).resolve(
                "read_file",
                operation_task_id="00000000-0000-4000-8000-000000000001",
            )
        self.assertIs(ToolFailureCode.CATALOG_UNAVAILABLE, unavailable.exception.code)

        provider, observation, lock, _observer = self._fixture()
        with self.assertRaises(ToolBrokerError) as reserved:
            provider.resolve(
                "coding_apply_patch",
                operation_task_id="00000000-0000-4000-8000-000000000001",
            )
        self.assertIs(ToolFailureCode.INVALID_TOOL, reserved.exception.code)

        mutation_accumulator = _accumulator()
        mutation_accumulator.add_page(_page([*_full_tools(), _tool("apply_patch")]))
        mutation_observation = mutation_accumulator.finish()
        enabled = CodingToolsBindingProvider(
            policy=load_catalog_policy(),
            lock=_observed_lock(mutation_observation),
            catalog_observer=self._Observer(mutation_observation),
            workspace_root_sha256="f" * 64,
            enable_e4_apply_patch=True,
        )
        mutation = enabled.resolve(
            "coding_apply_patch",
            operation_task_id="00000000-0000-4000-8000-000000000001",
        )
        self.assertIs(ToolEffect.MUTATING, mutation.effect)
        self.assertEqual(
            {TaskCapability.TASK_READ, TaskCapability.WORKSPACE_WRITE},
            {grant.capability for grant in mutation.required_grants},
        )
        for disabled in (
            "coding_exec_command",
            "coding_read_output",
            "coding_kill_session",
        ):
            with self.subTest(disabled=disabled):
                with self.assertRaises(ToolBrokerError) as caught:
                    enabled.resolve(
                        disabled,
                        operation_task_id="00000000-0000-4000-8000-000000000001",
                    )
                self.assertIs(ToolFailureCode.INVALID_TOOL, caught.exception.code)

        drifted = CodingToolsBindingProvider(
            policy=policy,
            lock=lock,
            catalog_observer=self._Observer(
                replace(observation, policy_sha256="0" * 64)
            ),
            workspace_root_sha256="f" * 64,
        )
        with self.assertRaises(ToolBrokerError) as drift:
            drifted.resolve(
                "read_file",
                operation_task_id="00000000-0000-4000-8000-000000000001",
            )
        self.assertIs(ToolFailureCode.CATALOG_DRIFT, drift.exception.code)


if __name__ == "__main__":
    unittest.main()
