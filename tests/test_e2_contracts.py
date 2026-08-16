from __future__ import annotations

import base64
import hashlib
import json
import unittest
from decimal import localcontext

from harness_gateway.core.contracts import (
    AuthorityResourceKind,
    TaskCapability,
    TaskCapabilityGrant,
    ToolAdapterId,
    ToolBinding,
    ToolEffect,
    ToolFailureCode,
    ToolImageContent,
    ToolInvocationState,
    ToolOutcomeDigestKind,
    ToolResult,
    ToolTextContent,
    ToolUnknownReason,
    ValidationError,
    operation_task_resource_sha256,
    tool_outcome_sha256,
)
from harness_gateway.tools import OfflineFakeBindingProvider


TASK_ID = "00000000-0000-4000-8000-000000000001"
INVOCATION_ID = "22222222-2222-4222-8222-222222222222"
TRANSITION_ID = "33333333-3333-4333-8333-333333333333"
CLAIM_ID = "44444444-4444-4444-8444-444444444444"
SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64
COMPLETED_AT = "2026-08-16T00:00:00.000000Z"


def _grant() -> TaskCapabilityGrant:
    return TaskCapabilityGrant(
        capability=TaskCapability.TASK_READ,
        resource_kind=AuthorityResourceKind.OPERATION_TASK,
        resource_identity_digest=operation_task_resource_sha256(TASK_ID),
    )


def _outcome(**overrides: object) -> str:
    values: dict[str, object] = {
        "invocation_id": INVOCATION_ID,
        "operation_task_id": TASK_ID,
        "terminal_transition_id": TRANSITION_ID,
        "dispatch_claim_id": CLAIM_ID,
        "dispatch_claim_sha256": SHA_A,
        "terminal_state": ToolInvocationState.SUCCEEDED,
        "result_schema_version": 1,
        "digest_kind": ToolOutcomeDigestKind.NORMALIZED_RESULT,
        "failure_code": None,
        "tool_is_error": False,
        "complete_response_sha256": SHA_B,
        "complete_response_byte_count": 32,
        "complete_response_item_count": 1,
        "untrusted_fragment_sha256": None,
        "untrusted_fragment_byte_count": None,
        "protocol_code": None,
        "unknown_reason": None,
        "http_status_class": 2,
        "upstream_session_id_sha256": None,
        "json_rpc_id_sha256": SHA_C,
        "adapter_id": ToolAdapterId.CODING_TOOLS_VPS,
        "completed_at": COMPLETED_AT,
    }
    values.update(overrides)
    return tool_outcome_sha256(**values)


class E2ContractTests(unittest.TestCase):
    def test_offline_binding_v1_digest_is_byte_compatible(self) -> None:
        binding = OfflineFakeBindingProvider().resolve(
            "offline.echo", operation_task_id=TASK_ID
        )
        self.assertEqual(1, binding.binding_schema_version)
        self.assertEqual(
            "71748664c19aea925642f4bd293087f1178f9a1f1bf86d70bccf82c2391f4e64",
            binding.tool_binding_sha256,
        )
        self.assertIsNone(binding.catalog_lock_sha256)

    def test_coding_binding_v2_binds_every_integration_fact(self) -> None:
        endpoint = hashlib.sha256(
            b"https://mcp.oceanode.space/mcp"
        ).hexdigest()
        common = {
            "adapter_id": ToolAdapterId.CODING_TOOLS_VPS.value,
            "tool_name": "read_file",
            "effect": ToolEffect.READ_ONLY,
            "execution_target_id": "coding-tools-vps",
            "required_grants": (_grant(),),
            "endpoint_sha256": endpoint,
            "profile_id": "legacy_2025_11_25",
            "protocol_version": "2025-11-25",
            "catalog_lock_sha256": SHA_A,
            "policy_sha256": SHA_B,
            "dispatch_claim_seconds": 660,
        }
        binding = ToolBinding.create(**common)
        self.assertEqual(2, binding.binding_schema_version)
        changed = ToolBinding.create(**(common | {"policy_sha256": SHA_C}))
        self.assertNotEqual(binding.tool_binding_sha256, changed.tool_binding_sha256)
        for field, replacement in (
            ("endpoint_sha256", SHA_D),
            ("profile_id", "modern_2026_07_28"),
            ("protocol_version", "2026-07-28"),
            ("catalog_lock_sha256", SHA_C),
            ("dispatch_claim_seconds", 659),
        ):
            with self.subTest(field=field):
                changed = ToolBinding.create(**(common | {field: replacement}))
                self.assertNotEqual(
                    binding.tool_binding_sha256,
                    changed.tool_binding_sha256,
                )
        with self.assertRaises(ValidationError):
            ToolBinding.create(
                **(common | {"catalog_lock_sha256": None})
            )

    def test_result_schema_preserves_null_and_binary_facts(self) -> None:
        result = ToolResult(
            content=(
                ToolTextContent("ok", annotations_json='{"audience":["user"]}'),
                ToolImageContent(
                    base64.b64encode(b"a").decode("ascii"),
                    "image/png",
                ),
            ),
            structured_content_json="null",
            metadata_json='{"trace":"redacted"}',
        )
        value = json.loads(result.canonical_json)
        self.assertEqual(1, value["result_schema_version"])
        self.assertEqual("null", value["structured_content_json"])
        self.assertEqual('{"trace":"redacted"}', value["metadata_json"])
        image = value["content"][1]
        self.assertEqual(1, image["decoded_byte_count"])
        self.assertEqual(hashlib.sha256(b"a").hexdigest(), image["sha256"])

    def test_every_json_value_is_valid_structured_content(self) -> None:
        for value in ("null", "true", "1", '"text"', "[]", "{}"):
            with self.subTest(value=value):
                self.assertEqual(
                    value,
                    ToolResult((), structured_content_json=value).structured_content_json,
                )

    def test_high_precision_structured_content_is_context_free(self) -> None:
        value = '{"value":1.23456789012345678901234567890123456789}'
        with localcontext() as context:
            context.prec = 10
            low = ToolResult((), structured_content_json=value)
        with localcontext() as context:
            context.prec = 80
            high = ToolResult((), structured_content_json=value)
        self.assertEqual(value, low.structured_content_json)
        self.assertEqual(low.canonical_json, high.canonical_json)

        first = ToolResult(
            (), structured_content_json='{"value":1.00000000000000000000000000001}'
        )
        second = ToolResult(
            (), structured_content_json='{"value":1.00000000000000000000000000002}'
        )
        self.assertNotEqual(first.result_sha256, second.result_sha256)

        huge = ToolResult((), structured_content_json='{"value":1e1000000}')
        self.assertEqual('{"value":1e1000000}', huge.structured_content_json)

    def test_e2_outcome_matrix_accepts_result_protocol_and_input_required(self) -> None:
        self.assertEqual(64, len(_outcome()))
        self.assertEqual(
            64,
            len(
                _outcome(
                    terminal_state=ToolInvocationState.PROTOCOL_ERROR,
                    result_schema_version=None,
                    digest_kind=ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR,
                    failure_code=ToolFailureCode.RESPONSE_SCHEMA_INVALID,
                    tool_is_error=None,
                    complete_response_item_count=None,
                    protocol_code=-32602,
                    http_status_class=4,
                    upstream_session_id_sha256=SHA_D,
                )
            ),
        )
        self.assertEqual(
            64,
            len(
                _outcome(
                    terminal_state=ToolInvocationState.OUTCOME_UNKNOWN,
                    result_schema_version=None,
                    digest_kind=ToolOutcomeDigestKind.UNSUPPORTED_COMPLETE_RESULT,
                    failure_code=ToolFailureCode.INPUT_REQUIRED_UNSUPPORTED,
                    tool_is_error=None,
                    unknown_reason=ToolUnknownReason.INPUT_REQUIRED_UNSUPPORTED,
                    upstream_session_id_sha256=None,
                )
            ),
        )

    def test_coding_result_without_http_or_jsonrpc_correlation_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            _outcome(http_status_class=None)
        with self.assertRaises(ValidationError):
            _outcome(json_rpc_id_sha256=None)

    def test_none_digest_kind_is_limited_to_predispatch_or_unknown_terminals(self) -> None:
        for terminal_state in (
            ToolInvocationState.SUCCEEDED,
            ToolInvocationState.TOOL_ERROR,
            ToolInvocationState.PROTOCOL_ERROR,
        ):
            with self.subTest(terminal_state=terminal_state):
                with self.assertRaises(ValidationError):
                    _outcome(
                        terminal_state=terminal_state,
                        result_schema_version=None,
                        digest_kind=ToolOutcomeDigestKind.NONE,
                        failure_code=(
                            ToolFailureCode.TOOL_ERROR
                            if terminal_state is ToolInvocationState.TOOL_ERROR
                            else ToolFailureCode.PROTOCOL_ERROR
                            if terminal_state is ToolInvocationState.PROTOCOL_ERROR
                            else None
                        ),
                        tool_is_error=None,
                        complete_response_sha256=None,
                        complete_response_byte_count=None,
                        complete_response_item_count=None,
                        http_status_class=None,
                        json_rpc_id_sha256=None,
                    )


if __name__ == "__main__":
    unittest.main()
