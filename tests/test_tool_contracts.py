from __future__ import annotations

import dataclasses
import unittest

from harness_gateway.core.contracts import (
    AuthorityAction,
    AuthorityResourceKind,
    DISPATCH_CLAIM_SECONDS,
    MAX_DISPATCH_CLAIM_SECONDS,
    MAX_TASK_CAPABILITY_GRANTS,
    TaskCapability,
    TaskCapabilityGrant,
    ToolAuthorizationBlock,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    ToolEffect,
    ToolAdapterId,
    ToolFailureCode,
    ToolInvocationState,
    ToolOutcomeDigestKind,
    ToolUnknownReason,
    ValidationError,
    canonicalize_task_capability_grants,
    classify_authority_change,
    execution_target_resource_sha256,
    dispatch_claim_sha256,
    missing_task_capability_grants,
    operation_task_resource_sha256,
    task_capability_grant_facts,
    task_capability_grants_cover,
    tool_outcome_sha256,
)
from harness_gateway.tools.offline_fake import OfflineFakeBindingProvider


TASK_ID = "00000000-0000-4000-8000-000000000001"
CASE_SENSITIVE_TASK_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TASK_SHA = "d342a915b293b5b7923d3dfde66848a02dd20c939b81f7bc3a71e8390ef01827"
TARGET_SHA = "d1bda997ad943cadaadec1b4c3c872c89138ebe7ac2b9d186a7bdcd3f524bb78"


def _grant(
    capability: TaskCapability = TaskCapability.TASK_READ,
    resource_kind: AuthorityResourceKind = AuthorityResourceKind.OPERATION_TASK,
    digest: str = TASK_SHA,
) -> TaskCapabilityGrant:
    return TaskCapabilityGrant(capability, resource_kind, digest)


class ReplacementToolContractTests(unittest.TestCase):
    def test_failure_vocabulary_and_unknown_pair_are_retained_exactly(self) -> None:
        self.assertEqual(44, len(ToolFailureCode))
        self.assertNotIn("capability_required", tuple(value.value for value in ToolFailureCode))
        self.assertNotIn("authority_unavailable", tuple(value.value for value in ToolFailureCode))
        digest = tool_outcome_sha256(
            invocation_id="11111111-1111-4111-8111-111111111111",
            operation_task_id=TASK_ID,
            terminal_transition_id="22222222-2222-4222-8222-222222222222",
            dispatch_claim_id="33333333-3333-4333-8333-333333333333",
            dispatch_claim_sha256="3" * 64,
            terminal_state=ToolInvocationState.OUTCOME_UNKNOWN,
            result_schema_version=None,
            digest_kind=ToolOutcomeDigestKind.NONE,
            failure_code=ToolFailureCode.SESSION_INVALID,
            tool_is_error=None,
            complete_response_sha256=None,
            complete_response_byte_count=None,
            complete_response_item_count=None,
            untrusted_fragment_sha256=None,
            untrusted_fragment_byte_count=None,
            protocol_code=None,
            unknown_reason=ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH,
            http_status_class=None,
            upstream_session_id_sha256=None,
            json_rpc_id_sha256=None,
            adapter_id=ToolAdapterId.CODING_TOOLS_VPS,
            completed_at="2026-08-14T00:00:00.000000Z",
        )
        self.assertEqual(64, len(digest))
        with self.assertRaises(ValidationError):
            tool_outcome_sha256(
                invocation_id="11111111-1111-4111-8111-111111111111",
                operation_task_id=TASK_ID,
                terminal_transition_id="22222222-2222-4222-8222-222222222222",
                dispatch_claim_id="33333333-3333-4333-8333-333333333333",
                dispatch_claim_sha256="3" * 64,
                terminal_state=ToolInvocationState.OUTCOME_UNKNOWN,
                result_schema_version=None,
                digest_kind=ToolOutcomeDigestKind.NONE,
                failure_code=ToolFailureCode.PROTOCOL_ERROR,
                tool_is_error=None,
                complete_response_sha256=None,
                complete_response_byte_count=None,
                complete_response_item_count=None,
                untrusted_fragment_sha256=None,
                untrusted_fragment_byte_count=None,
                protocol_code=None,
                unknown_reason=ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH,
                http_status_class=None,
                upstream_session_id_sha256=None,
                json_rpc_id_sha256=None,
                adapter_id=ToolAdapterId.CODING_TOOLS_VPS,
                completed_at="2026-08-14T00:00:00.000000Z",
            )

    def test_claim_reader_accepts_future_duration_but_writer_constant_is_660(self) -> None:
        self.assertEqual(660, DISPATCH_CLAIM_SECONDS)
        self.assertEqual(1260, MAX_DISPATCH_CLAIM_SECONDS)
        digest = dispatch_claim_sha256(
            claim_id="33333333-3333-4333-8333-333333333333",
            invocation_id="11111111-1111-4111-8111-111111111111",
            worker_instance_hmac_sha256="1" * 64,
            nonce_sha256="2" * 64,
            claim_seconds=MAX_DISPATCH_CLAIM_SECONDS,
            claimed_at="2026-08-14T00:00:00.000000Z",
            dispatch_claim_expires_at="2026-08-14T00:21:00.000000Z",
            dispatch_transition_id="22222222-2222-4222-8222-222222222222",
            dispatch_transition_sha256="4" * 64,
        )
        self.assertEqual(64, len(digest))
        with self.assertRaises(ValidationError):
            dispatch_claim_sha256(
                claim_id="33333333-3333-4333-8333-333333333333",
                invocation_id="11111111-1111-4111-8111-111111111111",
                worker_instance_hmac_sha256="1" * 64,
                nonce_sha256="2" * 64,
                claim_seconds=MAX_DISPATCH_CLAIM_SECONDS + 1,
                claimed_at="2026-08-14T00:00:00.000000Z",
                dispatch_claim_expires_at="2026-08-14T00:21:01.000000Z",
                dispatch_transition_id="22222222-2222-4222-8222-222222222222",
                dispatch_transition_sha256="4" * 64,
            )

    def test_capability_and_resource_vocabularies_are_closed(self) -> None:
        self.assertEqual(
            (
                "harness.task.read",
                "harness.task.write",
                "coding.workspace.read",
                "coding.workspace.write",
                "coding.git.read",
                "coding.git.write",
                "coding.process.exec",
                "coding.process.session",
                "coding.network.outbound",
            ),
            tuple(value.value for value in TaskCapability),
        )
        self.assertEqual(
            ("operation_task", "execution_target", "workspace_root"),
            tuple(value.value for value in AuthorityResourceKind),
        )

    def test_normative_resource_vectors(self) -> None:
        self.assertEqual(TASK_SHA, operation_task_resource_sha256(TASK_ID))
        self.assertEqual(TARGET_SHA, execution_target_resource_sha256("offline-local"))
        with self.assertRaises(ValidationError):
            operation_task_resource_sha256(CASE_SENSITIVE_TASK_ID.upper())
        with self.assertRaises(ValidationError):
            execution_target_resource_sha256("OFFLINE-local")

    def test_grant_matrix_rejects_wrong_resource_kind(self) -> None:
        with self.assertRaises(ValidationError):
            _grant(resource_kind=AuthorityResourceKind.WORKSPACE_ROOT)
        workspace = _grant(
            TaskCapability.WORKSPACE_READ,
            AuthorityResourceKind.WORKSPACE_ROOT,
            "1" * 64,
        )
        self.assertEqual("coding.workspace.read", workspace.capability.value)

    def test_grants_are_sorted_unique_bounded_and_digest_bound(self) -> None:
        first = _grant()
        second = _grant(TaskCapability.TASK_WRITE)
        grants, text, digest, count = task_capability_grant_facts((first, second))
        self.assertEqual((first, second), grants)
        self.assertEqual(2, count)
        self.assertEqual(64, len(digest))
        self.assertEqual(text, canonicalize_task_capability_grants(grants))
        with self.assertRaises(ValidationError):
            canonicalize_task_capability_grants((second, first))
        with self.assertRaises(ValidationError):
            canonicalize_task_capability_grants((first, first))
        too_many = tuple(
            _grant(digest=f"{index:064x}")
            for index in range(MAX_TASK_CAPABILITY_GRANTS + 1)
        )
        with self.assertRaises(ValidationError):
            canonicalize_task_capability_grants(too_many)

    def test_subset_is_exact_without_implication_or_wildcards(self) -> None:
        read = _grant()
        write = _grant(TaskCapability.TASK_WRITE)
        self.assertTrue(task_capability_grants_cover((read, write), (read,)))
        self.assertFalse(task_capability_grants_cover((write,), (read,)))
        self.assertEqual((read,), missing_task_capability_grants((write,), (read, write)))

    def test_offline_echo_is_the_only_typed_binding(self) -> None:
        provider = OfflineFakeBindingProvider()
        binding = provider.resolve("offline.echo", operation_task_id=TASK_ID)
        self.assertEqual("offline_fake", binding.adapter_id)
        self.assertEqual(ToolEffect.READ_ONLY, binding.effect)
        self.assertEqual("offline-local", binding.execution_target_id)
        self.assertEqual((_grant(),), binding.required_grants)
        self.assertEqual(1, binding.required_grants_count)
        self.assertEqual(64, len(binding.tool_binding_sha256))
        self.assertTrue(dataclasses.is_dataclass(binding))
        with self.assertRaises(Exception):
            provider.resolve("coding.exec", operation_task_id=TASK_ID)

    def test_capability_block_discloses_only_exact_missing_grants(self) -> None:
        missing = (_grant(),)
        block = ToolAuthorizationBlock(
            ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            ToolAuthorizationInternalReason.GRANT_MISSING,
            missing,
        )
        self.assertFalse(block.allowed)
        self.assertEqual(missing, block.missing_grants)
        generic = ToolAuthorizationBlock(
            ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
            ToolAuthorizationInternalReason.AUDIT_FAILURE,
        )
        self.assertEqual((), generic.missing_grants)
        with self.assertRaises(ValidationError):
            ToolAuthorizationBlock(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
                missing,
            )

    def test_authority_change_classifier_is_closed(self) -> None:
        read = (_grant(),)
        read_write = (_grant(), _grant(TaskCapability.TASK_WRITE))
        t1 = "2026-08-14T00:00:00.000000Z"
        t2 = "2026-08-14T00:10:00.000000Z"
        self.assertEqual(AuthorityAction.GRANT, classify_authority_change(read, t1, read_write, t2))
        self.assertEqual(AuthorityAction.RESTRICT, classify_authority_change(read_write, t2, read, t1))
        self.assertEqual(AuthorityAction.RENEW, classify_authority_change(read, t1, read, t2))
        self.assertEqual(AuthorityAction.REPLACE, classify_authority_change(read, t2, read_write, t1))
        with self.assertRaises(ValidationError):
            classify_authority_change(read, t1, read, t1)


if __name__ == "__main__":
    unittest.main()
