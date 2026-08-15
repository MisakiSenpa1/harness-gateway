from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.storage import SQLiteStorage
from harness_gateway.authority import AuthorityService
from harness_gateway.core.contracts import (
    AuthorityAction,
    AuthorityEvidence,
    AuthorityTime,
    ContainmentAttemptState,
    ContainmentTriggerKind,
    ToolInvocationState,
    authority_evidence_comparison_sha256,
    authority_evidence_id_sha256,
    compute_containment_attempt_sha256,
    compute_containment_head_evidence_sha256,
    compute_containment_outcome_sha256,
    compute_containment_request_sha256,
    compute_containment_restart_scan_sha256,
    compute_containment_selected_head_expiry_proof_sha256,
    compute_containment_trigger_sha256,
    task_capability_grant_facts,
)
from tests import test_tool_storage as _tool_storage_tests


def _revoke_evidence(binding, current_head) -> AuthorityEvidence:
    proposed_grants = ()
    _, _, grants_sha256, grants_count = task_capability_grant_facts(
        proposed_grants
    )
    provider_id = "offline-storage-provider"
    provider_key_id = "offline-storage-key"
    lease_family_id = "22222222-2222-4222-8222-222222222222"
    receipt_id = "99999999-9999-4999-8999-999999999998"
    evidence_issued_at = "2026-08-14T00:00:03.000000Z"
    evidence_expires_at = "2026-08-14T02:00:00.000000Z"
    nonce_sha256 = "9" * 64
    presented_bytes_sha256 = "8" * 64
    evidence_id_sha256 = authority_evidence_id_sha256(
        provider_id=provider_id,
        provider_key_id=provider_key_id,
        action=AuthorityAction.REVOKE,
        lease_family_id=lease_family_id,
        expected_head_transition_sha256=current_head.head_transition_sha256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=grants_sha256,
        proposed_grants_count=grants_count,
        evidence_issued_at=evidence_issued_at,
        evidence_expires_at=evidence_expires_at,
        nonce_sha256=nonce_sha256,
    )
    comparison_sha256 = authority_evidence_comparison_sha256(
        provider_id=provider_id,
        provider_key_id=provider_key_id,
        evidence_id_sha256=evidence_id_sha256,
        nonce_sha256=nonce_sha256,
        presented_bytes_sha256=presented_bytes_sha256,
        action=AuthorityAction.REVOKE,
        lease_family_id=lease_family_id,
        expected_head_transition_sha256=current_head.head_transition_sha256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=grants_sha256,
        proposed_grants_count=grants_count,
        evidence_issued_at=evidence_issued_at,
        evidence_expires_at=evidence_expires_at,
    )
    return AuthorityEvidence(
        provider_id=provider_id,
        provider_key_id=provider_key_id,
        receipt_id=receipt_id,
        action=AuthorityAction.REVOKE,
        lease_family_id=lease_family_id,
        expected_head_transition_sha256=current_head.head_transition_sha256,
        binding=binding,
        proposed_grants=proposed_grants,
        evidence_issued_at=evidence_issued_at,
        evidence_expires_at=evidence_expires_at,
        evidence_id_sha256=evidence_id_sha256,
        nonce_sha256=nonce_sha256,
        presented_bytes_sha256=presented_bytes_sha256,
        presented_receipt_sha256="7" * 64,
        presented_comparison_sha256=comparison_sha256,
    )


class ContainmentStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "harness.db"
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_orphan_containment_request_fails_closed_even_without_fk_checks(self) -> None:
        uuid_values = iter(
            f"00000000-0000-4000-8000-{index:012d}" for index in range(1, 20)
        )
        uuid = lambda: next(uuid_values)
        sha = "a" * 64
        timestamp = "2026-08-14T00:00:00.000000Z"
        columns = (
            "request_id", "request_schema_version", "request_sequence",
            "operation_kind", "operation_id", "operation_state",
            "operation_state_version", "operation_transition_id",
            "operation_transition_sha256", "project_id", "operation_task_id",
            "operation_task_version", "stable_principal_binding_id",
            "principal_binding_hmac_key_id", "principal_binding_hmac_sha256",
            "execution_target_id", "workspace_root_sha256", "dispatch_claim_id",
            "dispatch_claim_sha256", "dispatch_claim_expires_at",
            "capability_lease_family_id", "capability_lease_version_id",
            "capability_lease_sha256", "current_head_kind", "current_head_ordinal",
            "current_head_transition_id", "current_head_transition_sha256",
            "required_grants_json", "required_grants_sha256",
            "required_grants_count", "trigger_kind", "source_fact_kind",
            "source_fact_id", "source_fact_sha256", "trigger_sha256",
            "head_evidence_sha256", "source_now",
            "authority_time_high_water_before", "effective_authority_at",
            "authority_time_high_water_after", "authority_time_version",
            "requested_at", "event_id", "event_sequence",
            "previous_request_sha256", "request_sha256",
        )
        values = (
            uuid(), 1, 1, "tool_invocation", uuid(), "dispatching", 1, uuid(), sha,
            "project", uuid(), 0, "principal", "hmac-key", sha, "offline-local",
            sha, uuid(), sha, "2026-08-14T00:11:00.000000Z", uuid(), uuid(), sha,
            "active", 0, uuid(), sha, "[]", sha, 1, "restart_orphan",
            "restart_scan", uuid(), sha, sha, sha, timestamp, timestamp, timestamp,
            timestamp, 1, timestamp, uuid(), 1, None, sha,
        )
        self.assertEqual(len(columns), len(values))
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            placeholders = ",".join("?" for _ in columns)
            sql = (
                f"INSERT INTO containment_requests ({','.join(columns)}) "
                f"VALUES ({placeholders})"
            )
            with self.assertRaisesRegex(sqlite3.IntegrityError, "canonical invariant"):
                connection.execute(sql, values)
            self.assertEqual(
                0, connection.execute("SELECT count(*) FROM containment_requests").fetchone()[0]
            )

    def test_attempt_family_has_one_row_and_ordinal_zero_constraints(self) -> None:
        with closing(sqlite3.connect(self.database_path)) as connection:
            index_rows = connection.execute(
                "PRAGMA index_list(containment_attempts)"
            ).fetchall()
            unique_names = {str(row[1]) for row in index_rows if int(row[2]) == 1}
            self.assertIn("ux_containment_attempts_request", unique_names)
            trigger_sql = connection.execute(
                """
                SELECT sql FROM sqlite_schema
                WHERE type='trigger' AND name='trg_containment_attempts_insert_guard'
                """
            ).fetchone()[0]
            self.assertIn("NEW.attempt_ordinal <> 0", trigger_sql)


class ContainmentRuntimeTests(unittest.TestCase):
    def _fixture(self):
        fixture = _tool_storage_tests.ToolRepositoryTransactionTests(
            "test_prepare_claim_result_is_atomic_facts_only_and_reopenable"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        return fixture

    @staticmethod
    def _dispatching(fixture, suffix: int = 901):
        invocation_id = f"99999999-9999-4999-8999-{suffix:012d}"
        request = fixture._request(invocation_id)
        prepared, prepared_won = fixture._prepare(request)
        claimed, claim_won = fixture._claim(request, prepared)
        if not prepared_won or not claim_won:
            raise AssertionError("containment fixture did not win prepare/claim")
        return request, claimed

    def test_restart_scan_is_repository_selected_idempotent_and_reopenable(self) -> None:
        fixture = self._fixture()
        request, claimed = self._dispatching(fixture)
        clock = _tool_storage_tests._LockedClock(
            fixture.storage, "2026-08-14T00:00:03.000000Z"
        )

        fixture.storage.reopen_after_uncertain_tool_commit(trusted_clock=clock)

        bound = fixture.storage.read_containment_request(request.invocation_id)
        self.assertIsNotNone(bound)
        containment, attempt = bound
        self.assertEqual(ContainmentTriggerKind.RESTART_ORPHAN, containment.trigger_kind)
        self.assertEqual(request.invocation_id, containment.source_fact_id)
        self.assertIsNone(attempt)
        self.assertEqual(1, clock.calls)
        self.assertEqual([True], clock.lock_states)

        duplicate_clock = _tool_storage_tests._LockedClock(
            fixture.storage, "2026-08-14T00:00:04.000000Z"
        )
        fixture.storage.reopen_after_uncertain_tool_commit(
            trusted_clock=duplicate_clock
        )
        duplicate = fixture.storage.read_containment_request(request.invocation_id)
        self.assertEqual(containment.request_sha256, duplicate[0].request_sha256)
        self.assertEqual(0, duplicate_clock.calls)

        terminal, won = fixture.storage.commit_tool_invocation_result(
            invocation_id=request.invocation_id,
            expected_state_version=claimed.invocation.state_version,
            worker_instance_hmac_sha256="d" * 64,
            worker_nonce=b"n" * 32,
            result_sha256="f" * 64,
            result_byte_count=2,
            result_item_count=1,
            tool_is_error=False,
            trusted_clock=_tool_storage_tests._LockedClock(
                fixture.storage, "2026-08-14T00:00:05.000000Z"
            ),
        )
        self.assertTrue(won)
        self.assertEqual(ToolInvocationState.SUCCEEDED, terminal.invocation.state)
        final = fixture.storage.read_containment_request(request.invocation_id)
        self.assertIsNotNone(final[1])
        self.assertEqual(ContainmentAttemptState.ALREADY_TERMINAL, final[1].state)
        self.assertIsNone(final[1].backend_attempt_claim_sha256)
        fixture.storage.reopen_after_uncertain_tool_commit()


    def test_all_seven_domain_separated_digest_vectors_are_exact(self) -> None:
        authority_time = AuthorityTime(
            "2026-08-14T00:00:03.000000Z",
            "2026-08-14T00:00:02.000000Z",
            "2026-08-14T00:00:03.000000Z",
            "2026-08-14T00:00:03.000000Z",
            4,
        )
        operation_id = "00000000-0000-4000-8000-000000000020"
        operation_transition_id = "00000000-0000-4000-8000-000000000022"
        operation_task_id = "00000000-0000-4000-8000-000000000023"
        claim_id = "00000000-0000-4000-8000-000000000021"
        head_transition_id = "00000000-0000-4000-8000-000000000010"
        family_id = "00000000-0000-4000-8000-000000000011"
        lease_id = "00000000-0000-4000-8000-000000000012"
        request_id = "00000000-0000-4000-8000-000000000030"
        source_id = head_transition_id
        head_sha = compute_containment_head_evidence_sha256(
            current_head_kind="revoked",
            current_head_ordinal=1,
            current_head_transition_id=head_transition_id,
            current_head_transition_sha256="1" * 64,
            capability_lease_family_id=family_id,
            capability_lease_version_id=lease_id,
            capability_lease_sha256="2" * 64,
            required_grants_sha256="3" * 64,
            required_grants_count=1,
            source_fact_kind="authority_transition",
            source_fact_id=source_id,
            source_fact_sha256="1" * 64,
            authority_time_version=4,
        )
        trigger_sha = compute_containment_trigger_sha256(
            trigger_kind="authority_grant_loss",
            source_fact_kind="authority_transition",
            source_fact_id=source_id,
            source_fact_sha256="1" * 64,
            operation_id=operation_id,
            dispatch_claim_id=claim_id,
            dispatch_claim_sha256="4" * 64,
            current_head_transition_id=head_transition_id,
            current_head_transition_sha256="1" * 64,
            authority_time_version=4,
        )
        request_sha = compute_containment_request_sha256(
            request_id=request_id,
            operation_id=operation_id,
            operation_state="dispatching",
            operation_state_version=1,
            operation_transition_id=operation_transition_id,
            operation_transition_sha256="5" * 64,
            project_id="project-a",
            operation_task_id=operation_task_id,
            operation_task_version=2,
            stable_principal_binding_id="principal-a",
            principal_binding_hmac_key_id="hmac-key-1",
            principal_binding_hmac_sha256="6" * 64,
            execution_target_id="offline-local",
            workspace_root_sha256="7" * 64,
            dispatch_claim_id=claim_id,
            dispatch_claim_sha256="4" * 64,
            dispatch_claim_expires_at="2026-08-14T00:11:02.000000Z",
            capability_lease_family_id=family_id,
            capability_lease_version_id=lease_id,
            capability_lease_sha256="2" * 64,
            current_head_kind="revoked",
            current_head_ordinal=1,
            current_head_transition_id=head_transition_id,
            current_head_transition_sha256="1" * 64,
            required_grants_sha256="3" * 64,
            required_grants_count=1,
            trigger_kind="authority_grant_loss",
            source_fact_kind="authority_transition",
            source_fact_id=source_id,
            source_fact_sha256="1" * 64,
            trigger_sha256=trigger_sha,
            head_evidence_sha256=head_sha,
            authority_time=authority_time,
            requested_at=authority_time.effective_authority_at,
        )
        selected_expiry_sha = (
            compute_containment_selected_head_expiry_proof_sha256(
                source_fact_id="00000000-0000-4000-8000-000000000040",
                operation_id=operation_id,
                capability_lease_family_id=family_id,
                capability_lease_version_id=lease_id,
                capability_lease_sha256="2" * 64,
                current_head_kind="active",
                current_head_ordinal=0,
                current_head_transition_id=head_transition_id,
                current_head_transition_sha256="1" * 64,
                authority_time=authority_time,
            )
        )
        restart_sha = compute_containment_restart_scan_sha256(
            invocation_id=operation_id,
            operation_state="dispatching",
            operation_state_version=1,
            operation_transition_id=operation_transition_id,
            operation_transition_sha256="5" * 64,
            dispatch_claim_id=claim_id,
            dispatch_claim_sha256="4" * 64,
            dispatch_claim_expires_at="2026-08-14T00:11:02.000000Z",
            stable_principal_binding_id="principal-a",
            principal_binding_hmac_key_id="hmac-key-1",
            principal_binding_hmac_sha256="6" * 64,
            capability_lease_family_id=family_id,
            capability_lease_version_id=lease_id,
            capability_lease_sha256="2" * 64,
            current_head_transition_id=head_transition_id,
            current_head_transition_sha256="1" * 64,
            source_now=authority_time.source_now,
            authority_time_version=4,
        )
        attempt_id = "00000000-0000-4000-8000-000000000050"
        terminal_id = "00000000-0000-4000-8000-000000000051"
        outcome_sha = compute_containment_outcome_sha256(
            attempt_id=attempt_id,
            request_id=request_id,
            request_sha256=request_sha,
            operation_id=operation_id,
            dispatch_claim_id=claim_id,
            dispatch_claim_sha256="4" * 64,
            state="already_terminal",
            attempted_at="2026-08-14T00:00:05.000000Z",
            backend_attempt_claim_sha256=None,
            terminal_transition_id=terminal_id,
            terminal_outcome_sha256="8" * 64,
        )
        attempt_sha = compute_containment_attempt_sha256(
            attempt_id=attempt_id,
            request_id=request_id,
            request_sha256=request_sha,
            operation_id=operation_id,
            dispatch_claim_id=claim_id,
            dispatch_claim_sha256="4" * 64,
            attempt_ordinal=0,
            backend_attempt_claim_sha256=None,
            state="already_terminal",
            attempted_at="2026-08-14T00:00:05.000000Z",
            terminal_transition_id=terminal_id,
            terminal_outcome_sha256="8" * 64,
            outcome_sha256=outcome_sha,
        )
        self.assertEqual(
            (
                "c0cc652a6d93854b0ce07a4687faa96924a03e40bb8533c782a4ac40a2610bb0",
                "71f965e4f39d119737566dbd8f0fb4b7c6bdd1b553be5fff3d08b0eda77decb0",
                "edd25eec093ebf1218549647fea11ed556aa58e7797b970119b73ddd0238c81c",
                "3b06e7b7c4695f345ccd0c96912906932fb32677839664c0582303ac783ddd83",
                "6c8aa875435757b3725dc7245a1982947885f3d522dddec5d807fbf6023946f8",
                "4d29c1e050e452aacfabd46d9a2974d8a4de81d7d07d71950885fb198c53cbdb",
                "cefd7eae3ef0f177c2d2863dbe59ee77baf2ea0ccf74f34be9dddab12358b597",
            ),
            (
                head_sha,
                trigger_sha,
                request_sha,
                selected_expiry_sha,
                restart_sha,
                outcome_sha,
                attempt_sha,
            ),
        )

    def test_dispatch_claim_expiry_creates_request_without_backend_attempt(self) -> None:
        fixture = self._fixture()
        request, _claimed = self._dispatching(fixture, 902)

        recovered = fixture.storage.recover_expired_tool_invocations(
            trusted_clock=_tool_storage_tests._LockedClock(
                fixture.storage, "2026-08-14T00:11:02.000000Z"
            )
        )

        self.assertEqual(1, len(recovered))
        self.assertEqual(
            ToolInvocationState.OUTCOME_UNKNOWN, recovered[0].invocation.state
        )
        bound = fixture.storage.read_containment_request(request.invocation_id)
        self.assertEqual(
            ContainmentTriggerKind.DISPATCH_CLAIM_EXPIRED,
            bound[0].trigger_kind,
        )
        self.assertIsNone(bound[1])
        fixture.storage.reopen_after_uncertain_tool_commit()

    def test_winning_authority_revoke_contains_live_claim_in_same_transaction(self) -> None:
        fixture = self._fixture()
        request, _claimed = self._dispatching(fixture, 903)
        current = fixture.storage.read_current_task_authority(
            fixture.principal_binding
        )
        self.assertIsNotNone(current)

        receipt = fixture.storage._apply_authority_change(
            _revoke_evidence(fixture.principal_binding, current[1]),
            requested_lease_expires_at=None,
            actor="containment-test",
            trace_id="containment-revoke",
            trusted_clock=_tool_storage_tests._LockedClock(
                fixture.storage, "2026-08-14T00:00:03.000000Z"
            ),
        )

        self.assertEqual(AuthorityAction.REVOKE, receipt.action)
        bound = fixture.storage.read_containment_request(request.invocation_id)
        self.assertEqual(
            ContainmentTriggerKind.AUTHORITY_GRANT_LOSS,
            bound[0].trigger_kind,
        )
        self.assertEqual(receipt.authority_transition_id, bound[0].source_fact_id)
        self.assertIsNone(bound[1])
        fixture.storage.reopen_after_uncertain_tool_commit()

    def test_materialized_authority_expiry_contains_live_claim(self) -> None:
        fixture = self._fixture()
        request, _claimed = self._dispatching(fixture, 904)

        observation = AuthorityService(
            fixture.storage,
            clock=_tool_storage_tests._LockedClock(
                fixture.storage, "2026-08-14T01:00:00.000000Z"
            ),
        ).observe_authority_expiry(
            fixture.principal_binding,
            actor="containment-test",
            trace_id="containment-expiry",
        )

        bound = fixture.storage.read_containment_request(request.invocation_id)
        self.assertEqual(
            ContainmentTriggerKind.AUTHORITY_TIME_EXPIRED,
            bound[0].trigger_kind,
        )
        self.assertEqual(observation.observation_id, bound[0].source_fact_id)
        self.assertIsNone(bound[1])
        fixture.storage.reopen_after_uncertain_tool_commit()


if __name__ == "__main__":
    unittest.main()
