from __future__ import annotations

import sqlite3
import hashlib
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.authority import AuthorityService
from harness_gateway.core.contracts import (
    EXPECTED_EMPTY_HEAD_SHA256,
    AuthorityAction,
    AuthorityEvidence,
    ToolFailureCode,
    ToolBrokerError,
    ToolInvocationRequest,
    ToolInvocationState,
    ToolResult,
    ToolTextContent,
    ToolUnknownReason,
    ValidationError,
    authority_evidence_comparison_sha256,
    authority_evidence_id_sha256,
    dispatch_claim_sha256,
    task_capability_grant_facts,
    tool_argument_facts,
    workspace_root_resource_sha256,
)
from harness_gateway.storage import SQLiteStorage
from harness_gateway.tools import (
    OfflineFakeBindingProvider,
    OfflinePrincipalBindingHasher,
    OfflinePrincipalBindingProvider,
)


TASK_ID = "11111111-1111-4111-8111-111111111111"
WORKSPACE_ROOT = "C:/workspace"
AUTHORITY_AT = "2026-08-14T00:00:00.000000Z"
AUTHORITY_EXPIRES_AT = "2026-08-14T02:00:00.000000Z"
LEASE_EXPIRES_AT = "2026-08-14T01:00:00.000000Z"


class _LockedClock:
    def __init__(self, storage: SQLiteStorage, value: str) -> None:
        self.storage = storage
        self.value = value
        self.calls = 0
        self.lock_states: list[bool] = []

    def __call__(self) -> str:
        self.calls += 1
        self.lock_states.append(self.storage._require_connection().in_transaction)
        return self.value


def _authority_evidence(binding, grants) -> AuthorityEvidence:
    _, _, grants_sha256, grants_count = task_capability_grant_facts(grants)
    nonce_sha256 = "a" * 64
    presented_bytes_sha256 = "b" * 64
    evidence_id_sha256 = authority_evidence_id_sha256(
        provider_id="offline-storage-provider",
        provider_key_id="offline-storage-key",
        action=AuthorityAction.ISSUE,
        lease_family_id="22222222-2222-4222-8222-222222222222",
        expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=grants_sha256,
        proposed_grants_count=grants_count,
        evidence_issued_at=AUTHORITY_AT,
        evidence_expires_at=AUTHORITY_EXPIRES_AT,
        nonce_sha256=nonce_sha256,
    )
    comparison_sha256 = authority_evidence_comparison_sha256(
        provider_id="offline-storage-provider",
        provider_key_id="offline-storage-key",
        evidence_id_sha256=evidence_id_sha256,
        nonce_sha256=nonce_sha256,
        presented_bytes_sha256=presented_bytes_sha256,
        action=AuthorityAction.ISSUE,
        lease_family_id="22222222-2222-4222-8222-222222222222",
        expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=grants_sha256,
        proposed_grants_count=grants_count,
        evidence_issued_at=AUTHORITY_AT,
        evidence_expires_at=AUTHORITY_EXPIRES_AT,
    )
    return AuthorityEvidence(
        provider_id="offline-storage-provider",
        provider_key_id="offline-storage-key",
        receipt_id="33333333-3333-4333-8333-333333333333",
        action=AuthorityAction.ISSUE,
        lease_family_id="22222222-2222-4222-8222-222222222222",
        expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
        binding=binding,
        proposed_grants=grants,
        evidence_issued_at=AUTHORITY_AT,
        evidence_expires_at=AUTHORITY_EXPIRES_AT,
        evidence_id_sha256=evidence_id_sha256,
        nonce_sha256=nonce_sha256,
        presented_bytes_sha256=presented_bytes_sha256,
        presented_receipt_sha256="c" * 64,
        presented_comparison_sha256=comparison_sha256,
    )


def _add_seconds(value: object, seconds: object) -> str | None:
    if type(value) is not str or type(seconds) is not int:
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
            tzinfo=timezone.utc
        )
        if parsed.strftime("%Y-%m-%dT%H:%M:%S.%fZ") != value:
            return None
        return (parsed + timedelta(seconds=seconds)).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )
    except (TypeError, ValueError, OverflowError):
        return None


class ToolStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "harness.db"
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_dispatch_claim_trigger_freezes_exact_microsecond_equation(self) -> None:
        claimed_at = "2026-08-14T00:00:00.123456Z"
        expires_at = "2026-08-14T00:11:00.123456Z"
        values = (
            "00000000-0000-4000-8000-000000000001",
            1,
            "00000000-0000-4000-8000-000000000002",
            "a" * 64,
            "b" * 64,
            660,
            claimed_at,
            expires_at,
            None,
            None,
            "00000000-0000-4000-8000-000000000003",
            None,
            None,
            None,
            "c" * 64,
        )
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.create_function(
                "harness_add_seconds", 2, _add_seconds, deterministic=True
            )
            connection.execute("PRAGMA foreign_keys=OFF")
            sql = """
                INSERT INTO tool_dispatch_claims (
                    claim_id, claim_schema_version, invocation_id,
                    worker_instance_hmac_sha256, nonce_sha256, claim_seconds,
                    claimed_at, dispatch_claim_expires_at, released_at,
                    release_kind, dispatch_transition_id, release_transition_id,
                    release_transition_sha256, previous_claim_sha256, claim_sha256
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """
            invalid = list(values)
            invalid[7] = "2026-08-14T00:11:00.123455Z"
            with self.assertRaisesRegex(sqlite3.IntegrityError, "canonical invariant"):
                connection.execute(sql, invalid)
            connection.execute(sql, values)
            for ordinal, seconds in enumerate((1, 1260), start=4):
                compatible = list(values)
                compatible[0] = f"00000000-0000-4000-8000-{ordinal:012d}"
                compatible[2] = f"10000000-0000-4000-8000-{ordinal:012d}"
                compatible[5] = seconds
                compatible[7] = _add_seconds(claimed_at, seconds)
                compatible[10] = f"20000000-0000-4000-8000-{ordinal:012d}"
                compatible[14] = f"{ordinal:x}" * 64
                connection.execute(sql, compatible)
            connection.commit()
            row = connection.execute(
                """
                SELECT claim_seconds, claimed_at, dispatch_claim_expires_at
                FROM tool_dispatch_claims WHERE claim_seconds = 660
                """
            ).fetchone()
            self.assertEqual((660, claimed_at, expires_at), row)
            self.assertEqual(
                [1, 660, 1260],
                [
                    value[0]
                    for value in connection.execute(
                        "SELECT claim_seconds FROM tool_dispatch_claims ORDER BY claim_seconds"
                    ).fetchall()
                ],
            )

    def test_dispatch_claim_release_is_one_time_and_complete(self) -> None:
        claimed_at = "2026-08-14T00:00:00.000000Z"
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.create_function(
                "harness_add_seconds", 2, _add_seconds, deterministic=True
            )
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute(
                """
                INSERT INTO tool_dispatch_claims (
                    claim_id, claim_schema_version, invocation_id,
                    worker_instance_hmac_sha256, nonce_sha256, claim_seconds,
                    claimed_at, dispatch_claim_expires_at, released_at,
                    release_kind, dispatch_transition_id, release_transition_id,
                    release_transition_sha256, previous_claim_sha256, claim_sha256
                ) VALUES (?,?,?, ?,?,?, ?,?,?, ?,?,?, ?,?,?)
                """,
                (
                    "00000000-0000-4000-8000-000000000001", 1,
                    "00000000-0000-4000-8000-000000000002", "a" * 64,
                    "b" * 64, 660, claimed_at,
                    "2026-08-14T00:11:00.000000Z", None, None,
                    "00000000-0000-4000-8000-000000000003", None, None,
                    None, "c" * 64,
                ),
            )
            with self.assertRaisesRegex(sqlite3.IntegrityError, "canonical invariant"):
                connection.execute(
                    "UPDATE tool_dispatch_claims SET released_at=? WHERE claim_id=?",
                    (
                        "2026-08-14T00:00:01.000000Z",
                        "00000000-0000-4000-8000-000000000001",
                    ),
                )

    def test_dispatch_claim_reader_accepts_frozen_compatibility_window(self) -> None:
        claimed_at = "2026-08-14T00:00:00.000000Z"
        transition_id = "00000000-0000-4000-8000-000000000003"
        transition_sha256 = "e" * 64
        for ordinal, seconds in enumerate((1, 660, 1260), start=1):
            claim_id = f"00000000-0000-4000-8000-{ordinal:012d}"
            invocation_id = f"10000000-0000-4000-8000-{ordinal:012d}"
            expires_at = _add_seconds(claimed_at, seconds)
            assert expires_at is not None
            claim_sha256 = dispatch_claim_sha256(
                claim_id=claim_id,
                invocation_id=invocation_id,
                worker_instance_hmac_sha256="a" * 64,
                nonce_sha256="b" * 64,
                claim_seconds=seconds,
                claimed_at=claimed_at,
                dispatch_claim_expires_at=expires_at,
                dispatch_transition_id=transition_id,
                dispatch_transition_sha256=transition_sha256,
            )
            with closing(sqlite3.connect(":memory:")) as connection:
                connection.row_factory = sqlite3.Row
                row = connection.execute(
                    """
                    SELECT ? AS claim_id, 1 AS claim_schema_version,
                           ? AS invocation_id, ? AS worker_instance_hmac_sha256,
                           ? AS nonce_sha256, ? AS claim_seconds,
                           ? AS claimed_at, ? AS dispatch_claim_expires_at,
                           NULL AS released_at, NULL AS release_kind,
                           ? AS dispatch_transition_id,
                           NULL AS release_transition_id,
                           NULL AS release_transition_sha256,
                           NULL AS previous_claim_sha256, ? AS claim_sha256,
                           ? AS dispatch_transition_sha256
                    """,
                    (
                        claim_id,
                        invocation_id,
                        "a" * 64,
                        "b" * 64,
                        seconds,
                        claimed_at,
                        expires_at,
                        transition_id,
                        claim_sha256,
                        transition_sha256,
                    ),
                ).fetchone()
                claim = SQLiteStorage._schema7_dispatch_claim_from_row(row)
            self.assertEqual(seconds, claim.claim_seconds)
            self.assertEqual(expires_at, claim.dispatch_claim_expires_at)


class ToolRepositoryTransactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "harness.db"
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        self.addCleanup(self.temporary_directory.cleanup)
        self.addCleanup(self.storage.close)
        connection = self.storage._require_connection()
        connection.execute(
            """
            INSERT INTO tasks (
                task_id, workspace_root, title, objective, parent_task_id,
                status, version, created_at, updated_at
            ) VALUES (?,?,?,?,NULL,'active',0,?,?)
            """,
            (
                TASK_ID,
                WORKSPACE_ROOT,
                "Tool repository transaction fixture",
                "Exercise the complete facts-only Tool lifecycle",
                AUTHORITY_AT,
                AUTHORITY_AT,
            ),
        )
        connection.commit()
        self.principal_hasher = OfflinePrincipalBindingHasher()
        self.principal_provider = OfflinePrincipalBindingProvider(
            workspace_root_sha256=workspace_root_resource_sha256(WORKSPACE_ROOT),
            principal_hasher=self.principal_hasher,
        )
        self.principal_binding = self.principal_provider.binding_for(TASK_ID)
        self.binding_provider = OfflineFakeBindingProvider()
        self.binding = self.binding_provider.resolve(
            "offline.echo", operation_task_id=TASK_ID
        )
        issue_clock = _LockedClock(self.storage, AUTHORITY_AT)
        receipt = self.storage._apply_authority_change(
            _authority_evidence(
                self.principal_binding, self.binding.required_grants
            ),
            requested_lease_expires_at=LEASE_EXPIRES_AT,
            actor="authority-fixture",
            trace_id="authority-fixture-trace",
            trusted_clock=issue_clock,
        )
        self.assertEqual("33333333-3333-4333-8333-333333333333", receipt.receipt_id)
        self.assertEqual([True], issue_clock.lock_states)

    @staticmethod
    def _request(invocation_id: str, marker: str = "sensitive-marker") -> ToolInvocationRequest:
        return ToolInvocationRequest(
            invocation_id=invocation_id,
            operation_task_id=TASK_ID,
            tool_name="offline.echo",
            arguments_json='{"message":"' + marker + '"}',
            actor="tool-fixture",
            trace_id="tool-fixture-trace",
            deadline_at="2026-08-14T01:00:00.000000Z",
        )

    def _authority_callback(self, phase: str, timestamp: str):
        return self._authority_callback_for(self.storage, phase, timestamp)

    def _authority_callback_for(
        self,
        storage: SQLiteStorage,
        phase: str,
        timestamp: str,
    ):
        clock = _LockedClock(storage, timestamp)
        service = AuthorityService(
            storage,
            clock=clock,
            principal_binding_resolver=self.principal_provider.binding_for,
        )
        callback = (
            service.authorize_prepare
            if phase == "prepare"
            else service.authorize_dispatch
        )
        return clock, callback

    def _prepare_on_storage(
        self,
        storage: SQLiteStorage,
        request: ToolInvocationRequest,
        timestamp: str,
    ):
        _, argument_sha256, argument_bytes, argument_items = tool_argument_facts(
            request.arguments_json
        )
        clock, authorize = self._authority_callback_for(
            storage, "prepare", timestamp
        )
        result = storage.prepare_tool_invocation(
            request=request,
            binding=self.binding,
            arguments_sha256=argument_sha256,
            arguments_byte_count=argument_bytes,
            arguments_item_count=argument_items,
            authorize=authorize,
            admit=lambda **_kwargs: None,
            trusted_clock=clock,
            principal_binding=self.principal_binding,
            principal_binding_hmac_key_id=self.principal_hasher.active_key_id,
            principal_binding_hmac_sha256=self.principal_hasher.digest(
                self.principal_binding,
                key_id=self.principal_hasher.active_key_id,
            ),
        )
        return result, clock

    def _claim_on_storage(
        self,
        storage: SQLiteStorage,
        request: ToolInvocationRequest,
        prepared,
        timestamp: str,
        *,
        worker_instance_hmac_sha256: str,
        worker_nonce: bytes,
    ):
        clock, authorize = self._authority_callback_for(
            storage, "dispatch", timestamp
        )
        result = storage.claim_tool_invocation_dispatch(
            invocation_id=request.invocation_id,
            expected_state_version=prepared.invocation.state_version,
            request=request,
            binding=self.binding,
            authorize=authorize,
            admit=lambda **_kwargs: None,
            trusted_clock=clock,
            worker_instance_hmac_sha256=worker_instance_hmac_sha256,
            worker_nonce=worker_nonce,
            principal_binding=self.principal_binding,
            principal_binding_hmac_key_id=self.principal_hasher.active_key_id,
            principal_binding_hmac_sha256=self.principal_hasher.digest(
                self.principal_binding,
                key_id=self.principal_hasher.active_key_id,
            ),
        )
        return result, clock

    def _prepare(
        self,
        request: ToolInvocationRequest,
        timestamp: str = "2026-08-14T00:00:01.000000Z",
        *,
        admit=None,
    ):
        _, argument_sha256, argument_bytes, argument_items = tool_argument_facts(
            request.arguments_json
        )
        clock, authorize = self._authority_callback("prepare", timestamp)
        admission_states: list[bool] = []

        def default_admit(**_kwargs: object):
            admission_states.append(
                self.storage._require_connection().in_transaction
            )
            return None

        result = self.storage.prepare_tool_invocation(
            request=request,
            binding=self.binding,
            arguments_sha256=argument_sha256,
            arguments_byte_count=argument_bytes,
            arguments_item_count=argument_items,
            authorize=authorize,
            admit=default_admit if admit is None else admit,
            trusted_clock=clock,
            principal_binding=self.principal_binding,
            principal_binding_hmac_key_id=self.principal_hasher.active_key_id,
            principal_binding_hmac_sha256=self.principal_hasher.digest(
                self.principal_binding,
                key_id=self.principal_hasher.active_key_id,
            ),
        )
        created = isinstance(result, tuple) and len(result) == 2 and result[1] is True
        self.assertEqual(1 if created else 0, clock.calls)
        self.assertEqual([True] if created else [], clock.lock_states)
        if admit is None:
            self.assertEqual([True] if created else [], admission_states)
        return result

    def _claim(
        self,
        request: ToolInvocationRequest,
        prepared,
        timestamp: str = "2026-08-14T00:00:02.000000Z",
    ):
        clock, authorize = self._authority_callback("dispatch", timestamp)
        admission_states: list[bool] = []

        def admit(**_kwargs: object):
            admission_states.append(
                self.storage._require_connection().in_transaction
            )
            return None

        result = self.storage.claim_tool_invocation_dispatch(
            invocation_id=request.invocation_id,
            expected_state_version=prepared.invocation.state_version,
            request=request,
            binding=self.binding,
            authorize=authorize,
            admit=admit,
            trusted_clock=clock,
            worker_instance_hmac_sha256="d" * 64,
            worker_nonce=b"n" * 32,
            principal_binding=self.principal_binding,
            principal_binding_hmac_key_id=self.principal_hasher.active_key_id,
            principal_binding_hmac_sha256=self.principal_hasher.digest(
                self.principal_binding,
                key_id=self.principal_hasher.active_key_id,
            ),
        )
        self.assertEqual(1, clock.calls)
        self.assertEqual([True], clock.lock_states)
        self.assertEqual([True], admission_states)
        return result

    def _tool_fact_counts(self) -> tuple[int, ...]:
        row = self.storage._require_connection().execute(
            """
            SELECT
              (SELECT count(*) FROM harness_events
               WHERE event_type = 'tool.invocation_transitioned'),
              (SELECT count(*) FROM task_authorization_decisions),
              (SELECT count(*) FROM tool_admission_decisions),
              (SELECT count(*) FROM tool_invocations),
              (SELECT count(*) FROM tool_invocation_transitions),
              (SELECT count(*) FROM tool_invocation_outcomes),
              (SELECT count(*) FROM tool_dispatch_claims)
            """
        ).fetchone()
        assert row is not None
        return tuple(int(value) for value in row)

    def test_two_handles_serialize_same_prepare_and_dispatch_claim_races(
        self,
    ) -> None:
        competitor = SQLiteStorage(self.database_path)
        competitor.initialize()
        self.addCleanup(competitor.close)
        request = self._request("dddddddd-dddd-4ddd-8ddd-dddddddddddd")

        (prepared, created), winner_prepare_clock = self._prepare_on_storage(
            self.storage,
            request,
            "2026-08-14T00:00:01.000000Z",
        )
        self.assertTrue(created)
        self.assertEqual([True], winner_prepare_clock.lock_states)

        (duplicate, duplicate_created), loser_prepare_clock = (
            self._prepare_on_storage(
                competitor,
                request,
                "2026-08-14T00:00:01.000001Z",
            )
        )
        self.assertFalse(duplicate_created)
        self.assertEqual(prepared, duplicate)
        self.assertEqual(0, loser_prepare_clock.calls)

        (claimed, won), winner_claim_clock = self._claim_on_storage(
            self.storage,
            request,
            prepared,
            "2026-08-14T00:00:02.000000Z",
            worker_instance_hmac_sha256="d" * 64,
            worker_nonce=b"n" * 32,
        )
        self.assertTrue(won)
        self.assertEqual([True], winner_claim_clock.lock_states)

        (lost_claim, loser_won), loser_claim_clock = self._claim_on_storage(
            competitor,
            request,
            prepared,
            "2026-08-14T00:00:02.000001Z",
            worker_instance_hmac_sha256="e" * 64,
            worker_nonce=b"m" * 32,
        )
        self.assertFalse(loser_won)
        self.assertEqual(claimed, lost_claim)
        self.assertEqual(0, loser_claim_clock.calls)
        self.assertEqual(
            claimed,
            competitor.read_tool_invocation(request.invocation_id),
        )

        row = self.storage._require_connection().execute(
            """
            SELECT
              (SELECT count(*) FROM tool_invocations WHERE invocation_id=?),
              (SELECT count(*) FROM tool_dispatch_claims WHERE invocation_id=?),
              (SELECT count(*) FROM tool_invocation_transitions
               WHERE invocation_id=?),
              (SELECT count(*) FROM task_authorization_decisions
               WHERE invocation_id=?),
              (SELECT count(*) FROM tool_admission_decisions
               WHERE invocation_id=?)
            """,
            (request.invocation_id,) * 5,
        ).fetchone()
        self.assertEqual((1, 1, 2, 2, 2), tuple(row))

    def test_worker_terminal_obeys_strict_half_open_dispatch_claim_fence(
        self,
    ) -> None:
        result = ToolResult(
            content=(ToolTextContent("half-open-result"),),
            is_error=False,
        )
        before_request = self._request("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
        before_prepared, _ = self._prepare(
            before_request, "2026-08-14T00:00:01.000000Z"
        )
        before_claimed, _ = self._claim(
            before_request,
            before_prepared,
            "2026-08-14T00:00:02.000000Z",
        )
        before_clock = _LockedClock(
            self.storage, "2026-08-14T00:11:01.999999Z"
        )
        before_terminal, before_committed = (
            self.storage.commit_tool_invocation_result(
                invocation_id=before_request.invocation_id,
                expected_state_version=before_claimed.invocation.state_version,
                worker_instance_hmac_sha256="d" * 64,
                worker_nonce=b"n" * 32,
                result_sha256=result.result_sha256,
                result_byte_count=result.byte_count,
                result_item_count=result.item_count,
                tool_is_error=result.is_error,
                trusted_clock=before_clock,
            )
        )
        self.assertTrue(before_committed)
        self.assertIs(
            ToolInvocationState.SUCCEEDED,
            before_terminal.invocation.state,
        )

        equality_request = self._request(
            "ffffffff-ffff-4fff-8fff-ffffffffffff"
        )
        equality_prepared, _ = self._prepare(
            equality_request, "2026-08-14T00:11:02.000000Z"
        )
        equality_claimed, _ = self._claim(
            equality_request,
            equality_prepared,
            "2026-08-14T00:11:03.000000Z",
        )
        equality_clock = _LockedClock(
            self.storage, "2026-08-14T00:22:03.000000Z"
        )
        equality_terminal, equality_committed = (
            self.storage.commit_tool_invocation_result(
                invocation_id=equality_request.invocation_id,
                expected_state_version=equality_claimed.invocation.state_version,
                worker_instance_hmac_sha256="d" * 64,
                worker_nonce=b"n" * 32,
                result_sha256=result.result_sha256,
                result_byte_count=result.byte_count,
                result_item_count=result.item_count,
                tool_is_error=result.is_error,
                trusted_clock=equality_clock,
            )
        )
        self.assertFalse(equality_committed)
        self.assertIs(
            ToolInvocationState.OUTCOME_UNKNOWN,
            equality_terminal.invocation.state,
        )
        assert equality_terminal.outcome is not None
        self.assertIs(
            ToolUnknownReason.DISPATCH_CLAIM_EXPIRED,
            equality_terminal.outcome.unknown_reason,
        )
        self.assertEqual([True], equality_clock.lock_states)

    def test_recovery_wins_at_expiry_equality_and_late_worker_reads_terminal(
        self,
    ) -> None:
        competitor = SQLiteStorage(self.database_path)
        competitor.initialize()
        self.addCleanup(competitor.close)
        request = self._request("12121212-1212-4212-8212-121212121212")
        prepared, _ = self._prepare(request, "2026-08-14T00:00:01.000000Z")
        claimed, _ = self._claim(
            request, prepared, "2026-08-14T00:00:02.000000Z"
        )
        recovery_clock = _LockedClock(
            competitor, "2026-08-14T00:11:02.000000Z"
        )
        recovered = competitor.recover_expired_tool_invocations(
            trusted_clock=recovery_clock,
            limit=1,
        )
        self.assertEqual(1, len(recovered))
        self.assertIs(
            ToolInvocationState.OUTCOME_UNKNOWN,
            recovered[0].invocation.state,
        )

        result = ToolResult(
            content=(ToolTextContent("late-result"),),
            is_error=False,
        )

        def forbidden_clock() -> str:
            raise AssertionError("late worker reread reached trusted clock")

        late, committed = self.storage.commit_tool_invocation_result(
            invocation_id=request.invocation_id,
            expected_state_version=claimed.invocation.state_version,
            worker_instance_hmac_sha256="d" * 64,
            worker_nonce=b"n" * 32,
            result_sha256=result.result_sha256,
            result_byte_count=result.byte_count,
            result_item_count=result.item_count,
            tool_is_error=result.is_error,
            trusted_clock=forbidden_clock,
        )
        self.assertFalse(committed)
        self.assertEqual(recovered[0], late)
        self.assertEqual([True], recovery_clock.lock_states)

    def test_wrong_worker_owner_and_nonce_are_fenced_before_clock(self) -> None:
        request = self._request("13131313-1313-4313-8313-131313131313")
        prepared, _ = self._prepare(request)
        claimed, _ = self._claim(request, prepared)
        result = ToolResult(
            content=(ToolTextContent("owner-result"),),
            is_error=False,
        )
        attempted_clock_calls = 0

        def forbidden_clock() -> str:
            nonlocal attempted_clock_calls
            attempted_clock_calls += 1
            raise AssertionError("fenced worker reached trusted clock")

        cases = (
            ("e" * 64, b"n" * 32),
            ("d" * 64, b"wrong-nonce" * 3),
        )
        for owner, nonce in cases:
            with self.subTest(owner=owner, nonce=nonce):
                with self.assertRaises(ToolBrokerError) as raised:
                    self.storage.commit_tool_invocation_result(
                        invocation_id=request.invocation_id,
                        expected_state_version=claimed.invocation.state_version,
                        worker_instance_hmac_sha256=owner,
                        worker_nonce=nonce,
                        result_sha256=result.result_sha256,
                        result_byte_count=result.byte_count,
                        result_item_count=result.item_count,
                        tool_is_error=result.is_error,
                        trusted_clock=forbidden_clock,
                    )
                self.assertIs(
                    ToolFailureCode.CONCURRENCY_CONFLICT,
                    raised.exception.code,
                )
        self.assertEqual(0, attempted_clock_calls)
        durable = self.storage.read_tool_invocation(request.invocation_id)
        assert durable is not None
        self.assertIs(ToolInvocationState.DISPATCHING, durable.invocation.state)
        claim_row = self.storage._require_connection().execute(
            """
            SELECT released_at, release_kind
            FROM tool_dispatch_claims WHERE invocation_id=?
            """,
            (request.invocation_id,),
        ).fetchone()
        self.assertEqual((None, None), tuple(claim_row))
        self.assertEqual(
            0,
            self.storage._require_connection().execute(
                "SELECT count(*) FROM tool_invocation_outcomes WHERE invocation_id=?",
                (request.invocation_id,),
            ).fetchone()[0],
        )

    def test_prepare_rolls_back_at_event_and_transition_insert_points(
        self,
    ) -> None:
        connection = self.storage._require_connection()
        injection_points = (
            ("harness_events", "event"),
            ("tool_invocation_transitions", "transition"),
        )
        for ordinal, (table, label) in enumerate(injection_points, start=1):
            request = self._request(
                f"14141414-1414-4414-8414-{ordinal:012d}"
            )
            trigger_name = f"inject_tool_prepare_{label}"
            connection.execute(
                f"""
                CREATE TEMP TRIGGER {trigger_name}
                BEFORE INSERT ON main.{table}
                BEGIN SELECT RAISE(ABORT, 'injected {label} failure'); END
                """
            )
            before_counts = self._tool_fact_counts()
            before_time = self.storage.read_authority_time_high_water()
            try:
                with self.assertRaises(ToolBrokerError) as raised:
                    self._prepare_on_storage(
                        self.storage,
                        request,
                        "2026-08-14T00:00:01.000000Z",
                    )
                self.assertIs(
                    ToolFailureCode.CONCURRENCY_CONFLICT,
                    raised.exception.code,
                )
            finally:
                connection.execute(f"DROP TRIGGER temp.{trigger_name}")
            self.assertIsNone(
                self.storage.read_tool_invocation(request.invocation_id)
            )
            self.assertEqual(before_counts, self._tool_fact_counts())
            self.assertEqual(
                before_time,
                self.storage.read_authority_time_high_water(),
            )

    def test_claim_and_outcome_insert_failures_roll_back_complete_edges(
        self,
    ) -> None:
        connection = self.storage._require_connection()
        request = self._request("15151515-1515-4515-8515-151515151515")
        prepared, _ = self._prepare(request)
        before_claim_counts = self._tool_fact_counts()
        before_claim_time = self.storage.read_authority_time_high_water()
        connection.execute(
            """
            CREATE TEMP TRIGGER inject_tool_claim
            BEFORE INSERT ON main.tool_dispatch_claims
            BEGIN SELECT RAISE(ABORT, 'injected claim failure'); END
            """
        )
        try:
            with self.assertRaises(ToolBrokerError) as raised:
                self._claim_on_storage(
                    self.storage,
                    request,
                    prepared,
                    "2026-08-14T00:00:02.000000Z",
                    worker_instance_hmac_sha256="d" * 64,
                    worker_nonce=b"n" * 32,
                )
            self.assertIs(
                ToolFailureCode.CONCURRENCY_CONFLICT,
                raised.exception.code,
            )
        finally:
            connection.execute("DROP TRIGGER temp.inject_tool_claim")
        self.assertEqual(before_claim_counts, self._tool_fact_counts())
        self.assertEqual(
            before_claim_time,
            self.storage.read_authority_time_high_water(),
        )
        after_failed_claim = self.storage.read_tool_invocation(request.invocation_id)
        assert after_failed_claim is not None
        self.assertIs(ToolInvocationState.PREPARED, after_failed_claim.invocation.state)

        (claimed, won), _ = self._claim_on_storage(
            self.storage,
            request,
            prepared,
            "2026-08-14T00:00:02.000000Z",
            worker_instance_hmac_sha256="d" * 64,
            worker_nonce=b"n" * 32,
        )
        self.assertTrue(won)
        before_outcome_counts = self._tool_fact_counts()
        before_outcome_time = self.storage.read_authority_time_high_water()
        result = ToolResult(
            content=(ToolTextContent("rollback-result"),),
            is_error=False,
        )
        connection.execute(
            """
            CREATE TEMP TRIGGER inject_tool_outcome
            BEFORE INSERT ON main.tool_invocation_outcomes
            BEGIN SELECT RAISE(ABORT, 'injected outcome failure'); END
            """
        )
        try:
            with self.assertRaises(ToolBrokerError) as raised:
                self.storage.commit_tool_invocation_result(
                    invocation_id=request.invocation_id,
                    expected_state_version=claimed.invocation.state_version,
                    worker_instance_hmac_sha256="d" * 64,
                    worker_nonce=b"n" * 32,
                    result_sha256=result.result_sha256,
                    result_byte_count=result.byte_count,
                    result_item_count=result.item_count,
                    tool_is_error=result.is_error,
                    trusted_clock=_LockedClock(
                        self.storage, "2026-08-14T00:00:03.000000Z"
                    ),
                )
            self.assertIs(
                ToolFailureCode.CONCURRENCY_CONFLICT,
                raised.exception.code,
            )
        finally:
            connection.execute("DROP TRIGGER temp.inject_tool_outcome")
        self.assertEqual(before_outcome_counts, self._tool_fact_counts())
        self.assertEqual(
            before_outcome_time,
            self.storage.read_authority_time_high_water(),
        )
        after_failed_outcome = self.storage.read_tool_invocation(
            request.invocation_id
        )
        assert after_failed_outcome is not None
        self.assertIs(
            ToolInvocationState.DISPATCHING,
            after_failed_outcome.invocation.state,
        )
        claim_row = connection.execute(
            """
            SELECT released_at, release_kind
            FROM tool_dispatch_claims WHERE invocation_id=?
            """,
            (request.invocation_id,),
        ).fetchone()
        self.assertEqual((None, None), tuple(claim_row))

    def test_prepare_claim_result_is_atomic_facts_only_and_reopenable(self) -> None:
        request = self._request("44444444-4444-4444-8444-444444444444")
        prepared, created = self._prepare(request)
        self.assertTrue(created)
        self.assertIs(ToolInvocationState.PREPARED, prepared.invocation.state)
        duplicate, duplicate_created = self._prepare(request)
        self.assertFalse(duplicate_created)
        self.assertEqual(prepared, duplicate)

        claimed, won = self._claim(request, prepared)
        self.assertTrue(won)
        self.assertIs(ToolInvocationState.DISPATCHING, claimed.invocation.state)
        result = ToolResult(
            content=(ToolTextContent("adapter-result-marker"),),
            is_error=False,
        )

        def wrong_owner_clock() -> str:
            raise AssertionError("wrong claim owner reached the trusted clock")

        with self.assertRaises(ToolBrokerError) as raised:
            self.storage.commit_tool_invocation_result(
                invocation_id=request.invocation_id,
                expected_state_version=claimed.invocation.state_version,
                worker_instance_hmac_sha256="d" * 64,
                worker_nonce=b"wrong-owner-nonce" * 2,
                result_sha256=result.result_sha256,
                result_byte_count=result.byte_count,
                result_item_count=result.item_count,
                tool_is_error=result.is_error,
                trusted_clock=wrong_owner_clock,
            )
        self.assertIs(ToolFailureCode.CONCURRENCY_CONFLICT, raised.exception.code)
        still_dispatching = self.storage.read_tool_invocation(request.invocation_id)
        assert still_dispatching is not None
        self.assertIs(
            ToolInvocationState.DISPATCHING,
            still_dispatching.invocation.state,
        )
        terminal_clock = _LockedClock(
            self.storage, "2026-08-14T00:00:03.000000Z"
        )
        before_terminal = self.storage.read_authority_time_high_water()
        terminal, committed = self.storage.commit_tool_invocation_result(
            invocation_id=request.invocation_id,
            expected_state_version=claimed.invocation.state_version,
            worker_instance_hmac_sha256="d" * 64,
            worker_nonce=b"n" * 32,
            result_sha256=result.result_sha256,
            result_byte_count=result.byte_count,
            result_item_count=result.item_count,
            tool_is_error=result.is_error,
            trusted_clock=terminal_clock,
        )
        self.assertTrue(committed)
        self.assertEqual([True], terminal_clock.lock_states)
        after_terminal = self.storage.read_authority_time_high_water()
        self.assertEqual(before_terminal[1] + 1, after_terminal[1])
        self.assertIs(ToolInvocationState.SUCCEEDED, terminal.invocation.state)
        self.assertFalse(terminal.result_available)
        assert terminal.outcome is not None
        self.assertEqual(result.result_sha256, terminal.outcome.complete_response_sha256)
        claim_row = self.storage._require_connection().execute(
            "SELECT released_at, release_kind FROM tool_dispatch_claims WHERE invocation_id=?",
            (request.invocation_id,),
        ).fetchone()
        self.assertEqual(
            ("2026-08-14T00:00:03.000000Z", "worker_result"),
            tuple(claim_row),
        )
        terminal_fact = self.storage._require_connection().execute(
            """
            SELECT transition.transition_id, transition.transition_sha256,
                   transition.claim_source_now,
                   transition.claim_high_water_before,
                   transition.claim_effective_at,
                   transition.claim_high_water_after,
                   transition.claim_authority_time_version,
                   high_water.last_fact_kind, high_water.last_fact_id,
                   high_water.last_fact_sha256, high_water.version
            FROM tool_invocation_transitions AS transition
            JOIN authority_time_high_water AS high_water ON high_water.singleton=1
            WHERE transition.invocation_id=? AND transition.ordinal=2
            """,
            (request.invocation_id,),
        ).fetchone()
        self.assertEqual("2026-08-14T00:00:03.000000Z", terminal_fact["claim_source_now"])
        self.assertEqual(before_terminal[0], terminal_fact["claim_high_water_before"])
        self.assertEqual(after_terminal[0], terminal_fact["claim_effective_at"])
        self.assertEqual(after_terminal[0], terminal_fact["claim_high_water_after"])
        self.assertEqual(after_terminal[1], terminal_fact["claim_authority_time_version"])
        self.assertEqual("tool_transition", terminal_fact["last_fact_kind"])
        self.assertEqual(terminal_fact["transition_id"], terminal_fact["last_fact_id"])
        self.assertEqual(
            terminal_fact["transition_sha256"], terminal_fact["last_fact_sha256"]
        )
        self.assertEqual(after_terminal[1], terminal_fact["version"])

        def forbidden_clock() -> str:
            raise AssertionError("terminal read-first called the trusted clock")

        duplicate_terminal, duplicate_committed = (
            self.storage.commit_tool_invocation_result(
                invocation_id=request.invocation_id,
                expected_state_version=claimed.invocation.state_version,
                worker_instance_hmac_sha256="d" * 64,
                worker_nonce=b"n" * 32,
                result_sha256=result.result_sha256,
                result_byte_count=result.byte_count,
                result_item_count=result.item_count,
                tool_is_error=result.is_error,
                trusted_clock=forbidden_clock,
            )
        )
        self.assertFalse(duplicate_committed)
        self.assertEqual(terminal, duplicate_terminal)
        self.storage.reopen_after_uncertain_tool_commit()
        self.assertEqual(terminal, self.storage.read_tool_invocation(request.invocation_id))
        self.storage.close()
        database_bytes = self.database_path.read_bytes()
        self.assertNotIn(b"sensitive-marker", database_bytes)
        self.assertNotIn(b"adapter-result-marker", database_bytes)
        self.storage.initialize()

    def test_unknown_and_claim_expiry_are_one_time_terminal_outcomes(self) -> None:
        request = self._request("55555555-5555-4555-8555-555555555555")
        prepared, _ = self._prepare(request)
        claimed, _ = self._claim(request, prepared)
        unknown_clock = _LockedClock(
            self.storage, "2026-08-14T00:00:03.000000Z"
        )
        unknown, committed = self.storage.commit_tool_invocation_unknown(
            invocation_id=request.invocation_id,
            expected_state_version=claimed.invocation.state_version,
            worker_instance_hmac_sha256="d" * 64,
            worker_nonce=b"n" * 32,
            unknown_reason=ToolUnknownReason.RESPONSE_TIMEOUT,
            failure_code=ToolFailureCode.PROTOCOL_ERROR,
            trusted_clock=unknown_clock,
        )
        self.assertTrue(committed)
        self.assertIs(ToolInvocationState.OUTCOME_UNKNOWN, unknown.invocation.state)
        assert unknown.outcome is not None
        self.assertIs(ToolUnknownReason.RESPONSE_TIMEOUT, unknown.outcome.unknown_reason)

        second = self._request("66666666-6666-4666-8666-666666666666")
        second_prepared, _ = self._prepare(
            second, "2026-08-14T00:00:04.000000Z"
        )
        second_claimed, _ = self._claim(
            second, second_prepared, "2026-08-14T00:00:05.000000Z"
        )
        recovery_clock = _LockedClock(
            self.storage, "2026-08-14T00:11:05.000000Z"
        )
        recovered = self.storage.recover_expired_tool_invocations(
            trusted_clock=recovery_clock, limit=1
        )
        self.assertEqual(1, len(recovered))
        self.assertIs(
            ToolInvocationState.OUTCOME_UNKNOWN, recovered[0].invocation.state
        )
        assert recovered[0].outcome is not None
        self.assertIs(
            ToolUnknownReason.DISPATCH_CLAIM_EXPIRED,
            recovered[0].outcome.unknown_reason,
        )
        self.assertEqual([True], recovery_clock.lock_states)
        self.assertEqual(
            second_claimed.invocation.invocation_id,
            recovered[0].invocation.invocation_id,
        )
        session_request = self._request(
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        )
        session_prepared, _ = self._prepare(
            session_request, "2026-08-14T00:11:06.000000Z"
        )
        session_claimed, _ = self._claim(
            session_request,
            session_prepared,
            "2026-08-14T00:11:07.000000Z",
        )
        session_clock = _LockedClock(
            self.storage, "2026-08-14T00:11:08.000000Z"
        )
        session_unknown, session_committed = (
            self.storage.commit_tool_invocation_unknown(
                invocation_id=session_request.invocation_id,
                expected_state_version=session_claimed.invocation.state_version,
                worker_instance_hmac_sha256="d" * 64,
                worker_nonce=b"n" * 32,
                unknown_reason=ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH,
                failure_code=ToolFailureCode.SESSION_INVALID,
                trusted_clock=session_clock,
            )
        )
        self.assertTrue(session_committed)
        assert session_unknown.outcome is not None
        self.assertIs(
            ToolFailureCode.SESSION_INVALID,
            session_unknown.outcome.failure_code,
        )
        self.assertIs(
            ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH,
            session_unknown.outcome.unknown_reason,
        )
        self.storage.reopen_after_uncertain_tool_commit()

    def test_authorization_and_admission_rollback_with_owning_begin(self) -> None:
        request = self._request("77777777-7777-4777-8777-777777777777")
        before = self.storage.read_authority_time_high_water()
        observed: list[bool] = []

        def reject_admission(**_kwargs: object):
            observed.append(self.storage._require_connection().in_transaction)
            raise RuntimeError("injected admission failure")

        with self.assertRaisesRegex(RuntimeError, "injected admission failure"):
            self._prepare(
                request,
                "2026-08-14T00:00:04.000000Z",
                admit=reject_admission,
            )
        self.assertEqual([True], observed)
        self.assertIsNone(self.storage.read_tool_invocation(request.invocation_id))
        self.assertEqual(before, self.storage.read_authority_time_high_water())

    def test_predispatch_terminals_use_operational_time_without_hwm_fact(self) -> None:
        rejected_request = self._request(
            "88888888-8888-4888-8888-888888888888"
        )
        rejected_prepared, _ = self._prepare(rejected_request)
        before_reject = self.storage.read_authority_time_high_water()
        reject_clock = _LockedClock(
            self.storage, "2026-08-14T00:00:02.000000Z"
        )
        rejected = self.storage.reject_prepared_tool_invocation(
            invocation_id=rejected_request.invocation_id,
            expected_state_version=rejected_prepared.invocation.state_version,
            failure_code=ToolFailureCode.CATALOG_DRIFT,
            trusted_clock=reject_clock,
            actor=rejected_request.actor,
            trace_id=rejected_request.trace_id,
        )
        self.assertIs(ToolInvocationState.REJECTED, rejected.invocation.state)
        self.assertEqual([True], reject_clock.lock_states)
        self.assertEqual(before_reject, self.storage.read_authority_time_high_water())

        cancelled_request = self._request(
            "99999999-9999-4999-8999-999999999999"
        )
        cancelled_prepared, _ = self._prepare(
            cancelled_request, "2026-08-14T00:00:03.000000Z"
        )
        before_cancel = self.storage.read_authority_time_high_water()
        cancel_clock, cancel_authorize = self._authority_callback(
            "dispatch", "2026-08-14T00:00:04.000000Z"
        )

        def forbidden_admission(**_kwargs: object):
            raise AssertionError("cancelled continuation reached admission")

        cancelled, won = self.storage.claim_tool_invocation_dispatch(
            invocation_id=cancelled_request.invocation_id,
            expected_state_version=cancelled_prepared.invocation.state_version,
            request=cancelled_request,
            binding=self.binding,
            authorize=cancel_authorize,
            admit=forbidden_admission,
            trusted_clock=cancel_clock,
            worker_instance_hmac_sha256="d" * 64,
            worker_nonce=b"n" * 32,
            cancel_requested=True,
            principal_binding=self.principal_binding,
            principal_binding_hmac_key_id=self.principal_hasher.active_key_id,
            principal_binding_hmac_sha256=self.principal_hasher.digest(
                self.principal_binding,
                key_id=self.principal_hasher.active_key_id,
            ),
        )
        self.assertFalse(won)
        self.assertIs(ToolInvocationState.CANCELLED, cancelled.invocation.state)
        self.assertEqual([True], cancel_clock.lock_states)
        self.assertEqual(before_cancel, self.storage.read_authority_time_high_water())

        recovery_request = self._request(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        )
        self._prepare(recovery_request, "2026-08-14T00:00:05.000000Z")
        before_recovery = self.storage.read_authority_time_high_water()
        recovery_clock = _LockedClock(
            self.storage, "2026-08-14T00:05:05.000000Z"
        )
        recovered = self.storage.recover_expired_tool_invocations(
            trusted_clock=recovery_clock, limit=1
        )
        self.assertEqual(1, len(recovered))
        self.assertIs(ToolInvocationState.TIMED_OUT, recovered[0].invocation.state)
        self.assertEqual([True], recovery_clock.lock_states)
        self.assertEqual(
            before_recovery, self.storage.read_authority_time_high_water()
        )
        rows = self.storage._require_connection().execute(
            """
            SELECT claim_source_now, claim_high_water_before,
                   claim_effective_at, claim_high_water_after,
                   claim_authority_time_version
            FROM tool_invocation_transitions
            WHERE invocation_id IN (?,?,?) AND ordinal = 1
            ORDER BY invocation_id
            """,
            (
                rejected_request.invocation_id,
                cancelled_request.invocation_id,
                recovery_request.invocation_id,
            ),
        ).fetchall()
        self.assertEqual(3, len(rows))
        self.assertTrue(all(tuple(row) == (None,) * 5 for row in rows))

        rollback_request = self._request(
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        )
        rollback_prepared, _ = self._prepare(
            rollback_request, "2026-08-14T00:00:06.000000Z"
        )
        before_rollback = self.storage.read_authority_time_high_water()
        rollback_clock = _LockedClock(
            self.storage, "2026-08-13T23:59:00.000000Z"
        )
        with self.assertRaisesRegex(ValidationError, "rollback bound"):
            self.storage.reject_prepared_tool_invocation(
                invocation_id=rollback_request.invocation_id,
                expected_state_version=rollback_prepared.invocation.state_version,
                failure_code=ToolFailureCode.CATALOG_DRIFT,
                trusted_clock=rollback_clock,
            )
        self.assertEqual([True], rollback_clock.lock_states)
        self.assertEqual(
            before_rollback, self.storage.read_authority_time_high_water()
        )
        durable = self.storage.read_tool_invocation(rollback_request.invocation_id)
        assert durable is not None
        self.assertIs(ToolInvocationState.PREPARED, durable.invocation.state)


if __name__ == "__main__":
    unittest.main()
