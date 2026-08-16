from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace

from harness_gateway.authority import AuthorityService, OfflineTrustedAuthorityProvider
from harness_gateway.core.contracts import (
    AuthorityResourceKind,
    MigrationError,
    MutationFence,
    MutationReconciliation,
    MutationReconciliationEvidence,
    ProjectAuthorityBinding,
    ProjectTaskCreateGrant,
    ProjectTaskCreateGrantEvidence,
    ProjectTaskCreateGrantRevocation,
    ProjectTaskCreateGrantRevocationEvidence,
    TaskCapability,
    TaskCapabilityGrant,
    ToolAdapterId,
    ToolBinding,
    ToolBrokerError,
    ToolEffect,
    ToolFailureCode,
    ToolInvocationState,
    ToolUnknownReason,
    ValidationError,
    compute_mutation_fence_sha256,
    compute_mutation_reconciliation_evidence_id_sha256,
    compute_mutation_reconciliation_sha256,
    compute_project_task_create_grant_evidence_id_sha256,
    compute_project_task_create_grant_revocation_evidence_id_sha256,
    compute_project_task_create_grant_revocation_sha256,
    operation_task_resource_sha256,
    workspace_root_resource_sha256,
)
from harness_gateway.storage import SQLiteStorage
from harness_gateway.tools.broker import ToolAdapterOutcomeUnknown
from tests.test_tool_broker import (
    INVOCATION_ID,
    TASK_ID,
    _SQLiteBrokerFixture,
)


class _MutationBindingProvider:
    def __init__(self, workspace_root_sha256: str) -> None:
        self.workspace_root_sha256 = workspace_root_sha256

    def resolve(
        self,
        tool_name: str,
        *,
        operation_task_id: str | None = None,
        request: object | None = None,
    ) -> ToolBinding:
        if operation_task_id is None and request is not None:
            operation_task_id = getattr(request, "operation_task_id", None)
        if tool_name != "coding_apply_patch" or not isinstance(
            operation_task_id, str
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        return ToolBinding.create(
            adapter_id=ToolAdapterId.CODING_TOOLS_VPS.value,
            tool_name="coding_apply_patch",
            effect=ToolEffect.MUTATING,
            execution_target_id="offline-local",
            required_grants=tuple(sorted((
                TaskCapabilityGrant(
                    TaskCapability.TASK_READ,
                    AuthorityResourceKind.OPERATION_TASK,
                    operation_task_resource_sha256(operation_task_id),
                ),
                TaskCapabilityGrant(
                    TaskCapability.WORKSPACE_WRITE,
                    AuthorityResourceKind.WORKSPACE_ROOT,
                    self.workspace_root_sha256,
                ),
            ), key=lambda grant: (
                grant.capability.value,
                grant.resource_kind.value,
                grant.resource_identity_digest,
            ))),
            endpoint_sha256=hashlib.sha256(
                b"https://mcp.oceanode.space/mcp"
            ).hexdigest(),
            profile_id="legacy_2025_11_25",
            protocol_version="2025-11-25",
            catalog_lock_sha256="b" * 64,
            policy_sha256="c" * 64,
            dispatch_claim_seconds=660,
        )


class _UnknownMutationAdapter:
    adapter_id = ToolAdapterId.CODING_TOOLS_VPS

    def __init__(self) -> None:
        self.call_count = 0

    def dispatch(self, **_kwargs: object) -> object:
        self.call_count += 1
        raise ToolAdapterOutcomeUnknown(
            ToolUnknownReason.RESPONSE_TIMEOUT,
            ToolFailureCode.PROTOCOL_ERROR,
        )


class _ReconciliationProvider:
    def __init__(self, evidence: MutationReconciliationEvidence) -> None:
        self.evidence = evidence

    def present(self, _presented_bytes: bytes) -> object:
        raise ValueError

    def present_mutation_reconciliation(
        self, presented_bytes: bytes
    ) -> MutationReconciliationEvidence:
        if presented_bytes != b"reconcile":
            raise ValueError
        return self.evidence


class _ProjectCreateProvider:
    def __init__(
        self,
        *,
        issue: ProjectTaskCreateGrantEvidence | None = None,
        revocation: ProjectTaskCreateGrantRevocationEvidence | None = None,
    ) -> None:
        self.issue = issue
        self.revocation = revocation

    def present(self, _presented_bytes: bytes) -> object:
        raise ValueError

    def present_project_task_create_grant(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantEvidence:
        if presented_bytes != b"issue" or self.issue is None:
            raise ValueError
        return self.issue

    def present_project_task_create_grant_revocation(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantRevocationEvidence:
        if presented_bytes != b"revoke" or self.revocation is None:
            raise ValueError
        return self.revocation


class E4MutationFenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.fixture = _SQLiteBrokerFixture(
            self.temporary.name,
            clock_values=(
                "2026-08-14T00:00:00.000000Z",
                "2026-08-14T00:00:01.000000Z",
                "2026-08-14T00:00:02.000000Z",
                "2026-08-14T00:00:03.000000Z",
                "2026-08-14T00:00:04.000000Z",
                "2026-08-14T00:00:05.000000Z",
                "2026-08-14T00:00:06.000000Z",
            ),
        )
        self.provider = _MutationBindingProvider(
            workspace_root_resource_sha256(self.fixture.workspace_root)
        )
        binding = self.provider.resolve(
            "coding_apply_patch", operation_task_id=TASK_ID
        )
        self.fixture.issue_grants(binding.required_grants)
        self.adapter = _UnknownMutationAdapter()
        self.broker = self.fixture.broker(
            self.adapter,
            binding_provider=self.provider,
            enable_e4_apply_patch=True,
        )

    def tearDown(self) -> None:
        self.fixture.close()
        self.temporary.cleanup()

    def _request(self, invocation_id: str):
        return self.fixture.request(
            invocation_id,
            tool_name="coding_apply_patch",
            arguments_json='{"patch":"*** Begin Patch\\n*** End Patch"}',
        )

    def _open_fence(self) -> MutationFence:
        terminal = self.broker.dispatch(self._request(INVOCATION_ID))
        self.assertIs(ToolInvocationState.OUTCOME_UNKNOWN, terminal.invocation.state)
        fence = self.fixture.storage.read_mutation_fence(INVOCATION_ID)
        self.assertIsNotNone(fence)
        return fence

    @staticmethod
    def _evidence(
        fence: MutationFence,
        *,
        nonce_sha256: str = "e" * 64,
        issued_at: str = "2026-08-14T00:00:00.000000Z",
        expires_at: str = "2026-08-14T00:10:00.000000Z",
    ) -> MutationReconciliationEvidence:
        values = {
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-1",
            "nonce_sha256": nonce_sha256,
            "fence_id": fence.fence_id,
            "fence_sha256": fence.fence_sha256,
            "invocation_id": fence.invocation_id,
            "original_outcome_sha256": fence.outcome_sha256,
            "evidence_issued_at": issued_at,
            "evidence_expires_at": expires_at,
        }
        return MutationReconciliationEvidence(
            **values,
            evidence_id_sha256=(
                compute_mutation_reconciliation_evidence_id_sha256(**values)
            ),
        )

    def _reconcile(
        self,
        evidence: MutationReconciliationEvidence,
        *,
        clock,
    ) -> MutationReconciliation:
        return AuthorityService(
            self.fixture.storage,
            clock=clock,
            authority_provider=_ReconciliationProvider(evidence),
        ).reconcile_mutation_fence(b"reconcile")

    @staticmethod
    def _canonical_bytes(value: object) -> bytes:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    @classmethod
    def _signed_reconciliation_bytes(
        cls,
        evidence: dict[str, object],
        *,
        verify_key: bytes,
        signature_domain: str = (
            "harness.gateway.authority."
            "offline-mutation-reconciliation-signature.v1"
        ),
    ) -> bytes:
        preimage = {
            "digest_domain": signature_domain,
            "evidence": evidence,
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-1",
            "schema_version": 1,
            "signature_algorithm": "hmac-sha256",
        }
        envelope = {
            "digest_domain": (
                "harness.gateway.authority."
                "offline-mutation-reconciliation.v1"
            ),
            "evidence": evidence,
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-1",
            "schema_version": 1,
            "signature_algorithm": "hmac-sha256",
            "signature_sha256": hmac.new(
                verify_key, cls._canonical_bytes(preimage), hashlib.sha256
            ).hexdigest(),
        }
        return cls._canonical_bytes(envelope)

    def _issue_project_grant(
        self,
        reconciliation: MutationReconciliation,
        *,
        nonce_sha256: str,
        invocation_id: str,
    ) -> ProjectTaskCreateGrant:
        binding = reconciliation.fence.binding
        project_binding = ProjectAuthorityBinding(
            project_id=binding.project_id,
            stable_principal_binding_id=binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
            execution_target_id=binding.execution_target_id,
            workspace_root_sha256=binding.workspace_root_sha256,
        )
        values = {
            "provider_id": reconciliation.provider_id,
            "provider_key_id": reconciliation.provider_key_id,
            "binding": project_binding,
            "create_invocation_id": invocation_id,
            "create_request_sha256": hashlib.sha256(
                invocation_id.encode("ascii")
            ).hexdigest(),
            "grant_expires_at": "2026-08-14T00:10:00.000000Z",
            "evidence_issued_at": "2026-08-14T00:00:05.000000Z",
            "evidence_expires_at": "2026-08-14T00:05:00.000000Z",
            "nonce_sha256": nonce_sha256,
        }
        evidence = ProjectTaskCreateGrantEvidence(
            **values,
            evidence_id_sha256=(
                compute_project_task_create_grant_evidence_id_sha256(**values)
            ),
        )
        return AuthorityService(
            self.fixture.storage,
            clock=lambda: "2026-08-14T00:00:05.000000Z",
            authority_provider=_ProjectCreateProvider(issue=evidence),
        ).issue_project_task_create_grant(b"issue")

    def _revoke_project_grant(
        self,
        grant: ProjectTaskCreateGrant,
        *,
        nonce_sha256: str,
    ) -> ProjectTaskCreateGrantRevocation:
        values = {
            "provider_id": grant.provider_id,
            "provider_key_id": grant.provider_key_id,
            "grant_id": grant.grant_id,
            "grant_sha256": grant.grant_sha256,
            "binding": grant.binding,
            "evidence_issued_at": "2026-08-14T00:00:06.000000Z",
            "evidence_expires_at": "2026-08-14T00:05:00.000000Z",
            "nonce_sha256": nonce_sha256,
        }
        evidence = ProjectTaskCreateGrantRevocationEvidence(
            **values,
            evidence_id_sha256=(
                compute_project_task_create_grant_revocation_evidence_id_sha256(
                    **values
                )
            ),
        )
        return AuthorityService(
            self.fixture.storage,
            clock=lambda: "2026-08-14T00:00:06.000000Z",
            authority_provider=_ProjectCreateProvider(revocation=evidence),
        ).revoke_project_task_create_grant(b"revoke")

    def _assert_reopen_rejects_reconciliation_nonce(
        self,
        reconciliation: MutationReconciliation,
        nonce_sha256: str,
    ) -> None:
        tampered_evidence_id = (
            compute_mutation_reconciliation_evidence_id_sha256(
                provider_id=reconciliation.provider_id,
                provider_key_id=reconciliation.provider_key_id,
                fence_id=reconciliation.fence.fence_id,
                fence_sha256=reconciliation.fence.fence_sha256,
                invocation_id=reconciliation.fence.invocation_id,
                original_outcome_sha256=reconciliation.fence.outcome_sha256,
                evidence_issued_at=reconciliation.evidence_issued_at,
                evidence_expires_at=reconciliation.evidence_expires_at,
                nonce_sha256=nonce_sha256,
            )
        )
        values = {
            "reconciliation_id": reconciliation.reconciliation_id,
            "fence": reconciliation.fence,
            "provider_id": reconciliation.provider_id,
            "provider_key_id": reconciliation.provider_key_id,
            "evidence_id_sha256": tampered_evidence_id,
            "nonce_sha256": nonce_sha256,
            "evidence_issued_at": reconciliation.evidence_issued_at,
            "evidence_expires_at": reconciliation.evidence_expires_at,
            "authority_time": reconciliation.authority_time,
            "reconciled_at": reconciliation.reconciled_at,
        }
        tampered_sha256 = compute_mutation_reconciliation_sha256(**values)
        database = self.fixture.database_path
        self.fixture.storage.close()
        with closing(sqlite3.connect(database)) as connection:
            trigger_sql = connection.execute(
                """
                SELECT sql FROM sqlite_schema
                WHERE type = 'trigger'
                  AND name = 'trg_tool_mutation_reconciliations_no_update'
                """
            ).fetchone()[0]
            connection.execute(
                "DROP TRIGGER trg_tool_mutation_reconciliations_no_update"
            )
            connection.execute(
                """
                UPDATE tool_mutation_reconciliations
                SET evidence_id_sha256 = ?, nonce_sha256 = ?,
                    reconciliation_sha256 = ?
                """,
                (tampered_evidence_id, nonce_sha256, tampered_sha256),
            )
            connection.execute(trigger_sql)
            connection.commit()
        reopened = SQLiteStorage(database)
        try:
            with self.assertRaises(MigrationError):
                reopened.initialize()
        finally:
            reopened.close()

    def test_unknown_mutation_atomically_fences_until_human_reconciliation(self) -> None:
        terminal = self.broker.dispatch(self._request(INVOCATION_ID))
        self.assertIs(
            ToolInvocationState.OUTCOME_UNKNOWN,
            terminal.invocation.state,
        )
        self.assertEqual(1, self.adapter.call_count)
        fence = self.fixture.storage.read_mutation_fence(INVOCATION_ID)
        self.assertIsNotNone(fence)
        self.assertEqual(terminal.outcome.outcome_sha256, fence.outcome_sha256)

        with self.assertRaises(ToolBrokerError):
            self.broker.prepare(
                self._request("33333333-3333-4333-8333-333333333333")
            )

        evidence_values = {
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-1",
            "nonce_sha256": "e" * 64,
            "fence_id": fence.fence_id,
            "fence_sha256": fence.fence_sha256,
            "invocation_id": fence.invocation_id,
            "original_outcome_sha256": fence.outcome_sha256,
            "evidence_issued_at": "2026-08-14T00:00:00.000000Z",
            "evidence_expires_at": "2026-08-14T00:10:00.000000Z",
        }
        evidence = MutationReconciliationEvidence(
            **evidence_values,
            evidence_id_sha256=(
                compute_mutation_reconciliation_evidence_id_sha256(
                    **evidence_values
                )
            ),
        )
        AuthorityService(
            self.fixture.storage,
            clock=lambda: "2026-08-14T00:00:04.000000Z",
            authority_provider=_ReconciliationProvider(evidence),
        ).reconcile_mutation_fence(b"reconcile")
        self.assertIs(
            ToolInvocationState.OUTCOME_UNKNOWN,
            self.fixture.storage.read_tool_invocation(INVOCATION_ID).invocation.state,
        )

        prepared = self.broker.prepare(
            self._request("55555555-5555-4555-8555-555555555555")
        )
        self.assertIs(ToolInvocationState.PREPARED, prepared.invocation.state)
        with self.assertRaises(ToolBrokerError) as concurrent:
            self.broker.prepare(
                self._request("77777777-7777-4777-8777-777777777777")
            )
        self.assertIs(
            ToolFailureCode.CONCURRENCY_CONFLICT,
            concurrent.exception.code,
        )

    def test_reconciliation_duplicate_returns_exact_fact_without_reading_clock(self) -> None:
        evidence = self._evidence(self._open_fence())
        clock_calls = 0

        def first_clock() -> str:
            nonlocal clock_calls
            clock_calls += 1
            return "2026-08-14T00:00:04.000000Z"

        first = self._reconcile(evidence, clock=first_clock)
        high_water = self.fixture.storage.read_authority_time_high_water()

        def duplicate_clock() -> str:
            raise AssertionError("an exact duplicate must not read the clock")

        duplicate = self._reconcile(evidence, clock=duplicate_clock)
        self.assertEqual(first, duplicate)
        self.assertEqual(1, clock_calls)
        self.assertEqual(
            high_water, self.fixture.storage.read_authority_time_high_water()
        )

    def test_expired_reconciliation_evidence_writes_no_fact_or_high_water(self) -> None:
        evidence = self._evidence(
            self._open_fence(), expires_at="2026-08-14T00:00:04.000000Z"
        )
        before = self.fixture.storage.read_authority_time_high_water()
        with self.assertRaises(ValidationError):
            self._reconcile(
                evidence, clock=lambda: "2026-08-14T00:00:04.000000Z"
            )
        connection = self.fixture.storage._require_connection()
        self.assertEqual(
            0,
            connection.execute(
                "SELECT count(*) FROM tool_mutation_reconciliations"
            ).fetchone()[0],
        )
        self.assertEqual(before, self.fixture.storage.read_authority_time_high_water())

    def test_within_skew_reconciliation_clamps_to_existing_high_water(self) -> None:
        evidence = self._evidence(self._open_fence())
        before_at, before_version = (
            self.fixture.storage.read_authority_time_high_water()
        )
        reconciliation = self._reconcile(
            evidence, clock=lambda: "2026-08-14T00:00:02.000000Z"
        )
        self.assertEqual(
            "2026-08-14T00:00:02.000000Z",
            reconciliation.authority_time.source_now,
        )
        self.assertEqual(
            before_at,
            reconciliation.authority_time.effective_authority_at,
        )
        self.assertEqual(
            (before_at, before_version + 1),
            self.fixture.storage.read_authority_time_high_water(),
        )

    def test_beyond_skew_reconciliation_writes_no_fact_or_high_water(self) -> None:
        evidence = self._evidence(
            self._open_fence(),
            issued_at="2026-08-13T00:00:00.000000Z",
            expires_at="2026-08-15T00:00:00.000000Z",
        )
        before = self.fixture.storage.read_authority_time_high_water()
        with self.assertRaises(ValidationError):
            self._reconcile(
                evidence, clock=lambda: "2026-08-13T00:00:00.000000Z"
            )
        connection = self.fixture.storage._require_connection()
        self.assertEqual(
            0,
            connection.execute(
                "SELECT count(*) FROM tool_mutation_reconciliations"
            ).fetchone()[0],
        )
        self.assertEqual(before, self.fixture.storage.read_authority_time_high_water())

    def test_reconciliation_insert_failure_rolls_back_fact_and_high_water(self) -> None:
        evidence = self._evidence(self._open_fence())
        connection = self.fixture.storage._require_connection()
        before = self.fixture.storage.read_authority_time_high_water()
        connection.execute(
            """
            CREATE TRIGGER e4_test_fail_reconciliation
            BEFORE INSERT ON tool_mutation_reconciliations
            BEGIN SELECT RAISE(ABORT, 'test reconciliation failure'); END
            """
        )
        with self.assertRaises(ValidationError):
            self._reconcile(
                evidence, clock=lambda: "2026-08-14T00:00:04.000000Z"
            )
        self.assertEqual(
            0,
            connection.execute(
                "SELECT count(*) FROM tool_mutation_reconciliations"
            ).fetchone()[0],
        )
        self.assertEqual(before, self.fixture.storage.read_authority_time_high_water())

    def test_real_provider_uses_distinct_reconciliation_signature_domain(self) -> None:
        fence = self._open_fence()
        verify_key = b"r" * 32
        nonce = b"n" * 32
        evidence_values = {
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-1",
            "nonce_sha256": hashlib.sha256(nonce).hexdigest(),
            "fence_id": fence.fence_id,
            "fence_sha256": fence.fence_sha256,
            "invocation_id": fence.invocation_id,
            "original_outcome_sha256": fence.outcome_sha256,
            "evidence_issued_at": "2026-08-14T00:00:00.000000Z",
            "evidence_expires_at": "2026-08-14T00:10:00.000000Z",
        }
        evidence = {
            "fence_id": fence.fence_id,
            "fence_sha256": fence.fence_sha256,
            "invocation_id": fence.invocation_id,
            "original_outcome_sha256": fence.outcome_sha256,
            "evidence_issued_at": evidence_values["evidence_issued_at"],
            "evidence_expires_at": evidence_values["evidence_expires_at"],
            "evidence_id_sha256": (
                compute_mutation_reconciliation_evidence_id_sha256(
                    **evidence_values
                )
            ),
            "nonce_hex": nonce.hex(),
        }
        provider = OfflineTrustedAuthorityProvider(
            "operator-provider", {"operator-key-1": verify_key}
        )
        service = AuthorityService(
            self.fixture.storage,
            clock=lambda: "2026-08-14T00:00:04.000000Z",
            authority_provider=provider,
        )
        wrong_domain = self._signed_reconciliation_bytes(
            evidence,
            verify_key=verify_key,
            signature_domain=(
                "harness.gateway.authority."
                "offline-project-task-create-grant-signature.v1"
            ),
        )
        with self.assertRaises(ValidationError):
            service.reconcile_mutation_fence(wrong_domain)
        self.assertEqual(
            0,
            self.fixture.storage._require_connection()
            .execute("SELECT count(*) FROM tool_mutation_reconciliations")
            .fetchone()[0],
        )
        reconciliation = service.reconcile_mutation_fence(
            self._signed_reconciliation_bytes(evidence, verify_key=verify_key)
        )
        self.assertEqual(evidence["evidence_id_sha256"], reconciliation.evidence_id_sha256)

    def test_reopen_rejects_coherent_reconciliation_evidence_id_tamper(self) -> None:
        reconciliation = self._reconcile(
            self._evidence(self._open_fence()),
            clock=lambda: "2026-08-14T00:00:04.000000Z",
        )
        self.broker.prepare(
            self._request("55555555-5555-4555-8555-555555555555")
        )
        tampered_nonce = "d" * 64
        tampered_values = {
            "reconciliation_id": reconciliation.reconciliation_id,
            "fence": reconciliation.fence,
            "provider_id": reconciliation.provider_id,
            "provider_key_id": reconciliation.provider_key_id,
            "evidence_id_sha256": reconciliation.evidence_id_sha256,
            "nonce_sha256": tampered_nonce,
            "evidence_issued_at": reconciliation.evidence_issued_at,
            "evidence_expires_at": reconciliation.evidence_expires_at,
            "authority_time": reconciliation.authority_time,
            "reconciled_at": reconciliation.reconciled_at,
        }
        tampered_sha256 = compute_mutation_reconciliation_sha256(
            **tampered_values
        )
        database = self.fixture.database_path
        self.fixture.storage.close()
        with closing(sqlite3.connect(database)) as connection:
            trigger_sql = connection.execute(
                """
                SELECT sql FROM sqlite_schema
                WHERE type = 'trigger'
                  AND name = 'trg_tool_mutation_reconciliations_no_update'
                """
            ).fetchone()[0]
            connection.execute(
                "DROP TRIGGER trg_tool_mutation_reconciliations_no_update"
            )
            connection.execute(
                """
                UPDATE tool_mutation_reconciliations
                SET nonce_sha256 = ?, reconciliation_sha256 = ?
                """,
                (tampered_nonce, tampered_sha256),
            )
            connection.execute(trigger_sql)
            connection.commit()
        reopened = SQLiteStorage(database)
        try:
            with self.assertRaises(MigrationError):
                reopened.initialize()
        finally:
            reopened.close()

    def test_reopen_rejects_fence_binding_tamper_with_recomputed_digest(self) -> None:
        fence = self._open_fence()
        tampered_binding = replace(
            fence.binding, workspace_root_sha256="f" * 64
        )
        tampered_sha256 = compute_mutation_fence_sha256(
            fence_id=fence.fence_id,
            invocation_id=fence.invocation_id,
            request_sha256=fence.request_sha256,
            binding=tampered_binding,
            operation_task_version=fence.operation_task_version,
            tool_binding_sha256=fence.tool_binding_sha256,
            required_grants_sha256=fence.required_grants_sha256,
            required_grants_count=fence.required_grants_count,
            terminal_transition_id=fence.terminal_transition_id,
            terminal_transition_sha256=fence.terminal_transition_sha256,
            outcome_sha256=fence.outcome_sha256,
            unknown_reason=fence.unknown_reason,
            opened_at=fence.opened_at,
        )
        database = self.fixture.database_path
        self.fixture.storage.close()
        with closing(sqlite3.connect(database)) as connection:
            trigger_sql = connection.execute(
                """
                SELECT sql FROM sqlite_schema
                WHERE type = 'trigger'
                  AND name = 'trg_tool_mutation_fences_no_update'
                """
            ).fetchone()[0]
            connection.execute("DROP TRIGGER trg_tool_mutation_fences_no_update")
            connection.execute(
                """
                UPDATE tool_mutation_fences
                SET workspace_root_sha256 = ?, fence_sha256 = ?
                """,
                (tampered_binding.workspace_root_sha256, tampered_sha256),
            )
            connection.execute(trigger_sql)
            connection.commit()
        reopened = SQLiteStorage(database)
        try:
            with self.assertRaises(MigrationError):
                reopened.initialize()
        finally:
            reopened.close()

    def test_reopen_rejects_cross_domain_provider_nonce_replay(self) -> None:
        reconciliation = self._reconcile(
            self._evidence(self._open_fence()),
            clock=lambda: "2026-08-14T00:00:04.000000Z",
        )
        grant_nonce = "a" * 64
        self._issue_project_grant(
            reconciliation,
            nonce_sha256=grant_nonce,
            invocation_id="00000000-0000-4000-8000-000000009101",
        )
        self._assert_reopen_rejects_reconciliation_nonce(
            reconciliation, grant_nonce
        )

    def test_reopen_rejects_revocation_reconciliation_nonce_replay(self) -> None:
        reconciliation = self._reconcile(
            self._evidence(self._open_fence()),
            clock=lambda: "2026-08-14T00:00:04.000000Z",
        )
        grant = self._issue_project_grant(
            reconciliation,
            nonce_sha256="b" * 64,
            invocation_id="00000000-0000-4000-8000-000000009102",
        )
        revocation_nonce = "c" * 64
        self._revoke_project_grant(
            grant, nonce_sha256=revocation_nonce
        )
        self._assert_reopen_rejects_reconciliation_nonce(
            reconciliation, revocation_nonce
        )

    def test_reopen_rejects_grant_revocation_nonce_replay(self) -> None:
        reconciliation = self._reconcile(
            self._evidence(self._open_fence()),
            clock=lambda: "2026-08-14T00:00:04.000000Z",
        )
        grant_nonce = "d" * 64
        grant = self._issue_project_grant(
            reconciliation,
            nonce_sha256=grant_nonce,
            invocation_id="00000000-0000-4000-8000-000000009103",
        )
        revocation = self._revoke_project_grant(
            grant, nonce_sha256="f" * 64
        )
        self._issue_project_grant(
            reconciliation,
            nonce_sha256="1" * 64,
            invocation_id="00000000-0000-4000-8000-000000009104",
        )
        tampered_evidence_id = (
            compute_project_task_create_grant_revocation_evidence_id_sha256(
                provider_id=revocation.provider_id,
                provider_key_id=revocation.provider_key_id,
                grant_id=revocation.grant_id,
                grant_sha256=revocation.grant_sha256,
                binding=revocation.binding,
                evidence_issued_at="2026-08-14T00:00:06.000000Z",
                evidence_expires_at="2026-08-14T00:05:00.000000Z",
                nonce_sha256=grant_nonce,
            )
        )
        tampered_sha256 = compute_project_task_create_grant_revocation_sha256(
            revocation_id=revocation.revocation_id,
            grant_id=revocation.grant_id,
            grant_sha256=revocation.grant_sha256,
            binding=revocation.binding,
            provider_id=revocation.provider_id,
            provider_key_id=revocation.provider_key_id,
            evidence_id_sha256=tampered_evidence_id,
            nonce_sha256=grant_nonce,
            authority_time=revocation.authority_time,
            revoked_at=revocation.revoked_at,
        )
        database = self.fixture.database_path
        self.fixture.storage.close()
        with closing(sqlite3.connect(database)) as connection:
            trigger_sql = connection.execute(
                """
                SELECT sql FROM sqlite_schema
                WHERE type = 'trigger'
                  AND name = 'trg_project_task_create_grant_revocations_no_update'
                """
            ).fetchone()[0]
            connection.execute(
                "DROP TRIGGER trg_project_task_create_grant_revocations_no_update"
            )
            connection.execute(
                """
                UPDATE project_task_create_grant_revocations
                SET evidence_id_sha256 = ?, nonce_sha256 = ?,
                    revocation_sha256 = ?
                """,
                (tampered_evidence_id, grant_nonce, tampered_sha256),
            )
            connection.execute(trigger_sql)
            connection.commit()
        reopened = SQLiteStorage(database)
        try:
            with self.assertRaises(MigrationError):
                reopened.initialize()
        finally:
            reopened.close()

    def test_mutating_retry_is_rejected_before_storage_or_adapter(self) -> None:
        request = replace(
            self._request("66666666-6666-4666-8666-666666666666"),
            retry_of_invocation_id=INVOCATION_ID,
        )
        with self.assertRaises(ToolBrokerError) as caught:
            self.broker.prepare(request)
        self.assertIs(ToolFailureCode.REPLAY_FORBIDDEN, caught.exception.code)
        self.assertEqual(0, self.adapter.call_count)
        self.assertIsNone(
            self.fixture.storage.read_tool_invocation(request.invocation_id)
        )


if __name__ == "__main__":
    unittest.main()
