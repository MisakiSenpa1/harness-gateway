from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from harness_gateway.authority import AuthorityService, OfflineTrustedAuthorityProvider
from harness_gateway.core.contracts import (
    AuthorityResourceKind,
    GatewayLocalWriteKind,
    GatewayLocalWriteRequest,
    ProjectAuthorityBinding,
    ProjectTaskCreateGrant,
    TaskCapability,
    TaskCapabilityGrant,
    TaskStatus,
    compute_gateway_local_write_request_sha256,
    compute_project_task_create_grant_evidence_id_sha256,
    compute_project_task_create_grant_revocation_evidence_id_sha256,
    operation_task_resource_sha256,
    tool_argument_facts,
)
from harness_gateway.ingress import (
    DefaultGatewayBrokerFactory,
    GatewayProjectBinding,
    GatewayService,
    IngressAuthentication,
    IngressIdentity,
    IngressTokenObservation,
)
from harness_gateway.storage import SQLiteStorage
from tests.test_tool_broker import OFFLINE_VERIFY_KEY, _issue_presentation


T0 = "2026-08-16T00:00:00.000000Z"
T1 = "2026-08-16T00:00:01.000000Z"
T2 = "2026-08-16T00:00:02.000000Z"
T3 = "2026-08-16T00:00:03.000000Z"
CREATE_ID = "00000000-0000-4000-8000-000000006001"
MISSING_ID = "00000000-0000-4000-8000-000000006002"
REVOKED_ID = "00000000-0000-4000-8000-000000006003"
TRANSITION_ID = "00000000-0000-4000-8000-000000006004"
PROVIDER_ID = "offline-provider"
PROVIDER_KEY_ID = "offline-key-1"


def _plus(value: str, seconds: int) -> str:
    parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    return (parsed + timedelta(seconds=seconds)).astimezone(
        timezone.utc
    ).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _binding_value(binding: ProjectAuthorityBinding) -> dict[str, str]:
    return {
        "execution_target_id": binding.execution_target_id,
        "principal_binding_hmac_key_id": (
            binding.principal_binding_hmac_key_id
        ),
        "principal_binding_hmac_sha256": (
            binding.principal_binding_hmac_sha256
        ),
        "project_id": binding.project_id,
        "stable_principal_binding_id": binding.stable_principal_binding_id,
        "workspace_root_sha256": binding.workspace_root_sha256,
    }


def _signed_evidence(
    *,
    presentation_domain: str,
    signature_domain: str,
    evidence: dict[str, object],
) -> bytes:
    preimage = {
        "digest_domain": signature_domain,
        "evidence": evidence,
        "provider_id": PROVIDER_ID,
        "provider_key_id": PROVIDER_KEY_ID,
        "schema_version": 1,
        "signature_algorithm": "hmac-sha256",
    }
    signature = hmac.new(
        OFFLINE_VERIFY_KEY, _canonical_bytes(preimage), hashlib.sha256
    ).hexdigest()
    return _canonical_bytes(
        {
            "digest_domain": presentation_domain,
            "evidence": evidence,
            "provider_id": PROVIDER_ID,
            "provider_key_id": PROVIDER_KEY_ID,
            "schema_version": 1,
            "signature_algorithm": "hmac-sha256",
            "signature_sha256": signature,
        }
    )


class _Clock:
    def __init__(self, value: str) -> None:
        self.value = value
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        return self.value


class E4GatewayServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.database = self.root / "harness.sqlite3"
        with SQLiteStorage(self.database):
            pass
        self.project = GatewayProjectBinding(
            project_id="project-a",
            workspace_root_id="root-a",
            workspace_root=str(self.workspace),
            execution_target_id="coding-tools-vps",
        )
        self.identity = IngressIdentity(
            issuer="https://issuer.example",
            audience="https://gateway.example/mcp",
            client_id="chatgpt-client",
            project_id="project-a",
            subject="subject-a",
        )
        self.keys = {"key-1": b"1" * 32, "key-2": b"2" * 32}
        self.clock = _Clock(T0)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _authentication(
        self,
        *,
        scopes: tuple[str, ...],
        task_ids: tuple[str, ...] = (),
    ) -> IngressAuthentication:
        return IngressAuthentication(
            self.identity,
            IngressTokenObservation(
                token_id="token-a",
                issued_at=100,
                not_before=100,
                expires_at=200,
                current_oauth_scopes=scopes,
                current_task_scope_ids=task_ids,
            ),
        )

    def _factory(self, *, active_key_id: str) -> DefaultGatewayBrokerFactory:
        def adapter_factory(_task: object) -> object:
            raise AssertionError("local Gateway writes must not build an adapter")

        return DefaultGatewayBrokerFactory(
            project=self.project,
            adapter_factory=adapter_factory,
            principal_active_key_id=active_key_id,
            principal_keys=self.keys,
            worker_instance_hmac_sha256="a" * 64,
            trusted_clock=self.clock,
            enable_e4_apply_patch=True,
        )

    def _service(self, *, active_key_id: str) -> GatewayService:
        return GatewayService(
            repository_factory=lambda: SQLiteStorage(self.database),
            project=self.project,
            broker_factory=self._factory(active_key_id=active_key_id),
            clock=self.clock,
            enable_e4=True,
        )

    @staticmethod
    def _create_arguments(invocation_id: str) -> dict[str, object]:
        return {
            "local_write_invocation_id": invocation_id,
            "objective": "Exercise the E4 Gateway write path",
            "title": "Gateway-created task",
            "workspace_root_id": "root-a",
        }

    def _create_request(
        self,
        factory: DefaultGatewayBrokerFactory,
        authentication: IngressAuthentication,
        invocation_id: str,
    ) -> GatewayLocalWriteRequest:
        arguments = self._create_arguments(invocation_id)
        semantic = dict(arguments)
        semantic.pop("local_write_invocation_id")
        _canonical, digest, byte_count, item_count = tool_argument_facts(
            _canonical_bytes(semantic).decode("utf-8")
        )
        values = {
            "local_write_invocation_id": invocation_id,
            "kind": GatewayLocalWriteKind.TASK_CREATE,
            "project_binding": factory.project_authority_binding(
                authentication=authentication
            ),
            "task_binding": None,
            "arguments_sha256": digest,
            "arguments_byte_count": byte_count,
            "arguments_item_count": item_count,
            "expected_task_version": None,
            "target_status": None,
            "parent_task_id": None,
            "parent_expected_version": None,
        }
        return GatewayLocalWriteRequest(
            **values,
            request_sha256=compute_gateway_local_write_request_sha256(**values),
        )

    def _issue_create_grant(
        self,
        request: GatewayLocalWriteRequest,
        *,
        nonce: bytes,
    ) -> ProjectTaskCreateGrant:
        assert request.project_binding is not None
        evidence_values = {
            "provider_id": PROVIDER_ID,
            "provider_key_id": PROVIDER_KEY_ID,
            "binding": request.project_binding,
            "create_invocation_id": request.local_write_invocation_id,
            "create_request_sha256": request.request_sha256,
            "grant_expires_at": _plus(self.clock.value, 600),
            "evidence_issued_at": self.clock.value,
            "evidence_expires_at": _plus(self.clock.value, 300),
            "nonce_sha256": hashlib.sha256(nonce).hexdigest(),
        }
        evidence_id = compute_project_task_create_grant_evidence_id_sha256(
            **evidence_values
        )
        evidence = {
            "binding": _binding_value(request.project_binding),
            "create_invocation_id": request.local_write_invocation_id,
            "create_request_sha256": request.request_sha256,
            "evidence_expires_at": evidence_values["evidence_expires_at"],
            "evidence_id_sha256": evidence_id,
            "evidence_issued_at": evidence_values["evidence_issued_at"],
            "grant_expires_at": evidence_values["grant_expires_at"],
            "nonce_hex": nonce.hex(),
        }
        presented = _signed_evidence(
            presentation_domain=(
                "harness.gateway.authority.offline-project-task-create-grant.v1"
            ),
            signature_domain=(
                "harness.gateway.authority."
                "offline-project-task-create-grant-signature.v1"
            ),
            evidence=evidence,
        )
        with SQLiteStorage(self.database) as storage:
            return AuthorityService(
                storage,
                clock=self.clock,
                authority_provider=OfflineTrustedAuthorityProvider(
                    PROVIDER_ID, {PROVIDER_KEY_ID: OFFLINE_VERIFY_KEY}
                ),
            ).issue_project_task_create_grant(presented)

    def _revoke_create_grant(
        self, grant: ProjectTaskCreateGrant, *, nonce: bytes
    ) -> None:
        evidence_values = {
            "provider_id": PROVIDER_ID,
            "provider_key_id": PROVIDER_KEY_ID,
            "grant_id": grant.grant_id,
            "grant_sha256": grant.grant_sha256,
            "binding": grant.binding,
            "evidence_issued_at": self.clock.value,
            "evidence_expires_at": _plus(self.clock.value, 300),
            "nonce_sha256": hashlib.sha256(nonce).hexdigest(),
        }
        evidence_id = (
            compute_project_task_create_grant_revocation_evidence_id_sha256(
                **evidence_values
            )
        )
        evidence = {
            "binding": _binding_value(grant.binding),
            "evidence_expires_at": evidence_values["evidence_expires_at"],
            "evidence_id_sha256": evidence_id,
            "evidence_issued_at": evidence_values["evidence_issued_at"],
            "grant_id": grant.grant_id,
            "grant_sha256": grant.grant_sha256,
            "nonce_hex": nonce.hex(),
        }
        presented = _signed_evidence(
            presentation_domain=(
                "harness.gateway.authority."
                "offline-project-task-create-revocation.v1"
            ),
            signature_domain=(
                "harness.gateway.authority."
                "offline-project-task-create-revocation-signature.v1"
            ),
            evidence=evidence,
        )
        with SQLiteStorage(self.database) as storage:
            AuthorityService(
                storage,
                clock=self.clock,
                authority_provider=OfflineTrustedAuthorityProvider(
                    PROVIDER_ID, {PROVIDER_KEY_ID: OFFLINE_VERIFY_KEY}
                ),
            ).revoke_project_task_create_grant(presented)

    def test_create_recovers_across_hmac_rotation_then_transitions_once(self) -> None:
        create_auth = self._authentication(
            scopes=("harness.task.create", "harness.write")
        )
        old_factory = self._factory(active_key_id="key-1")
        request = self._create_request(old_factory, create_auth, CREATE_ID)
        self._issue_create_grant(request, nonce=b"c" * 32)

        self.clock.value = T1
        first = asyncio.run(
            self._service(active_key_id="key-1").call(
                create_auth,
                "harness_task_create",
                self._create_arguments(CREATE_ID),
            )
        )
        self.assertFalse(first.is_error)
        created = json.loads(first.structured_content_json or "null")["data"]
        task_id = created["task_id"]
        self.assertEqual("created", created["task_status"])

        before_duplicate_calls = self.clock.calls
        duplicate = asyncio.run(
            self._service(active_key_id="key-2").call(
                create_auth,
                "harness_task_create",
                self._create_arguments(CREATE_ID),
            )
        )
        self.assertEqual(first.structured_content_json, duplicate.structured_content_json)
        self.assertEqual(before_duplicate_calls, self.clock.calls)

        transition_auth = self._authentication(
            scopes=("harness.write",), task_ids=(task_id,)
        )
        transition_factory = self._factory(active_key_id="key-2")
        with SQLiteStorage(self.database) as storage:
            task = storage.get_task(task_id)
            binding = transition_factory.task_authority_binding(
                authentication=transition_auth, task=task
            )
            self.clock.value = T2
            AuthorityService(
                storage,
                clock=self.clock,
                authority_provider=OfflineTrustedAuthorityProvider(
                    PROVIDER_ID, {PROVIDER_KEY_ID: OFFLINE_VERIFY_KEY}
                ),
                project_id="project-a",
                principal_binding_resolver=lambda _task_id: binding,
            ).apply_authority_change(
                _issue_presentation(
                    binding,
                    issued_at=T2,
                    evidence_expires_at=_plus(T2, 300),
                    grants=(
                        TaskCapabilityGrant(
                            TaskCapability.TASK_WRITE,
                            AuthorityResourceKind.OPERATION_TASK,
                            operation_task_resource_sha256(task_id),
                        ),
                    ),
                ),
                requested_lease_expires_at=_plus(T2, 120),
                actor="test-authority",
                trace_id="e4-gateway-transition",
            )

        self.clock.value = T3
        transition_arguments = {
            "expected_operation_task_version": 0,
            "local_write_invocation_id": TRANSITION_ID,
            "operation_task_id": task_id,
            "target_status": "active",
        }
        transitioned = asyncio.run(
            self._service(active_key_id="key-2").call(
                transition_auth,
                "harness_task_transition",
                transition_arguments,
            )
        )
        self.assertFalse(transitioned.is_error)
        transition_data = json.loads(
            transitioned.structured_content_json or "null"
        )["data"]
        self.assertEqual(1, transition_data["task_version"])
        self.assertEqual(TaskStatus.ACTIVE.value, transition_data["task_status"])
        duplicate_transition = asyncio.run(
            self._service(active_key_id="key-1").call(
                transition_auth,
                "harness_task_transition",
                transition_arguments,
            )
        )
        self.assertEqual(
            transitioned.structured_content_json,
            duplicate_transition.structured_content_json,
        )

    def test_create_missing_and_revoked_grants_are_bounded_denials(self) -> None:
        authentication = self._authentication(
            scopes=("harness.task.create", "harness.write")
        )
        self.clock.value = T0
        missing = asyncio.run(
            self._service(active_key_id="key-1").call(
                authentication,
                "harness_task_create",
                self._create_arguments(MISSING_ID),
            )
        )
        missing_data = json.loads(missing.structured_content_json or "null")["data"]
        self.assertTrue(missing.is_error)
        self.assertEqual("grant_required", missing_data["reason"])

        self.clock.value = T1
        factory = self._factory(active_key_id="key-1")
        request = self._create_request(factory, authentication, REVOKED_ID)
        grant = self._issue_create_grant(request, nonce=b"d" * 32)
        self.clock.value = T2
        self._revoke_create_grant(grant, nonce=b"e" * 32)
        self.clock.value = T3
        revoked = asyncio.run(
            self._service(active_key_id="key-1").call(
                authentication,
                "harness_task_create",
                self._create_arguments(REVOKED_ID),
            )
        )
        revoked_data = json.loads(revoked.structured_content_json or "null")["data"]
        self.assertTrue(revoked.is_error)
        self.assertEqual("grant_revoked", revoked_data["reason"])
        with SQLiteStorage(self.database) as storage:
            self.assertEqual(0, storage._require_connection().execute(
                "SELECT count(*) FROM tasks"
            ).fetchone()[0])


if __name__ == "__main__":
    unittest.main()
