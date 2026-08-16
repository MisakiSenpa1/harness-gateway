from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
import threading
import unittest
from contextlib import AbstractContextManager
from pathlib import Path

from harness_gateway.authority import AuthorityService, OfflineTrustedAuthorityProvider
from harness_gateway.core.contracts import (
    AuthorityBinding,
    AuthorityHeadKind,
    AuthorityHeadSnapshot,
    AuthorityResourceKind,
    GatewayLocalAuthorizationDecision,
    GatewayLocalAuthorizationFact,
    GatewayLocalWriteKind,
    GatewayLocalWriteRequest,
    HarnessEvent,
    HealthReport,
    StorageError,
    ProjectTaskCreateGrantEvidence,
    TaskCapability,
    TaskCapabilityGrant,
    TaskCapabilityLease,
    TaskRecord,
    TaskStatus,
    ToolAuthorizationBlock,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    ToolInvocationRequest,
    ToolResult,
    ToolTextContent,
    ValidationError,
    capture_authority_time,
    compute_gateway_local_authorization_fact_sha256,
    compute_gateway_local_write_request_sha256,
    compute_project_task_create_grant_evidence_id_sha256,
    compute_task_capability_lease_sha256,
    operation_task_resource_sha256,
    tool_argument_facts,
    workspace_root_resource_sha256,
)
from harness_gateway.ingress.contracts import (
    IngressAuthentication,
    IngressError,
    IngressFailureCode,
    IngressIdentity,
    IngressTokenObservation,
)
from harness_gateway.ingress.service import (
    DefaultGatewayBrokerFactory,
    GatewayProjectBinding,
    GatewayService,
    IngressPrincipalBindingHasher,
    IngressPrincipalBindingProvider,
)
from harness_gateway.storage import SQLiteStorage
from tests.test_tool_broker import OFFLINE_VERIFY_KEY, _issue_presentation


TASK_ID = "00000000-0000-4000-8000-000000000701"
INVOCATION_ID = "00000000-0000-4000-8000-000000000702"
RETRY_ID = "00000000-0000-4000-8000-000000000703"


class _MutableClock:
    def __init__(self, value: str) -> None:
        self.value = value

    def __call__(self) -> str:
        return self.value


class _ProjectCreateProvider:
    def __init__(self, evidence: ProjectTaskCreateGrantEvidence) -> None:
        self.evidence = evidence

    def present(self, _presented_bytes: bytes) -> object:
        raise ValueError("task authority evidence is unavailable")

    def present_project_task_create_grant(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantEvidence:
        if presented_bytes != b"issue":
            raise ValueError("unexpected project task-create evidence")
        return self.evidence


def _local_write_argument_facts(arguments: dict[str, object]) -> tuple[str, int, int]:
    projected = dict(arguments)
    projected.pop("local_write_invocation_id", None)
    canonical = json.dumps(projected, sort_keys=True, separators=(",", ":"))
    _canonical, digest, byte_count, item_count = tool_argument_facts(canonical)
    return digest, byte_count, item_count


class _Repository(AbstractContextManager["_Repository"]):
    def __init__(self, task: TaskRecord, events: list[HarnessEvent]) -> None:
        self.task = task
        self.events = events
        self.enter_thread: int | None = None

    def __enter__(self) -> "_Repository":
        self.enter_thread = threading.get_ident()
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def health_report(self, _version: str) -> HealthReport:
        return HealthReport("0.1.0", 7, True, "wal")

    def get_task(self, task_id: str) -> TaskRecord:
        if task_id != self.task.task_id:
            raise LookupError(task_id)
        return self.task

    def query_events(self, **kwargs: object) -> list[HarnessEvent]:
        after = int(kwargs["after_sequence"])
        limit = int(kwargs["limit"])
        return [event for event in self.events if event.sequence > after][:limit]

    def read_tool_invocation(self, _invocation_id: str) -> None:
        return None


class _Facade:
    def __init__(self, result: ToolResult) -> None:
        self.result = result
        self.requests: list[ToolInvocationRequest] = []

    def dispatch(self, request: ToolInvocationRequest) -> ToolResult:
        self.requests.append(request)
        return self.result


class _BrokerFactory:
    def __init__(self, result: ToolResult) -> None:
        self.facade = _Facade(result)
        self.read_authorization: object | None = None
        self.read_error: Exception | None = None
        self.read_calls = 0
        self.build_calls = 0

    def authorize_task_read(self, *_args: object, **kwargs: object) -> object:
        self.read_calls += 1
        if self.read_error is not None:
            raise self.read_error
        if self.read_authorization is not None:
            return self.read_authorization
        task = kwargs["task"]
        assert isinstance(task, TaskRecord)
        required = (
            TaskCapabilityGrant(
                TaskCapability.TASK_READ,
                AuthorityResourceKind.OPERATION_TASK,
                operation_task_resource_sha256(task.task_id),
            ),
        )
        binding = AuthorityBinding(
            project_id="project-a",
            operation_task_id=task.task_id,
            stable_principal_binding_id="ingress-v1:test",
            principal_binding_hmac_key_id="key-1",
            principal_binding_hmac_sha256="1" * 64,
            execution_target_id="coding-tools-vps",
            workspace_root_sha256=workspace_root_resource_sha256(
                task.workspace_root
            ),
        )
        lease_values = {
            "lease_version_id": "00000000-0000-4000-8000-000000000711",
            "lease_family_id": "00000000-0000-4000-8000-000000000712",
            "lease_version": 1,
            "binding": binding,
            "grants": required,
            "issued_at": "2026-08-16T00:00:00.000000Z",
            "not_before": "2026-08-16T00:00:00.000000Z",
            "expires_at": "2026-08-16T01:00:00.000000Z",
            "receipt_id": "00000000-0000-4000-8000-000000000713",
            "previous_lease_sha256": None,
        }
        lease = TaskCapabilityLease(
            **lease_values,
            lease_sha256=compute_task_capability_lease_sha256(**lease_values),
        )
        head = AuthorityHeadSnapshot(
            head_kind=AuthorityHeadKind.ACTIVE,
            selected_lease_version_id=lease.lease_version_id,
            selected_lease_sha256=lease.lease_sha256,
            selected_lease_version=lease.lease_version,
            head_ordinal=0,
            head_transition_id="00000000-0000-4000-8000-000000000714",
            head_transition_sha256="2" * 64,
        )
        authority_time = capture_authority_time(
            "2026-08-16T00:02:00.000000Z", high_water_before=None
        )
        values = {
            "operation_id": kwargs["operation_id"],
            "operation_kind": kwargs["operation_kind"],
            "wrapper_name": kwargs["wrapper_name"],
            "request_sha256": kwargs["request_sha256"],
            "binding": binding,
            "operation_task_version": task.version,
            "lease": lease,
            "head": head,
            "required_grants": required,
            "effective_grants": required,
            "missing_grants": (),
            "authority_time": authority_time,
            "decision": GatewayLocalAuthorizationDecision.ALLOW,
            "public_reason": None,
            "internal_reason": None,
        }
        return GatewayLocalAuthorizationFact(
            **values,
            fact_sha256=compute_gateway_local_authorization_fact_sha256(
                **values
            ),
        )

    def build(self, *_args: object, **_kwargs: object) -> _Facade:
        self.build_calls += 1
        return self.facade


class GatewayServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = str(Path(self.temporary_directory.name).resolve())
        self.task = TaskRecord(
            task_id=TASK_ID,
            workspace_root=self.root,
            title="Task",
            objective="Objective",
            parent_task_id=None,
            status=TaskStatus.ACTIVE,
            version=4,
            created_at="2026-08-16T00:00:00.000000Z",
            updated_at="2026-08-16T00:01:00.000000Z",
        )
        self.event = HarnessEvent(
            event_id="00000000-0000-4000-8000-000000000704",
            sequence=1,
            task_id=TASK_ID,
            event_type="task.created",
            actor="test",
            trace_id="trace",
            parent_event_id=None,
            payload_json='{"status":"active"}',
            occurred_at="2026-08-16T00:00:00.000000Z",
            schema_version=1,
        )
        self.repositories: list[_Repository] = []
        self.factory = _BrokerFactory(
            ToolResult(
                content=(ToolTextContent("projected"),),
                structured_content_json=(
                    '{"data":{"path":"src/a.py"},"result_schema_version":1}'
                ),
            )
        )
        self.project = GatewayProjectBinding(
            project_id="project-a",
            workspace_root_id="root-a",
            workspace_root=self.root,
            execution_target_id="coding-tools-vps",
        )
        self.service = GatewayService(
            repository_factory=self._repository,
            project=self.project,
            broker_factory=self.factory,
            clock=lambda: "2026-08-16T00:02:00.000000Z",
        )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def _repository(self) -> _Repository:
        repository = _Repository(self.task, [self.event])
        self.repositories.append(repository)
        return repository

    @staticmethod
    def authentication(
        *,
        scopes: tuple[str, ...] = ("coding.read", "harness.read"),
        task_ids: tuple[str, ...] = (TASK_ID,),
    ) -> IngressAuthentication:
        return IngressAuthentication(
            IngressIdentity(
                issuer="https://issuer.example",
                audience="https://gateway.example/mcp",
                client_id="chatgpt-client",
                project_id="project-a",
                subject="subject-a",
            ),
            IngressTokenObservation(
                token_id="token-a",
                issued_at=100,
                not_before=100,
                expires_at=200,
                current_oauth_scopes=scopes,
                current_task_scope_ids=task_ids,
            ),
        )

    def test_health_uses_a_worker_repository_without_task_authority(self) -> None:
        caller_thread = threading.get_ident()

        result = asyncio.run(
            self.service.call(self.authentication(), "harness_health", {})
        )

        self.assertFalse(result.is_error)
        self.assertEqual(0, self.factory.read_calls)
        self.assertNotEqual(caller_thread, self.repositories[0].enter_thread)
        data = json.loads(result.structured_content_json or "null")["data"]
        self.assertEqual(7, data["database_schema_version"])

    def test_task_read_requires_positive_task_capability_authority(self) -> None:
        result = asyncio.run(
            self.service.call(
                self.authentication(),
                "harness_task_get",
                {"task_id": TASK_ID},
            )
        )

        self.assertFalse(result.is_error)
        self.assertEqual(1, self.factory.read_calls)
        data = json.loads(result.structured_content_json or "null")["data"]
        self.assertEqual(TASK_ID, data["task_id"])
        self.assertEqual("root-a", data["workspace_root_id"])
        self.assertNotIn(self.root, result.canonical_json)

        missing = TaskCapabilityGrant(
            TaskCapability.TASK_READ,
            AuthorityResourceKind.OPERATION_TASK,
            operation_task_resource_sha256(TASK_ID),
        )
        self.factory.read_authorization = ToolAuthorizationBlock(
            ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            ToolAuthorizationInternalReason.GRANT_MISSING,
            (missing,),
        )
        blocked = asyncio.run(
            self.service.call(
                self.authentication(),
                "harness_task_get",
                {"task_id": TASK_ID},
            )
        )
        self.assertTrue(blocked.is_error)
        blocked_data = json.loads(blocked.structured_content_json or "null")["data"]
        self.assertEqual("capability_required", blocked_data["decision"])
        self.assertEqual([missing.canonical_value], blocked_data["missing_grants"])

    def test_task_read_storage_failure_is_bounded_and_non_disclosing(self) -> None:
        self.factory.read_error = StorageError("secret database detail")
        result = asyncio.run(
            self.service.call(
                self.authentication(),
                "harness_task_get",
                {"task_id": TASK_ID},
            )
        )
        self.assertTrue(result.is_error)
        data = json.loads(result.structured_content_json or "null")["data"]
        self.assertEqual("storage_unavailable", data["failure_code"])
        self.assertNotIn("secret database detail", result.canonical_json)

    def test_local_write_internal_validation_is_bounded_and_non_disclosing(self) -> None:
        result = GatewayService._map_local_write_exception(
            ValidationError("internal", "secret contract detail")
        )
        self.assertTrue(result.is_error)
        data = json.loads(result.structured_content_json or "null")["data"]
        self.assertEqual("internal_bounded_error", data["failure_code"])
        self.assertNotIn("secret contract detail", result.canonical_json)

    def test_event_list_is_bounded_and_authorized(self) -> None:
        result = asyncio.run(
            self.service.call(
                self.authentication(),
                "harness_event_list",
                {"after_sequence": 0, "limit": 10, "task_id": TASK_ID},
            )
        )

        data = json.loads(result.structured_content_json or "null")["data"]
        self.assertEqual(1, len(data))
        self.assertEqual(self.event.event_id, data[0]["event_id"])
        self.assertEqual(1, self.factory.read_calls)

    def test_coding_call_builds_only_replacement_e1_request_fields(self) -> None:
        result = asyncio.run(
            self.service.call(
                self.authentication(),
                "coding_read_file",
                {
                    "end_line": 8,
                    "expected_operation_task_version": 4,
                    "expected_tool_binding_sha256": "a" * 64,
                    "invocation_id": INVOCATION_ID,
                    "max_bytes": 2048,
                    "operation_task_id": TASK_ID,
                    "path": "src/a.py",
                    "retry_of_invocation_id": RETRY_ID,
                    "start_line": 2,
                },
            )
        )

        self.assertEqual("projected", result.content[0].text)
        self.assertEqual(1, self.factory.build_calls)
        request = self.factory.facade.requests[0]
        self.assertEqual(
            '{"end_line":8,"max_bytes":2048,"path":"src/a.py","start_line":2}',
            request.arguments_json,
        )
        self.assertEqual(4, request.expected_operation_task_version)
        self.assertEqual("a" * 64, request.expected_tool_binding_sha256)
        self.assertEqual(RETRY_ID, request.retry_of_invocation_id)
        self.assertEqual("2026-08-16T00:12:00.000000Z", request.deadline_at)
        self.assertEqual(INVOCATION_ID, request.trace_id)

    def test_scope_and_task_confinement_precede_repository_access(self) -> None:
        with self.assertRaises(IngressError) as raised:
            asyncio.run(
                self.service.call(
                    self.authentication(scopes=("harness.read",)),
                    "coding_read_file",
                    {
                        "invocation_id": INVOCATION_ID,
                        "max_bytes": 1,
                        "operation_task_id": TASK_ID,
                        "path": "a.txt",
                    },
                )
            )
        self.assertIs(IngressFailureCode.FORBIDDEN, raised.exception.code)
        self.assertEqual([], self.repositories)

    def test_e4_local_writes_recover_receipts_across_hmac_rotation(self) -> None:
        database = Path(self.temporary_directory.name) / "gateway-e4.sqlite3"
        clock = _MutableClock("2026-08-16T00:00:01.000000Z")
        adapter_calls = 0

        def adapter_factory(_task: TaskRecord) -> object:
            nonlocal adapter_calls
            adapter_calls += 1
            raise AssertionError("Gateway-local writes must not open the adapter")

        def repository_factory() -> SQLiteStorage:
            return SQLiteStorage(database)

        principal_keys = {
            "key-1": b"1" * 32,
            "key-2": b"2" * 32,
        }
        broker_v1 = DefaultGatewayBrokerFactory(
            project=self.project,
            adapter_factory=adapter_factory,
            principal_active_key_id="key-1",
            principal_keys=principal_keys,
            worker_instance_hmac_sha256="a" * 64,
            trusted_clock=clock,
            enable_e4_apply_patch=False,
        )
        service_v1 = GatewayService(
            repository_factory=repository_factory,
            project=self.project,
            broker_factory=broker_v1,
            clock=clock,
            enable_e4=True,
        )
        create_authentication = self.authentication(
            scopes=("harness.task.create", "harness.write"),
            task_ids=(),
        )
        create_arguments = {
            "local_write_invocation_id": (
                "00000000-0000-4000-8000-000000000721"
            ),
            "objective": "Exercise Gateway local writes",
            "title": "Gateway-created task",
            "workspace_root_id": "root-a",
        }

        denied = asyncio.run(
            service_v1.call(
                create_authentication,
                "harness_task_create",
                create_arguments,
            )
        )
        self.assertTrue(denied.is_error)
        denied_data = json.loads(denied.structured_content_json or "null")["data"]
        self.assertEqual("grant_required", denied_data["reason"])

        arguments_sha256, arguments_byte_count, arguments_item_count = (
            _local_write_argument_facts(create_arguments)
        )
        project_binding = broker_v1.project_authority_binding(
            authentication=create_authentication
        )
        request_values = {
            "local_write_invocation_id": create_arguments[
                "local_write_invocation_id"
            ],
            "kind": GatewayLocalWriteKind.TASK_CREATE,
            "project_binding": project_binding,
            "task_binding": None,
            "arguments_sha256": arguments_sha256,
            "arguments_byte_count": arguments_byte_count,
            "arguments_item_count": arguments_item_count,
            "expected_task_version": None,
            "target_status": None,
            "parent_task_id": None,
            "parent_expected_version": None,
        }
        create_request = GatewayLocalWriteRequest(
            **request_values,
            request_sha256=compute_gateway_local_write_request_sha256(
                **request_values
            ),
        )
        grant_nonce_sha256 = hashlib.sha256(b"g" * 32).hexdigest()
        grant_values = {
            "provider_id": "operator-provider",
            "provider_key_id": "operator-key-1",
            "binding": project_binding,
            "create_invocation_id": create_request.local_write_invocation_id,
            "create_request_sha256": create_request.request_sha256,
            "grant_expires_at": "2026-08-16T00:10:00.000000Z",
            "evidence_issued_at": "2026-08-16T00:00:00.000000Z",
            "evidence_expires_at": "2026-08-16T00:05:00.000000Z",
            "nonce_sha256": grant_nonce_sha256,
        }
        grant_evidence = ProjectTaskCreateGrantEvidence(
            **grant_values,
            evidence_id_sha256=(
                compute_project_task_create_grant_evidence_id_sha256(
                    **grant_values
                )
            ),
        )
        clock.value = "2026-08-16T00:00:02.000000Z"
        with SQLiteStorage(database) as storage:
            AuthorityService(
                storage,
                clock=clock,
                authority_provider=_ProjectCreateProvider(grant_evidence),
            ).issue_project_task_create_grant(b"issue")

        clock.value = "2026-08-16T00:00:03.000000Z"
        created = asyncio.run(
            service_v1.call(
                create_authentication,
                "harness_task_create",
                create_arguments,
            )
        )
        self.assertFalse(created.is_error)
        created_data = json.loads(created.structured_content_json or "null")["data"]
        created_task_id = created_data["task_id"]
        self.assertEqual("created", created_data["task_status"])
        self.assertEqual(0, created_data["task_version"])

        transition_authentication = self.authentication(
            scopes=("harness.write",),
            task_ids=(created_task_id,),
        )
        with SQLiteStorage(database) as storage:
            created_task = storage.get_task(created_task_id)
            task_binding = broker_v1.task_authority_binding(
                authentication=transition_authentication,
                task=created_task,
            )
            write_grant = TaskCapabilityGrant(
                TaskCapability.TASK_WRITE,
                AuthorityResourceKind.OPERATION_TASK,
                operation_task_resource_sha256(created_task_id),
            )
            clock.value = "2026-08-16T00:00:04.000000Z"
            AuthorityService(
                storage,
                clock=clock,
                authority_provider=OfflineTrustedAuthorityProvider(
                    "offline-provider", {"offline-key-1": OFFLINE_VERIFY_KEY}
                ),
                project_id="project-a",
                principal_binding_resolver=lambda _task_id: task_binding,
            ).apply_authority_change(
                _issue_presentation(
                    task_binding,
                    issued_at=clock.value,
                    evidence_expires_at="2026-08-16T00:08:00.000000Z",
                    grants=(write_grant,),
                ),
                requested_lease_expires_at="2026-08-16T00:09:00.000000Z",
                actor="test-authority",
                trace_id="gateway-e4-task-write",
            )

        transition_arguments = {
            "expected_operation_task_version": 0,
            "local_write_invocation_id": (
                "00000000-0000-4000-8000-000000000722"
            ),
            "operation_task_id": created_task_id,
            "target_status": "active",
        }
        clock.value = "2026-08-16T00:00:05.000000Z"
        transitioned = asyncio.run(
            service_v1.call(
                transition_authentication,
                "harness_task_transition",
                transition_arguments,
            )
        )
        self.assertFalse(transitioned.is_error)
        transitioned_data = json.loads(
            transitioned.structured_content_json or "null"
        )["data"]
        self.assertEqual("active", transitioned_data["task_status"])
        self.assertEqual(1, transitioned_data["task_version"])

        broker_v2 = DefaultGatewayBrokerFactory(
            project=self.project,
            adapter_factory=adapter_factory,
            principal_active_key_id="key-2",
            principal_keys=principal_keys,
            worker_instance_hmac_sha256="a" * 64,
            trusted_clock=clock,
            enable_e4_apply_patch=False,
        )
        service_v2 = GatewayService(
            repository_factory=repository_factory,
            project=self.project,
            broker_factory=broker_v2,
            clock=clock,
            enable_e4=True,
        )
        clock.value = "2026-08-16T00:00:06.000000Z"
        duplicate_create = asyncio.run(
            service_v2.call(
                create_authentication,
                "harness_task_create",
                create_arguments,
            )
        )
        duplicate_transition = asyncio.run(
            service_v2.call(
                transition_authentication,
                "harness_task_transition",
                transition_arguments,
            )
        )
        self.assertEqual(
            created.structured_content_json,
            duplicate_create.structured_content_json,
        )
        self.assertEqual(
            transitioned.structured_content_json,
            duplicate_transition.structured_content_json,
        )
        with SQLiteStorage(database) as storage:
            self.assertEqual(1, storage.get_task(created_task_id).version)
            connection = storage._require_connection()
            self.assertEqual(
                2,
                connection.execute(
                    "SELECT count(*) FROM gateway_local_write_receipts"
                ).fetchone()[0],
            )
            self.assertEqual(
                1,
                connection.execute(
                    "SELECT count(*) FROM tasks WHERE task_id = ?",
                    (created_task_id,),
                ).fetchone()[0],
            )
        self.assertEqual(0, adapter_calls)

    def test_principal_binding_is_stable_across_hmac_key_rotation(self) -> None:
        identity = self.authentication().identity
        old = IngressPrincipalBindingHasher(
            identity,
            active_key_id="key-1",
            keys={"key-1": b"1" * 32, "key-2": b"2" * 32},
        )
        new = IngressPrincipalBindingHasher(
            identity,
            active_key_id="key-2",
            keys={"key-1": b"1" * 32, "key-2": b"2" * 32},
        )
        old_binding = IngressPrincipalBindingProvider(
            identity, self.project, old
        ).binding_for(TASK_ID)
        new_binding = IngressPrincipalBindingProvider(
            identity, self.project, new
        ).binding_for(TASK_ID)

        self.assertEqual(
            old_binding.stable_principal_binding_id,
            new_binding.stable_principal_binding_id,
        )
        self.assertTrue(old_binding.stable_principal_binding_id.startswith("ingress-v1:"))
        self.assertNotEqual(
            old_binding.principal_binding_hmac_sha256,
            new_binding.principal_binding_hmac_sha256,
        )


if __name__ == "__main__":
    unittest.main()
