from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import UUID


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    CreateMemoryRequest,
    MemoryAccessError,
    MemoryAccessFailure,
    MemoryLookupRequest,
    MemoryNoChangeError,
    MemoryNotFoundError,
    MemoryOperationContext,
    MemoryOptimisticConflictError,
    MemoryRevisionLookupRequest,
    MemoryScope,
    MemorySearchCandidateLimitError,
    MemorySearchRequest,
    MemorySearchStateError,
    MemorySearchStateFailure,
    MemoryValidationCode,
    MemoryValidationError,
    UpdateMemoryRequest,
)
from harness_gateway.core.contracts import StorageError
from harness_gateway.core.events import EventLog
from harness_gateway.core.tasks import TaskStore
import harness_gateway.memory as memory_package
from harness_gateway.memory import MemoryService
from harness_gateway.memory.search import _build_memory_match_expression
from harness_gateway.storage import SQLiteStorage


TASK_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TASK_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
TASK_C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
TASK_D = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
MEMORY_1 = "11111111-1111-4111-8111-111111111111"
MEMORY_2 = "22222222-2222-4222-8222-222222222222"
MEMORY_3 = "33333333-3333-4333-8333-333333333333"
MEMORY_4 = "44444444-4444-4444-8444-444444444444"
MEMORY_5 = "55555555-5555-4555-8555-555555555555"


class _Sequence:
    def __init__(self, values: list[str]) -> None:
        self._values = iter(values)

    def __call__(self) -> str:
        return next(self._values)


class MemoryServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name, "project")
        self.other_root = Path(self.temporary.name, "other")
        self.database_path = Path(self.temporary.name, "state.sqlite3")
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        self.tasks = TaskStore(self.storage)
        self.events = EventLog(self.storage)
        self.task_a = self._create_task(TASK_A, self.root, 1)
        self.task_b = self._create_task(TASK_B, self.root, 2)
        self.task_c = self._create_task(TASK_C, self.other_root, 3)
        self.operation_a = MemoryOperationContext(
            operation_task_id=self.task_a.task_id,
            project_root=self.task_a.workspace_root,
            actor="memory-actor",
            trace_id="memory-trace",
        )
        self.operation_b = MemoryOperationContext(
            operation_task_id=self.task_b.task_id,
            project_root=self.task_b.workspace_root,
            actor="sibling-actor",
            trace_id="sibling-trace",
        )
        self.operation_c = MemoryOperationContext(
            operation_task_id=self.task_c.task_id,
            project_root=self.task_c.workspace_root,
            actor="other-actor",
            trace_id="other-trace",
        )

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary.cleanup()

    def _create_task(self, task_id: str, root: Path, ordinal: int):
        event_id = f"00000000-0000-4000-8000-{ordinal:012d}"
        with patch(
            "harness_gateway.core.tasks.uuid4",
            side_effect=(UUID(task_id), UUID(event_id)),
        ):
            return self.tasks.create_task(
                root,
                f"Task {ordinal}",
                "Memory service fixture",
                actor="task-actor",
                trace_id=f"task-trace-{ordinal}",
            )

    @staticmethod
    def _service(
        storage: SQLiteStorage,
        *,
        uuids: list[str],
        timestamps: list[str],
    ) -> MemoryService:
        return MemoryService(
            storage,
            uuid_factory=_Sequence(uuids),
            clock=_Sequence(timestamps),
        )

    def _create(
        self,
        service: MemoryService,
        *,
        operation: MemoryOperationContext | None = None,
        scope: MemoryScope = MemoryScope.TASK,
        title: str = "Deploy API",
        body: str = "Remember timeout handling and retry policy.",
        tags: tuple[str, ...] = ("Runbook", "API"),
        origin_event_id: str | None = None,
    ):
        selected_operation = operation or self.operation_a
        return service.create_memory(
            CreateMemoryRequest(
                operation=selected_operation,
                scope=scope,
                scope_task_id=(
                    selected_operation.operation_task_id
                    if scope is MemoryScope.TASK
                    else None
                ),
                origin_event_id=origin_event_id,
                source_label="explicit-test",
                title=title,
                body=body,
                tags=tags,
            )
        )

    def _database_counts(self) -> tuple[int, int, int, int, int]:
        connection = sqlite3.connect(self.database_path)
        try:
            return tuple(
                int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                for table in (
                    "memory_records",
                    "memory_revisions",
                    "memory_revision_tags",
                    "memory_search_documents",
                    "harness_events",
                )
            )
        finally:
            connection.close()

    def _database_dump(self) -> tuple[str, ...]:
        connection = sqlite3.connect(self.database_path)
        try:
            return tuple(connection.iterdump())
        finally:
            connection.close()

    def test_public_surface_is_only_the_five_method_memory_service(self) -> None:
        self.assertEqual(["MemoryService"], memory_package.__all__)
        self.assertFalse(hasattr(memory_package, "build_memory_match_expression"))
        self.assertFalse(hasattr(memory_package, "derive_memory_search_tokens"))
        self.assertFalse(hasattr(self.storage, "create_memory_record"))
        self.assertFalse(hasattr(self.storage, "update_memory_record"))
        self.assertEqual(
            {
                "create_memory",
                "get_memory",
                "get_memory_revision",
                "search_memory",
                "update_memory",
            },
            {
                name
                for name in dir(MemoryService)
                if not name.startswith("_")
            },
        )

    def test_storage_recomputes_prepared_tokens_and_audit_payload(self) -> None:
        for ordinal, patched_target, patched_value in (
            (
                1,
                "harness_gateway.memory.store.derive_memory_search_tokens",
                ("caller", "controlled", "projection", "tokens"),
            ),
            (
                2,
                "harness_gateway.memory.store._memory_audit_payload",
                "{}",
            ),
        ):
            service = self._service(
                self.storage,
                uuids=[
                    str(UUID(int=10_000 + ordinal)),
                    str(UUID(int=(1 << 127) + 10_000 + ordinal)),
                ],
                timestamps=[f"2026-08-03T00:00:00.{ordinal:06d}Z"],
            )
            before = self._database_dump()
            with patch(patched_target, return_value=patched_value):
                with self.assertRaises(StorageError):
                    self._create(service)
            self.assertEqual(before, self._database_dump())

    def test_update_rejects_all_caller_prepared_value_tampering(self) -> None:
        creator = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        self._create(creator)
        request = UpdateMemoryRequest(
            self.operation_a,
            MEMORY_1,
            1,
            "Changed title",
            "Changed body",
            ("changed",),
        )
        tampering_cases = (
            (
                "content digest",
                "harness_gateway.memory.store.memory_content_sha256",
                "0" * 64,
            ),
            (
                "revision digest",
                "harness_gateway.memory.store.memory_revision_sha256",
                "0" * 64,
            ),
            (
                "search tokens",
                "harness_gateway.memory.store.derive_memory_search_tokens",
                ("caller", "controlled", "projection", "tokens"),
            ),
            (
                "audit payload",
                "harness_gateway.memory.store._memory_audit_payload",
                "{}",
            ),
        )
        for ordinal, (label, patched_target, patched_value) in enumerate(
            tampering_cases,
            start=2,
        ):
            with self.subTest(label=label):
                updater = self._service(
                    self.storage,
                    uuids=[
                        f"10000000-0000-4000-8000-{ordinal:012d}"
                    ],
                    timestamps=[
                        f"2026-08-03T00:00:00.{ordinal:06d}Z"
                    ],
                )
                before = self._database_dump()
                with patch(patched_target, return_value=patched_value):
                    with self.assertRaises(StorageError):
                        updater.update_memory(request)
                self.assertEqual(before, self._database_dump())

    def test_create_current_revision_projection_and_audit_are_atomic(self) -> None:
        origin = self.events.query_events(task_id=TASK_A, limit=10)[0]
        service = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        record = self._create(service, origin_event_id=origin.event_id)

        self.assertEqual(1, record.current_version)
        self.assertEqual(("api", "runbook"), record.current_tags)
        self.assertEqual(
            record,
            service.get_memory(MemoryLookupRequest(self.operation_a, MEMORY_1)),
        )
        revision = service.get_memory_revision(
            MemoryRevisionLookupRequest(self.operation_a, MEMORY_1, 1)
        )
        self.assertEqual(record.current_body, revision.body)
        self.assertEqual(record.current_revision_sha256, revision.revision_sha256)

        memory_events = self.events.query_events(
            task_id=TASK_A,
            event_type="memory.created",
            limit=10,
        )
        self.assertEqual(1, len(memory_events))
        event = memory_events[0]
        self.assertEqual("memory-actor", event.actor)
        self.assertEqual("memory-trace", event.trace_id)
        payload = json.loads(event.payload_json)
        self.assertEqual(
            {
                "content_sha256": record.current_content_sha256,
                "memory_id": record.memory_id,
                "new_version": 1,
                "old_version": 0,
                "revision_sha256": record.current_revision_sha256,
                "scope": "task",
                "scope_task_id": TASK_A,
            },
            payload,
        )
        self.assertNotIn(record.current_body, event.payload_json)
        self.assertEqual((1, 1, 2, 1), self._database_counts()[:4])

    def test_update_is_optimistic_no_change_safe_and_preserves_history(self) -> None:
        service = self._service(
            self.storage,
            uuids=[
                MEMORY_1,
                "10000000-0000-4000-8000-000000000001",
                "10000000-0000-4000-8000-000000000002",
                "10000000-0000-4000-8000-000000000003",
            ],
            timestamps=[
                "2026-08-03T00:00:00.000001Z",
                "2026-08-03T00:00:00.000002Z",
                "2026-08-03T00:00:00.000003Z",
            ],
        )
        original = self._create(service)
        updated = service.update_memory(
            UpdateMemoryRequest(
                operation=self.operation_a,
                memory_id=MEMORY_1,
                expected_version=1,
                title="Deploy API safely",
                body="Use bounded retries and a timeout.",
                tags=("API", "Updated"),
            )
        )
        self.assertEqual(2, updated.current_version)
        historical = service.get_memory_revision(
            MemoryRevisionLookupRequest(self.operation_a, MEMORY_1, 1)
        )
        self.assertEqual(original.current_body, historical.body)
        reverted = service.update_memory(
            UpdateMemoryRequest(
                operation=self.operation_a,
                memory_id=MEMORY_1,
                expected_version=2,
                title=original.current_title,
                body=original.current_body,
                tags=original.current_tags,
            )
        )
        self.assertEqual(3, reverted.current_version)
        self.assertEqual(original.current_title, reverted.current_title)
        self.assertEqual(original.current_body, reverted.current_body)
        self.assertEqual(original.current_tags, reverted.current_tags)
        self.assertEqual(
            original.current_content_sha256,
            reverted.current_content_sha256,
        )
        self.assertNotEqual(
            original.current_revision_sha256,
            reverted.current_revision_sha256,
        )
        version_two = service.get_memory_revision(
            MemoryRevisionLookupRequest(self.operation_a, MEMORY_1, 2)
        )
        version_three = service.get_memory_revision(
            MemoryRevisionLookupRequest(self.operation_a, MEMORY_1, 3)
        )
        self.assertEqual(updated.current_body, version_two.body)
        self.assertEqual(original.current_body, version_three.body)

        durable_before = self._database_counts()
        with self.assertRaises(MemoryOptimisticConflictError):
            service.update_memory(
                UpdateMemoryRequest(
                    self.operation_a,
                    MEMORY_1,
                    1,
                    "stale",
                    "stale body",
                    (),
                )
            )
        with self.assertRaises(MemoryNoChangeError):
            service.update_memory(
                UpdateMemoryRequest(
                    self.operation_a,
                    MEMORY_1,
                    3,
                    reverted.current_title,
                    reverted.current_body,
                    reverted.current_tags,
                )
            )
        self.assertEqual(durable_before, self._database_counts())
        update_events = self.events.query_events(
            task_id=TASK_A,
            event_type="memory.updated",
            limit=10,
        )
        self.assertEqual(2, len(update_events))
        update_event = update_events[0]
        self.assertEqual("memory-actor", update_event.actor)
        self.assertEqual("memory-trace", update_event.trace_id)
        self.assertEqual(1, update_event.schema_version)
        self.assertEqual(updated.updated_at, update_event.occurred_at)
        self.assertEqual(
            {
                "content_sha256": updated.current_content_sha256,
                "memory_id": updated.memory_id,
                "new_version": 2,
                "old_version": 1,
                "revision_sha256": updated.current_revision_sha256,
                "scope": "task",
                "scope_task_id": TASK_A,
            },
            json.loads(update_event.payload_json),
        )
        self.assertEqual(
            {
                "content_sha256": reverted.current_content_sha256,
                "memory_id": reverted.memory_id,
                "new_version": 3,
                "old_version": 2,
                "revision_sha256": reverted.current_revision_sha256,
                "scope": "task",
                "scope_task_id": TASK_A,
            },
            json.loads(update_events[1].payload_json),
        )
        connection = self.storage._require_connection()
        version_rows = connection.execute(
                """
                SELECT version
                FROM memory_revisions
                WHERE memory_id = ?
                ORDER BY version ASC
                """,
                (MEMORY_1,),
            ).fetchall()
        self.assertEqual([1, 2, 3], [int(row["version"]) for row in version_rows])

    def test_clock_regression_rolls_back_revision_projection_and_event(self) -> None:
        creator = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000010Z"],
        )
        self._create(creator)
        regressing = self._service(
            self.storage,
            uuids=["10000000-0000-4000-8000-000000000002"],
            timestamps=["2026-08-03T00:00:00.000009Z"],
        )
        before = self._database_counts()
        with self.assertRaises(MemoryValidationError) as raised:
            regressing.update_memory(
                UpdateMemoryRequest(
                    self.operation_a,
                    MEMORY_1,
                    1,
                    "changed",
                    "changed body",
                    (),
                )
            )
        self.assertEqual(MemoryValidationCode.CLOCK_REGRESSION, raised.exception.code)
        self.assertEqual(before, self._database_counts())

    def test_update_uses_one_write_transaction_and_no_preflight_read(self) -> None:
        service = self._service(
            self.storage,
            uuids=[
                MEMORY_1,
                "10000000-0000-4000-8000-000000000001",
                "10000000-0000-4000-8000-000000000002",
            ],
            timestamps=[
                "2026-08-03T00:00:00.000001Z",
                "2026-08-03T00:00:00.000002Z",
            ],
        )
        self._create(service)
        with patch.object(
            self.storage,
            "_transaction",
            wraps=self.storage._transaction,
        ) as writes, patch.object(
            self.storage,
            "_read_transaction",
            wraps=self.storage._read_transaction,
        ) as reads:
            updated = service.update_memory(
                UpdateMemoryRequest(
                    self.operation_a,
                    MEMORY_1,
                    1,
                    "one transaction",
                    "one authoritative write transaction",
                    (),
                )
            )
        self.assertEqual(2, updated.current_version)
        self.assertEqual(1, writes.call_count)
        self.assertEqual(0, reads.call_count)

    def test_projection_corruption_precedes_no_change_and_factory_use(self) -> None:
        service = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        record = self._create(service)
        self.storage._require_connection().execute(
            """
            UPDATE memory_search_documents
            SET content_sha256 = ?
            WHERE memory_id = ?
            """,
            ("0" * 64, MEMORY_1),
        )
        with self.assertRaises(MemorySearchStateError) as raised:
            service.update_memory(
                UpdateMemoryRequest(
                    self.operation_a,
                    MEMORY_1,
                    1,
                    record.current_title,
                    record.current_body,
                    record.current_tags,
                )
            )
        self.assertEqual(
            MemorySearchStateFailure.FTS_STATE_INCONSISTENT,
            raised.exception.reason,
        )

    def test_optimistic_conflict_precedes_projection_validation(self) -> None:
        creator = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        self._create(creator)
        self.storage._require_connection().execute(
            """
            UPDATE memory_search_documents
            SET content_sha256 = ?
            WHERE memory_id = ?
            """,
            ("0" * 64, MEMORY_1),
        )

        def unexpected_factory_use() -> str:
            self.fail("optimistic conflict must precede factory use")

        updater = MemoryService(
            self.storage,
            uuid_factory=unexpected_factory_use,
            clock=unexpected_factory_use,
        )
        before = self._database_dump()
        with self.assertRaises(MemoryOptimisticConflictError) as raised:
            updater.update_memory(
                UpdateMemoryRequest(
                    self.operation_a,
                    MEMORY_1,
                    2,
                    "stale change",
                    "stale body",
                    (),
                )
            )
        self.assertEqual(2, raised.exception.expected_version)
        self.assertEqual(1, raised.exception.actual_version)
        self.assertEqual(before, self._database_dump())

    def test_project_and_task_scope_isolation_for_read_update_and_search(self) -> None:
        service = self._service(
            self.storage,
            uuids=[
                MEMORY_1,
                "10000000-0000-4000-8000-000000000001",
                MEMORY_2,
                "10000000-0000-4000-8000-000000000002",
            ],
            timestamps=[
                "2026-08-03T00:00:00.000001Z",
                "2026-08-03T00:00:00.000002Z",
            ],
        )
        project = self._create(
            service,
            scope=MemoryScope.PROJECT,
            title="shared deploy",
        )
        task = self._create(service, title="private deploy")
        self.assertEqual(
            project,
            service.get_memory(MemoryLookupRequest(self.operation_b, MEMORY_1)),
        )
        with self.assertRaises(MemoryAccessError) as sibling:
            service.get_memory(MemoryLookupRequest(self.operation_b, MEMORY_2))
        self.assertEqual(
            MemoryAccessFailure.OPERATION_TASK_MISMATCH,
            sibling.exception.reason,
        )
        with self.assertRaises(MemoryAccessError) as sibling_revision:
            service.get_memory_revision(
                MemoryRevisionLookupRequest(self.operation_b, MEMORY_2, 1)
            )
        self.assertEqual(
            MemoryAccessFailure.OPERATION_TASK_MISMATCH,
            sibling_revision.exception.reason,
        )
        with self.assertRaises(MemoryNotFoundError):
            service.get_memory(MemoryLookupRequest(self.operation_c, MEMORY_1))
        with self.assertRaises(MemoryAccessError) as sibling_update:
            service.update_memory(
                UpdateMemoryRequest(
                    self.operation_b,
                    MEMORY_2,
                    1,
                    "forbidden sibling update",
                    "must not persist",
                    (),
                )
            )
        self.assertEqual(
            MemoryAccessFailure.OPERATION_TASK_MISMATCH,
            sibling_update.exception.reason,
        )
        with self.assertRaises(MemoryNotFoundError):
            service.update_memory(
                UpdateMemoryRequest(
                    self.operation_c,
                    MEMORY_1,
                    1,
                    "forbidden project update",
                    "must not persist",
                    (),
                )
            )

        sibling_search = service.search_memory(
            MemorySearchRequest(
                self.operation_b,
                "deploy",
                (MemoryScope.TASK, MemoryScope.PROJECT),
                TASK_B,
                (),
                10,
            )
        )
        self.assertEqual((MEMORY_1,), tuple(hit.memory_id for hit in sibling_search.hits))
        other_search = service.search_memory(
            MemorySearchRequest(
                self.operation_c,
                "deploy",
                (MemoryScope.PROJECT,),
                None,
                (),
                10,
            )
        )
        self.assertEqual(0, other_search.candidate_count)
        mismatched_root = MemoryOperationContext(
            TASK_A,
            self.task_c.workspace_root,
            "actor",
            "trace",
        )
        with self.assertRaises(MemoryAccessError) as mismatch:
            service.get_memory(MemoryLookupRequest(mismatched_root, task.memory_id))
        self.assertEqual(
            MemoryAccessFailure.TASK_PROJECT_MISMATCH,
            mismatch.exception.reason,
        )

        tasks = TaskStore(self.storage)
        with patch(
            "harness_gateway.core.tasks.uuid4",
            side_effect=(
                UUID(TASK_D),
                UUID("00000000-0000-4000-8000-000000000004"),
            ),
        ):
            child = tasks.create_task(
                self.root,
                "Child task",
                "No task-memory inheritance.",
                actor="task-actor",
                trace_id="child-trace",
                parent_task_id=TASK_A,
            )
        child_operation = MemoryOperationContext(
            TASK_D,
            child.workspace_root,
            "child-actor",
            "child-trace",
        )
        with self.assertRaises(MemoryAccessError):
            service.get_memory(MemoryLookupRequest(child_operation, MEMORY_2))
        child_service = self._service(
            self.storage,
            uuids=[MEMORY_5, "10000000-0000-4000-8000-000000000005"],
            timestamps=["2026-08-03T00:00:00.000010Z"],
        )
        child_record = self._create(
            child_service,
            operation=child_operation,
            title="child private deploy",
        )
        with self.assertRaises(MemoryAccessError):
            service.get_memory(
                MemoryLookupRequest(self.operation_a, child_record.memory_id)
            )

    def test_missing_operation_task_fails_before_memory_or_fts_access(self) -> None:
        missing_operation = MemoryOperationContext(
            "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
            self.task_a.workspace_root,
            "missing-actor",
            "missing-trace",
        )
        service = MemoryService(self.storage)
        self.storage._require_connection().execute("DROP TABLE memory_search_fts")
        with self.assertRaises(MemoryAccessError) as lookup:
            service.get_memory(MemoryLookupRequest(missing_operation, MEMORY_1))
        self.assertEqual(
            MemoryAccessFailure.OPERATION_TASK_MISSING,
            lookup.exception.reason,
        )
        with self.assertRaises(MemoryAccessError) as search:
            service.search_memory(
                MemorySearchRequest(
                    missing_operation,
                    "anything",
                    (MemoryScope.TASK,),
                    missing_operation.operation_task_id,
                    (),
                    10,
                )
            )
        self.assertEqual(
            MemoryAccessFailure.OPERATION_TASK_MISSING,
            search.exception.reason,
        )

    def test_origin_event_mismatch_rolls_back_every_memory_table_and_event(self) -> None:
        sibling_event = self.events.query_events(task_id=TASK_B, limit=10)[0]
        service = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        before = self._database_counts()
        with self.assertRaises(MemoryAccessError) as raised:
            self._create(service, origin_event_id=sibling_event.event_id)
        self.assertEqual(
            MemoryAccessFailure.ORIGIN_EVENT_MISMATCH,
            raised.exception.reason,
        )
        self.assertEqual(before, self._database_counts())

    def test_search_uses_literal_and_tokens_exact_tags_and_stable_scope_order(self) -> None:
        service = self._service(
            self.storage,
            uuids=[
                MEMORY_1,
                "10000000-0000-4000-8000-000000000001",
                MEMORY_2,
                "10000000-0000-4000-8000-000000000002",
                MEMORY_3,
                "10000000-0000-4000-8000-000000000003",
                MEMORY_4,
                "10000000-0000-4000-8000-000000000004",
                MEMORY_4,
                "10000000-0000-4000-8000-000000000004",
            ],
            timestamps=[
                "2026-08-03T00:00:00.000001Z",
                "2026-08-03T00:00:00.000003Z",
                "2026-08-03T00:00:00.000004Z",
                "2026-08-03T00:00:00.000002Z",
                "2026-08-03T00:00:00.000002Z",
            ],
        )
        task = self._create(
            service,
            title="alpha OR beta memory",
            body="literal operator test",
            tags=("Required", "Second"),
        )
        project = self._create(
            service,
            scope=MemoryScope.PROJECT,
            title="alpha OR beta project",
            body="literal operator test",
            tags=("required", "second"),
        )
        self._create(
            service,
            scope=MemoryScope.PROJECT,
            title="alpha beta only",
            body="does not contain the operator token",
            tags=("other",),
        )
        older_project = self._create(
            service,
            scope=MemoryScope.PROJECT,
            title="alpha OR beta older project",
            body="literal operator test",
            tags=("required",),
        )
        expression = _build_memory_match_expression('alpha OR "beta"*')
        self.assertEqual(
            '{title_tokens body_tokens tag_tokens}:"alpha" AND '
            '{title_tokens body_tokens tag_tokens}:"or" AND '
            '{title_tokens body_tokens tag_tokens}:"beta"',
            expression,
        )
        result = service.search_memory(
            MemorySearchRequest(
                self.operation_a,
                'alpha OR "beta"*',
                (MemoryScope.TASK, MemoryScope.PROJECT),
                TASK_A,
                (" REQUIRED ",),
                10,
            )
        )
        self.assertEqual(3, result.candidate_count)
        self.assertEqual(
            (task.memory_id, project.memory_id, older_project.memory_id),
            tuple(hit.memory_id for hit in result.hits),
        )
        self.assertFalse(hasattr(result.hits[0], "body"))
        both_tags = service.search_memory(
            MemorySearchRequest(
                self.operation_a,
                'alpha OR "beta"*',
                (MemoryScope.TASK, MemoryScope.PROJECT),
                TASK_A,
                ("required", "second"),
                10,
            )
        )
        self.assertEqual(
            (task.memory_id, project.memory_id),
            tuple(hit.memory_id for hit in both_tags.hits),
        )

    def test_search_breaks_equal_timestamp_ties_by_binary_memory_id(self) -> None:
        service = self._service(
            self.storage,
            uuids=[
                MEMORY_2,
                "10000000-0000-4000-8000-000000000002",
                MEMORY_1,
                "10000000-0000-4000-8000-000000000001",
            ],
            timestamps=[
                "2026-08-03T00:00:00.000001Z",
                "2026-08-03T00:00:00.000001Z",
            ],
        )
        second = self._create(
            service,
            scope=MemoryScope.PROJECT,
            title="equal timestamp ordering",
            tags=(),
        )
        first = self._create(
            service,
            scope=MemoryScope.PROJECT,
            title="equal timestamp ordering",
            tags=(),
        )
        self.assertEqual(MEMORY_2, second.memory_id)
        self.assertEqual(MEMORY_1, first.memory_id)

        result = service.search_memory(
            MemorySearchRequest(
                self.operation_a,
                "equal timestamp ordering",
                (MemoryScope.PROJECT,),
                None,
                (),
                10,
            )
        )
        self.assertEqual(
            (MEMORY_1, MEMORY_2),
            tuple(hit.memory_id for hit in result.hits),
        )

    def test_integrated_cjk_and_mixed_latin_search_uses_shared_tokens(self) -> None:
        service = self._service(
            self.storage,
            uuids=[
                MEMORY_1,
                "10000000-0000-4000-8000-000000000001",
                MEMORY_2,
                "10000000-0000-4000-8000-000000000002",
                MEMORY_3,
                "10000000-0000-4000-8000-000000000003",
                MEMORY_4,
                "10000000-0000-4000-8000-000000000004",
            ],
            timestamps=[
                "2026-08-03T00:00:00.000001Z",
                "2026-08-03T00:00:00.000002Z",
                "2026-08-03T00:00:00.000003Z",
                "2026-08-03T00:00:00.000004Z",
            ],
        )
        mixed = self._create(
            service,
            title="ChatGPT\u8bb0\u5fc6",
            body="mixed Latin and Han",
            tags=(),
        )
        japanese = self._create(
            service,
            title="\u30c6\u30b9\u30c8",
            body="Japanese token fixture",
            tags=(),
        )
        korean = self._create(
            service,
            title="\uba54\ubaa8\ub9ac",
            body="Hangul token fixture",
            tags=(),
        )
        normalized = self._create(
            service,
            title="\uff25\uff52\uff52\uff4f\uff52\uff1a\uff14\uff12\uff01",
            body="NFKC punctuation numeric fixture",
            tags=(),
        )
        for query, expected_id in (
            ("chatgpt\u8bb0\u5fc6", mixed.memory_id),
            ("\u30c6\u30b9\u30c8", japanese.memory_id),
            ("\uba54\ubaa8\ub9ac", korean.memory_id),
            ("error: 42!", normalized.memory_id),
        ):
            result = service.search_memory(
                MemorySearchRequest(
                    self.operation_a,
                    query,
                    (MemoryScope.TASK,),
                    TASK_A,
                    (),
                    10,
                )
            )
            self.assertEqual((expected_id,), tuple(hit.memory_id for hit in result.hits))

    def test_failure_injection_rolls_back_create_and_update(self) -> None:
        failures: set[str] = set()

        def injector(step: str) -> None:
            if step in failures:
                raise RuntimeError(step)

        self.storage.close()
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        self.storage._memory_failure_injector = injector
        create_steps = (
            "create.operation_task",
            "create.identity",
            "create.revision",
            "create.tags",
            "create.projection",
            "create.event",
            "create.precommit",
        )
        for ordinal, step in enumerate(create_steps, start=10):
            failures.clear()
            failures.add(step)
            failing = self._service(
                self.storage,
                uuids=[
                    str(UUID(int=ordinal)),
                    str(UUID(int=(1 << 127) + ordinal)),
                ],
                timestamps=[f"2026-08-03T00:00:00.{ordinal:06d}Z"],
            )
            before = self._database_counts()
            dump_before = self._database_dump()
            with self.assertRaises(RuntimeError):
                self._create(failing)
            self.assertEqual(before, self._database_counts())
            self.assertEqual(dump_before, self._database_dump())

        failures.clear()
        creator = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000100Z"],
        )
        record = self._create(creator)
        update_steps = (
            "update.current",
            "update.revision",
            "update.tags",
            "update.projection",
            "update.pointer",
            "update.event",
            "update.precommit",
        )
        for ordinal, step in enumerate(update_steps, start=101):
            failures.clear()
            failures.add(step)
            failing = self._service(
                self.storage,
                uuids=[str(UUID(int=(1 << 126) + ordinal))],
                timestamps=[f"2026-08-03T00:00:00.{ordinal:06d}Z"],
            )
            before_update = self._database_counts()
            dump_before_update = self._database_dump()
            with self.assertRaises(RuntimeError):
                failing.update_memory(
                    UpdateMemoryRequest(
                        self.operation_a,
                        record.memory_id,
                        1,
                        f"updated title {ordinal}",
                        f"updated body {ordinal}",
                        (),
                    )
                )
            self.assertEqual(before_update, self._database_counts())
            self.assertEqual(dump_before_update, self._database_dump())
            self.assertEqual(
                1,
                failing.get_memory(
                    MemoryLookupRequest(self.operation_a, record.memory_id)
                ).current_version,
            )

    def test_candidate_count_is_exact_and_row_1001_fails_all_or_nothing(self) -> None:
        unauthorized = self._service(
            self.storage,
            uuids=[
                str(UUID(int=5_000)),
                str(UUID(int=(1 << 127) + 5_000)),
            ],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        self._create(
            unauthorized,
            operation=self.operation_c,
            scope=MemoryScope.PROJECT,
            title="candidate ceiling",
            body="must not enter another project's eligible candidate set",
            tags=(),
        )
        generated_uuids: list[str] = []
        for ordinal in range(1, 1002):
            generated_uuids.extend(
                (
                    str(UUID(int=ordinal)),
                    str(UUID(int=(1 << 127) + ordinal)),
                )
            )
        service = self._service(
            self.storage,
            uuids=generated_uuids,
            timestamps=["2026-08-03T00:00:00.000001Z"] * 1001,
        )
        for ordinal in range(1000):
            self._create(
                service,
                scope=MemoryScope.PROJECT,
                title="candidate ceiling",
                body=f"bounded candidate {ordinal}",
                tags=(),
            )
        request = MemorySearchRequest(
            self.operation_a,
            "candidate ceiling",
            (MemoryScope.PROJECT,),
            None,
            (),
            1,
        )
        bounded = service.search_memory(request)
        self.assertEqual(1000, bounded.candidate_count)
        self.assertEqual(1, len(bounded.hits))
        self.assertEqual(str(UUID(int=1)), bounded.hits[0].memory_id)
        wide = service.search_memory(
            MemorySearchRequest(
                self.operation_a,
                "candidate ceiling",
                (MemoryScope.PROJECT,),
                None,
                (),
                100,
            )
        )
        self.assertEqual(1000, wide.candidate_count)
        self.assertEqual(100, len(wide.hits))

        self._create(
            service,
            scope=MemoryScope.PROJECT,
            title="candidate ceiling",
            body="bounded candidate 1000",
            tags=(),
        )
        with self.assertRaises(MemorySearchCandidateLimitError) as raised:
            service.search_memory(request)
        self.assertEqual(1000, raised.exception.limit)

    def test_search_fails_closed_on_visible_projection_digest_drift(self) -> None:
        service = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        self._create(service, title="projection integrity")
        connection = self.storage._require_connection()
        connection.execute(
            """
            UPDATE memory_search_documents
            SET content_sha256 = ?
            WHERE memory_id = ?
            """,
            ("0" * 64, MEMORY_1),
        )
        with self.assertRaises(MemorySearchStateError) as raised:
            service.search_memory(
                MemorySearchRequest(
                    self.operation_a,
                    "projection",
                    (MemoryScope.TASK,),
                    TASK_A,
                    (),
                    10,
                )
            )
        self.assertEqual(
            MemorySearchStateFailure.FTS_STATE_INCONSISTENT,
            raised.exception.reason,
        )

    def test_search_fails_closed_when_fts_object_is_missing(self) -> None:
        service = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        self._create(service, title="missing index")
        self.storage._require_connection().execute("DROP TABLE memory_search_fts")
        with self.assertRaises(MemorySearchStateError) as raised:
            service.search_memory(
                MemorySearchRequest(
                    self.operation_a,
                    "missing",
                    (MemoryScope.TASK,),
                    TASK_A,
                    (),
                    10,
                )
            )
        self.assertEqual(
            MemorySearchStateFailure.FTS_STATE_MISSING,
            raised.exception.reason,
        )

    def test_ordinary_match_and_trigger_corruption_map_to_fts_corrupt(self) -> None:
        service = self._service(
            self.storage,
            uuids=[
                MEMORY_1,
                "10000000-0000-4000-8000-000000000001",
                "10000000-0000-4000-8000-000000000002",
            ],
            timestamps=[
                "2026-08-03T00:00:00.000001Z",
                "2026-08-03T00:00:00.000002Z",
            ],
        )
        self._create(service, title="ordinary corruption")
        self.storage._require_connection().execute(
            "DROP TABLE memory_search_fts_data"
        )
        with self.assertRaises(MemorySearchStateError) as search_error:
            service.search_memory(
                MemorySearchRequest(
                    self.operation_a,
                    "ordinary",
                    (MemoryScope.TASK,),
                    TASK_A,
                    (),
                    10,
                )
            )
        self.assertEqual(
            MemorySearchStateFailure.FTS_CORRUPT,
            search_error.exception.reason,
        )
        before = self._database_counts()
        with self.assertRaises(MemorySearchStateError) as update_error:
            service.update_memory(
                UpdateMemoryRequest(
                    self.operation_a,
                    MEMORY_1,
                    1,
                    "ordinary corruption updated",
                    "trigger must fail closed",
                    (),
                )
            )
        self.assertEqual(
            MemorySearchStateFailure.FTS_CORRUPT,
            update_error.exception.reason,
        )
        self.assertEqual(before, self._database_counts())

    def test_close_reopen_preserves_current_history_and_search(self) -> None:
        service = self._service(
            self.storage,
            uuids=[
                MEMORY_1,
                "10000000-0000-4000-8000-000000000001",
                "10000000-0000-4000-8000-000000000002",
            ],
            timestamps=[
                "2026-08-03T00:00:00.000001Z",
                "2026-08-03T00:00:00.000002Z",
            ],
        )
        self._create(service, title="restart memory")
        expected = service.update_memory(
            UpdateMemoryRequest(
                self.operation_a,
                MEMORY_1,
                1,
                "restart memory updated",
                "restart-safe exact bytes",
                ("Restart",),
            )
        )
        self.storage.close()
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        reopened = MemoryService(self.storage)
        self.assertEqual(
            expected,
            reopened.get_memory(MemoryLookupRequest(self.operation_a, MEMORY_1)),
        )
        self.assertEqual(
            1,
            reopened.search_memory(
                MemorySearchRequest(
                    self.operation_a,
                    "restart updated",
                    (MemoryScope.TASK,),
                    TASK_A,
                    (),
                    10,
                )
            ).candidate_count,
        )


if __name__ == "__main__":
    unittest.main()
