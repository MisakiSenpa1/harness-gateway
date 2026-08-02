from __future__ import annotations

import tempfile
import unittest
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from unittest.mock import patch
from uuid import UUID


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    ContextService,
    ContextSourceKind,
    CreateMemoryRequest,
    ExactMemorySelection,
    LexicalMemorySelection,
    MemoryAccessError,
    MemoryAccessFailure,
    MemoryContextBuildRequest,
    MemoryCorruptionError,
    MemoryCorruptionFailure,
    MemoryLookupRequest,
    MemoryOperationContext,
    MemoryRevisionReference,
    MemoryScope,
    MemorySearchStateError,
    MemorySearchStateFailure,
    UpdateMemoryRequest,
)
from harness_gateway.core.tasks import TaskStore
from harness_gateway.memory import MemoryService
from harness_gateway.storage import SQLiteStorage


TASK_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
MEMORY_1 = "11111111-1111-4111-8111-111111111111"
MEMORY_2 = "22222222-2222-4222-8222-222222222222"


class _Sequence:
    def __init__(self, values: list[str]) -> None:
        self._values = iter(values)

    def __call__(self) -> str:
        return next(self._values)


class _CountingStorage(SQLiteStorage):
    def __init__(self, database_path: Path) -> None:
        super().__init__(database_path)
        self.read_transaction_count = 0

    @contextmanager
    def _read_transaction(self) -> Iterator[object]:
        self.read_transaction_count += 1
        with super()._read_transaction() as transaction:
            yield transaction


class MemoryContextSQLiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name, "project")
        self.other_root = Path(self.temporary.name, "other")
        self.database_path = Path(self.temporary.name, "state.sqlite3")
        self.storage = _CountingStorage(self.database_path)
        self.storage.initialize()
        tasks = TaskStore(self.storage)
        with patch(
            "harness_gateway.core.tasks.uuid4",
            side_effect=(
                UUID(TASK_ID),
                UUID("00000000-0000-4000-8000-000000000001"),
            ),
        ):
            self.task = tasks.create_task(
                self.root,
                "Memory context task",
                "Verify one SQLite snapshot.",
                actor="task-actor",
                trace_id="task-trace",
            )
        self.operation = MemoryOperationContext(
            TASK_ID,
            self.task.workspace_root,
            "memory-actor",
            "memory-trace",
        )

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary.cleanup()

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
        scope: MemoryScope,
        title: str,
        body: str = "context body",
        tags: tuple[str, ...] = ("context",),
    ):
        return service.create_memory(
            CreateMemoryRequest(
                operation=self.operation,
                scope=scope,
                scope_task_id=TASK_ID if scope is MemoryScope.TASK else None,
                origin_event_id=None,
                source_label="context-test",
                title=title,
                body=body,
                tags=tags,
            )
        )

    @staticmethod
    def _reference(record) -> MemoryRevisionReference:
        return MemoryRevisionReference(
            record.memory_id,
            record.current_version,
            record.current_revision_sha256,
        )

    def test_exact_historical_selection_is_ordered_and_uses_one_read(self) -> None:
        service = self._service(
            self.storage,
            uuids=[
                MEMORY_1,
                "10000000-0000-4000-8000-000000000001",
                MEMORY_2,
                "10000000-0000-4000-8000-000000000002",
                "10000000-0000-4000-8000-000000000003",
            ],
            timestamps=[
                "2026-08-03T00:00:00.000001Z",
                "2026-08-03T00:00:00.000002Z",
                "2026-08-03T00:00:00.000003Z",
            ],
        )
        task_record = self._create(
            service,
            scope=MemoryScope.TASK,
            title="task historical",
        )
        project_record = self._create(
            service,
            scope=MemoryScope.PROJECT,
            title="project current",
        )
        historical_reference = self._reference(task_record)
        service.update_memory(
            UpdateMemoryRequest(
                self.operation,
                task_record.memory_id,
                1,
                "task current",
                "updated body",
                ("context",),
            )
        )
        request = MemoryContextBuildRequest(
            self.operation,
            ExactMemorySelection(
                (self._reference(project_record), historical_reference)
            ),
        )
        before = self.storage.read_transaction_count
        packet = ContextService(self.storage).build_context_with_memory(request)

        self.assertEqual(before + 1, self.storage.read_transaction_count)
        memory_items = [
            item
            for item in packet.items
            if item.provenance.source_kind is ContextSourceKind.MEMORY
        ]
        self.assertEqual(
            (MEMORY_1, MEMORY_2),
            tuple(item.provenance.source_id for item in memory_items),
        )
        self.assertEqual(1, memory_items[0].provenance.source_version)
        self.assertEqual("task historical", memory_items[0].content_value["title"])

        expected_json = packet.canonical_json
        self.storage.close()
        self.storage = _CountingStorage(self.database_path)
        self.storage.initialize()
        reopened = ContextService(self.storage).build_context_with_memory(request)
        self.assertEqual(expected_json, reopened.canonical_json)

    def test_lexical_snapshot_keeps_exact_candidate_count_beyond_limit(self) -> None:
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
        self._create(service, scope=MemoryScope.TASK, title="lexical selected")
        self._create(service, scope=MemoryScope.PROJECT, title="lexical selected")
        selection = LexicalMemorySelection(
            "lexical selected",
            (MemoryScope.TASK, MemoryScope.PROJECT),
            TASK_ID,
            ("context",),
            1,
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        snapshot = self.storage.read_memory_context_snapshot(request)

        self.assertEqual(2, snapshot.lexical_candidate_count)
        self.assertEqual(1, len(snapshot.selected_revisions))
        packet = ContextService(self.storage).build_context_with_memory(request)
        self.assertEqual(
            1,
            sum(
                item.provenance.source_kind is ContextSourceKind.MEMORY
                for item in packet.items
            ),
        )
        self.assertFalse(
            any(
                omission.source_kind is ContextSourceKind.MEMORY
                for omission in packet.omissions
            )
        )

    def test_lexical_snapshot_validates_candidates_beyond_result_limit(self) -> None:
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
        self._create(service, scope=MemoryScope.TASK, title="bounded candidate")
        self._create(
            service,
            scope=MemoryScope.PROJECT,
            title="bounded candidate",
        )
        self.storage._require_connection().execute(
            """
            UPDATE memory_search_documents
            SET content_sha256 = ?
            WHERE memory_id = ?
            """,
            ("0" * 64, MEMORY_2),
        )
        request = MemoryContextBuildRequest(
            self.operation,
            LexicalMemorySelection(
                "bounded candidate",
                (MemoryScope.TASK, MemoryScope.PROJECT),
                TASK_ID,
                ("context",),
                1,
            ),
        )

        with self.assertRaises(MemorySearchStateError) as raised:
            self.storage.read_memory_context_snapshot(request)
        self.assertEqual(
            MemorySearchStateFailure.FTS_STATE_INCONSISTENT,
            raised.exception.reason,
        )

    def test_exact_selection_never_executes_fts(self) -> None:
        service = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        record = self._create(
            service,
            scope=MemoryScope.TASK,
            title="exact without fts",
        )
        self.storage._require_connection().execute("DROP TABLE memory_search_fts")
        request = MemoryContextBuildRequest(
            self.operation,
            ExactMemorySelection((self._reference(record),)),
        )

        snapshot = self.storage.read_memory_context_snapshot(request)
        self.assertEqual((MEMORY_1,), tuple(r.memory_id for r in snapshot.selected_revisions))

        mismatched = MemoryContextBuildRequest(
            self.operation,
            ExactMemorySelection(
                (
                    MemoryRevisionReference(
                        record.memory_id,
                        record.current_version,
                        "0" * 64,
                    ),
                )
            ),
        )
        with self.assertRaises(MemoryCorruptionError) as raised:
            self.storage.read_memory_context_snapshot(mismatched)
        self.assertEqual(
            MemoryCorruptionFailure.DIGEST_MISMATCH,
            raised.exception.reason,
        )

    def test_operation_root_fails_before_fts_access(self) -> None:
        self.storage._require_connection().execute("DROP TABLE memory_search_fts")
        mismatched = MemoryOperationContext(
            TASK_ID,
            str(self.other_root.resolve()),
            "actor",
            "trace",
        )
        request = MemoryContextBuildRequest(
            mismatched,
            LexicalMemorySelection(
                "anything",
                (MemoryScope.TASK,),
                TASK_ID,
                (),
                10,
            ),
        )
        with self.assertRaises(MemoryAccessError) as raised:
            self.storage.read_memory_context_snapshot(request)
        self.assertEqual(
            MemoryAccessFailure.TASK_PROJECT_MISMATCH,
            raised.exception.reason,
        )

    def test_concurrent_update_is_seen_entirely_before_or_after(self) -> None:
        creator = self._service(
            self.storage,
            uuids=[MEMORY_1, "10000000-0000-4000-8000-000000000001"],
            timestamps=["2026-08-03T00:00:00.000001Z"],
        )
        self._create(
            creator,
            scope=MemoryScope.TASK,
            title="before snapshot",
        )
        second = SQLiteStorage(self.database_path)
        second.initialize()
        updater = self._service(
            second,
            uuids=["10000000-0000-4000-8000-000000000002"],
            timestamps=["2026-08-03T00:00:00.000002Z"],
        )
        selection = LexicalMemorySelection(
            "before snapshot",
            (MemoryScope.TASK,),
            TASK_ID,
            (),
            10,
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        original = self.storage._read_context_snapshot_in_transaction
        triggered = False

        def interleave(transaction, task_id):
            nonlocal triggered
            context = original(transaction, task_id)
            if not triggered:
                triggered = True
                updater.update_memory(
                    UpdateMemoryRequest(
                        self.operation,
                        MEMORY_1,
                        1,
                        "after snapshot",
                        "updated concurrently",
                        ("context",),
                    )
                )
            return context

        try:
            with patch.object(
                self.storage,
                "_read_context_snapshot_in_transaction",
                side_effect=interleave,
            ):
                snapshot = self.storage.read_memory_context_snapshot(request)
        finally:
            second.close()

        self.assertTrue(triggered)
        self.assertEqual(1, snapshot.selected_revisions[0].version)
        self.assertEqual(
            2,
            MemoryService(self.storage).get_memory(
                MemoryLookupRequest(self.operation, MEMORY_1)
            ).current_version,
        )


if __name__ == "__main__":
    unittest.main()
