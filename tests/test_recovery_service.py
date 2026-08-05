from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    ContextService,
    RecoveryCaptureRequest,
    RecoveryError,
    RecoveryFailureCode,
    RecoveryManifestListRequest,
    RecoveryManifestCursor,
    RecoveryOperationContext,
    RecoveryService,
    RecoverContextRequest,
    RecoverableTaskListRequest,
)
from harness_gateway.core.tasks import TaskStore
from harness_gateway.storage import SQLiteStorage


class RecoveryServiceTests(unittest.TestCase):
    def test_missing_operation_task_is_finite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            storage = SQLiteStorage(Path(directory) / "state.sqlite3")
            storage.initialize()
            operation = RecoveryOperationContext(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                str(Path(directory) / "project"),
                "actor",
                "trace",
            )
            with self.assertRaises(RecoveryError) as caught:
                RecoveryService(storage).list_manifests(
                    RecoveryManifestListRequest(operation, None, 10)
                )
            self.assertEqual(RecoveryFailureCode.OPERATION_TASK_NOT_FOUND, caught.exception.code)
            storage.close()

    def test_explicit_manifest_not_latest_selection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            storage = SQLiteStorage(Path(directory) / "state.sqlite3")
            storage.initialize()
            task = TaskStore(storage).create_task(
                Path(directory) / "project",
                "Recovery",
                "Explicit IDs",
                actor="actor",
                trace_id="trace",
            )
            operation = RecoveryOperationContext(task.task_id, task.workspace_root, "actor", "trace")
            packet = ContextService(storage).build_context(task.task_id)
            values = iter(
                [
                    UUID("55555555-5555-4555-8555-555555555555"),
                    UUID("66666666-6666-4666-8666-666666666666"),
                ]
            )
            service = RecoveryService(storage, uuid_factory=lambda: next(values), clock=lambda: task.created_at)
            manifest = service.capture_context(RecoveryCaptureRequest(operation, packet))
            self.assertEqual(manifest.manifest_id, service.list_manifests(RecoveryManifestListRequest(operation, None, 10)).manifests[0].manifest_id)
            storage.close()

    def test_task_cursor_does_not_skip_the_next_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            storage = SQLiteStorage(Path(directory) / "state.sqlite3")
            storage.initialize()
            store = TaskStore(storage)
            tasks = [
                store.create_task(
                    Path(directory) / "project",
                    f"Recovery {index}",
                    "Cursor continuation",
                    actor="actor",
                    trace_id=f"trace-{index}",
                )
                for index in range(3)
            ]
            uuid_values = iter(
                UUID(f"{index:08d}-0000-4000-8000-000000000000")
                for index in range(1, 7)
            )
            for task in tasks:
                operation = RecoveryOperationContext(
                    task.task_id,
                    task.workspace_root,
                    "actor",
                    "trace",
                )
                packet = ContextService(storage).build_context(task.task_id)
                RecoveryService(
                    storage,
                    uuid_factory=lambda: next(uuid_values),
                    clock=lambda task=task: task.created_at,
                ).capture_context(RecoveryCaptureRequest(operation, packet))

            ordered = sorted(tasks, key=lambda item: (item.created_at, item.task_id))
            service = RecoveryService(storage)
            first = service.list_recoverable_tasks(
                RecoverableTaskListRequest(ordered[0].workspace_root, None, 1)
            )
            self.assertEqual((ordered[0].task_id,), tuple(item.task_id for item in first.tasks))
            self.assertIsNotNone(first.next_cursor)
            second = service.list_recoverable_tasks(
                RecoverableTaskListRequest(
                    ordered[0].workspace_root,
                    first.next_cursor,
                    1,
                )
            )
            self.assertEqual((ordered[1].task_id,), tuple(item.task_id for item in second.tasks))
            storage.close()

    def test_manifest_cursor_rejects_cross_task_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            storage = SQLiteStorage(Path(directory) / "state.sqlite3")
            storage.initialize()
            store = TaskStore(storage)
            first_task = store.create_task(
                Path(directory) / "project",
                "First",
                "Cursor scope",
                actor="actor",
                trace_id="trace-first",
            )
            second_task = store.create_task(
                Path(directory) / "project",
                "Second",
                "Cursor scope",
                actor="actor",
                trace_id="trace-second",
            )
            values = iter(
                [
                    UUID("21212121-2121-4121-8121-212121212121"),
                    UUID("23232323-2323-4323-8323-232323232323"),
                    UUID("24242424-2424-4424-8424-242424242424"),
                    UUID("25252525-2525-4525-8525-252525252525"),
                ]
            )
            manifests = []
            for task in (first_task, second_task):
                operation = RecoveryOperationContext(
                    task.task_id,
                    task.workspace_root,
                    "actor",
                    "trace",
                )
                manifests.append(
                    RecoveryService(
                        storage,
                        uuid_factory=lambda: next(values),
                        clock=lambda task=task: task.created_at,
                    ).capture_context(
                        RecoveryCaptureRequest(
                            operation,
                            ContextService(storage).build_context(task.task_id),
                        )
                    )
                )
            first_operation = RecoveryOperationContext(
                first_task.task_id,
                first_task.workspace_root,
                "actor",
                "trace",
            )
            with self.assertRaises(RecoveryError) as caught:
                RecoveryService(storage).list_manifests(
                    RecoveryManifestListRequest(
                        first_operation,
                        RecoveryManifestCursor(
                            second_task.task_id,
                            manifests[1].created_event_sequence,
                        ),
                        1,
                    )
                )
            self.assertEqual(RecoveryFailureCode.CURSOR_SCOPE_MISMATCH, caught.exception.code)
            storage.close()


if __name__ == "__main__":
    unittest.main()
