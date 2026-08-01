from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.contracts import (
    InvalidParentTaskError,
    InvalidTaskTransitionError,
    OptimisticConflictError,
    StorageError,
    TaskNotFoundError,
    TaskStatus,
    ValidationError,
)
from harness_gateway.core.events import EventLog
from harness_gateway.core.tasks import (
    TASK_CREATED_EVENT,
    TASK_STATUS_CHANGED_EVENT,
    TaskStore,
)
from harness_gateway.storage import SQLiteStorage


class TaskStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.database_path = self.root / "harness.db"
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        self.tasks = TaskStore(self.storage)
        self.events = EventLog(self.storage)

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary_directory.cleanup()

    def create_task(self, **overrides: object):
        arguments: dict[str, object] = {
            "workspace_root": self.root / "workspace",
            "title": "V1 task",
            "objective": "Exercise the persistent lifecycle.",
            "actor": "chatgpt-web",
            "trace_id": "trace-create",
        }
        arguments.update(overrides)
        return self.tasks.create_task(**arguments)  # type: ignore[arg-type]

    def test_task_creation_lookup_and_automatic_event(self) -> None:
        task = self.create_task()

        UUID(task.task_id)
        self.assertEqual(TaskStatus.CREATED, task.status)
        self.assertEqual(0, task.version)
        self.assertEqual(str((self.root / "workspace").resolve()), task.workspace_root)
        self.assertEqual(task, self.tasks.get_task(task.task_id))
        self.assertEqual(task.created_at, task.updated_at)
        self.assertTrue(task.created_at.endswith("Z"))

        events = self.events.query_events(task_id=task.task_id)
        self.assertEqual(1, len(events))
        event = events[0]
        self.assertEqual(TASK_CREATED_EVENT, event.event_type)
        self.assertEqual(task.task_id, event.task_id)
        self.assertEqual("chatgpt-web", event.actor)
        self.assertEqual("trace-create", event.trace_id)
        self.assertEqual({"status": "created", "version": 0}, event.payload)
        self.assertEqual(task.created_at, event.occurred_at)

    def test_task_id_requires_canonical_lowercase_uuid(self) -> None:
        fixed_uuid = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
        with patch("harness_gateway.core.tasks.uuid4", return_value=fixed_uuid):
            task = self.create_task()

        self.assertEqual(task, self.tasks.get_task(str(fixed_uuid)))
        with self.assertRaises(ValidationError):
            self.tasks.get_task(str(fixed_uuid).upper())
        with self.assertRaises(ValidationError):
            self.tasks.get_task(fixed_uuid.hex)

    def test_path_and_text_validation_and_utf8_byte_limits(self) -> None:
        normalized = self.create_task(
            workspace_root=self.root / "workspace" / ".." / "normalized",
            title="é" * 256,
            objective="界" * 100,
        )
        self.assertEqual(str((self.root / "normalized").resolve()), normalized.workspace_root)

        invalid_cases = (
            {"workspace_root": "bad\x00path"},
            {"workspace_root": ""},
            {"title": "bad\x00title"},
            {"title": ""},
            {"title": "é" * 257},
            {"objective": "bad\x00objective"},
            {"objective": "x" * (16 * 1024 + 1)},
        )
        for overrides in invalid_cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValidationError):
                    self.create_task(**overrides)

    def test_all_valid_transition_edges_and_terminal_versions(self) -> None:
        primary = self.create_task(trace_id="trace-primary")
        for expected_version, target in enumerate(
            (
                TaskStatus.ACTIVE,
                TaskStatus.BLOCKED,
                TaskStatus.ACTIVE,
                TaskStatus.COMPLETED,
            )
        ):
            primary = self.tasks.transition_task(
                primary.task_id,
                target,
                expected_version=expected_version,
                actor="chatgpt-web",
                trace_id="trace-primary",
            )
            self.assertEqual(expected_version + 1, primary.version)
            self.assertEqual(target, primary.status)

        cancelled = self.create_task(trace_id="trace-cancel")
        cancelled = self.tasks.transition_task(
            cancelled.task_id,
            TaskStatus.CANCELLED,
            expected_version=0,
            actor="chatgpt-web",
            trace_id="trace-cancel",
        )
        self.assertEqual(TaskStatus.CANCELLED, cancelled.status)

        active_failed = self.create_task(trace_id="trace-active-fail")
        active_failed = self.tasks.transition_task(
            active_failed.task_id,
            TaskStatus.ACTIVE,
            expected_version=0,
            actor="chatgpt-web",
            trace_id="trace-active-fail",
        )
        active_failed = self.tasks.transition_task(
            active_failed.task_id,
            TaskStatus.FAILED,
            expected_version=1,
            actor="chatgpt-web",
            trace_id="trace-active-fail",
        )
        self.assertEqual(TaskStatus.FAILED, active_failed.status)

        blocked_failed = self.create_task(trace_id="trace-blocked-fail")
        for expected_version, target in enumerate(
            (TaskStatus.ACTIVE, TaskStatus.BLOCKED, TaskStatus.FAILED)
        ):
            blocked_failed = self.tasks.transition_task(
                blocked_failed.task_id,
                target,
                expected_version=expected_version,
                actor="chatgpt-web",
                trace_id="trace-blocked-fail",
            )
        self.assertEqual(TaskStatus.FAILED, blocked_failed.status)

    def test_invalid_transition_leaves_task_and_events_unchanged(self) -> None:
        task = self.create_task()
        with self.assertRaises(InvalidTaskTransitionError):
            self.tasks.transition_task(
                task.task_id,
                TaskStatus.COMPLETED,
                expected_version=0,
                actor="chatgpt-web",
                trace_id="trace-invalid",
            )

        self.assertEqual(task, self.tasks.get_task(task.task_id))
        self.assertEqual(1, len(self.events.query_events(task_id=task.task_id)))

    def test_optimistic_conflict_leaves_task_and_events_unchanged(self) -> None:
        task = self.create_task()
        with self.assertRaises(OptimisticConflictError) as raised:
            self.tasks.transition_task(
                task.task_id,
                TaskStatus.ACTIVE,
                expected_version=1,
                actor="chatgpt-web",
                trace_id="trace-conflict",
            )

        self.assertEqual(0, raised.exception.actual_version)
        self.assertEqual(task, self.tasks.get_task(task.task_id))
        self.assertEqual(1, len(self.events.query_events(task_id=task.task_id)))

    def test_parent_task_validation(self) -> None:
        fixed_uuid = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
        with patch("harness_gateway.core.tasks.uuid4", return_value=fixed_uuid):
            parent = self.create_task(title="Parent")
        child = self.create_task(
            title="Child", parent_task_id=parent.task_id, trace_id="trace-child"
        )
        self.assertEqual(parent.task_id, child.parent_task_id)

        with self.assertRaises(ValidationError):
            self.create_task(
                parent_task_id=parent.task_id.upper(), title="Uppercase parent"
            )
        with self.assertRaises(InvalidParentTaskError):
            self.create_task(parent_task_id=str(uuid4()), title="Orphan")
        with self.assertRaises(ValidationError):
            self.create_task(parent_task_id="not-a-uuid", title="Invalid parent")

    def test_transition_and_event_roll_back_as_one_transaction(self) -> None:
        fixed_uuid = UUID("00000000-0000-4000-8000-000000000001")
        with patch("harness_gateway.core.tasks.uuid4", return_value=fixed_uuid):
            task = self.create_task()
            with self.assertRaises(StorageError):
                self.tasks.transition_task(
                    task.task_id,
                    TaskStatus.ACTIVE,
                    expected_version=0,
                    actor="chatgpt-web",
                    trace_id="trace-rollback",
                )

        recovered = self.tasks.get_task(task.task_id)
        self.assertEqual(TaskStatus.CREATED, recovered.status)
        self.assertEqual(0, recovered.version)
        events = self.events.query_events(task_id=task.task_id)
        self.assertEqual(1, len(events))
        self.assertEqual(TASK_CREATED_EVENT, events[0].event_type)

    def test_database_close_and_reopen_recovers_task_and_events(self) -> None:
        task = self.create_task()
        task = self.tasks.transition_task(
            task.task_id,
            TaskStatus.ACTIVE,
            expected_version=0,
            actor="chatgpt-web",
            trace_id="trace-reopen",
        )
        event_sequences = [
            event.sequence for event in self.events.query_events(task_id=task.task_id)
        ]
        self.storage.close()

        reopened_storage = SQLiteStorage(self.database_path)
        reopened_storage.initialize()
        try:
            reopened_tasks = TaskStore(reopened_storage)
            reopened_events = EventLog(reopened_storage)
            self.assertEqual(task, reopened_tasks.get_task(task.task_id))
            self.assertEqual(
                event_sequences,
                [
                    event.sequence
                    for event in reopened_events.query_events(task_id=task.task_id)
                ],
            )
            self.assertEqual(
                [TASK_CREATED_EVENT, TASK_STATUS_CHANGED_EVENT],
                [
                    event.event_type
                    for event in reopened_events.query_events(task_id=task.task_id)
                ],
            )
        finally:
            reopened_storage.close()

    def test_missing_task_lookup_uses_domain_exception(self) -> None:
        missing_id = str(uuid4())
        with self.assertRaises(TaskNotFoundError):
            self.tasks.get_task(missing_id)


if __name__ == "__main__":
    unittest.main()
