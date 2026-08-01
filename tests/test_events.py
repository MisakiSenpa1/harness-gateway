from __future__ import annotations

import math
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.contracts import (
    InvalidParentEventError,
    TaskNotFoundError,
    ValidationError,
)
from harness_gateway.core.events import EventLog, MAX_PAYLOAD_BYTES
from harness_gateway.core.tasks import TaskStore
from harness_gateway.storage import SQLiteStorage


class EventLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.database_path = self.root / "harness.db"
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        self.tasks = TaskStore(self.storage)
        self.events = EventLog(self.storage)
        self.task_one = self.tasks.create_task(
            self.root / "one",
            "Task one",
            "First event stream.",
            actor="chatgpt-web",
            trace_id="trace-one-create",
        )
        self.task_two = self.tasks.create_task(
            self.root / "two",
            "Task two",
            "Second event stream.",
            actor="chatgpt-web",
            trace_id="trace-two-create",
        )

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary_directory.cleanup()

    def test_event_ordering_parent_link_and_filters(self) -> None:
        first = self.events.append_event(
            self.task_one.task_id,
            "test.observed",
            actor="test-suite",
            trace_id="trace-shared",
            payload={"order": 1},
        )
        second = self.events.append_event(
            self.task_one.task_id,
            "test.finished",
            actor="test-suite",
            trace_id="trace-shared",
            parent_event_id=first.event_id,
            payload={"order": 2},
        )
        third = self.events.append_event(
            self.task_two.task_id,
            "test.observed",
            actor="test-suite",
            trace_id="trace-other",
            payload={"order": 3},
        )

        all_events = self.events.query_events(limit=20)
        sequences = [event.sequence for event in all_events]
        self.assertEqual(sorted(sequences), sequences)
        self.assertEqual(len(sequences), len(set(sequences)))
        self.assertEqual(first.event_id, second.parent_event_id)

        task_one_events = self.events.query_events(task_id=self.task_one.task_id)
        self.assertEqual(
            ["task.created", "test.observed", "test.finished"],
            [event.event_type for event in task_one_events],
        )
        observed = self.events.query_events(event_type="test.observed")
        self.assertEqual([first.event_id, third.event_id], [event.event_id for event in observed])
        shared = self.events.query_events(trace_id="trace-shared")
        self.assertEqual([first.event_id, second.event_id], [event.event_id for event in shared])
        after_first = self.events.query_events(
            task_id=self.task_one.task_id,
            after_sequence=first.sequence,
            limit=1,
        )
        self.assertEqual([second.event_id], [event.event_id for event in after_first])

    def test_payload_bounds_canonicalization_and_immutable_contract(self) -> None:
        payload = {"z": 1, "a": ["雪", True]}
        event = self.events.append_event(
            self.task_one.task_id,
            "payload.canonical",
            actor="test-suite",
            trace_id="trace-payload",
            payload=payload,
        )
        self.assertEqual('{"a":["雪",true],"z":1}', event.payload_json)

        payload["z"] = 99
        decoded = event.payload
        decoded["z"] = 100
        self.assertEqual(1, event.payload["z"])

        invalid_payloads = (
            {"too_large": "x" * MAX_PAYLOAD_BYTES},
            {"not_finite": math.nan},
            {1: "non-string key"},
            {"nul": "bad\x00value"},
        )
        for invalid_payload in invalid_payloads:
            with self.subTest(payload=repr(invalid_payload)[:80]):
                with self.assertRaises(ValidationError):
                    self.events.append_event(
                        self.task_one.task_id,
                        "payload.invalid",
                        actor="test-suite",
                        trace_id="trace-payload",
                        payload=invalid_payload,  # type: ignore[arg-type]
                    )

        cyclic: dict[str, object] = {}
        cyclic["self"] = cyclic
        with self.assertRaises(ValidationError):
            self.events.append_event(
                self.task_one.task_id,
                "payload.cyclic",
                actor="test-suite",
                trace_id="trace-payload",
                payload=cyclic,
            )

        stored_types = [
            stored.event_type
            for stored in self.events.query_events(task_id=self.task_one.task_id)
        ]
        self.assertNotIn("payload.invalid", stored_types)
        self.assertNotIn("payload.cyclic", stored_types)

    def test_invalid_task_and_parent_event_references(self) -> None:
        with self.assertRaises(TaskNotFoundError):
            self.events.append_event(
                str(uuid4()),
                "test.missing-task",
                actor="test-suite",
                trace_id="trace-missing",
                payload={},
            )
        with self.assertRaises(InvalidParentEventError):
            self.events.append_event(
                self.task_one.task_id,
                "test.missing-parent",
                actor="test-suite",
                trace_id="trace-missing",
                parent_event_id=str(uuid4()),
                payload={},
            )

    def test_parent_event_id_requires_canonical_lowercase_uuid(self) -> None:
        fixed_uuid = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
        with patch("harness_gateway.core.events.uuid4", return_value=fixed_uuid):
            first = self.events.append_event(
                self.task_one.task_id,
                "test.parent",
                actor="test-suite",
                trace_id="trace-parent-case",
                payload={},
            )
        accepted = self.events.append_event(
            self.task_one.task_id,
            "test.child",
            actor="test-suite",
            trace_id="trace-parent-case",
            parent_event_id=first.event_id,
            payload={},
        )
        self.assertEqual(first.event_id, accepted.parent_event_id)

        with self.assertRaises(ValidationError):
            self.events.append_event(
                self.task_one.task_id,
                "test.uppercase-parent",
                actor="test-suite",
                trace_id="trace-parent-case",
                parent_event_id=first.event_id.upper(),
                payload={},
            )

    def test_event_history_has_no_mutation_api_and_database_triggers_reject_it(self) -> None:
        self.assertFalse(hasattr(self.events, "update_event"))
        self.assertFalse(hasattr(self.events, "delete_event"))
        existing = self.events.query_events(task_id=self.task_one.task_id)[0]
        self.storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE harness_events SET actor = ? WHERE event_id = ?",
                    ("changed", existing.event_id),
                )
            connection.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "DELETE FROM harness_events WHERE event_id = ?",
                    (existing.event_id,),
                )


if __name__ == "__main__":
    unittest.main()
