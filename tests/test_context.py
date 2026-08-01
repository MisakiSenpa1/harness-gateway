from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    ContextContentType,
    ContextItem,
    ContextItemTooLargeError,
    ContextOmission,
    ContextOmissionReason,
    ContextPacket,
    ContextPacketTooLargeError,
    ContextProvenance,
    ContextService,
    ContextSnapshot,
    ContextSnapshotError,
    ContextSnapshotFailure,
    ContextSourceKind,
    EventLog,
    TaskNotFoundError,
    TaskStatus,
    TaskStore,
    ValidationError,
    canonicalize_context_json,
)
from harness_gateway.core.contracts import (
    CONTEXT_PACKET_SCHEMA_VERSION,
    MAX_CONTEXT_EVENT_CANDIDATES,
    MAX_CONTEXT_ITEM_BYTES,
    MAX_CONTEXT_ITEMS,
    MAX_CONTEXT_PACKET_BYTES,
    StorageClosedError,
)
from harness_gateway.core.events import MAX_PAYLOAD_BYTES
from harness_gateway.storage import SQLiteStorage


class _StaticRepository:
    def __init__(self, snapshot: object) -> None:
        self.snapshot = snapshot

    def read_context_snapshot(self, task_id: str) -> object:
        return self.snapshot


class _TrackingSQLiteStorage(SQLiteStorage):
    def __init__(self, database_path: Path) -> None:
        super().__init__(database_path)
        self.read_transaction_entries = 0
        self.read_transaction_was_active = False

    @contextmanager
    def _read_transaction(self) -> Iterator[sqlite3.Connection]:
        with super()._read_transaction() as connection:
            self.read_transaction_entries += 1
            self.read_transaction_was_active = connection.in_transaction
            yield connection


class _AppendAfterSnapshotRepository:
    def __init__(
        self,
        storage: SQLiteStorage,
        events: EventLog,
        task_id: str,
    ) -> None:
        self.storage = storage
        self.events = events
        self.task_id = task_id
        self.snapshot: ContextSnapshot | None = None

    def read_context_snapshot(self, task_id: str) -> ContextSnapshot:
        self.snapshot = self.storage.read_context_snapshot(task_id)
        self.events.append_event(
            self.task_id,
            "context.after_snapshot",
            actor="test-suite",
            trace_id="trace-after-snapshot",
            payload={"later": True},
        )
        return self.snapshot


class ContextContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.task_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        self.unicode_text = "\u4f60\u597d"
        self.content = canonicalize_context_json(
            {"unicode": self.unicode_text, "a": 1}
        )
        self.content_digest = hashlib.sha256(
            self.content.encode("utf-8")
        ).hexdigest()
        self.provenance = ContextProvenance(
            source_kind=ContextSourceKind.TASK,
            source_id=self.task_id,
            source_version=0,
            source_locator=None,
            content_sha256=self.content_digest,
        )
        self.item = ContextItem(
            provenance=self.provenance,
            content_type=ContextContentType.CANONICAL_JSON,
            content=self.content,
        )

    def test_canonical_serialization_digest_and_unicode_are_stable(self) -> None:
        packet = ContextPacket.create(
            task_id=self.task_id,
            task_version=0,
            event_watermark=0,
            items=(self.item,),
            omissions=(),
        )
        repeated = ContextPacket.create(
            task_id=self.task_id,
            task_version=0,
            event_watermark=0,
            items=(self.item,),
            omissions=(),
        )

        self.assertEqual(
            canonicalize_context_json({"a": 1, "unicode": self.unicode_text}),
            self.content,
        )
        self.assertEqual(packet, repeated)
        self.assertEqual(packet.canonical_json, repeated.canonical_json)
        self.assertIn(self.unicode_text, packet.canonical_json)
        self.assertEqual(
            packet.canonical_json,
            json.dumps(
                json.loads(packet.canonical_json),
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
        )

        serialized = json.loads(packet.canonical_json)
        digest = serialized.pop("packet_sha256")
        unsigned = json.dumps(
            serialized,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        self.assertEqual(
            hashlib.sha256(unsigned.encode("utf-8")).hexdigest(),
            digest,
        )
        self.assertEqual(packet.packet_sha256, digest)
        self.assertEqual(CONTEXT_PACKET_SCHEMA_VERSION, packet.packet_schema_version)

    def test_contracts_are_immutable_and_decoded_content_is_detached(self) -> None:
        packet = ContextPacket.create(
            task_id=self.task_id,
            task_version=0,
            event_watermark=0,
            items=(self.item,),
            omissions=(),
        )
        decoded = self.item.content_value
        self.assertIsInstance(decoded, dict)
        decoded["a"] = 99  # type: ignore[index]

        self.assertEqual(1, self.item.content_value["a"])  # type: ignore[index]
        self.assertEqual(self.content_digest, self.item.provenance.content_sha256)
        self.assertIsInstance(packet.items, tuple)
        self.assertIsInstance(packet.omissions, tuple)
        with self.assertRaises(FrozenInstanceError):
            packet.task_version = 1  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            self.item.content = "{}"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            self.provenance.source_version = 1  # type: ignore[misc]

    def test_direct_construction_rejects_noncanonical_or_invalid_values(self) -> None:
        invalid_provenance = (
            {"source_id": self.task_id.upper()},
            {"content_sha256": self.content_digest.upper()},
            {"source_version": -1},
            {"source_locator": "task.json"},
        )
        for overrides in invalid_provenance:
            with self.subTest(overrides=overrides):
                values = {
                    "source_kind": ContextSourceKind.TASK,
                    "source_id": self.task_id,
                    "source_version": 0,
                    "source_locator": None,
                    "content_sha256": self.content_digest,
                }
                values.update(overrides)
                with self.assertRaises(ValidationError):
                    ContextProvenance(**values)  # type: ignore[arg-type]

        with self.assertRaises(ValidationError):
            ContextProvenance(
                source_kind=ContextSourceKind.SKILL,
                source_id="skill-id",
                source_version=0,
                source_locator="../escape/SKILL.md",
                content_sha256=self.content_digest,
            )
        with self.assertRaises(ValidationError):
            ContextItem(
                provenance=self.provenance,
                content_type=ContextContentType.CANONICAL_JSON,
                content='{"z":1, "a":2}',
            )
        with self.assertRaises(ValidationError):
            ContextOmission(
                source_kind=ContextSourceKind.EVENT,
                reason=ContextOmissionReason.ITEM_LIMIT,
                omitted_item_count=0,
                first_omitted_source_id=str(uuid4()),
                first_omitted_source_version=1,
            )
        with self.assertRaises(ValidationError):
            ContextPacket(
                packet_schema_version=CONTEXT_PACKET_SCHEMA_VERSION,
                task_id=self.task_id,
                task_version=0,
                event_watermark=0,
                items=(self.item,),
                omissions=(),
                packet_sha256="0" * 64,
            )
        with self.assertRaises(ValidationError):
            ContextPacket.create(
                task_id=self.task_id,
                task_version=0,
                event_watermark=0,
                items=[self.item],  # type: ignore[arg-type]
                omissions=(),
            )

    def test_item_content_limit_is_a_structured_error(self) -> None:
        content = canonicalize_context_json({"blob": "x" * MAX_CONTEXT_ITEM_BYTES})
        provenance = ContextProvenance(
            source_kind=ContextSourceKind.TASK,
            source_id=self.task_id,
            source_version=0,
            source_locator=None,
            content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        )
        with self.assertRaises(ContextItemTooLargeError) as raised:
            ContextItem(
                provenance=provenance,
                content_type=ContextContentType.CANONICAL_JSON,
                content=content,
            )
        self.assertEqual(ContextSourceKind.TASK, raised.exception.source_kind)
        self.assertGreater(raised.exception.actual_bytes, MAX_CONTEXT_ITEM_BYTES)


class ContextServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        runtime_root = ROOT / "runtime" / "test-context"
        runtime_root.mkdir(parents=True, exist_ok=True)
        self.temporary_directory = tempfile.TemporaryDirectory(dir=runtime_root)
        self.root = Path(self.temporary_directory.name)
        self.database_path = self.root / "harness.db"
        self.storage = _TrackingSQLiteStorage(self.database_path)
        self.storage.initialize()
        self.tasks = TaskStore(self.storage)
        self.events = EventLog(self.storage)
        self.context = ContextService(self.storage)

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary_directory.cleanup()

    def create_task(self, **overrides: object):
        arguments: dict[str, object] = {
            "workspace_root": self.root / "workspace",
            "title": "V2.0 上下文",
            "objective": "Build deterministic task and event context.",
            "actor": "chatgpt-web",
            "trace_id": "trace-context-create",
        }
        arguments.update(overrides)
        return self.tasks.create_task(**arguments)  # type: ignore[arg-type]

    def append_events(
        self,
        task_id: str,
        count: int,
        *,
        payload_size: int = 0,
    ) -> None:
        for index in range(count):
            payload: dict[str, object] = {"index": index}
            if payload_size:
                payload["blob"] = "x" * payload_size
            self.events.append_event(
                task_id,
                "context.fixture",
                actor="test-suite",
                trace_id="trace-context-fixture",
                payload=payload,
            )

    def test_basic_assembly_contains_complete_task_and_ordered_events(self) -> None:
        task = self.create_task()
        task = self.tasks.transition_task(
            task.task_id,
            TaskStatus.ACTIVE,
            expected_version=0,
            actor="chatgpt-web",
            trace_id="trace-context-transition",
        )
        custom = self.events.append_event(
            task.task_id,
            "context.unicode",
            actor="test-suite",
            trace_id="trace-context-unicode",
            payload={"message": "\u4f60\u597d", "z": 1},
        )
        stored_events = self.events.query_events(task_id=task.task_id, limit=20)

        before_event_count = len(stored_events)
        packet = self.context.build_context(task.task_id)
        repeated = self.context.build_context(task.task_id)
        after_event_count = len(
            self.events.query_events(task_id=task.task_id, limit=20)
        )

        self.assertEqual(packet.canonical_json, repeated.canonical_json)
        self.assertEqual(packet.packet_sha256, repeated.packet_sha256)
        self.assertEqual(before_event_count, after_event_count)
        self.assertEqual(task.task_id, packet.task_id)
        self.assertEqual(task.version, packet.task_version)
        self.assertEqual(stored_events[-1].sequence, packet.event_watermark)
        self.assertEqual(1 + len(stored_events), len(packet.items))
        self.assertEqual((), packet.omissions)

        task_item = packet.items[0]
        self.assertEqual(ContextSourceKind.TASK, task_item.provenance.source_kind)
        self.assertEqual(task.task_id, task_item.provenance.source_id)
        self.assertEqual(task.version, task_item.provenance.source_version)
        self.assertIsNone(task_item.provenance.source_locator)
        self.assertEqual(
            {
                "created_at": task.created_at,
                "objective": task.objective,
                "parent_task_id": task.parent_task_id,
                "status": task.status.value,
                "task_id": task.task_id,
                "title": task.title,
                "updated_at": task.updated_at,
                "version": task.version,
                "workspace_root": task.workspace_root,
            },
            task_item.content_value,
        )

        event_items = packet.items[1:]
        self.assertEqual(
            [event.sequence for event in stored_events],
            [item.provenance.source_version for item in event_items],
        )
        for event, item in zip(stored_events, event_items, strict=True):
            self.assertEqual(ContextSourceKind.EVENT, item.provenance.source_kind)
            self.assertEqual(event.event_id, item.provenance.source_id)
            self.assertEqual(event.sequence, item.provenance.source_version)
            self.assertIsNone(item.provenance.source_locator)
            self.assertEqual(
                hashlib.sha256(item.content.encode("utf-8")).hexdigest(),
                item.provenance.content_sha256,
            )
            content = item.content_value
            self.assertEqual(
                {
                    "actor",
                    "event_id",
                    "event_type",
                    "occurred_at",
                    "parent_event_id",
                    "payload",
                    "schema_version",
                    "sequence",
                    "task_id",
                    "trace_id",
                },
                set(content),  # type: ignore[arg-type]
            )
            self.assertEqual(event.payload, content["payload"])  # type: ignore[index]
        self.assertEqual(
            custom.payload,
            event_items[-1].content_value["payload"],  # type: ignore[index]
        )

    def test_snapshot_is_consistent_and_reopen_is_byte_identical(self) -> None:
        task = self.create_task()
        self.append_events(task.task_id, 3)
        transactions_before = self.storage.read_transaction_entries
        snapshot = self.storage.read_context_snapshot(task.task_id)

        self.assertEqual(
            transactions_before + 1,
            self.storage.read_transaction_entries,
        )
        self.assertTrue(self.storage.read_transaction_was_active)
        self.assertEqual(4, snapshot.total_event_count)
        self.assertEqual(4, len(snapshot.events))
        self.assertEqual(snapshot.events[-1].sequence, snapshot.event_watermark)
        self.assertEqual(
            sorted(event.sequence for event in snapshot.events),
            [event.sequence for event in snapshot.events],
        )
        first = self.context.build_context(task.task_id).canonical_json
        self.storage.close()

        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        try:
            self.assertEqual(1, reopened.schema_version())
            second = ContextService(reopened).build_context(task.task_id).canonical_json
        finally:
            reopened.close()
        self.assertEqual(first, second)

    def test_later_state_is_not_mixed_into_established_snapshot(self) -> None:
        task = self.create_task()
        self.append_events(task.task_id, 1)
        wrapper = _AppendAfterSnapshotRepository(
            self.storage,
            self.events,
            task.task_id,
        )

        packet = ContextService(wrapper).build_context(task.task_id)
        self.assertIsNotNone(wrapper.snapshot)
        assert wrapper.snapshot is not None
        self.assertEqual(wrapper.snapshot.event_watermark, packet.event_watermark)
        self.assertEqual(
            wrapper.snapshot.total_event_count,
            len(packet.items) - 1,
        )

        later_packet = self.context.build_context(task.task_id)
        self.assertGreater(later_packet.event_watermark, packet.event_watermark)
        self.assertEqual(len(packet.items) + 1, len(later_packet.items))

    def test_event_watermark_is_task_specific_not_global(self) -> None:
        task = self.create_task(title="Primary")
        other = self.create_task(title="Other", trace_id="trace-other-create")
        primary_event = self.events.append_event(
            task.task_id,
            "context.primary",
            actor="test-suite",
            trace_id="trace-primary-event",
            payload={},
        )
        later_global_event = self.events.append_event(
            other.task_id,
            "context.other",
            actor="test-suite",
            trace_id="trace-other-event",
            payload={},
        )

        packet = self.context.build_context(task.task_id)
        self.assertEqual(primary_event.sequence, packet.event_watermark)
        self.assertGreater(later_global_event.sequence, packet.event_watermark)
        self.assertEqual(
            {task.task_id},
            {
                item.content_value["task_id"]  # type: ignore[index]
                for item in packet.items
            },
        )

    def test_item_limit_has_exact_nonoverlapping_omission(self) -> None:
        task = self.create_task()
        self.append_events(task.task_id, 299)
        snapshot = self.storage.read_context_snapshot(task.task_id)

        packet = self.context.build_context(task.task_id)
        self.assertEqual(MAX_CONTEXT_ITEMS, len(packet.items))
        self.assertEqual(1, len(packet.omissions))
        omission = packet.omissions[0]
        self.assertEqual(ContextOmissionReason.ITEM_LIMIT, omission.reason)
        included_events = len(packet.items) - 1
        self.assertEqual(
            snapshot.total_event_count - included_events,
            omission.omitted_item_count,
        )
        first_omitted = snapshot.events[included_events]
        self.assertEqual(first_omitted.event_id, omission.first_omitted_source_id)
        self.assertEqual(
            first_omitted.sequence,
            omission.first_omitted_source_version,
        )
        self.assertLessEqual(
            len(packet.canonical_json.encode("utf-8")),
            MAX_CONTEXT_PACKET_BYTES,
        )

    def test_byte_limit_trims_whole_events_without_item_limit_overlap(self) -> None:
        task = self.create_task()
        self.append_events(task.task_id, 79, payload_size=5000)
        snapshot = self.storage.read_context_snapshot(task.task_id)

        first = self.context.build_context(task.task_id)
        second = self.context.build_context(task.task_id)
        self.assertEqual(first.canonical_json, second.canonical_json)
        self.assertEqual(snapshot.event_watermark, first.event_watermark)
        self.assertGreater(
            first.event_watermark,
            first.items[-1].provenance.source_version,
        )
        self.assertLess(len(first.items), 1 + snapshot.total_event_count)
        self.assertEqual(1, len(first.omissions))
        omission = first.omissions[0]
        self.assertEqual(ContextOmissionReason.BYTE_LIMIT, omission.reason)
        self.assertNotIn(
            ContextOmissionReason.ITEM_LIMIT,
            {item.reason for item in first.omissions},
        )
        included_events = len(first.items) - 1
        self.assertEqual(
            snapshot.total_event_count - included_events,
            omission.omitted_item_count,
        )
        self.assertEqual(
            snapshot.events[included_events].event_id,
            omission.first_omitted_source_id,
        )
        self.assertEqual(
            snapshot.events[included_events].sequence,
            omission.first_omitted_source_version,
        )
        self.assertLessEqual(
            len(first.canonical_json.encode("utf-8")),
            MAX_CONTEXT_PACKET_BYTES,
        )
        for index, item in enumerate(first.items[1:]):
            self.assertEqual(
                snapshot.events[index].event_id,
                item.provenance.source_id,
            )
            self.assertEqual(
                snapshot.events[index].payload,
                item.content_value["payload"],  # type: ignore[index]
            )

    def test_candidate_limit_reports_exact_count_and_1001st_event(self) -> None:
        task = self.create_task()
        self.append_events(task.task_id, MAX_CONTEXT_EVENT_CANDIDATES + 1)
        snapshot = self.storage.read_context_snapshot(task.task_id)
        self.assertEqual(MAX_CONTEXT_EVENT_CANDIDATES + 2, snapshot.total_event_count)
        self.assertEqual(MAX_CONTEXT_EVENT_CANDIDATES + 1, len(snapshot.events))

        first = self.context.build_context(task.task_id)
        second = self.context.build_context(task.task_id)
        self.assertEqual(first.canonical_json, second.canonical_json)
        self.assertEqual(
            [
                ContextOmissionReason.ITEM_LIMIT,
                ContextOmissionReason.CANDIDATE_LIMIT,
            ],
            [omission.reason for omission in first.omissions],
        )
        included_events = len(first.items) - 1
        item_omission, candidate_omission = first.omissions
        self.assertEqual(
            MAX_CONTEXT_EVENT_CANDIDATES - included_events,
            item_omission.omitted_item_count,
        )
        self.assertEqual(
            snapshot.events[included_events].event_id,
            item_omission.first_omitted_source_id,
        )
        self.assertEqual(
            snapshot.total_event_count - MAX_CONTEXT_EVENT_CANDIDATES,
            candidate_omission.omitted_item_count,
        )
        first_excess = snapshot.events[MAX_CONTEXT_EVENT_CANDIDATES]
        self.assertEqual(
            first_excess.event_id,
            candidate_omission.first_omitted_source_id,
        )
        self.assertEqual(
            first_excess.sequence,
            candidate_omission.first_omitted_source_version,
        )
        self.assertEqual(
            snapshot.total_event_count,
            included_events
            + item_omission.omitted_item_count
            + candidate_omission.omitted_item_count,
        )

    def test_invalid_missing_closed_and_inconsistent_snapshots_fail_explicitly(self) -> None:
        task = self.create_task()
        with self.assertRaises(ValidationError):
            self.context.build_context(task.task_id.upper())
        with self.assertRaises(TaskNotFoundError):
            self.context.build_context(str(uuid4()))

        snapshot = self.storage.read_context_snapshot(task.task_id)
        inconsistent = replace(
            snapshot,
            total_event_count=snapshot.total_event_count + 1,
        )
        with self.assertRaises(ContextSnapshotError) as raised:
            ContextService(_StaticRepository(inconsistent)).build_context(task.task_id)
        self.assertEqual(
            ContextSnapshotFailure.INCONSISTENT_EVENT_ROWS,
            raised.exception.reason,
        )

        malformed_event = replace(snapshot.events[0], payload_json="not-json")
        malformed = replace(snapshot, events=(malformed_event,))
        with self.assertRaises(ContextSnapshotError) as malformed_raised:
            ContextService(_StaticRepository(malformed)).build_context(task.task_id)
        self.assertEqual(
            ContextSnapshotFailure.MALFORMED_EVENT,
            malformed_raised.exception.reason,
        )

        self.storage.close()
        with self.assertRaises(StorageClosedError):
            self.context.build_context(task.task_id)

    def test_oversized_examined_event_fails_without_partial_content(self) -> None:
        task = self.create_task()
        event = self.events.append_event(
            task.task_id,
            "context.oversized",
            actor="test-suite",
            trace_id="trace-context-oversized",
            payload={"blob": "x" * (MAX_PAYLOAD_BYTES - 16)},
        )

        with self.assertRaises(ContextItemTooLargeError) as raised:
            self.context.build_context(task.task_id)
        self.assertEqual(event.event_id, raised.exception.source_id)
        self.assertEqual(ContextSourceKind.EVENT, raised.exception.source_kind)

    def test_unrepresentable_mandatory_packet_is_a_structured_error(self) -> None:
        task = self.create_task()
        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            128,
        ):
            with self.assertRaises(ContextPacketTooLargeError):
                self.context.build_context(task.task_id)

    def test_schema_and_migration_compatibility_remain_v1(self) -> None:
        task = self.create_task()
        self.context.build_context(task.task_id)
        self.assertEqual(1, self.storage.schema_version())
        migration_files = sorted(
            path.name
            for path in (
                SRC / "harness_gateway" / "storage" / "migrations"
            ).glob("*.sql")
        )
        self.assertEqual(["0001_core.sql"], migration_files)


if __name__ == "__main__":
    unittest.main()
