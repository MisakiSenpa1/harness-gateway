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
from uuid import UUID, uuid4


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
    HarnessEvent,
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


def _context_item(
    source_kind: ContextSourceKind,
    source_id: str,
    source_version: int,
    content_value: object,
) -> ContextItem:
    content = canonicalize_context_json(content_value)
    return ContextItem(
        provenance=ContextProvenance(
            source_kind=source_kind,
            source_id=source_id,
            source_version=source_version,
            source_locator=None,
            content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        ),
        content_type=ContextContentType.CANONICAL_JSON,
        content=content,
    )


def _task_content(task_id: str, version: int) -> dict[str, object]:
    return {
        "created_at": "2026-08-02T00:00:00Z",
        "objective": "Build deterministic context.",
        "parent_task_id": None,
        "status": "created",
        "task_id": task_id,
        "title": "Context fixture",
        "updated_at": "2026-08-02T00:00:00Z",
        "version": version,
        "workspace_root": "C:/workspace",
    }


def _event_content(
    event_id: str,
    task_id: str,
    sequence: int,
) -> dict[str, object]:
    return {
        "actor": "test-suite",
        "event_id": event_id,
        "event_type": "context.fixture",
        "occurred_at": "2026-08-02T00:00:01Z",
        "parent_event_id": None,
        "payload": {"sequence": sequence},
        "schema_version": 1,
        "sequence": sequence,
        "task_id": task_id,
        "trace_id": "trace-context-contract",
    }


def _event_omission(
    reason: ContextOmissionReason,
    omitted_item_count: int,
    source_id: str,
    source_version: int,
) -> ContextOmission:
    return ContextOmission(
        source_kind=ContextSourceKind.EVENT,
        reason=reason,
        omitted_item_count=omitted_item_count,
        first_omitted_source_id=source_id,
        first_omitted_source_version=source_version,
    )


def _snapshot_event(task_id: str, sequence: int) -> HarnessEvent:
    return HarnessEvent(
        event_id=str(UUID(int=sequence)),
        sequence=sequence,
        task_id=task_id,
        event_type="context.snapshot_fixture",
        actor="test-suite",
        trace_id="trace-context-snapshot",
        parent_event_id=None,
        payload_json=canonicalize_context_json({"sequence": sequence}),
        occurred_at="2026-08-02T00:00:01Z",
        schema_version=1,
    )


def _direct_context_packet(
    *,
    task_id: str,
    task_version: int,
    event_watermark: int,
    items: tuple[ContextItem, ...],
    omissions: tuple[ContextOmission, ...],
) -> ContextPacket:
    unsigned_value = {
        "event_watermark": event_watermark,
        "items": [
            {
                "content": item.content,
                "content_type": item.content_type.value,
                "provenance": {
                    "content_sha256": item.provenance.content_sha256,
                    "source_id": item.provenance.source_id,
                    "source_kind": item.provenance.source_kind.value,
                    "source_locator": item.provenance.source_locator,
                    "source_version": item.provenance.source_version,
                },
            }
            for item in items
        ],
        "omissions": [
            {
                "first_omitted_source_id": omission.first_omitted_source_id,
                "first_omitted_source_version": (
                    omission.first_omitted_source_version
                ),
                "omitted_item_count": omission.omitted_item_count,
                "reason": omission.reason.value,
                "source_kind": omission.source_kind.value,
            }
            for omission in omissions
        ],
        "packet_schema_version": CONTEXT_PACKET_SCHEMA_VERSION,
        "task_id": task_id,
        "task_version": task_version,
    }
    unsigned_json = canonicalize_context_json(unsigned_value)
    return ContextPacket(
        packet_schema_version=CONTEXT_PACKET_SCHEMA_VERSION,
        task_id=task_id,
        task_version=task_version,
        event_watermark=event_watermark,
        items=items,
        omissions=omissions,
        packet_sha256=hashlib.sha256(unsigned_json.encode("utf-8")).hexdigest(),
    )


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
        self.event_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        self.unicode_text = "\u4f60\u597d"
        self.task_content = _task_content(self.task_id, 0)
        self.task_content["title"] = f"Context {self.unicode_text}"
        self.item = _context_item(
            ContextSourceKind.TASK,
            self.task_id,
            0,
            self.task_content,
        )
        self.content = self.item.content
        self.content_digest = hashlib.sha256(
            self.content.encode("utf-8")
        ).hexdigest()
        self.provenance = self.item.provenance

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
            canonicalize_context_json(self.task_content),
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
        decoded["title"] = "changed"  # type: ignore[index]

        self.assertEqual(
            f"Context {self.unicode_text}",
            self.item.content_value["title"],  # type: ignore[index]
        )
        self.assertEqual(self.content_digest, self.item.provenance.content_sha256)
        self.assertIsInstance(packet.items, tuple)
        self.assertIsInstance(packet.omissions, tuple)
        with self.assertRaises(FrozenInstanceError):
            packet.task_version = 1  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            self.item.content = "{}"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            self.provenance.source_version = 1  # type: ignore[misc]

    def test_direct_packet_accepts_complete_task_and_event_content(self) -> None:
        task_version = 3
        event_sequence = 7
        task_item = _context_item(
            ContextSourceKind.TASK,
            self.task_id,
            task_version,
            _task_content(self.task_id, task_version),
        )
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            event_sequence,
            _event_content(self.event_id, self.task_id, event_sequence),
        )

        packet = _direct_context_packet(
            task_id=self.task_id,
            task_version=task_version,
            event_watermark=event_sequence,
            items=(task_item, event_item),
            omissions=(),
        )

        self.assertEqual(self.task_id, packet.task_id)
        self.assertEqual(task_version, packet.task_version)
        self.assertEqual(event_sequence, packet.event_watermark)
        self.assertEqual((task_item, event_item), packet.items)

    def test_direct_packet_rejects_task_only_nonzero_watermark(self) -> None:
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=999,
                items=(self.item,),
                omissions=(),
            )
        self.assertEqual("event_watermark", raised.exception.field)

    def test_direct_packet_rejects_uncovered_watermark_after_event(self) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            1,
            _event_content(self.event_id, self.task_id, 1),
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=2,
                items=(self.item, event_item),
                omissions=(),
            )
        self.assertEqual("event_watermark", raised.exception.field)

    def test_direct_packet_rejects_omission_equal_to_last_event(self) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            2,
            _event_content(self.event_id, self.task_id, 2),
        )
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            2,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=3,
                items=(self.item, event_item),
                omissions=(omission,),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_omission_before_last_event(self) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            2,
            _event_content(self.event_id, self.task_id, 2),
        )
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            1,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=3,
                items=(self.item, event_item),
                omissions=(omission,),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_omission_identity_matching_event(self) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            1,
            _event_content(self.event_id, self.task_id, 1),
        )
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            1,
            self.event_id,
            2,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=2,
                items=(self.item, event_item),
                omissions=(omission,),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_duplicate_event_provenance_ids(self) -> None:
        first_event = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            1,
            _event_content(self.event_id, self.task_id, 1),
        )
        second_event = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            2,
            _event_content(self.event_id, self.task_id, 2),
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=2,
                items=(self.item, first_event, second_event),
                omissions=(),
            )
        self.assertEqual("items", raised.exception.field)

    def test_direct_packet_rejects_duplicate_omission_source_ids(self) -> None:
        source_id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        examined = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            MAX_CONTEXT_EVENT_CANDIDATES,
            source_id,
            1,
        )
        candidate = _event_omission(
            ContextOmissionReason.CANDIDATE_LIMIT,
            1,
            source_id,
            MAX_CONTEXT_EVENT_CANDIDATES + 1,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=MAX_CONTEXT_EVENT_CANDIDATES + 1,
                items=(self.item,),
                omissions=(examined, candidate),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_candidate_only_omission(self) -> None:
        candidate = _event_omission(
            ContextOmissionReason.CANDIDATE_LIMIT,
            1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            MAX_CONTEXT_EVENT_CANDIDATES + 1,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=MAX_CONTEXT_EVENT_CANDIDATES + 1,
                items=(self.item,),
                omissions=(candidate,),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_candidate_before_or_overlapping_range(
        self,
    ) -> None:
        examined_id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        candidate_id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
        cases = (
            (
                "before",
                (
                    _event_omission(
                        ContextOmissionReason.CANDIDATE_LIMIT,
                        1,
                        candidate_id,
                        900,
                    ),
                    _event_omission(
                        ContextOmissionReason.ITEM_LIMIT,
                        MAX_CONTEXT_EVENT_CANDIDATES,
                        examined_id,
                        MAX_CONTEXT_EVENT_CANDIDATES,
                    ),
                ),
            ),
            (
                "overlap",
                (
                    _event_omission(
                        ContextOmissionReason.ITEM_LIMIT,
                        MAX_CONTEXT_EVENT_CANDIDATES,
                        examined_id,
                        MAX_CONTEXT_EVENT_CANDIDATES,
                    ),
                    _event_omission(
                        ContextOmissionReason.CANDIDATE_LIMIT,
                        2,
                        candidate_id,
                        MAX_CONTEXT_EVENT_CANDIDATES,
                    ),
                ),
            ),
        )
        for label, omissions in cases:
            with self.subTest(label=label):
                with self.assertRaises(ValidationError) as raised:
                    _direct_context_packet(
                        task_id=self.task_id,
                        task_version=0,
                        event_watermark=(
                            2 * MAX_CONTEXT_EVENT_CANDIDATES - 1
                        ),
                        items=(self.item,),
                        omissions=omissions,
                    )
                self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_wrong_examined_range_count(self) -> None:
        examined = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            MAX_CONTEXT_EVENT_CANDIDATES - 1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            1,
        )
        candidate = _event_omission(
            ContextOmissionReason.CANDIDATE_LIMIT,
            1,
            "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            MAX_CONTEXT_EVENT_CANDIDATES + 1,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=MAX_CONTEXT_EVENT_CANDIDATES + 1,
                items=(self.item,),
                omissions=(examined, candidate),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_omission_count_beyond_watermark(self) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            10,
            _event_content(self.event_id, self.task_id, 10),
        )
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            1000,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            11,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=11,
                items=(self.item, event_item),
                omissions=(omission,),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_item_count_beyond_sequence_space(self) -> None:
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            3,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            5,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=6,
                items=(self.item,),
                omissions=(omission,),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_byte_count_beyond_sequence_space(self) -> None:
        omission = _event_omission(
            ContextOmissionReason.BYTE_LIMIT,
            3,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            5,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=6,
                items=(self.item,),
                omissions=(omission,),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_candidate_count_beyond_sequence_space(
        self,
    ) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            1,
            _event_content(self.event_id, self.task_id, 1),
        )
        examined = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            MAX_CONTEXT_EVENT_CANDIDATES - 1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            2,
        )
        candidate = _event_omission(
            ContextOmissionReason.CANDIDATE_LIMIT,
            6,
            "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            MAX_CONTEXT_EVENT_CANDIDATES + 1,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=MAX_CONTEXT_EVENT_CANDIDATES + 5,
                items=(self.item, event_item),
                omissions=(examined, candidate),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_candidate_inside_examined_sequence_space(
        self,
    ) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            10,
            _event_content(self.event_id, self.task_id, 10),
        )
        examined = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            MAX_CONTEXT_EVENT_CANDIDATES - 1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            11,
        )
        candidate = _event_omission(
            ContextOmissionReason.CANDIDATE_LIMIT,
            2,
            "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            12,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=MAX_CONTEXT_EVENT_CANDIDATES + 9,
                items=(self.item, event_item),
                omissions=(examined, candidate),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_accepts_exact_omission_sequence_boundary(self) -> None:
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            3,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            10,
        )
        packet = _direct_context_packet(
            task_id=self.task_id,
            task_version=0,
            event_watermark=12,
            items=(self.item,),
            omissions=(omission,),
        )
        self.assertEqual(12, packet.event_watermark)
        self.assertEqual((omission,), packet.omissions)

    def test_direct_packet_accepts_omission_ranges_with_sequence_gaps(self) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            10,
            _event_content(self.event_id, self.task_id, 10),
        )
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            3,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            20,
        )
        packet = _direct_context_packet(
            task_id=self.task_id,
            task_version=0,
            event_watermark=30,
            items=(self.item, event_item),
            omissions=(omission,),
        )
        self.assertEqual(10, packet.items[-1].provenance.source_version)
        self.assertEqual(20, omission.first_omitted_source_version)
        self.assertEqual(30, packet.event_watermark)

    def test_direct_packet_rejects_single_final_item_before_watermark(self) -> None:
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            20,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=30,
                items=(self.item,),
                omissions=(omission,),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_single_final_byte_before_watermark(self) -> None:
        omission = _event_omission(
            ContextOmissionReason.BYTE_LIMIT,
            1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            20,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=30,
                items=(self.item,),
                omissions=(omission,),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_rejects_single_final_candidate_before_watermark(
        self,
    ) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            10,
            _event_content(self.event_id, self.task_id, 10),
        )
        examined = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            MAX_CONTEXT_EVENT_CANDIDATES - 1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            11,
        )
        candidate = _event_omission(
            ContextOmissionReason.CANDIDATE_LIMIT,
            1,
            "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            MAX_CONTEXT_EVENT_CANDIDATES + 10,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=MAX_CONTEXT_EVENT_CANDIDATES + 20,
                items=(self.item, event_item),
                omissions=(examined, candidate),
            )
        self.assertEqual("omissions", raised.exception.field)

    def test_direct_packet_accepts_single_final_omission_at_watermark(self) -> None:
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            1,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            30,
        )
        packet = _direct_context_packet(
            task_id=self.task_id,
            task_version=0,
            event_watermark=30,
            items=(self.item,),
            omissions=(omission,),
        )
        self.assertEqual(30, packet.omissions[-1].first_omitted_source_version)
        self.assertEqual(1, packet.omissions[-1].omitted_item_count)

    def test_direct_packet_accepts_multiple_final_events_with_gaps(self) -> None:
        omission = _event_omission(
            ContextOmissionReason.ITEM_LIMIT,
            2,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            20,
        )
        packet = _direct_context_packet(
            task_id=self.task_id,
            task_version=0,
            event_watermark=30,
            items=(self.item,),
            omissions=(omission,),
        )
        self.assertEqual(20, packet.omissions[-1].first_omitted_source_version)
        self.assertEqual(30, packet.event_watermark)

    def test_direct_packet_rejects_task_content_task_id_mismatch(self) -> None:
        content = _task_content(
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            0,
        )
        task_item = _context_item(
            ContextSourceKind.TASK,
            self.task_id,
            0,
            content,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=0,
                items=(task_item,),
                omissions=(),
            )
        self.assertEqual("items[0].content.task_id", raised.exception.field)

    def test_direct_packet_rejects_task_content_version_mismatch(self) -> None:
        task_item = _context_item(
            ContextSourceKind.TASK,
            self.task_id,
            0,
            _task_content(self.task_id, 1),
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=0,
                items=(task_item,),
                omissions=(),
            )
        self.assertEqual("items[0].content.version", raised.exception.field)

    def test_direct_packet_rejects_invalid_task_content_schema(self) -> None:
        missing = _task_content(self.task_id, 0)
        missing.pop("title")
        additional = _task_content(self.task_id, 0)
        additional["unexpected"] = True
        for label, content in (
            ("missing", missing),
            ("additional", additional),
            ("not-object", []),
        ):
            with self.subTest(label=label):
                task_item = _context_item(
                    ContextSourceKind.TASK,
                    self.task_id,
                    0,
                    content,
                )
                with self.assertRaises(ValidationError) as raised:
                    _direct_context_packet(
                        task_id=self.task_id,
                        task_version=0,
                        event_watermark=0,
                        items=(task_item,),
                        omissions=(),
                    )
                self.assertEqual("items[0].content", raised.exception.field)

    def test_direct_packet_rejects_event_content_event_id_mismatch(self) -> None:
        content = _event_content(
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            self.task_id,
            1,
        )
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            1,
            content,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=1,
                items=(self.item, event_item),
                omissions=(),
            )
        self.assertEqual("items[1].content.event_id", raised.exception.field)

    def test_direct_packet_rejects_event_content_task_id_mismatch(self) -> None:
        content = _event_content(
            self.event_id,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            1,
        )
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            1,
            content,
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=1,
                items=(self.item, event_item),
                omissions=(),
            )
        self.assertEqual("items[1].content.task_id", raised.exception.field)

    def test_direct_packet_rejects_event_content_sequence_mismatch(self) -> None:
        event_item = _context_item(
            ContextSourceKind.EVENT,
            self.event_id,
            1,
            _event_content(self.event_id, self.task_id, 2),
        )
        with self.assertRaises(ValidationError) as raised:
            _direct_context_packet(
                task_id=self.task_id,
                task_version=0,
                event_watermark=1,
                items=(self.item, event_item),
                omissions=(),
            )
        self.assertEqual("items[1].content.sequence", raised.exception.field)

    def test_direct_packet_rejects_invalid_event_content_schema(self) -> None:
        missing = _event_content(self.event_id, self.task_id, 1)
        missing.pop("actor")
        additional = _event_content(self.event_id, self.task_id, 1)
        additional["unexpected"] = True
        for label, content in (
            ("missing", missing),
            ("additional", additional),
            ("not-object", []),
        ):
            with self.subTest(label=label):
                event_item = _context_item(
                    ContextSourceKind.EVENT,
                    self.event_id,
                    1,
                    content,
                )
                with self.assertRaises(ValidationError) as raised:
                    _direct_context_packet(
                        task_id=self.task_id,
                        task_version=0,
                        event_watermark=1,
                        items=(self.item, event_item),
                        omissions=(),
                    )
                self.assertEqual("items[1].content", raised.exception.field)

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
            self.assertEqual(9, reopened.schema_version())
            second = ContextService(reopened).build_context(task.task_id).canonical_json
        finally:
            reopened.close()
        self.assertEqual(first, second)

    def test_snapshot_rejects_total_count_above_watermark(self) -> None:
        task = self.create_task()
        events = tuple(
            _snapshot_event(task.task_id, sequence)
            for sequence in range(1, MAX_CONTEXT_EVENT_CANDIDATES + 2)
        )
        snapshot = ContextSnapshot(
            task=task,
            event_watermark=MAX_CONTEXT_EVENT_CANDIDATES + 2,
            total_event_count=100_000,
            events=events,
        )

        with self.assertRaises(ContextSnapshotError) as raised:
            ContextService(_StaticRepository(snapshot)).build_context(task.task_id)
        self.assertEqual(
            ContextSnapshotFailure.INCONSISTENT_TOTAL,
            raised.exception.reason,
        )

    def test_snapshot_rejects_impossible_remaining_sequence_space(self) -> None:
        task = self.create_task()
        events = tuple(
            _snapshot_event(task.task_id, sequence)
            for sequence in range(2, 2003, 2)
        )
        self.assertEqual(MAX_CONTEXT_EVENT_CANDIDATES + 1, len(events))
        snapshot = ContextSnapshot(
            task=task,
            event_watermark=2500,
            total_event_count=2500,
            events=events,
        )

        with self.assertRaises(ContextSnapshotError) as raised:
            ContextService(_StaticRepository(snapshot)).build_context(task.task_id)
        self.assertEqual(
            ContextSnapshotFailure.INCONSISTENT_WATERMARK,
            raised.exception.reason,
        )

    def test_snapshot_accepts_remaining_events_with_sequence_gaps(self) -> None:
        task = self.create_task()
        events = tuple(
            _snapshot_event(task.task_id, sequence)
            for sequence in range(2, 2003, 2)
        )
        snapshot = ContextSnapshot(
            task=task,
            event_watermark=3000,
            total_event_count=MAX_CONTEXT_EVENT_CANDIDATES + 3,
            events=events,
        )

        packet = ContextService(_StaticRepository(snapshot)).build_context(
            task.task_id
        )

        self.assertEqual(3000, packet.event_watermark)
        self.assertEqual(
            [
                ContextOmissionReason.ITEM_LIMIT,
                ContextOmissionReason.CANDIDATE_LIMIT,
            ],
            [omission.reason for omission in packet.omissions],
        )
        self.assertEqual(2002, packet.omissions[-1].first_omitted_source_version)
        self.assertEqual(3, packet.omissions[-1].omitted_item_count)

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

    def test_byte_and_candidate_limits_are_exact_and_nonoverlapping(self) -> None:
        task = self.create_task()
        self.append_events(
            task.task_id,
            MAX_CONTEXT_EVENT_CANDIDATES,
            payload_size=2000,
        )
        snapshot = self.storage.read_context_snapshot(task.task_id)

        packet = self.context.build_context(task.task_id)

        self.assertEqual(
            [
                ContextOmissionReason.BYTE_LIMIT,
                ContextOmissionReason.CANDIDATE_LIMIT,
            ],
            [omission.reason for omission in packet.omissions],
        )
        included_event_count = len(packet.items) - 1
        byte_omission, candidate_omission = packet.omissions
        self.assertEqual(
            MAX_CONTEXT_EVENT_CANDIDATES - included_event_count,
            byte_omission.omitted_item_count,
        )
        self.assertEqual(
            snapshot.events[included_event_count].event_id,
            byte_omission.first_omitted_source_id,
        )
        self.assertEqual(
            snapshot.events[included_event_count].sequence,
            byte_omission.first_omitted_source_version,
        )
        self.assertEqual(
            snapshot.total_event_count - MAX_CONTEXT_EVENT_CANDIDATES,
            candidate_omission.omitted_item_count,
        )
        self.assertEqual(
            snapshot.events[MAX_CONTEXT_EVENT_CANDIDATES].event_id,
            candidate_omission.first_omitted_source_id,
        )
        self.assertEqual(
            snapshot.events[MAX_CONTEXT_EVENT_CANDIDATES].sequence,
            candidate_omission.first_omitted_source_version,
        )
        self.assertEqual(1, candidate_omission.omitted_item_count)
        self.assertEqual(
            packet.event_watermark,
            candidate_omission.first_omitted_source_version,
        )
        self.assertEqual(
            snapshot.total_event_count,
            included_event_count
            + byte_omission.omitted_item_count
            + candidate_omission.omitted_item_count,
        )
        self.assertLessEqual(
            len(packet.canonical_json.encode("utf-8")),
            MAX_CONTEXT_PACKET_BYTES,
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
            event_watermark=snapshot.event_watermark + 1,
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

    def test_schema1_packet_compatibility_with_schema3_storage(self) -> None:
        task = self.create_task()
        self.context.build_context(task.task_id)
        self.assertEqual(9, self.storage.schema_version())
        migration_files = sorted(
            path.name
            for path in (
                SRC / "harness_gateway" / "storage" / "migrations"
            ).glob("*.sql")
        )
        self.assertEqual(
            [
                "0001_core.sql",
                "0002_memory.sql",
                "0003_skill_snapshots.sql",
                "0004_recovery.sql",
                "0005_code_snapshots.sql",
                "0006_code_graph.sql",
                "0007_tool_invocations.sql",
                "0008_tool_mutation_authorization.sql",
                "0009_execution_sessions.sql",
            ],
            migration_files,
        )


if __name__ == "__main__":
    unittest.main()
