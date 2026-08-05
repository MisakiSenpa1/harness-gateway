from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    ContextContentType,
    ContextItem,
    ContextOmission,
    ContextOmissionReason,
    ContextProvenance,
    ContextSourceKind,
    RecoveryError,
    RecoveryFailureCode,
    RecoveryManifest,
    RecoveryOperationContext,
    RecoveryReference,
    RecoverySnapshot,
    RecoveryTaskCursor,
    TaskRecord,
    TaskStatus,
    canonicalize_context_json,
    recovery_manifest_sha256_from_parts,
)


class RecoveryContractTests(unittest.TestCase):
    def _item(self, kind: ContextSourceKind, source_id: str, version: int, value: object) -> ContextItem:
        content = canonicalize_context_json(value)
        return ContextItem(
            ContextProvenance(
                kind,
                source_id,
                version,
                None,
                hashlib.sha256(content.encode()).hexdigest(),
            ),
            ContextContentType.CANONICAL_JSON,
            content,
        )

    def test_manifest_digest_and_frozen_contract(self) -> None:
        task_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        event_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        references = (
            RecoveryReference(0, ContextSourceKind.TASK, task_id, 0, "1" * 64),
            RecoveryReference(1, ContextSourceKind.EVENT, event_id, 1, "2" * 64),
        )
        created_at = "2026-08-05T00:00:00.000000Z"
        kwargs = dict(
            manifest_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            manifest_schema_version=1,
            task_id=task_id,
            task_version=0,
            workspace_root_sha256="3" * 64,
            event_count=1,
            event_watermark=1,
            packet_schema_version=1,
            references=references,
            omissions=(),
            expected_packet_sha256="4" * 64,
            created_at=created_at,
            created_event_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            created_event_sequence=2,
        )
        digest = recovery_manifest_sha256_from_parts(**kwargs)
        manifest = RecoveryManifest(**kwargs, manifest_sha256=digest)
        self.assertEqual(digest, manifest.manifest_sha256)
        with self.assertRaises(ValueError):
            RecoveryManifest(**kwargs, manifest_sha256="0" * 64)

    def test_finite_errors_and_cursor_scope(self) -> None:
        error = RecoveryError(RecoveryFailureCode.MANIFEST_NOT_FOUND, "manifest id missing")
        self.assertEqual("manifest_not_found: manifest id missing", str(error))
        cursor = RecoveryTaskCursor(
            "a" * 64,
            "2026-08-05T00:00:00.000000Z",
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        )
        self.assertEqual(TaskStatus.CREATED.value, TaskStatus.CREATED.value)
        self.assertEqual(36, len(cursor.task_id))
        with self.assertRaises(ValueError):
            RecoveryOperationContext(
                str(UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")).upper(),
                "/tmp/project",
                "actor",
                "trace",
            )

    def test_manifest_rejects_a_second_task_reference(self) -> None:
        task_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        references = (
            RecoveryReference(0, ContextSourceKind.TASK, task_id, 0, "1" * 64),
            RecoveryReference(
                1,
                ContextSourceKind.TASK,
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                0,
                "2" * 64,
            ),
        )
        kwargs = dict(
            manifest_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            manifest_schema_version=1,
            task_id=task_id,
            task_version=0,
            workspace_root_sha256="3" * 64,
            event_count=0,
            event_watermark=0,
            packet_schema_version=1,
            references=references,
            omissions=(),
            expected_packet_sha256="4" * 64,
            created_at="2026-08-05T00:00:00.000000Z",
            created_event_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            created_event_sequence=1,
        )
        digest = recovery_manifest_sha256_from_parts(**kwargs)
        with self.assertRaises(ValueError):
            RecoveryManifest(**kwargs, manifest_sha256=digest)

    def test_manifest_rejects_event_reference_outside_watermark(self) -> None:
        task_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        event_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        references = (
            RecoveryReference(0, ContextSourceKind.TASK, task_id, 0, "1" * 64),
            RecoveryReference(1, ContextSourceKind.EVENT, event_id, 2, "2" * 64),
        )
        kwargs = dict(
            manifest_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            manifest_schema_version=1,
            task_id=task_id,
            task_version=0,
            workspace_root_sha256="3" * 64,
            event_count=1,
            event_watermark=1,
            packet_schema_version=1,
            references=references,
            omissions=(),
            expected_packet_sha256="4" * 64,
            created_at="2026-08-05T00:00:00.000000Z",
            created_event_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            created_event_sequence=3,
        )
        digest = recovery_manifest_sha256_from_parts(**kwargs)
        with self.assertRaises(ValueError):
            RecoveryManifest(**kwargs, manifest_sha256=digest)

    def test_recovery_snapshot_rejects_workspace_digest_mismatch(self) -> None:
        task_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        task_item = self._item(
            ContextSourceKind.TASK,
            task_id,
            0,
            {"workspace_root": "/tmp/project"},
        )
        references = (
            RecoveryReference(
                0,
                ContextSourceKind.TASK,
                task_id,
                0,
                task_item.provenance.content_sha256,
            ),
        )
        kwargs = dict(
            manifest_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            manifest_schema_version=1,
            task_id=task_id,
            task_version=0,
            workspace_root_sha256="f" * 64,
            event_count=0,
            event_watermark=0,
            packet_schema_version=1,
            references=references,
            omissions=(),
            expected_packet_sha256="4" * 64,
            created_at="2026-08-05T00:00:00.000000Z",
            created_event_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            created_event_sequence=1,
        )
        digest = recovery_manifest_sha256_from_parts(**kwargs)
        manifest = RecoveryManifest(**kwargs, manifest_sha256=digest)
        current_task = TaskRecord(
            task_id=task_id,
            workspace_root="/tmp/project",
            title="Recovery",
            objective="Digest parity",
            parent_task_id=None,
            status=TaskStatus.CREATED,
            version=0,
            created_at="2026-08-05T00:00:00.000000Z",
            updated_at="2026-08-05T00:00:00.000000Z",
        )
        with self.assertRaises(ValueError):
            RecoverySnapshot(manifest, current_task, (task_item,))


if __name__ == "__main__":
    unittest.main()
