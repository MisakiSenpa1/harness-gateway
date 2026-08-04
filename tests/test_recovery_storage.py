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
    RecoveryOperationContext,
    RecoverContextRequest,
    RecoveryService,
)
from harness_gateway.core.tasks import TaskStore
from harness_gateway.storage import SQLiteStorage


class RecoveryStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "state.sqlite3"
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        self.task = TaskStore(self.storage).create_task(
            Path(self.temp.name) / "project",
            "Recovery task",
            "Verify exact restart recovery.",
            actor="test",
            trace_id="test-trace",
        )
        self.operation = RecoveryOperationContext(
            self.task.task_id,
            self.task.workspace_root,
            "recovery-test",
            "recovery-trace",
        )

    def tearDown(self) -> None:
        self.storage.close()
        self.temp.cleanup()

    def test_capture_close_reopen_and_recover(self) -> None:
        packet = ContextService(self.storage).build_context(self.task.task_id)
        values = iter(
            [
                UUID("11111111-1111-4111-8111-111111111111"),
                UUID("22222222-2222-4222-8222-222222222222"),
            ]
        )
        service = RecoveryService(
            self.storage,
            uuid_factory=lambda: next(values),
            clock=lambda: "2026-08-05T00:00:00.000000Z",
        )
        manifest = service.capture_context(RecoveryCaptureRequest(self.operation, packet))
        self.assertEqual(4, self.storage.schema_version())
        self.storage.close()
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        recovered = RecoveryService(self.storage).recover_context(
            RecoverContextRequest(self.operation, manifest.manifest_id)
        )
        self.assertEqual(packet.canonical_json, recovered.canonical_json)

    def test_stale_packet_is_rejected_without_manifest_fragment(self) -> None:
        packet = ContextService(self.storage).build_context(self.task.task_id)
        self.storage.append_event(
            event_id="33333333-3333-4333-8333-333333333333",
            task_id=self.task.task_id,
            event_type="recovery.test",
            actor="test",
            trace_id="recovery-test",
            parent_event_id=None,
            payload_json='{"changed":true}',
            occurred_at="2026-08-05T00:00:01.000000Z",
            schema_version=1,
        )
        with self.assertRaises(RecoveryError) as caught:
            RecoveryService(
                self.storage,
                uuid_factory=lambda: UUID("44444444-4444-4444-8444-444444444444"),
                clock=lambda: "2026-08-05T00:00:02.000000Z",
            ).capture_context(RecoveryCaptureRequest(self.operation, packet))
        self.assertEqual(RecoveryFailureCode.SNAPSHOT_DRIFT, caught.exception.code)
        count = self.storage._require_connection().execute(
            "SELECT COUNT(*) FROM recovery_manifests"
        ).fetchone()[0]
        self.assertEqual(0, count)


if __name__ == "__main__":
    unittest.main()
