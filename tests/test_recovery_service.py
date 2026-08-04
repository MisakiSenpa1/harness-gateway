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
    RecoveryOperationContext,
    RecoveryService,
    RecoverContextRequest,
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
            service = RecoveryService(storage, uuid_factory=lambda: next(values), clock=lambda: "2026-08-05T00:00:00.000000Z")
            manifest = service.capture_context(RecoveryCaptureRequest(operation, packet))
            self.assertEqual(manifest.manifest_id, service.list_manifests(RecoveryManifestListRequest(operation, None, 10)).manifests[0].manifest_id)
            storage.close()


if __name__ == "__main__":
    unittest.main()
