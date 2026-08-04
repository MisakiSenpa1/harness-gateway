from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import ContextService
from harness_gateway.core.context_sources import event_context_item, task_context_item
from harness_gateway.core.tasks import TaskStore
from harness_gateway.storage import SQLiteStorage


class RecoveryContextMaterializerTests(unittest.TestCase):
    def test_shared_materializers_match_schema1_context_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            storage = SQLiteStorage(Path(directory) / "state.sqlite3")
            storage.initialize()
            task = TaskStore(storage).create_task(
                Path(directory) / "project",
                "Materializer",
                "Shared bytes",
                actor="actor",
                trace_id="trace",
            )
            snapshot = storage.read_context_snapshot(task.task_id)
            packet = ContextService(storage).build_context(task.task_id)
            self.assertEqual(packet.items[0], task_context_item(snapshot.task))
            self.assertEqual(packet.items[1], event_context_item(snapshot.events[0], task.task_id))
            storage.close()


if __name__ == "__main__":
    unittest.main()
