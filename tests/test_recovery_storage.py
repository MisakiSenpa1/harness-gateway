from __future__ import annotations

import sys
import tempfile
import unittest
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    ContextService,
    ContextPacket,
    RecoveryCaptureRequest,
    RecoveryError,
    RecoveryFailureCode,
    RecoveryOperationContext,
    RecoverContextRequest,
    RecoveryService,
)
from harness_gateway.core.contracts import MigrationError, StorageError
from harness_gateway.core.tasks import TaskStore
from harness_gateway.core.context_sources import event_context_item, task_context_item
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
            clock=lambda: self.task.created_at,
        )
        manifest = service.capture_context(RecoveryCaptureRequest(self.operation, packet))
        self.assertEqual(4, self.storage.schema_version())
        self.storage.close()
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        recovered = RecoveryService(self.storage).recover_context(
            RecoverContextRequest(self.operation, manifest.manifest_id)
        )
        recovered_again = RecoveryService(self.storage).recover_context(
            RecoverContextRequest(self.operation, manifest.manifest_id)
        )
        self.assertEqual(packet.canonical_json, recovered.canonical_json)
        self.assertEqual(recovered.canonical_json, recovered_again.canonical_json)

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

    def test_recovery_rejects_a_skipped_event_prefix(self) -> None:
        self.storage.append_event(
            event_id="31313131-3131-4131-8131-313131313131",
            task_id=self.task.task_id,
            event_type="recovery.prefix.one",
            actor="test",
            trace_id="prefix-test",
            parent_event_id=None,
            payload_json='{"index":1}',
            occurred_at=self.task.created_at,
            schema_version=1,
        )
        self.storage.append_event(
            event_id="32323232-3232-4232-8232-323232323232",
            task_id=self.task.task_id,
            event_type="recovery.prefix.two",
            actor="test",
            trace_id="prefix-test",
            parent_event_id=None,
            payload_json='{"index":2}',
            occurred_at=self.task.created_at,
            schema_version=1,
        )
        snapshot = self.storage.read_context_snapshot(self.task.task_id)
        packet = ContextPacket.create(
            task_id=self.task.task_id,
            task_version=snapshot.task.version,
            event_watermark=snapshot.event_watermark,
            items=(
                task_context_item(snapshot.task),
                event_context_item(snapshot.events[-1], self.task.task_id),
            ),
            omissions=(),
        )
        with self.assertRaises(RecoveryError) as caught:
            RecoveryService(
                self.storage,
                uuid_factory=lambda: UUID("33333333-3333-4333-8333-333333333333"),
                clock=lambda: self.task.created_at,
            ).capture_context(RecoveryCaptureRequest(self.operation, packet))
        self.assertEqual(RecoveryFailureCode.SNAPSHOT_DRIFT, caught.exception.code)

    def test_reopen_rejects_corrupt_recovery_audit(self) -> None:
        packet = ContextService(self.storage).build_context(self.task.task_id)
        manifest = RecoveryService(
            self.storage,
            uuid_factory=iter(
                [
                    UUID("34343434-3434-4434-8434-343434343434"),
                    UUID("35353535-3535-4535-8535-353535353535"),
                ]
            ).__next__,
            clock=lambda: self.task.created_at,
        ).capture_context(RecoveryCaptureRequest(self.operation, packet))
        self.storage.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("DROP TRIGGER harness_events_prevent_update")
            connection.execute(
                "UPDATE harness_events SET payload_json = '{\"tampered\":true}' WHERE event_id = ?",
                (manifest.created_event_id,),
            )
            connection.commit()
        reopened = SQLiteStorage(self.database)
        with self.assertRaises(MigrationError):
            reopened.initialize()
        reopened.close()

    def test_reopen_rejects_missing_recovery_reference(self) -> None:
        packet = ContextService(self.storage).build_context(self.task.task_id)
        manifest = RecoveryService(
            self.storage,
            uuid_factory=iter(
                [
                    UUID("36363636-3636-4636-8636-363636363636"),
                    UUID("37373737-3737-4737-8737-373737373737"),
                ]
            ).__next__,
            clock=lambda: self.task.created_at,
        ).capture_context(RecoveryCaptureRequest(self.operation, packet))
        self.storage.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "DROP TRIGGER recovery_manifest_references_prevent_delete"
            )
            connection.execute(
                "DELETE FROM recovery_manifest_references WHERE manifest_id = ? AND ordinal = 0",
                (manifest.manifest_id,),
            )
            connection.commit()
        reopened = SQLiteStorage(self.database)
        with self.assertRaises(MigrationError):
            reopened.initialize()
        reopened.close()

    def test_reopen_rejects_an_orphan_task_snapshot(self) -> None:
        packet = ContextService(self.storage).build_context(self.task.task_id)
        with self.storage._transaction() as transaction:
            transaction.execute(
                """
                INSERT INTO recovery_task_snapshots(
                    task_id, task_version, canonical_task_json,
                    content_sha256, first_captured_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    self.task.task_id,
                    self.task.version,
                    packet.items[0].content,
                    packet.items[0].provenance.content_sha256,
                    self.task.created_at,
                ),
            )
        self.storage.close()
        reopened = SQLiteStorage(self.database)
        with self.assertRaises(MigrationError):
            reopened.initialize()
        reopened.close()

    def test_reopen_rejects_extra_recovery_namespace_index(self) -> None:
        with self.storage._transaction() as transaction:
            transaction.execute(
                "CREATE INDEX idx_tasks_recovery_extra ON tasks(task_id)"
            )
        self.storage.close()
        reopened = SQLiteStorage(self.database)
        with self.assertRaises(MigrationError):
            reopened.initialize()
        reopened.close()

    def test_snapshot_reuse_requires_monotonic_capture_time(self) -> None:
        packet = ContextService(self.storage).build_context(self.task.task_id)
        values = iter(
            [
                UUID("55555555-5555-4555-8555-555555555555"),
                UUID("66666666-6666-4666-8666-666666666666"),
                UUID("77777777-7777-4777-8777-777777777777"),
                UUID("88888888-8888-4888-8888-888888888888"),
            ]
        )
        RecoveryService(
            self.storage,
            uuid_factory=lambda: next(values),
            clock=lambda: self.task.created_at,
        ).capture_context(RecoveryCaptureRequest(self.operation, packet))
        later_packet = ContextService(self.storage).build_context(self.task.task_id)
        with self.assertRaises(RecoveryError) as caught:
            RecoveryService(
                self.storage,
                uuid_factory=lambda: next(values),
                clock=lambda: "2020-01-01T00:00:00.000000Z",
            ).capture_context(
                RecoveryCaptureRequest(self.operation, later_packet)
            )
        self.assertEqual(RecoveryFailureCode.SNAPSHOT_DRIFT, caught.exception.code)
        count = self.storage._require_connection().execute(
            "SELECT COUNT(*) FROM recovery_manifests"
        ).fetchone()[0]
        self.assertEqual(1, count)

    def test_large_event_omission_is_bounded_and_capturable(self) -> None:
        for index in range(1001):
            self.storage.append_event(
                event_id=str(UUID(int=index + 1000, version=4)),
                task_id=self.task.task_id,
                event_type="recovery.large_fixture",
                actor="test",
                trace_id="recovery-large",
                parent_event_id=None,
                payload_json='{"index":%d}' % index,
                occurred_at=self.task.created_at,
                schema_version=1,
            )
        packet = ContextService(self.storage).build_context(self.task.task_id)
        values = iter(
            [
                UUID("99999999-9999-4999-8999-999999999999"),
                UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
            ]
        )
        manifest = RecoveryService(
            self.storage,
            uuid_factory=lambda: next(values),
            clock=lambda: self.task.created_at,
        ).capture_context(RecoveryCaptureRequest(self.operation, packet))
        self.assertGreater(manifest.event_count, 1000)
        self.assertTrue(
            any(
                omission.reason.value == "candidate_limit"
                for omission in manifest.omissions
            )
        )

    def test_schema2_and_schema3_roundtrip_preserve_packet_bytes(self) -> None:
        values = iter(
            [
                UUID("12121212-1212-4121-8121-121212121212"),
                UUID("13131313-1313-4131-8131-131313131313"),
                UUID("14141414-1414-4141-8141-141414141414"),
                UUID("15151515-1515-4151-8151-151515151515"),
            ]
        )
        manifests = []
        packets = []
        for factory in (
            ContextPacket.create_memory_context,
            ContextPacket.create_skill_context,
        ):
            base = ContextService(self.storage).build_context(self.task.task_id)
            packet = factory(
                task_id=base.task_id,
                task_version=base.task_version,
                event_watermark=base.event_watermark,
                items=base.items,
                omissions=(),
            )
            packets.append(packet)
            manifests.append(
                RecoveryService(
                    self.storage,
                    uuid_factory=lambda: next(values),
                    clock=lambda: self.task.created_at,
                ).capture_context(RecoveryCaptureRequest(self.operation, packet))
            )
        self.storage.close()
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        for packet, manifest in zip(packets, manifests, strict=True):
            recovered = RecoveryService(self.storage).recover_context(
                RecoverContextRequest(self.operation, manifest.manifest_id)
            )
            self.assertEqual(packet.canonical_json, recovered.canonical_json)

    def test_schema3_to4_failure_rolls_back_recovery_objects(self) -> None:
        schema3_database = Path(self.temp.name) / "schema3.sqlite3"
        migration_directory = Path(self.temp.name) / "schema3-migrations"
        migration_directory.mkdir()
        migrations = (
            "0001_core.sql",
            "0002_memory.sql",
            "0003_skill_snapshots.sql",
        )
        for name in migrations:
            shutil.copyfile(
                SRC / "harness_gateway" / "storage" / "migrations" / name,
                migration_directory / name,
            )
        schema3 = SQLiteStorage(
            schema3_database,
            migration_directory=migration_directory,
        )
        schema3.initialize()
        schema3.close()
        with closing(sqlite3.connect(schema3_database)) as connection:
            connection.execute("BEGIN")
            connection.execute("DROP TRIGGER skill_snapshots_prevent_update")
            connection.execute(
                """
                CREATE TRIGGER skill_snapshots_prevent_update
                BEFORE UPDATE ON skill_snapshots
                BEGIN SELECT 1; END
                """
            )
            connection.commit()
        failed = SQLiteStorage(schema3_database)
        with self.assertRaises((MigrationError, StorageError)):
            failed.initialize()
        with closing(sqlite3.connect(schema3_database)) as connection:
            self.assertEqual(
                3,
                connection.execute(
                    "SELECT MAX(version) FROM schema_migrations"
                ).fetchone()[0],
            )
            recovery_tables = connection.execute(
                "SELECT name FROM sqlite_master WHERE name LIKE 'recovery_%'"
            ).fetchall()
            self.assertEqual([], recovery_tables)
        failed.close()

    def test_recovery_trigger_rejects_nonzero_task_reference(self) -> None:
        packet = ContextService(self.storage).build_context(self.task.task_id)
        manifest = RecoveryService(
            self.storage,
            uuid_factory=iter(
                [
                    UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
                    UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
                ]
            ).__next__,
            clock=lambda: self.task.created_at,
        ).capture_context(RecoveryCaptureRequest(self.operation, packet))
        with self.assertRaises(sqlite3.IntegrityError):
            with self.storage._transaction() as transaction:
                audit = self.storage._insert_event(
                    transaction,
                    event_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                    task_id=self.task.task_id,
                    event_type="recovery.manifest_created",
                    actor="test",
                    trace_id="trigger-test",
                    parent_event_id=None,
                    payload_json="{}",
                    occurred_at=manifest.created_at,
                    schema_version=1,
                )
                transaction.execute(
                    """
                    INSERT INTO recovery_manifests(
                        manifest_id, manifest_schema_version, task_id,
                        task_version, workspace_root_sha256, event_count,
                        event_watermark, packet_schema_version, reference_count,
                        omission_count, expected_packet_sha256, created_at,
                        created_event_id, created_event_sequence, manifest_sha256
                    ) VALUES (?, 1, ?, ?, ?, 0, ?, 1, 2, 0, ?, ?, ?, ?, ?)
                    """,
                    (
                        "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                        self.task.task_id,
                        self.task.version,
                        manifest.workspace_root_sha256,
                        manifest.created_event_sequence,
                        "f" * 64,
                        manifest.created_at,
                        audit.event_id,
                        audit.sequence,
                        "1" * 64,
                    ),
                )
                transaction.execute(
                    """
                    INSERT INTO recovery_manifest_references(
                        manifest_id, ordinal, source_kind, source_id,
                        source_version, content_sha256
                    ) VALUES (?, 0, 'task', ?, ?, ?)
                    """,
                    (
                        "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                        self.task.task_id,
                        self.task.version,
                        packet.items[0].provenance.content_sha256,
                    ),
                )
                transaction.execute(
                    """
                    INSERT INTO recovery_manifest_references(
                        manifest_id, ordinal, source_kind, source_id,
                        source_version, content_sha256
                    ) VALUES (?, 1, 'task', ?, 0, ?)
                    """,
                    (
                        "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                        self.task.task_id,
                        packet.items[0].provenance.content_sha256,
                    ),
                )

    def test_extra_recovery_table_rolls_back_schema4_upgrade(self) -> None:
        schema3_database = Path(self.temp.name) / "schema3-extra.sqlite3"
        migration_directory = Path(self.temp.name) / "schema3-extra-migrations"
        migration_directory.mkdir()
        for name in (
            "0001_core.sql",
            "0002_memory.sql",
            "0003_skill_snapshots.sql",
        ):
            shutil.copyfile(
                SRC / "harness_gateway" / "storage" / "migrations" / name,
                migration_directory / name,
            )
        schema3 = SQLiteStorage(
            schema3_database,
            migration_directory=migration_directory,
        )
        schema3.initialize()
        schema3.close()
        with closing(sqlite3.connect(schema3_database)) as connection:
            connection.execute("CREATE TABLE recovery_extra (marker INTEGER)")
            connection.commit()
        failed = SQLiteStorage(schema3_database)
        with self.assertRaises(MigrationError):
            failed.initialize()
        with closing(sqlite3.connect(schema3_database)) as connection:
            self.assertEqual(
                3,
                connection.execute(
                    "SELECT MAX(version) FROM schema_migrations"
                ).fetchone()[0],
            )
            self.assertEqual(
                [("recovery_extra",)],
                connection.execute(
                    "SELECT name FROM sqlite_master WHERE name = 'recovery_extra'"
                ).fetchall(),
            )
            self.assertEqual(
                [],
                connection.execute(
                    "SELECT name FROM sqlite_master WHERE name = 'recovery_manifests'"
                ).fetchall(),
            )
        failed.close()


if __name__ == "__main__":
    unittest.main()
