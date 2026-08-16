from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway import __version__
from harness_gateway.core.contracts import (
    EVENT_SCHEMA_VERSION,
    MigrationChecksumError,
    MigrationError,
    StorageClosedError,
    StorageError,
)
from harness_gateway.core.tasks import TaskStore
from harness_gateway.storage import SQLiteStorage


class SQLiteStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.database_path = self.root / "runtime" / "harness.db"

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_first_and_repeated_initialization(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()

        first_report = storage.health_report(__version__)
        self.assertEqual(9, first_report.database_schema_version)
        self.assertTrue(first_report.database_reachable)
        self.assertIn(first_report.journal_mode, {"wal", "delete"})
        self.assertEqual(str(self.database_path.resolve()), storage.database_path)

        storage.initialize()
        repeated_report = storage.health_report(__version__)
        self.assertEqual(first_report, repeated_report)
        storage.close()
        storage.close()

        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertEqual(9, reopened.schema_version())
        reopened.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            applied = connection.execute(
                "SELECT version, name, length(checksum) FROM schema_migrations"
            ).fetchall()
        self.assertEqual(
            [
                (1, "0001_core.sql", 64),
                (2, "0002_memory.sql", 64),
                (3, "0003_skill_snapshots.sql", 64),
                (4, "0004_recovery.sql", 64),
                (5, "0005_code_snapshots.sql", 64),
                (6, "0006_code_graph.sql", 64),
                (7, "0007_tool_invocations.sql", 64),
                (8, "0008_tool_mutation_authorization.sql", 64),
                (9, "0009_execution_sessions.sql", 64),
            ],
            applied,
        )

    def test_applied_migration_modification_is_detected(self) -> None:
        migration_directory = self.root / "migrations"
        migration_directory.mkdir()
        source_migration = (
            SRC
            / "harness_gateway"
            / "storage"
            / "migrations"
            / "0001_core.sql"
        )
        copied_migration = migration_directory / source_migration.name
        shutil.copyfile(source_migration, copied_migration)

        storage = SQLiteStorage(
            self.database_path, migration_directory=migration_directory
        )
        storage.initialize()
        storage.close()

        with copied_migration.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write("\n-- checksum modification\n")

        modified = SQLiteStorage(
            self.database_path, migration_directory=migration_directory
        )
        with self.assertRaises(MigrationChecksumError):
            modified.initialize()
        with self.assertRaises(StorageClosedError):
            modified.schema_version()

    def test_schema7_reserved_event_write_gate_is_private_and_fail_closed(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        task = TaskStore(storage).create_task(
            self.root / "workspace",
            "schema-7 gate",
            "verify the connection-local reserved-event write gate",
            actor="test-suite",
            trace_id="schema7-gate-task",
        )
        connection = storage._require_connection()
        self.assertEqual(
            0,
            connection.execute(
                "SELECT harness_schema7_event_write_allowed()"
            ).fetchone()[0],
        )
        with self.assertRaises(StorageError):
            with storage._schema7_event_write_gate(connection):
                self.fail("the gate opened without an active transaction")
        with closing(sqlite3.connect(":memory:")) as foreign_connection:
            with self.assertRaises(StorageError):
                with storage._schema7_event_write_gate(foreign_connection):
                    self.fail("the gate opened for a foreign connection")
        with storage._transaction() as transaction:
            with storage._schema7_event_write_gate(transaction):
                self.assertEqual(
                    1,
                    transaction.execute(
                        "SELECT harness_schema7_event_write_allowed()"
                    ).fetchone()[0],
                )
                with self.assertRaises(StorageError):
                    with storage._schema7_event_write_gate(transaction):
                        self.fail("the gate admitted a nested context")
            self.assertEqual(
                0,
                transaction.execute(
                    "SELECT harness_schema7_event_write_allowed()"
                ).fetchone()[0],
            )

        reserved_arguments = {
            "event_id": str(uuid4()),
            "task_id": task.task_id,
            "event_type": "authority.lifecycle_transitioned",
            "actor": "test-suite",
            "trace_id": "schema7-gate-reserved",
            "parent_event_id": None,
            "payload_json": "{}",
            "occurred_at": task.created_at,
            "schema_version": EVENT_SCHEMA_VERSION,
        }
        with self.assertRaises(StorageError):
            storage.append_event(**reserved_arguments)
        self.assertEqual(
            0,
            connection.execute(
                "SELECT harness_schema7_event_write_allowed()"
            ).fetchone()[0],
        )

        with self.assertRaisesRegex(RuntimeError, "rollback schema-7 gate probe"):
            with storage._transaction() as transaction:
                event = storage._insert_schema7_event(
                    transaction,
                    **reserved_arguments,
                )
                self.assertEqual(reserved_arguments["event_id"], event.event_id)
                self.assertEqual(
                    0,
                    transaction.execute(
                        "SELECT harness_schema7_event_write_allowed()"
                    ).fetchone()[0],
                )
                raise RuntimeError("rollback schema-7 gate probe")
        self.assertEqual(
            0,
            connection.execute(
                "SELECT harness_schema7_event_write_allowed()"
            ).fetchone()[0],
        )

        with self.assertRaises(StorageError):
            with storage._transaction() as transaction:
                storage._insert_schema7_event(
                    transaction,
                    **{
                        **reserved_arguments,
                        "event_id": str(uuid4()),
                        "event_type": "test.not_reserved",
                    },
                )
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as external:
            with self.assertRaisesRegex(
                sqlite3.OperationalError,
                r"no such function: harness_schema7_event_write_allowed",
            ):
                external.execute(
                    """
                    INSERT INTO harness_events (
                        event_id, task_id, event_type, actor, trace_id,
                        parent_event_id, payload_json, occurred_at, schema_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid4()),
                        task.task_id,
                        "authority.lifecycle_transitioned",
                        "external",
                        "schema7-gate-external",
                        None,
                        "{}",
                        task.created_at,
                        EVENT_SCHEMA_VERSION,
                    ),
                )

    def test_schema7_readiness_owns_every_task_authorization_prefix(self) -> None:
        unexpected_objects = {
            "table": "CREATE TABLE task_authorization_shadow(value INTEGER)",
            "index": "CREATE INDEX idx_task_authorization_shadow ON tasks(task_id)",
            "unique_index": (
                "CREATE UNIQUE INDEX ux_task_authorization_shadow ON tasks(task_id)"
            ),
            "trigger": (
                "CREATE TRIGGER trg_task_authorization_shadow "
                "BEFORE UPDATE ON tasks BEGIN SELECT 1; END"
            ),
        }
        for label, statement in unexpected_objects.items():
            with self.subTest(object_kind=label):
                database_path = self.root / label / "harness.db"
                storage = SQLiteStorage(database_path)
                storage.initialize()
                storage.close()
                with closing(sqlite3.connect(database_path)) as connection:
                    connection.execute(statement)
                    connection.commit()

                reopened = SQLiteStorage(database_path)
                with self.assertRaises(MigrationError):
                    reopened.initialize()
                with self.assertRaises(StorageClosedError):
                    reopened.schema_version()


if __name__ == "__main__":
    unittest.main()
