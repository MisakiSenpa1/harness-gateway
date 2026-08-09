from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway import __version__
from harness_gateway.core.contracts import (
    MigrationChecksumError,
    StorageClosedError,
)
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
        self.assertEqual(6, first_report.database_schema_version)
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
        self.assertEqual(6, reopened.schema_version())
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


if __name__ == "__main__":
    unittest.main()
