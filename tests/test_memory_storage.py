from __future__ import annotations

import hashlib
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.contracts import (
    MemoryCapabilityError,
    MemoryCapabilityFailure,
    MemorySearchStateError,
    MemorySearchStateFailure,
    MigrationError,
    StorageClosedError,
    memory_content_sha256,
    memory_revision_sha256,
    normalize_memory_tags,
)
from harness_gateway.core.context import ContextService
from harness_gateway.core.events import EventLog
from harness_gateway.core.tasks import TaskStore
from harness_gateway.memory.search import derive_memory_search_tokens
from harness_gateway.storage import SQLiteStorage


MIGRATIONS = SRC / "harness_gateway" / "storage" / "migrations"
MEMORY_ID = "11111111-1111-4111-8111-111111111111"
ACCEPTED_0001_NORMALIZED_SHA256 = (
    "7ef81c9ac82d9f126d0ff8e01607edecc766fc322444760ff610805ea8368e58"
)


def _normalized_migration_sha256(path: Path) -> str:
    text = path.read_bytes().decode("utf-8")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class MemoryStorageMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.database_path = self.root / "runtime" / "harness.db"

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def _schema1_migrations(self, name: str = "schema1") -> Path:
        directory = self.root / name
        directory.mkdir(parents=True)
        shutil.copyfile(MIGRATIONS / "0001_core.sql", directory / "0001_core.sql")
        return directory

    def _create_schema1_database(
        self,
        database_path: Path | None = None,
        migration_directory: Path | None = None,
    ) -> tuple[str, str]:
        path = database_path or self.database_path
        migrations = migration_directory or self._schema1_migrations()
        storage = SQLiteStorage(path, migration_directory=migrations)
        storage.initialize()
        try:
            task = TaskStore(storage).create_task(
                self.root / "workspace",
                "Schema-one task",
                "Must survive the additive memory migration.",
                actor="test-suite",
                trace_id="trace-schema-one",
            )
            packet_json = ContextService(storage).build_context(task.task_id).canonical_json
            self.assertEqual(1, storage.schema_version())
            return task.task_id, packet_json
        finally:
            storage.close()

    @staticmethod
    def _direct_schema_version(database_path: Path) -> int:
        with closing(sqlite3.connect(database_path)) as connection:
            row = connection.execute(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations"
            ).fetchone()
        assert row is not None
        return int(row[0])

    @staticmethod
    def _memory_object_names(database_path: Path) -> tuple[str, ...]:
        with closing(sqlite3.connect(database_path)) as connection:
            rows = connection.execute(
                """
                SELECT name
                FROM sqlite_schema
                WHERE name LIKE 'memory_%'
                ORDER BY name
                """
            ).fetchall()
        return tuple(str(row[0]) for row in rows)

    @staticmethod
    def _v1_row_counts(database_path: Path) -> tuple[int, int]:
        with closing(sqlite3.connect(database_path)) as connection:
            task_count = connection.execute("SELECT COUNT(*) FROM tasks").fetchone()
            event_count = connection.execute(
                "SELECT COUNT(*) FROM harness_events"
            ).fetchone()
        assert task_count is not None and event_count is not None
        return int(task_count[0]), int(event_count[0])

    @staticmethod
    def _logical_dump(database_path: Path) -> tuple[str, ...]:
        with closing(sqlite3.connect(database_path)) as connection:
            return tuple(connection.iterdump())

    def _seed_memory(self) -> dict[str, object]:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        try:
            task = TaskStore(storage).create_task(
                self.root / "memory-workspace",
                "Memory task",
                "Own one deterministic storage fixture.",
                actor="test-suite",
                trace_id="trace-memory-task",
            )
        finally:
            storage.close()

        title = "Durable memory"
        body = "Remember the deterministic checkpoint. 记忆"
        tags = normalize_memory_tags(("Release Notes", "记忆"))
        content_sha256 = memory_content_sha256(title, body, tags)
        revision_sha256 = memory_revision_sha256(
            MEMORY_ID,
            1,
            content_sha256,
        )
        tokens = derive_memory_search_tokens(title, body, tags)
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO memory_records (
                    memory_id, project_root, scope, scope_task_id,
                    origin_task_id, origin_event_id, provenance_actor,
                    source_label, created_at, current_version
                ) VALUES (?, ?, 'task', ?, ?, NULL, ?, ?, ?, 1)
                """,
                (
                    MEMORY_ID,
                    task.workspace_root,
                    task.task_id,
                    task.task_id,
                    "creator",
                    "explicit-test-fixture",
                    task.created_at,
                ),
            )
            connection.execute(
                """
                INSERT INTO memory_revisions (
                    memory_id, version, title, body, content_sha256,
                    revision_sha256, revision_created_at
                ) VALUES (?, 1, ?, ?, ?, ?, ?)
                """,
                (
                    MEMORY_ID,
                    title,
                    body,
                    content_sha256,
                    revision_sha256,
                    task.created_at,
                ),
            )
            connection.executemany(
                """
                INSERT INTO memory_revision_tags (
                    memory_id, version, ordinal, normalized_tag
                ) VALUES (?, 1, ?, ?)
                """,
                (
                    (MEMORY_ID, ordinal, tag)
                    for ordinal, tag in enumerate(tags)
                ),
            )
            connection.execute(
                """
                INSERT INTO memory_search_documents (
                    memory_id, current_version, title_tokens, body_tokens,
                    tag_tokens, cjk_tokens, content_sha256, revision_sha256
                ) VALUES (?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (MEMORY_ID, *tokens, content_sha256, revision_sha256),
            )
            SQLiteStorage._verify_memory_identity_precommit(
                connection,
                memory_id=MEMORY_ID,
                expected_version=1,
                expected_tags=tags,
                expected_content_sha256=content_sha256,
                expected_revision_sha256=revision_sha256,
            )
            connection.commit()
        return {
            "task": task,
            "title": title,
            "body": body,
            "tags": tags,
            "content_sha256": content_sha256,
            "revision_sha256": revision_sha256,
            "tokens": tokens,
        }

    @staticmethod
    def _fts_document(connection: sqlite3.Connection) -> sqlite3.Row:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """
            SELECT search_document_id, title_tokens, body_tokens,
                   tag_tokens, cjk_tokens
            FROM memory_search_documents
            WHERE memory_id = ?
            """,
            (MEMORY_ID,),
        ).fetchone()
        assert row is not None
        return row

    @staticmethod
    def _delete_fts_entry(
        connection: sqlite3.Connection,
        document: sqlite3.Row,
    ) -> None:
        connection.execute(
            """
            INSERT INTO memory_search_fts(
                memory_search_fts, rowid, title_tokens, body_tokens,
                tag_tokens, cjk_tokens
            ) VALUES ('delete', ?, ?, ?, ?, ?)
            """,
            (
                document["search_document_id"],
                document["title_tokens"],
                document["body_tokens"],
                document["tag_tokens"],
                document["cjk_tokens"],
            ),
        )

    def _assert_reopen_failure_without_mutation(
        self,
        expected_reason: MemorySearchStateFailure,
    ) -> None:
        before = self._logical_dump(self.database_path)
        reopened = SQLiteStorage(self.database_path)
        with self.assertRaises(MemorySearchStateError) as raised:
            reopened.initialize()
        self.assertEqual(expected_reason, raised.exception.reason)
        self.assertFalse(reopened._memory_search_ready)
        with self.assertRaises(StorageClosedError):
            reopened.schema_version()
        self.assertEqual(before, self._logical_dump(self.database_path))

    def test_fresh_repeated_and_reopen_initialize_schema_two(self) -> None:
        original_integrity = SQLiteStorage._run_memory_fts_integrity_check
        original_smoke = SQLiteStorage._run_memory_fts_match_smoke_test
        with (
            patch.object(
                SQLiteStorage,
                "_run_memory_fts_integrity_check",
                wraps=original_integrity,
            ) as integrity,
            patch.object(
                SQLiteStorage,
                "_run_memory_fts_match_smoke_test",
                wraps=original_smoke,
            ) as smoke,
        ):
            storage = SQLiteStorage(self.database_path)
            storage.initialize()
            self.assertEqual(9, storage.schema_version())
            self.assertTrue(storage._memory_search_ready)
            storage.initialize()
            self.assertTrue(storage._memory_search_ready)
            storage.close()
            self.assertFalse(storage._memory_search_ready)

            reopened = SQLiteStorage(self.database_path)
            reopened.initialize()
            self.assertEqual(9, reopened.schema_version())
            self.assertTrue(reopened._memory_search_ready)
            reopened.close()
            self.assertFalse(reopened._memory_search_ready)

        self.assertEqual(3, integrity.call_count)
        self.assertEqual(3, smoke.call_count)

    def test_schema_one_upgrade_preserves_v1_rows_and_packet_bytes(self) -> None:
        task_id, before_packet = self._create_schema1_database()

        upgraded = SQLiteStorage(self.database_path)
        upgraded.initialize()
        try:
            self.assertEqual(9, upgraded.schema_version())
            self.assertTrue(upgraded._memory_search_ready)
            self.assertEqual(
                before_packet,
                ContextService(upgraded).build_context(task_id).canonical_json,
            )
            self.assertEqual(1, len(EventLog(upgraded).query_events(task_id=task_id)))
        finally:
            upgraded.close()

    def test_migration_checksums_and_0001_identity_are_exact(self) -> None:
        self.assertEqual(
            ACCEPTED_0001_NORMALIZED_SHA256,
            _normalized_migration_sha256(MIGRATIONS / "0001_core.sql"),
        )
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            rows = connection.execute(
                """
                SELECT version, name, checksum
                FROM schema_migrations
                ORDER BY version
                """
            ).fetchall()
        self.assertEqual(
            [
                (
                    1,
                    "0001_core.sql",
                    _normalized_migration_sha256(MIGRATIONS / "0001_core.sql"),
                ),
                (
                    2,
                    "0002_memory.sql",
                    _normalized_migration_sha256(MIGRATIONS / "0002_memory.sql"),
                ),
                (
                    3,
                    "0003_skill_snapshots.sql",
                    _normalized_migration_sha256(
                        MIGRATIONS / "0003_skill_snapshots.sql"
                    ),
                ),
                (
                    4,
                    "0004_recovery.sql",
                    _normalized_migration_sha256(
                        MIGRATIONS / "0004_recovery.sql"
                    ),
                ),
                (
                    5,
                    "0005_code_snapshots.sql",
                    _normalized_migration_sha256(
                        MIGRATIONS / "0005_code_snapshots.sql"
                    ),
                ),
                (
                    6,
                    "0006_code_graph.sql",
                    _normalized_migration_sha256(
                        MIGRATIONS / "0006_code_graph.sql"
                    ),
                ),
                (
                    7,
                    "0007_tool_invocations.sql",
                    _normalized_migration_sha256(
                        MIGRATIONS / "0007_tool_invocations.sql"
                    ),
                ),
                (
                    8,
                    "0008_tool_mutation_authorization.sql",
                    _normalized_migration_sha256(
                        MIGRATIONS / "0008_tool_mutation_authorization.sql"
                    ),
                ),
                (
                    9,
                    "0009_execution_sessions.sql",
                    _normalized_migration_sha256(
                        MIGRATIONS / "0009_execution_sessions.sql"
                    ),
                ),
            ],
            rows,
        )

    def test_required_tables_indexes_foreign_keys_and_triggers_are_exact(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            schema_rows = connection.execute(
                "SELECT name, type, tbl_name, sql FROM sqlite_schema"
            ).fetchall()
            names = {row[0]: (row[1], row[3]) for row in schema_rows}
            fts_sql = str(names["memory_search_fts"][1]).lower()
            foreign_keys = {
                table: frozenset(
                    (row[2], row[3], row[4], row[5], row[6])
                    for row in connection.execute(
                        f'PRAGMA foreign_key_list("{table}")'
                    )
                )
                for table in (
                    "memory_records",
                    "memory_revisions",
                    "memory_revision_tags",
                    "memory_search_documents",
                )
            }
            expected_index_names = (
                "ux_harness_events_event_task",
                "idx_memory_records_scope",
                "idx_memory_records_origin_task",
                "idx_memory_records_origin_event",
                "idx_memory_revisions_created_memory",
                "idx_memory_revision_tags_lookup",
            )
            index_columns = {
                name: tuple(
                    row[2]
                    for row in connection.execute(f'PRAGMA index_info("{name}")')
                )
                for name in expected_index_names
            }

        required = {
            "memory_records",
            "memory_revisions",
            "memory_revision_tags",
            "memory_search_documents",
            "memory_search_fts",
            "idx_memory_records_scope",
            "idx_memory_records_origin_task",
            "idx_memory_records_origin_event",
            "idx_memory_revisions_created_memory",
            "idx_memory_revision_tags_lookup",
            "ux_harness_events_event_task",
            "memory_records_validate_identity_insert",
            "memory_records_prevent_delete",
            "memory_records_protect_identity",
            "memory_revisions_validate_insert",
            "memory_revisions_prevent_update",
            "memory_revisions_prevent_delete",
            "memory_revision_tags_prevent_update",
            "memory_revision_tags_prevent_delete",
            "memory_records_validate_current_version_update",
            "memory_search_documents_fts_insert",
            "memory_search_documents_fts_delete",
            "memory_search_documents_fts_update",
        }
        owned_tables = {
            "memory_records",
            "memory_revisions",
            "memory_revision_tags",
            "memory_search_documents",
            "memory_search_fts",
        }
        explicit_owned = {
            row[0]
            for row in schema_rows
            if row[3] is not None
            and (
                row[0] in owned_tables
                or row[2] in owned_tables
                or row[0] == "ux_harness_events_event_task"
            )
        }
        self.assertEqual(required, explicit_owned)
        self.assertIn("content='memory_search_documents'", fts_sql)
        self.assertIn("content_rowid='search_document_id'", fts_sql)
        self.assertIn("tokenize='unicode61 remove_diacritics 0'", fts_sql)
        self.assertEqual(
            {
                "ux_harness_events_event_task": ("event_id", "task_id"),
                "idx_memory_records_scope": (
                    "project_root",
                    "scope",
                    "scope_task_id",
                    "memory_id",
                ),
                "idx_memory_records_origin_task": ("origin_task_id", "memory_id"),
                "idx_memory_records_origin_event": ("origin_event_id",),
                "idx_memory_revisions_created_memory": (
                    "revision_created_at",
                    "memory_id",
                ),
                "idx_memory_revision_tags_lookup": (
                    "normalized_tag",
                    "memory_id",
                    "version",
                ),
            },
            index_columns,
        )
        self.assertEqual(
            frozenset(
                {
                    ("memory_revisions", "memory_id", "memory_id", "RESTRICT", "RESTRICT"),
                    ("memory_revisions", "current_version", "version", "RESTRICT", "RESTRICT"),
                    ("harness_events", "origin_event_id", "event_id", "RESTRICT", "RESTRICT"),
                    ("harness_events", "origin_task_id", "task_id", "RESTRICT", "RESTRICT"),
                    ("tasks", "origin_task_id", "task_id", "RESTRICT", "RESTRICT"),
                    ("tasks", "scope_task_id", "task_id", "RESTRICT", "RESTRICT"),
                }
            ),
            foreign_keys["memory_records"],
        )
        self.assertEqual(
            frozenset(
                {("memory_records", "memory_id", "memory_id", "RESTRICT", "RESTRICT")}
            ),
            foreign_keys["memory_revisions"],
        )
        self.assertEqual(
            frozenset(
                {
                    ("memory_revisions", "memory_id", "memory_id", "RESTRICT", "RESTRICT"),
                    ("memory_revisions", "version", "version", "RESTRICT", "RESTRICT"),
                }
            ),
            foreign_keys["memory_revision_tags"],
        )
        self.assertEqual(
            frozenset(
                {
                    ("memory_records", "memory_id", "memory_id", "RESTRICT", "RESTRICT"),
                    ("memory_revisions", "memory_id", "memory_id", "RESTRICT", "RESTRICT"),
                    ("memory_revisions", "current_version", "version", "RESTRICT", "RESTRICT"),
                }
            ),
            foreign_keys["memory_search_documents"],
        )
        identity_trigger = str(
            names["memory_records_validate_identity_insert"][1]
        ).lower()
        self.assertNotIn("memory_revisions", identity_trigger)
        self.assertNotIn("memory_revision_tags", identity_trigger)
        self.assertNotIn("memory_search_documents", identity_trigger)

    def test_fts_probe_failure_leaves_schema_one_usable(self) -> None:
        task_id, packet = self._create_schema1_database()
        with patch.object(
            SQLiteStorage,
            "_probe_memory_fts5",
            side_effect=MemoryCapabilityError(
                MemoryCapabilityFailure.FTS5_UNAVAILABLE
            ),
        ):
            failed = SQLiteStorage(self.database_path)
            with self.assertRaises(MemoryCapabilityError) as raised:
                failed.initialize()
        self.assertEqual(
            MemoryCapabilityFailure.FTS5_UNAVAILABLE,
            raised.exception.reason,
        )
        self.assertEqual(1, self._direct_schema_version(self.database_path))
        self.assertEqual((), self._memory_object_names(self.database_path))
        self.assertEqual((1, 1), self._v1_row_counts(self.database_path))

        schema1 = SQLiteStorage(
            self.database_path,
            migration_directory=self.root / "schema1",
        )
        schema1.initialize()
        try:
            self.assertEqual(
                packet,
                ContextService(schema1).build_context(task_id).canonical_json,
            )
        finally:
            schema1.close()

    def test_rank_one_failure_rolls_back_migration_and_record(self) -> None:
        self._create_schema1_database()
        with patch.object(
            SQLiteStorage,
            "_run_memory_fts_integrity_check",
            side_effect=MemorySearchStateError(
                MemorySearchStateFailure.FTS_INTEGRITY_FAILED
            ),
        ):
            failed = SQLiteStorage(self.database_path)
            with self.assertRaises(MemorySearchStateError) as raised:
                failed.initialize()
        self.assertEqual(
            MemorySearchStateFailure.FTS_INTEGRITY_FAILED,
            raised.exception.reason,
        )
        self.assertEqual(1, self._direct_schema_version(self.database_path))
        self.assertEqual((), self._memory_object_names(self.database_path))
        self.assertEqual((1, 1), self._v1_row_counts(self.database_path))

    def test_each_ddl_group_failure_rolls_back_to_schema_one(self) -> None:
        source = (MIGRATIONS / "0002_memory.sql").read_text(encoding="utf-8")
        markers = (
            "CREATE TABLE memory_records",
            "CREATE TABLE memory_revisions",
            "CREATE TABLE memory_revision_tags",
            "CREATE TABLE memory_search_documents",
            "CREATE VIRTUAL TABLE memory_search_fts",
            "CREATE TRIGGER memory_records_validate_identity_insert",
            "CREATE TRIGGER memory_records_validate_current_version_update",
            "CREATE TRIGGER memory_search_documents_fts_insert",
            "CREATE TRIGGER memory_search_documents_fts_delete",
            "CREATE TRIGGER memory_search_documents_fts_update",
        )
        for index, marker in enumerate(markers):
            with self.subTest(marker=marker):
                database_path = self.root / f"rollback-{index}.db"
                migration_directory = self._schema1_migrations(f"rollback-{index}")
                self._create_schema1_database(database_path, migration_directory)
                shutil.copyfile(
                    MIGRATIONS / "0002_memory.sql",
                    migration_directory / "0002_memory.sql",
                )
                broken = source.replace(
                    marker,
                    "SELECT * FROM checkpoint_two_missing_object;\n\n" + marker,
                    1,
                )
                (migration_directory / "0002_memory.sql").write_text(
                    broken,
                    encoding="utf-8",
                    newline="\n",
                )
                failed = SQLiteStorage(
                    database_path,
                    migration_directory=migration_directory,
                )
                with self.assertRaises(MigrationError):
                    failed.initialize()
                self.assertEqual(1, self._direct_schema_version(database_path))
                self.assertEqual((), self._memory_object_names(database_path))
                self.assertEqual((1, 1), self._v1_row_counts(database_path))

    def test_migration_record_failure_rolls_back_all_memory_objects(self) -> None:
        self._create_schema1_database()
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.executescript(
                """
                CREATE TRIGGER reject_memory_migration_record
                BEFORE INSERT ON schema_migrations
                WHEN NEW.version = 2
                BEGIN
                    SELECT RAISE(ABORT, 'injected migration record failure');
                END;
                """
            )
        failed = SQLiteStorage(self.database_path)
        with self.assertRaises(MigrationError):
            failed.initialize()
        self.assertEqual(1, self._direct_schema_version(self.database_path))
        self.assertEqual((), self._memory_object_names(self.database_path))
        self.assertEqual((1, 1), self._v1_row_counts(self.database_path))

    def test_deferred_identity_and_precommit_projection_contract(self) -> None:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        try:
            task = TaskStore(storage).create_task(
                self.root / "deferred-workspace",
                "Deferred identity",
                "Identity is inserted before revision one.",
                actor="test-suite",
                trace_id="trace-deferred",
            )
        finally:
            storage.close()

        connection = sqlite3.connect(self.database_path)
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO memory_records (
                    memory_id, project_root, scope, scope_task_id,
                    origin_task_id, provenance_actor, source_label,
                    created_at, current_version
                ) VALUES (?, ?, 'task', ?, ?, 'creator', 'source', ?, 1)
                """,
                (
                    MEMORY_ID,
                    task.workspace_root,
                    task.task_id,
                    task.task_id,
                    task.created_at,
                ),
            )
            self.assertEqual(
                1,
                connection.execute(
                    "SELECT COUNT(*) FROM memory_records WHERE memory_id = ?",
                    (MEMORY_ID,),
                ).fetchone()[0],
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.commit()
            connection.rollback()
        finally:
            connection.close()

        fixture = self._seed_memory()
        self.assertEqual(64, len(str(fixture["revision_sha256"])))
        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertTrue(reopened._memory_search_ready)
        reopened.close()

    def test_identity_revision_tag_and_pointer_guards_reject_mutation(self) -> None:
        fixture = self._seed_memory()
        task = fixture["task"]
        other_storage = SQLiteStorage(self.database_path)
        other_storage.initialize()
        try:
            other_task = TaskStore(other_storage).create_task(
                self.root / "other-memory-workspace",
                "Other task",
                "Own a different origin event.",
                actor="test-suite",
                trace_id="trace-other-memory-task",
            )
            other_event = EventLog(other_storage).query_events(
                task_id=other_task.task_id,
                limit=1,
            )[0]
        finally:
            other_storage.close()
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            origin_event = connection.execute(
                """
                SELECT event_id
                FROM harness_events
                WHERE task_id = ?
                ORDER BY sequence
                LIMIT 1
                """,
                (task.task_id,),
            ).fetchone()
            assert origin_event is not None
            identity_updates = (
                ("memory_id", "22222222-2222-4222-8222-222222222222"),
                ("project_root", str(self.root / "other")),
                ("scope", "project"),
                ("scope_task_id", None),
                ("origin_task_id", "33333333-3333-4333-8333-333333333333"),
                ("origin_event_id", str(origin_event[0])),
                ("provenance_actor", "changed-creator"),
                ("source_label", "changed-source"),
                ("created_at", "2099-01-01T00:00:00.000000Z"),
            )
            for column, value in identity_updates:
                with self.subTest(identity_column=column):
                    connection.execute("BEGIN IMMEDIATE")
                    with self.assertRaises(sqlite3.IntegrityError):
                        connection.execute(
                            f"""
                            UPDATE memory_records
                            SET {column} = ?
                            WHERE memory_id = ?
                            """,
                            (value, MEMORY_ID),
                        )
                    connection.rollback()

            invalid_statements = (
                (
                    "DELETE FROM memory_records WHERE memory_id = ?",
                    (MEMORY_ID,),
                ),
                (
                    "UPDATE memory_revisions SET title = 'changed' "
                    "WHERE memory_id = ?",
                    (MEMORY_ID,),
                ),
                (
                    "DELETE FROM memory_revisions WHERE memory_id = ?",
                    (MEMORY_ID,),
                ),
                (
                    "UPDATE memory_revision_tags SET normalized_tag = 'changed' "
                    "WHERE memory_id = ?",
                    (MEMORY_ID,),
                ),
                (
                    "DELETE FROM memory_revision_tags WHERE memory_id = ?",
                    (MEMORY_ID,),
                ),
                (
                    "UPDATE memory_records SET current_version = 2 "
                    "WHERE memory_id = ?",
                    (MEMORY_ID,),
                ),
                (
                    "UPDATE memory_records SET current_version = 3 "
                    "WHERE memory_id = ?",
                    (MEMORY_ID,),
                ),
                (
                    """
                    INSERT INTO memory_revisions (
                        memory_id, version, title, body, content_sha256,
                        revision_sha256, revision_created_at
                    ) VALUES (?, 3, 'gap', 'gap', ?, ?, ?)
                    """,
                    (MEMORY_ID, "0" * 64, "1" * 64, task.created_at),
                ),
            )
            for sql, parameters in invalid_statements:
                with self.subTest(sql=sql):
                    connection.execute("BEGIN IMMEDIATE")
                    with self.assertRaises(sqlite3.IntegrityError):
                        connection.execute(sql, parameters)
                    connection.rollback()

            invalid_identities = (
                (
                    "root_mismatch",
                    str(self.root / "wrong-root"),
                    "task",
                    task.task_id,
                    task.task_id,
                    None,
                ),
                (
                    "origin_task_missing",
                    task.workspace_root,
                    "project",
                    None,
                    "44444444-4444-4444-8444-444444444444",
                    None,
                ),
                (
                    "origin_event_wrong_task",
                    task.workspace_root,
                    "project",
                    None,
                    task.task_id,
                    other_event.event_id,
                ),
            )
            for (
                case,
                project_root,
                scope,
                scope_task_id,
                origin_task_id,
                origin_event_id,
            ) in invalid_identities:
                with self.subTest(identity_guard=case):
                    connection.execute("BEGIN IMMEDIATE")
                    with self.assertRaises(sqlite3.IntegrityError):
                        connection.execute(
                            """
                            INSERT INTO memory_records (
                                memory_id, project_root, scope, scope_task_id,
                                origin_task_id, origin_event_id,
                                provenance_actor, source_label,
                                created_at, current_version
                            ) VALUES (?, ?, ?, ?, ?, ?, 'creator', 'source', ?, 1)
                            """,
                            (
                                "22222222-2222-4222-8222-222222222222",
                                project_root,
                                scope,
                                scope_task_id,
                                origin_task_id,
                                origin_event_id,
                                task.created_at,
                            ),
                        )
                    connection.rollback()

    def test_sql_checks_bound_types_tokens_and_revision_clock(self) -> None:
        fixture = self._seed_memory()
        task = fixture["task"]
        content_sha256 = memory_content_sha256("later", "later", ())
        revision_sha256 = memory_revision_sha256(
            MEMORY_ID,
            2,
            content_sha256,
        )
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            invalid_statements = (
                (
                    "UPDATE memory_search_documents "
                    "SET search_document_id = 0 WHERE memory_id = ?",
                    (MEMORY_ID,),
                ),
                (
                    "UPDATE memory_search_documents "
                    "SET title_tokens = 'double  space' WHERE memory_id = ?",
                    (MEMORY_ID,),
                ),
                (
                    "UPDATE memory_search_documents SET title_tokens = ? "
                    "WHERE memory_id = ?",
                    (("x " * 32_768) + "x", MEMORY_ID),
                ),
                (
                    """
                    INSERT INTO memory_revisions (
                        memory_id, version, title, body, content_sha256,
                        revision_sha256, revision_created_at
                    ) VALUES (?, 2, 'later', 'later', ?, ?, ?)
                    """,
                    (
                        MEMORY_ID,
                        content_sha256,
                        revision_sha256,
                        "2000-01-01T00:00:00.000000Z",
                    ),
                ),
            )
            for sql, parameters in invalid_statements:
                with self.subTest(sql=sql):
                    connection.execute("BEGIN IMMEDIATE")
                    with self.assertRaises(sqlite3.IntegrityError):
                        connection.execute(sql, parameters)
                    connection.rollback()
            self.assertGreater(task.created_at, "2000-01-01T00:00:00.000000Z")

    def test_valid_unit_pointer_update_requires_matching_projection(self) -> None:
        fixture = self._seed_memory()
        task = fixture["task"]
        tags = fixture["tags"]
        assert isinstance(tags, tuple)
        title = "Durable memory v2"
        body = "Updated deterministic checkpoint. 记忆"
        content_sha256 = memory_content_sha256(title, body, tags)
        revision_sha256 = memory_revision_sha256(MEMORY_ID, 2, content_sha256)
        tokens = derive_memory_search_tokens(title, body, tags)

        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO memory_revisions VALUES (?, 2, ?, ?, ?, ?, ?)
                """,
                (
                    MEMORY_ID,
                    title,
                    body,
                    content_sha256,
                    revision_sha256,
                    task.created_at,
                ),
            )
            connection.executemany(
                "INSERT INTO memory_revision_tags VALUES (?, 2, ?, ?)",
                ((MEMORY_ID, ordinal, tag) for ordinal, tag in enumerate(tags)),
            )
            connection.execute(
                """
                UPDATE memory_search_documents
                SET current_version = 2,
                    title_tokens = ?, body_tokens = ?, tag_tokens = ?, cjk_tokens = ?,
                    content_sha256 = ?, revision_sha256 = ?
                WHERE memory_id = ?
                """,
                (*tokens, "0" * 64, revision_sha256, MEMORY_ID),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE memory_records SET current_version = 2 WHERE memory_id = ?",
                    (MEMORY_ID,),
                )
            connection.rollback()

            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO memory_revisions VALUES (?, 2, ?, ?, ?, ?, ?)",
                (
                    MEMORY_ID,
                    title,
                    body,
                    content_sha256,
                    revision_sha256,
                    task.created_at,
                ),
            )
            connection.executemany(
                "INSERT INTO memory_revision_tags VALUES (?, 2, ?, ?)",
                ((MEMORY_ID, ordinal, tag) for ordinal, tag in enumerate(tags)),
            )
            connection.execute(
                """
                UPDATE memory_search_documents
                SET current_version = 2,
                    title_tokens = ?, body_tokens = ?, tag_tokens = ?, cjk_tokens = ?,
                    content_sha256 = ?, revision_sha256 = ?
                WHERE memory_id = ?
                """,
                (*tokens, content_sha256, revision_sha256, MEMORY_ID),
            )
            cursor = connection.execute(
                """
                UPDATE memory_records
                SET current_version = 2
                WHERE memory_id = ? AND current_version = 1
                """,
                (MEMORY_ID,),
            )
            self.assertEqual(1, cursor.rowcount)
            SQLiteStorage._verify_memory_identity_precommit(
                connection,
                memory_id=MEMORY_ID,
                expected_version=2,
                expected_tags=tags,
                expected_content_sha256=content_sha256,
                expected_revision_sha256=revision_sha256,
            )
            connection.commit()

        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertTrue(reopened._memory_search_ready)
        reopened.close()

    def test_fts_insert_update_and_delete_triggers_are_transactional(self) -> None:
        self._seed_memory()
        with closing(sqlite3.connect(self.database_path)) as connection:
            document = self._fts_document(connection)

            def matching_rowids(token: str) -> tuple[int, ...]:
                return tuple(
                    int(row[0])
                    for row in connection.execute(
                        """
                        SELECT rowid
                        FROM memory_search_fts
                        WHERE memory_search_fts MATCH ?
                        ORDER BY rowid
                        """,
                        (f'"{token}"',),
                    )
                )

            document_id = int(document["search_document_id"])
            self.assertEqual((document_id,), matching_rowids("durable"))

            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                UPDATE memory_search_documents
                SET title_tokens = 'replacement memory'
                WHERE memory_id = ?
                """,
                (MEMORY_ID,),
            )
            self.assertEqual((), matching_rowids("durable"))
            self.assertEqual((document_id,), matching_rowids("replacement"))
            connection.rollback()
            self.assertEqual((document_id,), matching_rowids("durable"))

            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "DELETE FROM memory_search_documents WHERE memory_id = ?",
                (MEMORY_ID,),
            )
            self.assertEqual((), matching_rowids("durable"))
            connection.rollback()
            self.assertEqual((document_id,), matching_rowids("durable"))

        reopened = SQLiteStorage(self.database_path)
        reopened.initialize()
        self.assertTrue(reopened._memory_search_ready)
        reopened.close()

    def test_missing_required_object_and_projection_fail_closed(self) -> None:
        self._seed_memory()
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute("DROP TABLE memory_search_fts")
            connection.commit()
        self._assert_reopen_failure_without_mutation(
            MemorySearchStateFailure.FTS_STATE_MISSING
        )

        other_database = self.root / "missing-projection.db"
        self.database_path = other_database
        self._seed_memory()
        with closing(sqlite3.connect(self.database_path)) as connection:
            connection.execute(
                "DELETE FROM memory_search_documents WHERE memory_id = ?",
                (MEMORY_ID,),
            )
            connection.commit()
        self._assert_reopen_failure_without_mutation(
            MemorySearchStateFailure.FTS_STATE_INCONSISTENT
        )

    def test_exact_schema_verification_rejects_weakened_or_extra_trigger(self) -> None:
        mutations = {
            "weakened": """
                DROP TRIGGER memory_records_validate_identity_insert;
                CREATE TRIGGER memory_records_validate_identity_insert
                BEFORE INSERT ON memory_records
                BEGIN
                    SELECT CASE WHEN EXISTS (
                        SELECT 1 FROM tasks
                    ) THEN 1 END;
                    SELECT CASE WHEN EXISTS (
                        SELECT 1 FROM harness_events
                    ) THEN 1 END;
                END;
            """,
            "extra": """
                CREATE TRIGGER memory_records_unexpected_guard
                AFTER INSERT ON memory_records
                BEGIN
                    SELECT 1;
                END;
            """,
        }
        for mode, script in mutations.items():
            with self.subTest(mode=mode):
                self.database_path = self.root / f"schema-{mode}.db"
                storage = SQLiteStorage(self.database_path)
                storage.initialize()
                storage.close()
                with closing(sqlite3.connect(self.database_path)) as connection:
                    connection.executescript(script)
                self._assert_reopen_failure_without_mutation(
                    MemorySearchStateFailure.FTS_STATE_MISSING
                )

        self.database_path = self.root / "schema-literal-case.db"
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        storage.close()
        with closing(sqlite3.connect(self.database_path)) as connection:
            row = connection.execute(
                """
                SELECT sql
                FROM sqlite_schema
                WHERE name = 'memory_search_documents_fts_delete'
                """
            ).fetchone()
            assert row is not None and isinstance(row[0], str)
            changed_definition = row[0].replace("'delete'", "'DELETE'")
            self.assertNotEqual(row[0], changed_definition)
            connection.execute(
                "DROP TRIGGER memory_search_documents_fts_delete"
            )
            connection.execute(changed_definition)
            connection.commit()
        self._assert_reopen_failure_without_mutation(
            MemorySearchStateFailure.FTS_STATE_MISSING
        )

    def test_projection_digest_and_token_drift_fail_closed(self) -> None:
        for mode in ("digest", "tokens"):
            with self.subTest(mode=mode):
                self.database_path = self.root / f"projection-{mode}.db"
                self._seed_memory()
                with closing(sqlite3.connect(self.database_path)) as connection:
                    if mode == "digest":
                        connection.execute(
                            """
                            UPDATE memory_search_documents
                            SET content_sha256 = ?
                            WHERE memory_id = ?
                            """,
                            ("0" * 64, MEMORY_ID),
                        )
                    else:
                        connection.execute(
                            """
                            UPDATE memory_search_documents
                            SET title_tokens = 'stale'
                            WHERE memory_id = ?
                            """,
                            (MEMORY_ID,),
                        )
                    connection.commit()
                self._assert_reopen_failure_without_mutation(
                    MemorySearchStateFailure.FTS_STATE_INCONSISTENT
                )

    def test_missing_stale_and_orphan_fts_entries_fail_rank_one(self) -> None:
        for mode in ("missing", "stale", "orphan"):
            with self.subTest(mode=mode):
                self.database_path = self.root / f"fts-{mode}.db"
                self._seed_memory()
                with closing(sqlite3.connect(self.database_path)) as connection:
                    document = self._fts_document(connection)
                    self._delete_fts_entry(connection, document)
                    if mode == "stale":
                        connection.execute(
                            """
                            INSERT INTO memory_search_fts(
                                rowid, title_tokens, body_tokens,
                                tag_tokens, cjk_tokens
                            ) VALUES (?, 'stale', ?, ?, ?)
                            """,
                            (
                                document["search_document_id"],
                                document["body_tokens"],
                                document["tag_tokens"],
                                document["cjk_tokens"],
                            ),
                        )
                    elif mode == "orphan":
                        connection.execute(
                            """
                            INSERT INTO memory_search_fts(
                                rowid, title_tokens, body_tokens,
                                tag_tokens, cjk_tokens
                            ) VALUES (999999, 'orphan', '', '', '')
                            """
                        )
                        connection.execute(
                            """
                            INSERT INTO memory_search_fts(
                                rowid, title_tokens, body_tokens,
                                tag_tokens, cjk_tokens
                            ) VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                document["search_document_id"],
                                document["title_tokens"],
                                document["body_tokens"],
                                document["tag_tokens"],
                                document["cjk_tokens"],
                            ),
                        )
                    connection.commit()
                self._assert_reopen_failure_without_mutation(
                    MemorySearchStateFailure.FTS_INTEGRITY_FAILED
                )

    def test_internal_fts_corruption_fails_rank_one_without_rebuild(self) -> None:
        self._seed_memory()
        with closing(sqlite3.connect(self.database_path)) as connection:
            cursor = connection.execute(
                "UPDATE memory_search_fts_data SET block = X'01' WHERE id = 10"
            )
            self.assertEqual(1, cursor.rowcount)
            connection.commit()
        self._assert_reopen_failure_without_mutation(
            MemorySearchStateFailure.FTS_INTEGRITY_FAILED
        )

    def test_match_smoke_is_a_separate_fail_closed_gate(self) -> None:
        self._seed_memory()
        with patch.object(
            SQLiteStorage,
            "_run_memory_fts_integrity_check",
            return_value=None,
        ) as integrity, patch.object(
            SQLiteStorage,
            "_run_memory_fts_match_smoke_test",
            side_effect=MemorySearchStateError(
                MemorySearchStateFailure.FTS_CORRUPT
            ),
        ) as smoke:
            failed = SQLiteStorage(self.database_path)
            with self.assertRaises(MemorySearchStateError) as raised:
                failed.initialize()
        self.assertEqual(MemorySearchStateFailure.FTS_CORRUPT, raised.exception.reason)
        integrity.assert_called_once()
        smoke.assert_called_once()
        self.assertFalse(failed._memory_search_ready)


if __name__ == "__main__":
    unittest.main()
