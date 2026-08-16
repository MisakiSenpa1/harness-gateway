from __future__ import annotations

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
    MigrationError,
    SkillFailureCode,
    SkillOperationContext,
    SkillRegistryError,
    SkillRegistryRefreshRequest,
    SkillScope,
    SkillSnapshotLookupRequest,
    SkillVersionLookupRequest,
    StorageError,
)
from harness_gateway.core.events import EventLog
from harness_gateway.core.tasks import TaskStore
from harness_gateway.skills.config import (
    SkillRegistryConfiguration,
    SkillRootConfiguration,
)
from harness_gateway.skills.loader import (
    DiscoveryManifest,
    FilesystemIdentity,
    PreparedSkillRegistry,
    PreparedSkillRoot,
    PreparedSkillSource,
    parse_skill_source,
)
from harness_gateway.storage import SQLiteStorage


MIGRATIONS = SRC / "harness_gateway" / "storage" / "migrations"
TIMESTAMP = "2026-08-04T00:00:00.000000Z"
EVENT_ID = "22222222-2222-4222-8222-222222222222"

SKILL_TABLES = {
    "skill_snapshots",
    "skill_snapshot_permissions",
    "skill_configured_roots",
    "skill_source_bindings",
    "skill_source_observations",
    "skill_registry_builds",
    "skill_registry_build_roots",
    "skill_registry_build_entries",
}
SKILL_INDEXES = {
    "ux_skill_snapshots_reference",
    "idx_skill_snapshots_order",
    "idx_skill_snapshots_name_version",
    "idx_skill_snapshot_permissions_permission",
    "ux_skill_configured_roots_identity",
    "ux_skill_source_bindings_repository_identity",
    "ux_skill_source_bindings_administrator_identity",
    "idx_skill_source_bindings_repository_public_version",
    "idx_skill_source_bindings_administrator_public_version",
    "idx_skill_source_bindings_snapshot_access",
    "idx_skill_source_bindings_root_configuration",
    "ux_skill_source_observations_configuration_binding",
    "idx_skill_source_observations_binding",
    "idx_skill_source_observations_first_task",
    "idx_skill_registry_builds_project",
    "idx_skill_registry_builds_origin_task",
    "idx_skill_registry_build_roots_root",
    "idx_skill_registry_entries_observation",
}
SKILL_VALIDATE_TRIGGERS = {
    "skill_snapshot_permissions_validate_insert",
    "skill_configured_roots_validate_insert",
    "skill_source_bindings_validate_insert",
    "skill_source_observations_validate_insert",
    "skill_registry_builds_validate_insert",
    "skill_registry_build_roots_validate_insert",
    "skill_registry_build_entries_validate_insert",
}
SKILL_IMMUTABLE_TRIGGERS = {
    f"{table}_{suffix}"
    for table in SKILL_TABLES
    for suffix in ("prevent_update", "prevent_delete")
}
SKILL_TRIGGERS = SKILL_VALIDATE_TRIGGERS | SKILL_IMMUTABLE_TRIGGERS


class SkillStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.database_path = self.root / "runtime" / "harness.db"

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def _open_storage(self) -> SQLiteStorage:
        storage = SQLiteStorage(self.database_path)
        storage.initialize()
        return storage

    def _create_operation(
        self,
        storage: SQLiteStorage,
        *,
        directory: str = "workspace",
    ) -> SkillOperationContext:
        workspace = self.root / directory
        workspace.mkdir(parents=True, exist_ok=True)
        task = TaskStore(storage).create_task(
            workspace,
            f"Task {directory}",
            "Exercise immutable skill persistence.",
            actor="test-suite",
            trace_id=f"trace-{directory}",
        )
        return SkillOperationContext(
            operation_task_id=task.task_id,
            project_root=task.workspace_root,
            actor="test-suite",
            trace_id=f"trace-skill-{directory}",
        )

    @staticmethod
    def _identity(suffix: str) -> FilesystemIdentity:
        return FilesystemIdentity(
            platform_family="windows",
            volume_identity="test-volume",
            file_identity=f"test-{suffix}",
            file_type="directory",
            link_count=1,
            size=0,
            modified_ns=0,
            changed_ns=0,
        )

    def _prepared_registry(
        self,
        *,
        configured_path: str = "skills",
        include_source: bool = True,
        scope: SkillScope = SkillScope.REPOSITORY,
        root_id: str = "repo-skills",
        platform_family: str | None = None,
        markdown_body: bytes = b"# Body\n",
    ) -> tuple[SkillRegistryConfiguration, PreparedSkillRegistry]:
        root = SkillRootConfiguration(
            root_id,
            scope,
            configured_path,
            platform_family,
        )
        configuration = SkillRegistryConfiguration((root,))
        root_identity = self._identity(configured_path)
        sources: tuple[PreparedSkillSource, ...] = ()
        if include_source:
            descriptor = parse_skill_source(
                b"---\n"
                b"schema-version: 1\n"
                b"name: example\n"
                b"version: 1.2.3\n"
                b"description: Example inert skill\n"
                b"permissions:\n"
                b"  - workspace.read\n"
                b"  - command.execute\n"
                b"---\n"
                + markdown_body,
                scope=scope,
                source_relative_path="example/SKILL.md",
            )
            sources = (
                PreparedSkillSource(
                    configured_root_id=root.root_id,
                    configured_root_sha256=root.configured_root_sha256,
                    descriptor=descriptor,
                ),
            )
        prepared = PreparedSkillRegistry(
            configuration_sha256=configuration.configuration_sha256,
            project_root_identity=self._identity("project"),
            roots=(
                PreparedSkillRoot(
                    configured_root_id=root.root_id,
                    configured_root_sha256=root.configured_root_sha256,
                    scope=root.scope,
                    identity=root_identity,
                ),
            ),
            sources=sources,
            manifest=DiscoveryManifest((), ()),
        )
        return configuration, prepared

    @staticmethod
    def _persist(
        storage: SQLiteStorage,
        operation: SkillOperationContext,
        prepared: PreparedSkillRegistry,
        *,
        event_id_factory=lambda: EVENT_ID,
        timestamp_factory=lambda: TIMESTAMP,
    ):
        return storage.persist_skill_registry_build(
            SkillRegistryRefreshRequest(operation),
            prepared,
            lambda: None,
            event_id_factory=event_id_factory,
            timestamp_factory=timestamp_factory,
        )

    def test_migration_has_exact_eight_tables_and_frozen_object_inventory(self) -> None:
        storage = self._open_storage()
        try:
            self.assertEqual(9, storage.schema_version())
            self.assertTrue(storage._memory_search_ready)
            self.assertTrue(storage._skill_repository_ready)
        finally:
            storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            objects = {
                str(row[0]): str(row[1])
                for row in connection.execute(
                    """
                    SELECT name, type
                    FROM sqlite_schema
                    WHERE sql IS NOT NULL
                      AND (name GLOB 'skill_*' OR tbl_name GLOB 'skill_*')
                    """
                )
            }
            migrations = connection.execute(
                "SELECT version, name FROM schema_migrations ORDER BY version"
            ).fetchall()
        self.assertEqual(SKILL_TABLES, {name for name, kind in objects.items() if kind == "table"})
        self.assertEqual(SKILL_INDEXES, {name for name, kind in objects.items() if kind == "index"})
        self.assertEqual(SKILL_TRIGGERS, {name for name, kind in objects.items() if kind == "trigger"})
        self.assertEqual(
            [
                (1, "0001_core.sql"),
                (2, "0002_memory.sql"),
                (3, "0003_skill_snapshots.sql"),
                (4, "0004_recovery.sql"),
                (5, "0005_code_snapshots.sql"),
                (6, "0006_code_graph.sql"),
                (7, "0007_tool_invocations.sql"),
                (8, "0008_tool_mutation_authorization.sql"),
                (9, "0009_execution_sessions.sql"),
            ],
            migrations,
        )

    def test_migration_discovery_requires_contiguous_versions_and_exact_0003_name(self) -> None:
        for mode in ("gap", "rename"):
            with self.subTest(mode=mode):
                directory = self.root / mode
                directory.mkdir()
                shutil.copyfile(MIGRATIONS / "0001_core.sql", directory / "0001_core.sql")
                if mode == "gap":
                    shutil.copyfile(
                        MIGRATIONS / "0003_skill_snapshots.sql",
                        directory / "0003_skill_snapshots.sql",
                    )
                else:
                    shutil.copyfile(
                        MIGRATIONS / "0002_memory.sql",
                        directory / "0002_memory.sql",
                    )
                    shutil.copyfile(
                        MIGRATIONS / "0003_skill_snapshots.sql",
                        directory / "0003_renamed.sql",
                    )
                failed = SQLiteStorage(
                    self.root / f"{mode}.db",
                    migration_directory=directory,
                )
                with self.assertRaises(MigrationError):
                    failed.initialize()

    def test_schema_two_upgrade_and_repeated_initialization(self) -> None:
        directory = self.root / "schema2"
        directory.mkdir()
        for name in ("0001_core.sql", "0002_memory.sql"):
            shutil.copyfile(MIGRATIONS / name, directory / name)
        schema_two = SQLiteStorage(
            self.database_path,
            migration_directory=directory,
        )
        schema_two.initialize()
        self.assertEqual(2, schema_two.schema_version())
        self.assertFalse(schema_two._skill_repository_ready)
        schema_two.close()

        shutil.copyfile(
            MIGRATIONS / "0003_skill_snapshots.sql",
            directory / "0003_skill_snapshots.sql",
        )
        upgraded = SQLiteStorage(
            self.database_path,
            migration_directory=directory,
        )
        upgraded.initialize()
        try:
            self.assertEqual(3, upgraded.schema_version())
            self.assertTrue(upgraded._skill_repository_ready)
            upgraded.initialize()
            self.assertTrue(upgraded._skill_repository_ready)
        finally:
            upgraded.close()

    def test_schema_two_readiness_failure_rolls_back_0003(self) -> None:
        directory = self.root / "schema2-readiness-failure"
        directory.mkdir()
        for name in ("0001_core.sql", "0002_memory.sql"):
            shutil.copyfile(MIGRATIONS / name, directory / name)
        schema_two = SQLiteStorage(
            self.database_path,
            migration_directory=directory,
        )
        schema_two.initialize()
        self.assertEqual(2, schema_two.schema_version())
        schema_two.close()

        shutil.copyfile(
            MIGRATIONS / "0003_skill_snapshots.sql",
            directory / "0003_skill_snapshots.sql",
        )
        failed = SQLiteStorage(
            self.database_path,
            migration_directory=directory,
        )
        with patch.object(
            SQLiteStorage,
            "_verify_memory_search_readiness",
            side_effect=StorageError("injected schema-2 readiness failure"),
        ):
            with self.assertRaisesRegex(StorageError, "schema-2 readiness"):
                failed.initialize()

        with closing(sqlite3.connect(self.database_path)) as connection:
            version = connection.execute(
                "SELECT MAX(version) FROM schema_migrations"
            ).fetchone()
            skill_tables = connection.execute(
                """
                SELECT name
                FROM sqlite_schema
                WHERE type = 'table' AND name GLOB 'skill_*'
                """
            ).fetchall()
        self.assertEqual((2,), version)
        self.assertEqual([], skill_tables)

    def test_empty_build_is_idempotent_and_survives_reopen(self) -> None:
        storage = self._open_storage()
        operation = self._create_operation(storage)
        _, prepared = self._prepared_registry(include_source=False)
        try:
            first = self._persist(storage, operation, prepared)
            self.assertEqual((), first.entries)
            self.assertEqual(
                first,
                storage.read_skill_registry_build(operation, first.build_id),
            )
            repeated = self._persist(
                storage,
                operation,
                prepared,
                event_id_factory=lambda: (_ for _ in ()).throw(
                    AssertionError("idempotent event factory call")
                ),
                timestamp_factory=lambda: (_ for _ in ()).throw(
                    AssertionError("idempotent clock call")
                ),
            )
            self.assertEqual(first, repeated)
            self.assertEqual(
                1,
                len(
                    EventLog(storage).query_events(
                        task_id=operation.operation_task_id,
                        event_type="skill.registry_built",
                    )
                ),
            )
        finally:
            storage.close()

        reopened = self._open_storage()
        try:
            self.assertEqual(
                first,
                reopened.read_skill_registry_build(operation, first.build_id),
            )
        finally:
            reopened.close()

    def test_precommit_verification_is_scoped_to_the_current_build(self) -> None:
        storage = self._open_storage()
        _, prepared = self._prepared_registry()
        try:
            for index in range(24):
                unrelated = self._create_operation(
                    storage,
                    directory=f"unrelated-workspace-{index:02d}",
                )
                self._persist(
                    storage,
                    unrelated,
                    prepared,
                    event_id_factory=lambda value=index: (
                        f"{value + 100:08x}-0000-4000-8000-{value + 100:012x}"
                    ),
                )

            operation = self._create_operation(
                storage,
                directory="bounded-precommit-workspace",
            )
            statements: list[str] = []
            connection = storage._require_connection()
            connection.set_trace_callback(statements.append)
            try:
                with patch.object(
                    SQLiteStorage,
                    "_verify_skill_relational_state",
                    side_effect=AssertionError("global verifier reached write path"),
                ) as global_verifier:
                    build = self._persist(
                        storage,
                        operation,
                        prepared,
                        event_id_factory=lambda: (
                            "99999999-9999-4999-8999-999999999999"
                        ),
                    )
                global_verifier.assert_not_called()
            finally:
                connection.set_trace_callback(None)

            self.assertEqual(operation.project_root, build.project_root)
            normalized = tuple(
                " ".join(statement.lower().split()) for statement in statements
            )
            trace_text = "\n".join(normalized)
            for index in range(24):
                self.assertNotIn(
                    f"unrelated-workspace-{index:02d}",
                    trace_text,
                )
            self.assertFalse(
                any("pragma integrity_check" in statement for statement in normalized)
            )
            self.assertFalse(
                any("pragma foreign_key_check" in statement for statement in normalized)
            )
            history_tables = (
                "tasks",
                "harness_events",
                "skill_snapshots",
                "skill_snapshot_permissions",
                "skill_configured_roots",
                "skill_source_bindings",
                "skill_source_observations",
                "skill_registry_builds",
                "skill_registry_build_roots",
                "skill_registry_build_entries",
            )
            history_selects = tuple(
                statement
                for statement in normalized
                if statement.startswith("select ")
                and any(
                    f" from {table}" in statement or f" join {table}" in statement
                    for table in history_tables
                )
            )
            self.assertTrue(history_selects)
            for statement in history_selects:
                self.assertIn(" where ", statement)
        finally:
            storage.close()

    def test_nonempty_build_exact_lookups_and_project_isolation(self) -> None:
        storage = self._open_storage()
        operation = self._create_operation(storage)
        _, prepared = self._prepared_registry()
        try:
            build = self._persist(storage, operation, prepared)
            self.assertEqual(1, len(build.entries))
            entry = build.entries[0]
            descriptor = entry.descriptor
            snapshot_request = SkillSnapshotLookupRequest(
                operation=operation,
                source_observation_id=entry.source_observation_id,
                configured_root_id=entry.configured_root_id,
                snapshot_id=descriptor.snapshot_id,
                source_content_sha256=descriptor.source_content_sha256,
            )
            self.assertEqual(descriptor, storage.read_skill_snapshot(snapshot_request))
            version_request = SkillVersionLookupRequest(
                operation=operation,
                build_id=build.build_id,
                scope=descriptor.scope,
                configured_root_id=entry.configured_root_id,
                source_relative_path=descriptor.source_relative_path,
                name=descriptor.name,
                version=descriptor.version,
            )
            self.assertEqual(descriptor, storage.read_skill_version(version_request))

            other = self._create_operation(storage, directory="other-workspace")
            with self.assertRaises(SkillRegistryError) as denied_build:
                storage.read_skill_registry_build(other, build.build_id)
            self.assertEqual(
                SkillFailureCode.SCOPE_ACCESS_DENIED,
                denied_build.exception.code,
            )
            with self.assertRaises(SkillRegistryError) as denied_snapshot:
                storage.read_skill_snapshot(
                    SkillSnapshotLookupRequest(
                        operation=other,
                        source_observation_id=entry.source_observation_id,
                        configured_root_id=entry.configured_root_id,
                        snapshot_id=descriptor.snapshot_id,
                        source_content_sha256=descriptor.source_content_sha256,
                    )
                )
            self.assertEqual(
                SkillFailureCode.SCOPE_ACCESS_DENIED,
                denied_snapshot.exception.code,
            )
        finally:
            storage.close()

    def test_empty_root_id_reservation_rejects_changed_path(self) -> None:
        storage = self._open_storage()
        operation = self._create_operation(storage)
        _, first_prepared = self._prepared_registry(include_source=False)
        _, changed_prepared = self._prepared_registry(
            configured_path="other-skills",
            include_source=False,
        )
        try:
            self._persist(storage, operation, first_prepared)
            with self.assertRaises(SkillRegistryError) as reused:
                self._persist(
                    storage,
                    operation,
                    changed_prepared,
                    event_id_factory=lambda: "33333333-3333-4333-8333-333333333333",
                )
            self.assertEqual(SkillFailureCode.ROOT_ID_REUSED, reused.exception.code)
            self.assertEqual(
                1,
                len(
                    EventLog(storage).query_events(
                        task_id=operation.operation_task_id,
                        event_type="skill.registry_built",
                    )
                ),
            )
        finally:
            storage.close()

    def test_administrator_snapshot_is_cross_project_without_persisting_path(self) -> None:
        storage = self._open_storage()
        operation = self._create_operation(storage)
        administrator_path = r"C:\ProgramData\Harness\skills"
        _, prepared = self._prepared_registry(
            configured_path=administrator_path,
            scope=SkillScope.ADMINISTRATOR,
            root_id="admin-skills",
            platform_family="windows",
        )
        try:
            build = self._persist(storage, operation, prepared)
            entry = build.entries[0]
            other = self._create_operation(storage, directory="admin-reader")
            descriptor = storage.read_skill_snapshot(
                SkillSnapshotLookupRequest(
                    operation=other,
                    source_observation_id=entry.source_observation_id,
                    configured_root_id=entry.configured_root_id,
                    snapshot_id=entry.descriptor.snapshot_id,
                    source_content_sha256=entry.descriptor.source_content_sha256,
                )
            )
            self.assertEqual(entry.descriptor, descriptor)
            connection = storage._require_connection()
            for table in SKILL_TABLES:
                rows = connection.execute(f'SELECT * FROM "{table}"').fetchall()
                self.assertNotIn(
                    administrator_path,
                    repr([tuple(row) for row in rows]),
                    table,
                )
        finally:
            storage.close()

    def test_persisted_public_version_binding_rejects_content_drift(self) -> None:
        storage = self._open_storage()
        operation = self._create_operation(storage)
        _, first = self._prepared_registry()
        _, same_snapshot_other_root = self._prepared_registry(
            configured_path="other-skills",
            root_id="other-root",
        )
        _, changed_snapshot_third_root = self._prepared_registry(
            configured_path="third-skills",
            root_id="third-root",
            markdown_body=b"# Changed body\n",
        )
        try:
            first_build = self._persist(storage, operation, first)
            second_build = self._persist(
                storage,
                operation,
                same_snapshot_other_root,
                event_id_factory=lambda: "33333333-3333-4333-8333-333333333333",
            )
            self.assertNotEqual(first_build.build_id, second_build.build_id)
            self.assertEqual(
                first_build.entries[0].descriptor,
                second_build.entries[0].descriptor,
            )
            with self.assertRaises(SkillRegistryError) as conflict:
                self._persist(
                    storage,
                    operation,
                    changed_snapshot_third_root,
                    event_id_factory=lambda: (_ for _ in ()).throw(
                        AssertionError("conflict event factory call")
                    ),
                    timestamp_factory=lambda: (_ for _ in ()).throw(
                        AssertionError("conflict clock call")
                    ),
                )
            self.assertEqual(
                SkillFailureCode.SAME_VERSION_DIFFERENT_CONTENT,
                conflict.exception.code,
            )
            self.assertEqual(
                2,
                len(
                    EventLog(storage).query_events(
                        task_id=operation.operation_task_id,
                        event_type="skill.registry_built",
                    )
                ),
            )
        finally:
            storage.close()

    def test_injected_failure_rolls_back_every_skill_fragment_and_event(self) -> None:
        failure_steps = (
            "skill.revalidate",
            "skill.operation_task",
            "skill.preflight",
            "skill.snapshots",
            "skill.event",
            "skill.build",
            "skill.roots",
            "skill.observations",
            "skill.entries",
            "skill.precommit",
        )
        for index, failure_step in enumerate(failure_steps):
            with self.subTest(failure_step=failure_step):
                self.database_path = self.root / f"failure-{index}" / "harness.db"
                storage = self._open_storage()
                operation = self._create_operation(
                    storage,
                    directory=f"failure-workspace-{index}",
                )
                _, prepared = self._prepared_registry()

                def inject(step: str, expected: str = failure_step) -> None:
                    if step == expected:
                        raise RuntimeError("injected skill persistence failure")

                storage._skill_failure_injector = inject
                try:
                    with self.assertRaisesRegex(RuntimeError, "injected skill"):
                        self._persist(storage, operation, prepared)
                    connection = storage._require_connection()
                    for table in SKILL_TABLES:
                        count = connection.execute(
                            f'SELECT COUNT(*) FROM "{table}"'
                        ).fetchone()
                        assert count is not None
                        self.assertEqual(0, int(count[0]), table)
                    self.assertEqual(
                        [],
                        EventLog(storage).query_events(
                            task_id=operation.operation_task_id,
                            event_type="skill.registry_built",
                        ),
                    )
                finally:
                    storage.close()

    def test_all_eight_tables_reject_update_and_delete(self) -> None:
        storage = self._open_storage()
        operation = self._create_operation(storage)
        _, prepared = self._prepared_registry()
        self._persist(storage, operation, prepared)
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            for table in sorted(SKILL_TABLES):
                with self.subTest(table=table, operation="update"):
                    with self.assertRaises(sqlite3.IntegrityError):
                        connection.execute(
                            f'UPDATE "{table}" SET rowid = rowid '
                            f'WHERE rowid = (SELECT MIN(rowid) FROM "{table}")'
                        )
                    connection.rollback()
                with self.subTest(table=table, operation="delete"):
                    with self.assertRaises(sqlite3.IntegrityError):
                        connection.execute(
                            f'DELETE FROM "{table}" '
                            f'WHERE rowid = (SELECT MIN(rowid) FROM "{table}")'
                        )
                    connection.rollback()

    def test_reopen_detects_canonical_snapshot_corruption_without_repair(self) -> None:
        storage = self._open_storage()
        operation = self._create_operation(storage)
        _, prepared = self._prepared_registry()
        self._persist(storage, operation, prepared)
        storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            row = connection.execute(
                """
                SELECT sql
                FROM sqlite_schema
                WHERE name = 'skill_snapshots_prevent_update'
                """
            ).fetchone()
            assert row is not None and isinstance(row[0], str)
            trigger_sql = row[0]
            connection.execute("DROP TRIGGER skill_snapshots_prevent_update")
            connection.execute(
                "UPDATE skill_snapshots SET canonical_metadata_json = '{}'"
            )
            connection.execute(trigger_sql)
            connection.commit()

        reopened = SQLiteStorage(self.database_path)
        with self.assertRaises(StorageError):
            reopened.initialize()
        self.assertFalse(reopened._skill_repository_ready)

    def test_reopen_rejects_missing_or_extra_skill_schema_object(self) -> None:
        mutations = {
            "missing": "DROP INDEX idx_skill_snapshots_order",
            "extra": """
                CREATE TRIGGER skill_snapshots_unexpected_guard
                AFTER INSERT ON skill_snapshots
                BEGIN
                    SELECT 1;
                END
            """,
        }
        for mode, mutation in mutations.items():
            with self.subTest(mode=mode):
                database_path = self.root / f"schema-{mode}.db"
                storage = SQLiteStorage(database_path)
                storage.initialize()
                storage.close()
                with closing(sqlite3.connect(database_path)) as connection:
                    connection.execute(mutation)
                    connection.commit()
                reopened = SQLiteStorage(database_path)
                with self.assertRaises(StorageError):
                    reopened.initialize()
                self.assertFalse(reopened._skill_repository_ready)


if __name__ == "__main__":
    unittest.main()
