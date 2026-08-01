"""Private SQLite connection, migration, and repository implementation."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Iterator

from harness_gateway.core.contracts import (
    EVENT_SCHEMA_VERSION,
    MAX_CONTEXT_EVENT_CANDIDATES,
    ContextSnapshot,
    ContextSnapshotError,
    ContextSnapshotFailure,
    HarnessEvent,
    HealthReport,
    InvalidParentEventError,
    InvalidParentTaskError,
    MigrationChecksumError,
    MigrationError,
    OptimisticConflictError,
    StorageClosedError,
    StorageError,
    TaskNotFoundError,
    TaskRecord,
    TaskStatus,
    ValidationError,
)


DEFAULT_BUSY_TIMEOUT_MS = 5000
MAX_DATABASE_PATH_BYTES = 4096
_MIGRATION_NAME_PATTERN = re.compile(r"^(?P<version>\d{4})_[a-z0-9_]+\.sql$")
_MIGRATION_PACKAGE = "harness_gateway.storage.migrations"

_SCHEMA_MIGRATIONS_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY CHECK (version > 0),
    name TEXT NOT NULL UNIQUE
        CHECK (length(CAST(name AS BLOB)) BETWEEN 1 AND 255),
    checksum TEXT NOT NULL
        CHECK (length(checksum) = 64),
    applied_at TEXT NOT NULL
        CHECK (length(CAST(applied_at AS BLOB)) BETWEEN 1 AND 32)
)
"""


@dataclass(frozen=True, slots=True)
class _Migration:
    version: int
    name: str
    sql: str
    checksum: str


def _utc_timestamp() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _normalize_path(value: object, field: str) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise ValidationError(field, "must be a filesystem path")
    raw_value = os.fspath(value)
    if not isinstance(raw_value, str):
        raise ValidationError(field, "must be a text filesystem path")
    if not raw_value.strip():
        raise ValidationError(field, "must not be empty")
    if "\x00" in raw_value:
        raise ValidationError(field, "must not contain NUL characters")
    try:
        normalized = Path(raw_value).resolve(strict=False)
        path_size = len(str(normalized).encode("utf-8"))
    except (OSError, RuntimeError, UnicodeEncodeError) as exc:
        raise ValidationError(field, "could not be normalized as UTF-8 text") from exc
    if path_size > MAX_DATABASE_PATH_BYTES:
        raise ValidationError(
            field,
            f"must be at most {MAX_DATABASE_PATH_BYTES} UTF-8 bytes after normalization",
        )
    return normalized


class SQLiteStorage:
    """Own one SQLite connection and implement task/event/context repositories."""

    def __init__(
        self,
        database_path: str | os.PathLike[str],
        *,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
        migration_directory: str | os.PathLike[str] | None = None,
    ) -> None:
        if (
            isinstance(busy_timeout_ms, bool)
            or not isinstance(busy_timeout_ms, int)
            or busy_timeout_ms < 1
            or busy_timeout_ms > 60_000
        ):
            raise ValidationError(
                "busy_timeout_ms", "must be an integer from 1 to 60000"
            )
        self._database_path = _normalize_path(database_path, "database_path")
        self._busy_timeout_ms = busy_timeout_ms
        self._migration_directory = (
            _normalize_path(migration_directory, "migration_directory")
            if migration_directory is not None
            else None
        )
        self._connection: sqlite3.Connection | None = None
        self._journal_mode: str | None = None

    @property
    def database_path(self) -> str:
        """Return the normalized database path without exposing a connection."""

        return str(self._database_path)

    def initialize(self) -> None:
        """Open, configure, verify, and idempotently migrate the database."""

        try:
            if self._connection is None:
                self._database_path.parent.mkdir(parents=True, exist_ok=True)
                connection = sqlite3.connect(
                    str(self._database_path),
                    timeout=self._busy_timeout_ms / 1000,
                    isolation_level=None,
                )
                connection.row_factory = sqlite3.Row
                self._connection = connection
                self._configure_connection()
            self._ensure_schema_migrations_table()
            self._verify_and_apply_migrations()
        except (MigrationError, StorageError, ValidationError):
            self.close()
            raise
        except (OSError, sqlite3.Error) as exc:
            self.close()
            raise StorageError("database initialization failed") from exc

    def close(self) -> None:
        """Idempotently close the owned connection."""

        connection = self._connection
        self._connection = None
        self._journal_mode = None
        if connection is not None:
            connection.close()

    def __enter__(self) -> SQLiteStorage:
        self.initialize()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def schema_version(self) -> int:
        connection = self._require_connection()
        try:
            row = connection.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations"
            ).fetchone()
        except sqlite3.Error as exc:
            raise StorageError("database schema version query failed") from exc
        if row is None:
            raise StorageError("database schema version query returned no row")
        return int(row["version"])

    def journal_mode(self) -> str:
        self._require_connection()
        if self._journal_mode is None:
            raise StorageError("database journal mode is unavailable")
        return self._journal_mode

    def health_report(self, application_version: str) -> HealthReport:
        connection = self._require_connection()
        try:
            row = connection.execute("SELECT 1 AS reachable").fetchone()
        except sqlite3.Error as exc:
            raise StorageError("database health query failed") from exc
        reachable = row is not None and int(row["reachable"]) == 1
        return HealthReport(
            application_version=application_version,
            database_schema_version=self.schema_version(),
            database_reachable=reachable,
            journal_mode=self.journal_mode(),
        )

    def create_task(
        self,
        task: TaskRecord,
        *,
        event_id: str,
        event_type: str,
        actor: str,
        trace_id: str,
        payload_json: str,
    ) -> TaskRecord:
        self._require_connection()
        try:
            with self._transaction() as transaction:
                if task.parent_task_id is not None:
                    parent = transaction.execute(
                        "SELECT 1 FROM tasks WHERE task_id = ?",
                        (task.parent_task_id,),
                    ).fetchone()
                    if parent is None:
                        raise InvalidParentTaskError(task.parent_task_id)
                transaction.execute(
                    """
                    INSERT INTO tasks (
                        task_id, workspace_root, title, objective, parent_task_id,
                        status, version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        task.task_id,
                        task.workspace_root,
                        task.title,
                        task.objective,
                        task.parent_task_id,
                        task.status.value,
                        task.version,
                        task.created_at,
                        task.updated_at,
                    ),
                )
                self._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=task.task_id,
                    event_type=event_type,
                    actor=actor,
                    trace_id=trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=task.created_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
        except InvalidParentTaskError:
            raise
        except sqlite3.Error as exc:
            raise StorageError("task creation transaction failed") from exc
        return task

    def get_task(self, task_id: str) -> TaskRecord:
        connection = self._require_connection()
        try:
            row = connection.execute(
                """
                SELECT task_id, workspace_root, title, objective, parent_task_id,
                       status, version, created_at, updated_at
                FROM tasks
                WHERE task_id = ?
                """,
                (task_id,),
            ).fetchone()
        except sqlite3.Error as exc:
            raise StorageError("task lookup failed") from exc
        if row is None:
            raise TaskNotFoundError(task_id)
        return self._task_from_row(row)

    def read_context_snapshot(self, task_id: str) -> ContextSnapshot:
        """Read one task and its bounded event prefix in one read transaction."""

        self._require_connection()
        try:
            with self._read_transaction() as transaction:
                task_row = transaction.execute(
                    """
                    SELECT task_id, workspace_root, title, objective, parent_task_id,
                           status, version, created_at, updated_at
                    FROM tasks
                    WHERE task_id = ?
                    """,
                    (task_id,),
                ).fetchone()
                if task_row is None:
                    raise TaskNotFoundError(task_id)
                try:
                    task = self._context_task_from_row(task_row)
                except StorageError as exc:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.MALFORMED_TASK,
                    ) from exc

                aggregate = transaction.execute(
                    """
                    SELECT COUNT(*) AS total_event_count,
                           COALESCE(MAX(sequence), 0) AS event_watermark
                    FROM harness_events
                    WHERE task_id = ?
                    """,
                    (task_id,),
                ).fetchone()
                if aggregate is None:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_TOTAL,
                    )
                try:
                    total_event_count = int(aggregate["total_event_count"])
                    event_watermark = int(aggregate["event_watermark"])
                except (IndexError, KeyError, TypeError, ValueError) as exc:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_TOTAL,
                    ) from exc

                event_rows = transaction.execute(
                    """
                    SELECT sequence, event_id, task_id, event_type, actor, trace_id,
                           parent_event_id, payload_json, occurred_at, schema_version
                    FROM harness_events
                    WHERE task_id = ?
                    ORDER BY sequence ASC
                    LIMIT ?
                    """,
                    (task_id, MAX_CONTEXT_EVENT_CANDIDATES + 1),
                ).fetchall()
                try:
                    events = tuple(
                        self._context_event_from_row(row) for row in event_rows
                    )
                except StorageError as exc:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.MALFORMED_EVENT,
                    ) from exc

                expected_rows = min(
                    total_event_count,
                    MAX_CONTEXT_EVENT_CANDIDATES + 1,
                )
                if total_event_count < 0 or len(events) != expected_rows:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_EVENT_ROWS,
                    )
                if total_event_count == 0:
                    if event_watermark != 0:
                        raise ContextSnapshotError(
                            task_id,
                            ContextSnapshotFailure.INCONSISTENT_WATERMARK,
                        )
                else:
                    previous_sequence = 0
                    for event in events:
                        if event.task_id != task_id:
                            raise ContextSnapshotError(
                                task_id,
                                ContextSnapshotFailure.INCONSISTENT_TASK_REFERENCE,
                            )
                        if event.sequence <= previous_sequence:
                            raise ContextSnapshotError(
                                task_id,
                                ContextSnapshotFailure.INCONSISTENT_EVENT_ORDER,
                            )
                        previous_sequence = event.sequence
                    if total_event_count <= MAX_CONTEXT_EVENT_CANDIDATES + 1:
                        if previous_sequence != event_watermark:
                            raise ContextSnapshotError(
                                task_id,
                                ContextSnapshotFailure.INCONSISTENT_WATERMARK,
                            )
                    elif previous_sequence >= event_watermark:
                        raise ContextSnapshotError(
                            task_id,
                            ContextSnapshotFailure.INCONSISTENT_WATERMARK,
                        )

                try:
                    return ContextSnapshot(
                        task=task,
                        event_watermark=event_watermark,
                        total_event_count=total_event_count,
                        events=events,
                    )
                except ValidationError as exc:
                    raise ContextSnapshotError(
                        task_id,
                        ContextSnapshotFailure.INCONSISTENT_EVENT_ROWS,
                    ) from exc
        except (ContextSnapshotError, TaskNotFoundError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("context snapshot query failed") from exc

    def transition_task(
        self,
        task_id: str,
        *,
        source_status: TaskStatus,
        target_status: TaskStatus,
        expected_version: int,
        updated_at: str,
        event_id: str,
        event_type: str,
        actor: str,
        trace_id: str,
        payload_json: str,
    ) -> TaskRecord:
        self._require_connection()
        try:
            with self._transaction() as transaction:
                row = transaction.execute(
                    """
                    SELECT task_id, workspace_root, title, objective, parent_task_id,
                           status, version, created_at, updated_at
                    FROM tasks
                    WHERE task_id = ?
                    """,
                    (task_id,),
                ).fetchone()
                if row is None:
                    raise TaskNotFoundError(task_id)
                current = self._task_from_row(row)
                if current.version != expected_version:
                    raise OptimisticConflictError(
                        task_id, expected_version, current.version
                    )
                if current.status is not source_status:
                    raise StorageError(
                        "task status changed without a matching version increment"
                    )

                updated = replace(
                    current,
                    status=target_status,
                    version=current.version + 1,
                    updated_at=updated_at,
                )
                cursor = transaction.execute(
                    """
                    UPDATE tasks
                    SET status = ?, version = ?, updated_at = ?
                    WHERE task_id = ? AND version = ? AND status = ?
                    """,
                    (
                        updated.status.value,
                        updated.version,
                        updated.updated_at,
                        task_id,
                        expected_version,
                        source_status.value,
                    ),
                )
                if cursor.rowcount != 1:
                    raise StorageError("task transition did not update exactly one row")
                self._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=task_id,
                    event_type=event_type,
                    actor=actor,
                    trace_id=trace_id,
                    parent_event_id=None,
                    payload_json=payload_json,
                    occurred_at=updated_at,
                    schema_version=EVENT_SCHEMA_VERSION,
                )
                return updated
        except (OptimisticConflictError, StorageError, TaskNotFoundError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("task transition transaction failed") from exc

    def append_event(
        self,
        *,
        event_id: str,
        task_id: str,
        event_type: str,
        actor: str,
        trace_id: str,
        parent_event_id: str | None,
        payload_json: str,
        occurred_at: str,
        schema_version: int,
    ) -> HarnessEvent:
        self._require_connection()
        try:
            with self._transaction() as transaction:
                task = transaction.execute(
                    "SELECT 1 FROM tasks WHERE task_id = ?", (task_id,)
                ).fetchone()
                if task is None:
                    raise TaskNotFoundError(task_id)
                if parent_event_id is not None:
                    parent = transaction.execute(
                        "SELECT 1 FROM harness_events WHERE event_id = ?",
                        (parent_event_id,),
                    ).fetchone()
                    if parent is None:
                        raise InvalidParentEventError(parent_event_id)
                return self._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=task_id,
                    event_type=event_type,
                    actor=actor,
                    trace_id=trace_id,
                    parent_event_id=parent_event_id,
                    payload_json=payload_json,
                    occurred_at=occurred_at,
                    schema_version=schema_version,
                )
        except (InvalidParentEventError, TaskNotFoundError):
            raise
        except sqlite3.Error as exc:
            raise StorageError("event append transaction failed") from exc

    def query_events(
        self,
        *,
        task_id: str | None,
        event_type: str | None,
        trace_id: str | None,
        after_sequence: int,
        limit: int,
    ) -> list[HarnessEvent]:
        connection = self._require_connection()
        clauses = ["sequence > ?"]
        parameters: list[object] = [after_sequence]
        if task_id is not None:
            clauses.append("task_id = ?")
            parameters.append(task_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            parameters.append(event_type)
        if trace_id is not None:
            clauses.append("trace_id = ?")
            parameters.append(trace_id)
        parameters.append(limit)
        query = f"""
            SELECT sequence, event_id, task_id, event_type, actor, trace_id,
                   parent_event_id, payload_json, occurred_at, schema_version
            FROM harness_events
            WHERE {' AND '.join(clauses)}
            ORDER BY sequence ASC
            LIMIT ?
        """
        try:
            rows = connection.execute(query, parameters).fetchall()
        except sqlite3.Error as exc:
            raise StorageError("event query failed") from exc
        return [self._event_from_row(row) for row in rows]

    def _configure_connection(self) -> None:
        connection = self._require_connection()
        connection.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
        connection.execute("PRAGMA foreign_keys = ON")
        foreign_keys = connection.execute("PRAGMA foreign_keys").fetchone()
        if foreign_keys is None or int(foreign_keys[0]) != 1:
            raise StorageError("SQLite foreign-key enforcement is unavailable")

        try:
            journal_row = connection.execute("PRAGMA journal_mode = WAL").fetchone()
        except sqlite3.Error:
            journal_row = None
        journal_mode = str(journal_row[0]).lower() if journal_row else ""
        if journal_mode != "wal":
            fallback_row = connection.execute(
                "PRAGMA journal_mode = DELETE"
            ).fetchone()
            journal_mode = str(fallback_row[0]).lower() if fallback_row else ""
            if journal_mode != "delete":
                raise StorageError(
                    "SQLite supports neither WAL nor deterministic DELETE fallback"
                )
        self._journal_mode = journal_mode

    def _ensure_schema_migrations_table(self) -> None:
        try:
            with self._transaction() as transaction:
                transaction.execute(_SCHEMA_MIGRATIONS_SQL)
        except sqlite3.Error as exc:
            raise MigrationError("schema_migrations initialization failed") from exc

    def _verify_and_apply_migrations(self) -> None:
        migrations = self._discover_migrations()
        discovered = {migration.version: migration for migration in migrations}
        try:
            with self._transaction() as transaction:
                applied_rows = transaction.execute(
                    """
                    SELECT version, name, checksum
                    FROM schema_migrations
                    ORDER BY version ASC
                    """
                ).fetchall()
                applied_versions: set[int] = set()
                for row in applied_rows:
                    version = int(row["version"])
                    recorded_name = str(row["name"])
                    recorded_checksum = str(row["checksum"])
                    migration = discovered.get(version)
                    if migration is None:
                        raise MigrationChecksumError(
                            version, recorded_name, "is missing from migration sources"
                        )
                    if migration.name != recorded_name:
                        raise MigrationChecksumError(
                            version,
                            recorded_name,
                            f"has discovered name {migration.name}",
                        )
                    if migration.checksum != recorded_checksum:
                        raise MigrationChecksumError(
                            version,
                            recorded_name,
                            "checksum differs from the applied record",
                        )
                    applied_versions.add(version)

                highest_applied = max(applied_versions, default=0)
                for migration in migrations:
                    if migration.version in applied_versions:
                        continue
                    if migration.version < highest_applied:
                        raise MigrationError(
                            f"migration {migration.name} was added out of order"
                        )
                    self._execute_sql_script(transaction, migration.sql)
                    transaction.execute(
                        """
                        INSERT INTO schema_migrations (
                            version, name, checksum, applied_at
                        ) VALUES (?, ?, ?, ?)
                        """,
                        (
                            migration.version,
                            migration.name,
                            migration.checksum,
                            _utc_timestamp(),
                        ),
                    )
        except MigrationError:
            raise
        except sqlite3.Error as exc:
            raise MigrationError("migration application failed") from exc

    def _discover_migrations(self) -> list[_Migration]:
        try:
            root = (
                self._migration_directory
                if self._migration_directory is not None
                else resources.files(_MIGRATION_PACKAGE)
            )
            entries = sorted(root.iterdir(), key=lambda entry: entry.name)
        except (FileNotFoundError, ModuleNotFoundError, OSError) as exc:
            raise MigrationError("migration discovery failed") from exc

        migrations: list[_Migration] = []
        seen_versions: set[int] = set()
        for entry in entries:
            if not entry.is_file() or entry.name == "__init__.py":
                continue
            match = _MIGRATION_NAME_PATTERN.fullmatch(entry.name)
            if match is None:
                if entry.name.endswith(".sql"):
                    raise MigrationError(
                        f"invalid ordered migration filename: {entry.name}"
                    )
                continue
            version = int(match.group("version"))
            if version < 1 or version in seen_versions:
                raise MigrationError(
                    f"duplicate or invalid migration version: {entry.name}"
                )
            try:
                raw_sql = entry.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise MigrationError(
                    f"migration is not readable UTF-8: {entry.name}"
                ) from exc
            normalized_sql = raw_sql.replace("\r\n", "\n").replace("\r", "\n")
            checksum = hashlib.sha256(normalized_sql.encode("utf-8")).hexdigest()
            migrations.append(
                _Migration(
                    version=version,
                    name=entry.name,
                    sql=normalized_sql,
                    checksum=checksum,
                )
            )
            seen_versions.add(version)
        if not migrations:
            raise MigrationError("no ordered migrations were discovered")
        return sorted(migrations, key=lambda migration: migration.version)

    @staticmethod
    def _execute_sql_script(connection: sqlite3.Connection, script: str) -> None:
        buffer: list[str] = []
        for character in script:
            buffer.append(character)
            if character != ";":
                continue
            statement = "".join(buffer)
            if sqlite3.complete_statement(statement):
                connection.execute(statement)
                buffer.clear()
        if "".join(buffer).strip():
            raise MigrationError("migration contains an incomplete SQL statement")

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._require_connection()
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield connection
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        else:
            try:
                connection.commit()
            except BaseException:
                if connection.in_transaction:
                    connection.rollback()
                raise

    @contextmanager
    def _read_transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._require_connection()
        connection.execute("BEGIN")
        try:
            yield connection
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        else:
            try:
                connection.commit()
            except BaseException:
                if connection.in_transaction:
                    connection.rollback()
                raise

    @staticmethod
    def _insert_event(
        connection: sqlite3.Connection,
        *,
        event_id: str,
        task_id: str,
        event_type: str,
        actor: str,
        trace_id: str,
        parent_event_id: str | None,
        payload_json: str,
        occurred_at: str,
        schema_version: int,
    ) -> HarnessEvent:
        cursor = connection.execute(
            """
            INSERT INTO harness_events (
                event_id, task_id, event_type, actor, trace_id,
                parent_event_id, payload_json, occurred_at, schema_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                task_id,
                event_type,
                actor,
                trace_id,
                parent_event_id,
                payload_json,
                occurred_at,
                schema_version,
            ),
        )
        if cursor.lastrowid is None:
            raise StorageError("event insert returned no database sequence")
        return HarnessEvent(
            event_id=event_id,
            sequence=int(cursor.lastrowid),
            task_id=task_id,
            event_type=event_type,
            actor=actor,
            trace_id=trace_id,
            parent_event_id=parent_event_id,
            payload_json=payload_json,
            occurred_at=occurred_at,
            schema_version=schema_version,
        )

    @staticmethod
    def _task_from_row(row: sqlite3.Row) -> TaskRecord:
        try:
            return TaskRecord(
                task_id=str(row["task_id"]),
                workspace_root=str(row["workspace_root"]),
                title=str(row["title"]),
                objective=str(row["objective"]),
                parent_task_id=(
                    str(row["parent_task_id"])
                    if row["parent_task_id"] is not None
                    else None
                ),
                status=TaskStatus(str(row["status"])),
                version=int(row["version"]),
                created_at=str(row["created_at"]),
                updated_at=str(row["updated_at"]),
            )
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise StorageError("persisted task row violates the contract") from exc

    @classmethod
    def _context_task_from_row(cls, row: sqlite3.Row) -> TaskRecord:
        try:
            text_fields = (
                "task_id",
                "workspace_root",
                "title",
                "objective",
                "status",
                "created_at",
                "updated_at",
            )
            if any(not isinstance(row[field], str) for field in text_fields):
                raise TypeError("task text field is not text")
            if row["parent_task_id"] is not None and not isinstance(
                row["parent_task_id"], str
            ):
                raise TypeError("parent task ID is not text")
            if isinstance(row["version"], bool) or not isinstance(
                row["version"], int
            ):
                raise TypeError("task version is not an integer")
        except (IndexError, KeyError, TypeError) as exc:
            raise StorageError("persisted task row violates the contract") from exc
        return cls._task_from_row(row)

    @staticmethod
    def _event_from_row(row: sqlite3.Row) -> HarnessEvent:
        try:
            return HarnessEvent(
                event_id=str(row["event_id"]),
                sequence=int(row["sequence"]),
                task_id=str(row["task_id"]),
                event_type=str(row["event_type"]),
                actor=str(row["actor"]),
                trace_id=str(row["trace_id"]),
                parent_event_id=(
                    str(row["parent_event_id"])
                    if row["parent_event_id"] is not None
                    else None
                ),
                payload_json=str(row["payload_json"]),
                occurred_at=str(row["occurred_at"]),
                schema_version=int(row["schema_version"]),
            )
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise StorageError("persisted event row violates the contract") from exc

    @classmethod
    def _context_event_from_row(cls, row: sqlite3.Row) -> HarnessEvent:
        try:
            text_fields = (
                "event_id",
                "task_id",
                "event_type",
                "actor",
                "trace_id",
                "payload_json",
                "occurred_at",
            )
            if any(not isinstance(row[field], str) for field in text_fields):
                raise TypeError("event text field is not text")
            if row["parent_event_id"] is not None and not isinstance(
                row["parent_event_id"], str
            ):
                raise TypeError("parent event ID is not text")
            integer_fields = ("sequence", "schema_version")
            if any(
                isinstance(row[field], bool) or not isinstance(row[field], int)
                for field in integer_fields
            ):
                raise TypeError("event integer field is not an integer")
        except (IndexError, KeyError, TypeError) as exc:
            raise StorageError("persisted event row violates the contract") from exc
        return cls._event_from_row(row)

    def _require_connection(self) -> sqlite3.Connection:
        if self._connection is None:
            raise StorageClosedError("SQLite storage is not initialized")
        return self._connection
