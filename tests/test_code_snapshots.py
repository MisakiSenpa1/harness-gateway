from __future__ import annotations

import hashlib
import inspect
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing, contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.contracts import (
    CodeFailureCode,
    CodeFileListRequest,
    CodeFileListResult,
    CodeSnapshotCreateRequest,
    CodeSnapshotError,
    CodeSnapshotListResult,
    CodeSnapshotListRequest,
    CodeSnapshotLookupRequest,
    CodeSourceFile,
    CodeSourceSnapshot,
    MAX_CAPTURE_PROVENANCE_BYTES,
    MAX_CODE_FILES,
    MigrationError,
    StorageError,
    TaskStatus,
    ValidationError,
    code_file_list_result_sha256,
    code_snapshot_list_result_sha256,
    code_source_snapshot_sha256,
    _decode_code_cursor,
    _encode_code_cursor,
)
import harness_gateway.core as public_core
from harness_gateway.core.events import EventLog, canonicalize_event_payload
from harness_gateway.core.tasks import TaskStore
from harness_gateway.storage import SQLiteStorage


class CodeSnapshotStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.database_path = self.root / "runtime" / "harness.db"
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        self.task = TaskStore(self.storage).create_task(
            self.workspace,
            "snapshot task",
            "record bounded source facts",
            actor="codex",
            trace_id="task-trace",
        )
        self.workspace_root_sha256 = hashlib.sha256(
            self.task.workspace_root.encode("utf-8")
        ).hexdigest()

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary_directory.cleanup()

    @staticmethod
    def _source_file(path: str, text: str, *, provenance: str | None = None) -> CodeSourceFile:
        source_bytes = text.encode("utf-8")
        return CodeSourceFile(
            path_posix=path,
            byte_length=len(source_bytes),
            content_sha256=hashlib.sha256(source_bytes).hexdigest(),
            language="python",
            source_provenance=provenance,
            source_bytes=source_bytes,
        )

    def _snapshot(
        self,
        *files: CodeSourceFile,
        task_id: str | None = None,
        workspace_root_sha256: str | None = None,
    ) -> CodeSourceSnapshot:
        ordered = tuple(sorted(files, key=lambda item: item.path_posix.encode("utf-8")))
        task_id = self.task.task_id if task_id is None else task_id
        workspace_root_sha256 = (
            self.workspace_root_sha256
            if workspace_root_sha256 is None
            else workspace_root_sha256
        )
        digest = code_source_snapshot_sha256(
            project_id="gateway",
            operation_task_id=task_id,
            workspace_root_sha256=workspace_root_sha256,
            capture_provenance="desktop-codex",
            parser_profile_id="snapshot-v1",
            files=ordered,
        )
        return CodeSourceSnapshot(
            project_id="gateway",
            operation_task_id=task_id,
            workspace_root_sha256=workspace_root_sha256,
            capture_provenance="desktop-codex",
            parser_profile_id="snapshot-v1",
            files=ordered,
            snapshot_sha256=digest,
        )

    def _create(
        self,
        *files: CodeSourceFile,
        task_id: str | None = None,
        workspace_root_sha256: str | None = None,
        actor: str = "codex",
        trace_id: str = "code-trace",
    ):
        return self.storage.create_code_snapshot(
            CodeSnapshotCreateRequest(
                snapshot=self._snapshot(
                    *files,
                    task_id=task_id,
                    workspace_root_sha256=workspace_root_sha256,
                ),
                actor=actor,
                trace_id=trace_id,
            )
        )

    def test_create_is_idempotent_audited_and_never_persists_source_bytes(self) -> None:
        source = self._source_file("pkg/main.py", "print('private-source-marker')\n", provenance="caller-a")
        first = self._create(source)
        second = self._create(source)

        self.assertTrue(first.created)
        self.assertFalse(second.created)
        self.assertEqual(first.build, second.build)
        self.assertEqual(8, self.storage.schema_version())

        events = EventLog(self.storage).query_events(task_id=self.task.task_id)
        code_events = [event for event in events if event.event_type == "code.snapshot_built"]
        self.assertEqual(1, len(code_events))
        payload = json.loads(code_events[0].payload_json)
        self.assertEqual(
            {
                "schema_version", "event_kind", "task_id", "parent_event_id",
                "actor", "trace_id", "project_id", "build_id", "manifest_sha256",
                "file_count", "total_bytes", "build_sha256",
            },
            set(payload),
        )
        self.assertEqual(first.build.build_id, payload["build_id"])
        self.assertEqual(events[0].event_id, payload["parent_event_id"])

        self.storage.close()
        self.assertNotIn(b"private-source-marker", self.database_path.read_bytes())
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        reopened = self.storage.get_code_snapshot(
            CodeSnapshotLookupRequest(
                self.task.task_id,
                first.build.build_id,
                first.build.build_sha256,
            )
        )
        self.assertEqual(first.build, reopened)

    def test_snapshot_and_file_pages_use_exact_keyset_cursors(self) -> None:
        first = self._create(self._source_file("a.py", "value = 1\n"))
        self._create(self._source_file("a.py", "value = 2\n"))
        self._create(self._source_file("a.py", "value = 3\n"))

        request = CodeSnapshotListRequest(
            self.task.task_id, "gateway", self.workspace_root_sha256, 1
        )
        page_one = self.storage.list_code_snapshots(request)
        self.assertEqual(1, page_one.returned_count)
        self.assertIsNotNone(page_one.next_cursor)
        page_two = self.storage.list_code_snapshots(
            CodeSnapshotListRequest(
                self.task.task_id,
                "gateway",
                self.workspace_root_sha256,
                1,
                page_one.next_cursor,
            )
        )
        self.assertEqual(1, page_two.returned_count)
        self.assertIsNotNone(page_two.next_cursor)
        self.assertNotEqual(page_one.items[0].build_id, page_two.items[0].build_id)

        cursor = _decode_code_cursor(page_one.next_cursor)
        cursor["anchor_build_sha256"] = "0" * 64
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.list_code_snapshots(
                CodeSnapshotListRequest(
                    self.task.task_id,
                    "gateway",
                    self.workspace_root_sha256,
                    1,
                    _encode_code_cursor(cursor),
                )
            )
        self.assertEqual(CodeFailureCode.CURSOR_ANCHOR_MISMATCH, raised.exception.code)

        file_page = self.storage.list_code_files(
            CodeFileListRequest(
                self.task.task_id,
                first.build.build_id,
                first.build.build_sha256,
                1,
            )
        )
        self.assertEqual(("a.py",), tuple(item.path_posix for item in file_page.items))

        multi = self._create(
            self._source_file("a.py", "value = 1\n"),
            self._source_file("b.py", "value = 2\n"),
        )
        first_file_page = self.storage.list_code_files(
            CodeFileListRequest(
                self.task.task_id,
                multi.build.build_id,
                multi.build.build_sha256,
                1,
            )
        )
        self.assertIsNotNone(first_file_page.next_cursor)
        final_file_page = self.storage.list_code_files(
            CodeFileListRequest(
                self.task.task_id,
                multi.build.build_id,
                multi.build.build_sha256,
                1,
                first_file_page.next_cursor,
            )
        )
        self.assertEqual(1, final_file_page.returned_count)
        self.assertIsNone(final_file_page.next_cursor)

    def test_scope_digest_and_immutable_rows_fail_closed(self) -> None:
        result = self._create(self._source_file("a.py", "answer = 42\n"))
        with self.assertRaises(CodeSnapshotError) as lookup_error:
            self.storage.get_code_snapshot(
                CodeSnapshotLookupRequest(
                    self.task.task_id,
                    result.build.build_id,
                    "f" * 64,
                )
            )
        self.assertEqual(CodeFailureCode.DIGEST_MISMATCH, lookup_error.exception.code)

        connection = self.storage._require_connection()
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE code_snapshot_files SET language = 'text' WHERE build_id = ?",
                (result.build.build_id,),
            )
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                "DELETE FROM code_snapshot_builds WHERE build_id = ?",
                (result.build.build_id,),
            )

    def test_rejects_invalid_utf8_and_noncanonical_source_order(self) -> None:
        invalid = b"\xff"
        with self.assertRaises(CodeSnapshotError) as invalid_source:
            CodeSourceFile(
                "bad.py",
                len(invalid),
                hashlib.sha256(invalid).hexdigest(),
                "python",
                None,
                invalid,
            )
        self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, invalid_source.exception.code)
        first = self._source_file("b.py", "b = 1\n")
        second = self._source_file("a.py", "a = 1\n")
        digest = code_source_snapshot_sha256(
            project_id="gateway",
            operation_task_id=self.task.task_id,
            workspace_root_sha256=self.workspace_root_sha256,
            capture_provenance="desktop-codex",
            parser_profile_id="snapshot-v1",
            files=(first, second),
        )
        with self.assertRaises(CodeSnapshotError) as noncanonical_order:
            CodeSourceSnapshot(
                "gateway", self.task.task_id, self.workspace_root_sha256,
                "desktop-codex", "snapshot-v1", (first, second), digest,
            )
        self.assertEqual(CodeFailureCode.INVALID_PATH, noncanonical_order.exception.code)

    def test_provenance_is_nfc_normalized_and_bom_is_rejected(self) -> None:
        composed = self._source_file("unicode.py", "value = 1\n", provenance="é")
        decomposed = self._source_file("unicode.py", "value = 1\n", provenance="e\u0301")
        self.assertEqual("é", decomposed.source_provenance)
        self.assertEqual(self._snapshot(composed), self._snapshot(decomposed))

        bom = b"\xef\xbb\xbfvalue = 1\n"
        with self.assertRaises(CodeSnapshotError) as bom_error:
            CodeSourceFile(
                "bom.py",
                len(bom),
                hashlib.sha256(bom).hexdigest(),
                "python",
                None,
                bom,
            )
        self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, bom_error.exception.code)

    def test_v30_input_failures_use_finite_codes_and_cursor_is_opaque(self) -> None:
        """Caller-facing V3.0 validation never leaks generic ValidationError."""

        source_bytes = b"x\n"
        digest = hashlib.sha256(source_bytes).hexdigest()
        with self.assertRaises(CodeSnapshotError) as invalid_path:
            CodeSourceFile("../escape.py", len(source_bytes), digest, "python", None, source_bytes)
        self.assertEqual(CodeFailureCode.INVALID_PATH, invalid_path.exception.code)

        with self.assertRaises(CodeSnapshotError) as too_large:
            CodeSourceFile(
                "large.py",
                1,
                digest,
                "python",
                "p" * 513,
                source_bytes,
            )
        self.assertEqual(CodeFailureCode.BOUND_EXCEEDED, too_large.exception.code)

        with self.assertRaises(CodeSnapshotError) as bad_capture:
            CodeSourceSnapshot(
                "gateway",
                self.task.task_id,
                self.workspace_root_sha256,
                "bad capture id",
                "snapshot-v1",
                (),
                "0" * 64,
            )
        self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, bad_capture.exception.code)

        duplicate = self._source_file("duplicate.py", "x\n")
        duplicate_digest = code_source_snapshot_sha256(
            project_id="gateway",
            operation_task_id=self.task.task_id,
            workspace_root_sha256=self.workspace_root_sha256,
            capture_provenance="desktop-codex",
            parser_profile_id="snapshot-v1",
            files=(duplicate, duplicate),
        )
        with self.assertRaises(CodeSnapshotError) as duplicate_error:
            CodeSourceSnapshot(
                "gateway",
                self.task.task_id,
                self.workspace_root_sha256,
                "desktop-codex",
                "snapshot-v1",
                (duplicate, duplicate),
                duplicate_digest,
            )
        self.assertEqual(CodeFailureCode.INVALID_PATH, duplicate_error.exception.code)

        with self.assertRaises(CodeSnapshotError) as file_count_error:
            CodeSourceSnapshot(
                "gateway",
                self.task.task_id,
                self.workspace_root_sha256,
                "desktop-codex",
                "snapshot-v1",
                (duplicate,) * (MAX_CODE_FILES + 1),
                "0" * 64,
            )
        self.assertEqual(CodeFailureCode.BOUND_EXCEEDED, file_count_error.exception.code)

        with self.assertRaises(CodeSnapshotError) as actor_error:
            CodeSnapshotCreateRequest(
                self._snapshot(duplicate),
                "a" * 257,
                "trace",
            )
        self.assertEqual(CodeFailureCode.BOUND_EXCEEDED, actor_error.exception.code)

        signature = inspect.signature(SQLiteStorage.create_code_snapshot)
        self.assertEqual(["self", "request"], list(signature.parameters))
        self.assertFalse(hasattr(public_core, "encode_code_cursor"))
        self.assertFalse(hasattr(public_core, "decode_code_cursor"))

    def test_capture_provenance_bound_is_exactly_128_bytes(self) -> None:
        """The accepted amendment is exercised at both sides of its boundary."""

        self.assertEqual(128, MAX_CAPTURE_PROVENANCE_BYTES)
        capture = "c" * MAX_CAPTURE_PROVENANCE_BYTES
        digest = code_source_snapshot_sha256(
            project_id="gateway",
            operation_task_id=self.task.task_id,
            workspace_root_sha256=self.workspace_root_sha256,
            capture_provenance=capture,
            parser_profile_id="snapshot-v1",
            files=(),
        )
        snapshot = CodeSourceSnapshot(
            "gateway",
            self.task.task_id,
            self.workspace_root_sha256,
            capture,
            "snapshot-v1",
            (),
            digest,
        )
        before = self.storage._require_connection().execute(
            "SELECT count(*) FROM code_snapshot_builds"
        ).fetchone()[0]
        created = self.storage.create_code_snapshot(
            CodeSnapshotCreateRequest(snapshot, "codex", "capture-boundary")
        )
        self.assertTrue(created.created)
        self.assertEqual(before + 1, self.storage._require_connection().execute(
            "SELECT count(*) FROM code_snapshot_builds"
        ).fetchone()[0])

        with self.assertRaises(CodeSnapshotError) as over_limit:
            CodeSourceSnapshot(
                "gateway",
                self.task.task_id,
                self.workspace_root_sha256,
                capture + "c",
                "snapshot-v1",
                (),
                "0" * 64,
            )
        self.assertEqual(CodeFailureCode.BOUND_EXCEEDED, over_limit.exception.code)

    def test_identity_collision_timestamp_and_terminal_write_failures(self) -> None:
        source = self._source_file("collision.py", "value = 1\n")
        first = self._create(source)
        with self.assertRaises(CodeSnapshotError) as collision:
            self._create(source, actor="other-actor")
        self.assertEqual(CodeFailureCode.BUILD_IDENTITY_MISMATCH, collision.exception.code)

        before_builds = self.storage._require_connection().execute(
            "SELECT count(*) FROM code_snapshot_builds"
        ).fetchone()[0]
        with self.assertRaises(CodeSnapshotError) as invalid_timestamp:
            self.storage._create_code_snapshot(
                CodeSnapshotCreateRequest(
                    self._snapshot(self._source_file("timestamp.py", "x = 1\n")),
                    "codex",
                    "timestamp-trace",
                ),
                timestamp_factory=lambda: "not-a-timestamp",
            )
        self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, invalid_timestamp.exception.code)
        after_builds = self.storage._require_connection().execute(
            "SELECT count(*) FROM code_snapshot_builds"
        ).fetchone()[0]
        self.assertEqual(before_builds, after_builds)
        before_events = self.storage._require_connection().execute(
            "SELECT count(*) FROM harness_events WHERE event_type = 'code.snapshot_built'"
        ).fetchone()[0]
        existing_event_id = EventLog(self.storage).query_events(task_id=self.task.task_id)[0].event_id
        with self.assertRaises(CodeSnapshotError) as rollback_error:
            self.storage._create_code_snapshot(
                CodeSnapshotCreateRequest(
                    self._snapshot(self._source_file("rollback.py", "x = 4\n")),
                    "codex",
                    "rollback-trace",
                ),
                event_id_factory=lambda: existing_event_id,
            )
        self.assertEqual(CodeFailureCode.BUILD_IDENTITY_MISMATCH, rollback_error.exception.code)
        after_events = self.storage._require_connection().execute(
            "SELECT count(*) FROM harness_events WHERE event_type = 'code.snapshot_built'"
        ).fetchone()[0]
        self.assertEqual(before_events, after_events)

        terminal = TaskStore(self.storage).create_task(
            self.workspace,
            "terminal task",
            "verify terminal writes are rejected",
            actor="codex",
            trace_id="terminal-task",
        )
        terminal = TaskStore(self.storage).transition_task(
            terminal.task_id,
            TaskStatus.ACTIVE,
            expected_version=terminal.version,
            actor="codex",
            trace_id="terminal-active",
        )
        TaskStore(self.storage).transition_task(
            terminal.task_id,
            TaskStatus.COMPLETED,
            expected_version=terminal.version,
            actor="codex",
            trace_id="terminal-complete",
        )
        terminal_root_sha256 = hashlib.sha256(
            terminal.workspace_root.encode("utf-8")
        ).hexdigest()
        with self.assertRaises(CodeSnapshotError) as terminal_error:
            self._create(
                self._source_file("terminal.py", "x = 2\n"),
                task_id=terminal.task_id,
                workspace_root_sha256=terminal_root_sha256,
            )
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, terminal_error.exception.code)
        self.assertEqual(first.build.file_count, 1)

    def test_scope_precedence_and_cross_task_build_access(self) -> None:
        other = TaskStore(self.storage).create_task(
            self.workspace,
            "other task",
            "verify exact task binding",
            actor="codex",
            trace_id="other-task",
        )
        other_root_sha256 = hashlib.sha256(
            other.workspace_root.encode("utf-8")
        ).hexdigest()
        other_result = self._create(
            self._source_file("other.py", "x = 3\n"),
            task_id=other.task_id,
            workspace_root_sha256=other_root_sha256,
        )
        with self.assertRaises(CodeSnapshotError) as wrong_get:
            self.storage.get_code_snapshot(
                CodeSnapshotLookupRequest(
                    self.task.task_id,
                    other_result.build.build_id,
                    other_result.build.build_sha256,
                )
            )
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, wrong_get.exception.code)
        with self.assertRaises(CodeSnapshotError) as wrong_files:
            self.storage.list_code_files(
                CodeFileListRequest(
                    self.task.task_id,
                    other_result.build.build_id,
                    other_result.build.build_sha256,
                    1,
                )
            )
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, wrong_files.exception.code)
        missing_task_id = "99999999-9999-4999-8999-999999999999"
        with self.assertRaises(CodeSnapshotError) as missing_scope:
            self.storage.get_code_snapshot(
                CodeSnapshotLookupRequest(
                    missing_task_id,
                    other_result.build.build_id,
                    other_result.build.build_sha256,
                )
            )
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, missing_scope.exception.code)

    def test_foreign_scope_precedes_build_decode_and_cursor_decode(self) -> None:
        """A foreign build never leaks row/cursor decode failures."""

        other = TaskStore(self.storage).create_task(
            self.workspace,
            "scope precedence task",
            "verify raw scope first",
            actor="codex",
            trace_id="scope-precedence-task",
        )
        other_root_sha256 = hashlib.sha256(other.workspace_root.encode("utf-8")).hexdigest()
        result = self._create(
            self._source_file("foreign.py", "x = 1\n"),
            task_id=other.task_id,
            workspace_root_sha256=other_root_sha256,
        )

        original_loader = self.storage._code_build_from_row
        self.storage._code_build_from_row = lambda row: (_ for _ in ()).throw(
            AssertionError("foreign build should be rejected before row decoding")
        )
        try:
            with self.assertRaises(CodeSnapshotError) as get_error:
                self.storage.get_code_snapshot(
                    CodeSnapshotLookupRequest(
                        self.task.task_id,
                        result.build.build_id,
                        result.build.build_sha256,
                    )
                )
            self.assertEqual(CodeFailureCode.INVALID_SCOPE, get_error.exception.code)
            with self.assertRaises(CodeSnapshotError) as file_error:
                self.storage.list_code_files(
                    CodeFileListRequest(
                        self.task.task_id,
                        result.build.build_id,
                        result.build.build_sha256,
                        1,
                        "!malformed-cursor",
                    )
                )
            self.assertEqual(CodeFailureCode.INVALID_SCOPE, file_error.exception.code)
        finally:
            self.storage._code_build_from_row = original_loader

    def test_malformed_cursor_and_result_digest_bindings_fail_closed(self) -> None:
        self._create(self._source_file("a.py", "a = 1\n"))
        self._create(self._source_file("b.py", "b = 1\n"))
        page = self.storage.list_code_snapshots(
            CodeSnapshotListRequest(
                self.task.task_id,
                "gateway",
                self.workspace_root_sha256,
                1,
            )
        )
        self.assertIsNotNone(page.next_cursor)
        self.assertNotEqual(
            page.result_sha256,
            code_snapshot_list_result_sha256(page.items, None, page.returned_count),
        )
        with self.assertRaises(ValidationError):
            CodeSnapshotListResult(
                page.items,
                page.next_cursor,
                page.returned_count,
                "0" * 64,
            )
        cursor = _decode_code_cursor(page.next_cursor)
        cursor["after_build_id"] = "not-a-uuid"
        with self.assertRaises(CodeSnapshotError) as malformed_snapshot_cursor:
            self.storage.list_code_snapshots(
                CodeSnapshotListRequest(
                    self.task.task_id,
                    "gateway",
                    self.workspace_root_sha256,
                    1,
                    _encode_code_cursor(cursor),
                )
            )
        self.assertEqual(
            CodeFailureCode.CURSOR_SCOPE_MISMATCH,
            malformed_snapshot_cursor.exception.code,
        )

        multi = self._create(
            self._source_file("c.py", "c = 1\n"),
            self._source_file("d.py", "d = 1\n"),
        )
        file_page = self.storage.list_code_files(
            CodeFileListRequest(
                self.task.task_id,
                multi.build.build_id,
                multi.build.build_sha256,
                1,
            )
        )
        self.assertIsNotNone(file_page.next_cursor)
        self.assertNotEqual(
            file_page.result_sha256,
            code_file_list_result_sha256(file_page.items, None, file_page.returned_count),
        )
        file_cursor = _decode_code_cursor(file_page.next_cursor)
        file_cursor["after_file_ordinal"] = -1
        with self.assertRaises(CodeSnapshotError) as malformed_file_cursor:
            self.storage.list_code_files(
                CodeFileListRequest(
                    self.task.task_id,
                    multi.build.build_id,
                    multi.build.build_sha256,
                    1,
                    _encode_code_cursor(file_cursor),
                )
            )
        self.assertEqual(
            CodeFailureCode.CURSOR_SCOPE_MISMATCH,
            malformed_file_cursor.exception.code,
        )

    def test_reopen_rejects_orphan_code_event_and_generic_append_is_reserved(self) -> None:
        with self.assertRaises(StorageError):
            self.storage.append_event(
                event_id="88888888-8888-4888-8888-888888888888",
                task_id=self.task.task_id,
                event_type="code.snapshot_built",
                actor="codex",
                trace_id="orphan-public",
                parent_event_id=None,
                payload_json=canonicalize_event_payload({"orphan": True}),
                occurred_at="2026-08-06T00:00:00.000000Z",
                schema_version=1,
            )
        parent = EventLog(self.storage).query_events(task_id=self.task.task_id)[-1]
        with self.storage._transaction() as transaction:
            self.storage._insert_event(
                transaction,
                event_id="88888888-8888-4888-8888-888888888889",
                task_id=self.task.task_id,
                event_type="code.snapshot_built",
                actor="codex",
                trace_id="orphan-raw",
                parent_event_id=parent.event_id,
                payload_json=canonicalize_event_payload({"orphan": True}),
                occurred_at="2026-08-06T00:00:00.000000Z",
                schema_version=1,
            )
        self.storage.close()
        reopened = SQLiteStorage(self.database_path)
        with self.assertRaises(MigrationError):
            reopened.initialize()
        reopened.close()

    def test_sqlite_audit_trigger_rejects_noncanonical_payload_bytes(self) -> None:
        result = self._create(self._source_file("trigger.py", "x = 1\n"))
        build = result.build
        event_id = "77777777-7777-4777-8777-777777777777"
        build_id = "66666666-6666-4666-8666-666666666666"
        payload = json.loads(build.audit_payload_json)
        payload["build_id"] = build_id
        payload["manifest_sha256"] = "0" * 64
        payload["file_count"] = 0
        payload["total_bytes"] = 0
        payload["build_sha256"] = "1" * 64
        noncanonical_payload = json.dumps(payload, separators=(", ", ": "))
        with self.assertRaises(sqlite3.IntegrityError):
            with self.storage._transaction() as transaction:
                self.storage._insert_event(
                    transaction,
                    event_id=event_id,
                    task_id=build.operation_task_id,
                    event_type="code.snapshot_built",
                    actor=build.actor,
                    trace_id=build.trace_id,
                    parent_event_id=build.audit_event_id,
                    payload_json=noncanonical_payload,
                    occurred_at=build.created_at,
                    schema_version=1,
                )
                transaction.execute(
                    """
                    INSERT INTO code_snapshot_builds(
                        build_id, project_id, operation_task_id, workspace_root_sha256,
                        capture_provenance, parser_profile_id, manifest_sha256, file_count,
                        total_bytes, build_sha256, created_at, audit_event_id, actor, trace_id,
                        audit_payload_json, audit_payload_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        build_id, build.project_id, build.operation_task_id,
                        build.workspace_root_sha256, build.capture_provenance,
                        build.parser_profile_id, "0" * 64, 0,
                        0, "1" * 64, build.created_at,
                        event_id, build.actor, build.trace_id, noncanonical_payload,
                        hashlib.sha256(noncanonical_payload.encode("utf-8")).hexdigest(),
                    ),
                )
        self.assertIsNone(
            self.storage._require_connection().execute(
                "SELECT 1 FROM harness_events WHERE event_id = ?", (event_id,)
            ).fetchone()
        )

    def test_code_row_loaders_fail_closed_on_real_and_blob_storage_classes(self) -> None:
        result = self._create(self._source_file("types.py", "x = 1\n"))
        build = result.build
        connection = self.storage._require_connection()

        malformed_build = connection.execute(
            """
            SELECT CAST(build_id AS BLOB) AS build_id, project_id,
                   operation_task_id, workspace_root_sha256,
                   capture_provenance, parser_profile_id, manifest_sha256,
                   file_count, total_bytes, build_sha256, created_at,
                   audit_event_id, actor, trace_id, audit_payload_json,
                   audit_payload_sha256
            FROM code_snapshot_builds WHERE build_id = ?
            """,
            (build.build_id,),
        ).fetchone()
        with self.assertRaises(CodeSnapshotError):
            self.storage._code_build_from_row(malformed_build)

        malformed_file = connection.execute(
            """
            SELECT build_id, CAST(file_ordinal AS REAL) AS file_ordinal,
                   file_id, path_posix, language, source_provenance_sha256,
                   byte_length, content_sha256, file_sha256, parser_status
            FROM code_snapshot_files WHERE build_id = ?
            """,
            (build.build_id,),
        ).fetchone()
        with self.assertRaises(CodeSnapshotError):
            self.storage._code_file_from_row(malformed_file)

        event_row = connection.execute(
            """
            SELECT CAST(sequence AS REAL) AS sequence, event_id, task_id,
                   event_type, actor, trace_id, parent_event_id,
                   payload_json, occurred_at, CAST(schema_version AS BLOB)
                   AS schema_version
            FROM harness_events WHERE event_id = ?
            """,
            (build.audit_event_id,),
        ).fetchone()
        with self.assertRaises(StorageError):
            self.storage._context_event_from_row(event_row)

        # The migration also rejects malformed storage classes before any
        # Python row adapter can observe them.
        values = (
            build.build_id,
            1.5,
            "f" * 64,
            "types-extra.py",
            "python",
            None,
            0,
            "0" * 64,
            "0" * 64,
            "snapshot_only",
        )
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO code_snapshot_files(
                    build_id, file_ordinal, file_id, path_posix, language,
                    source_provenance_sha256, byte_length, content_sha256,
                    file_sha256, parser_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                values,
            )

        blob_path_values = (
            build.build_id,
            1,
            "d" * 64,
            sqlite3.Binary(b"blob-path.py"),
            "python",
            None,
            0,
            "1" * 64,
            "1" * 64,
            "snapshot_only",
        )
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO code_snapshot_files(
                    build_id, file_ordinal, file_id, path_posix, language,
                    source_provenance_sha256, byte_length, content_sha256,
                    file_sha256, parser_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                blob_path_values,
            )

    def test_idempotent_duplicate_revalidates_children_inside_write_transaction(self) -> None:
        result = self._create(self._source_file("race.py", "x = 1\n"))
        original_transaction = self.storage._transaction
        injected = False

        @contextmanager
        def transaction_with_child_injection():
            nonlocal injected
            with original_transaction() as transaction:
                if not injected:
                    injected = True
                    transaction.execute(
                        """
                        INSERT INTO code_snapshot_files(
                            build_id, file_ordinal, file_id, path_posix,
                            language, source_provenance_sha256, byte_length,
                            content_sha256, file_sha256, parser_status
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            result.build.build_id,
                            1,
                            "e" * 64,
                            "race-extra.py",
                            "python",
                            None,
                            0,
                            "0" * 64,
                            "0" * 64,
                            "snapshot_only",
                        ),
                    )
                yield transaction

        self.storage._transaction = transaction_with_child_injection
        try:
            with self.assertRaises(CodeSnapshotError) as raised:
                self._create(self._source_file("race.py", "x = 1\n"))
            self.assertEqual(
                CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                raised.exception.code,
            )
        finally:
            self.storage._transaction = original_transaction
        self.assertEqual(
            1,
            self.storage._require_connection().execute(
                "SELECT count(*) FROM code_snapshot_files WHERE build_id = ?",
                (result.build.build_id,),
            ).fetchone()[0],
        )

    def test_create_rolls_back_event_build_file_link_and_precommit_failures(self) -> None:
        """Every post-validation write failure leaves no partial V3.0 history."""

        connection = self.storage._require_connection()
        baseline = tuple(
            connection.execute(query).fetchone()[0]
            for query in (
                "SELECT count(*) FROM harness_events WHERE event_type = 'code.snapshot_built'",
                "SELECT count(*) FROM code_snapshot_builds",
                "SELECT count(*) FROM code_snapshot_files",
                "SELECT count(*) FROM code_snapshot_audit_links",
            )
        )
        hooks = ("_insert_event", "_verify_code_build_rows", "_code_precommit_fk_check")
        for ordinal, hook_name in enumerate(hooks):
            original = getattr(self.storage, hook_name)

            def fail_after_hook(*_args, **_kwargs):
                raise CodeSnapshotError(
                    CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                    "injected V3.0 rollback failure",
                )

            setattr(self.storage, hook_name, fail_after_hook)
            try:
                with self.assertRaises(CodeSnapshotError) as raised:
                    self._create(self._source_file(f"rollback-{ordinal}.py", "x = 1\n"))
                self.assertEqual(
                    CodeFailureCode.BUILD_IDENTITY_MISMATCH,
                    raised.exception.code,
                )
            finally:
                setattr(self.storage, hook_name, original)
            current = tuple(
                connection.execute(query).fetchone()[0]
                for query in (
                    "SELECT count(*) FROM harness_events WHERE event_type = 'code.snapshot_built'",
                    "SELECT count(*) FROM code_snapshot_builds",
                    "SELECT count(*) FROM code_snapshot_files",
                    "SELECT count(*) FROM code_snapshot_audit_links",
                )
            )
            self.assertEqual(baseline, current, hook_name)

    def test_code_migration_rejects_v31_objects_before_upgrade(self) -> None:
        with tempfile.TemporaryDirectory() as migration_root:
            migration_directory = Path(migration_root)
            source_directory = SRC / "harness_gateway" / "storage" / "migrations"
            for migration in source_directory.glob("*.sql"):
                shutil.copyfile(migration, migration_directory / migration.name)
            code_migration = migration_directory / "0005_code_snapshots.sql"
            code_migration.write_text(
                code_migration.read_text(encoding="utf-8")
                + "\nCREATE TABLE code_graph_builds (graph_id TEXT);\n",
                encoding="utf-8",
            )
            database = Path(migration_root) / "candidate.sqlite3"
            candidate = SQLiteStorage(database, migration_directory=migration_directory)
            with self.assertRaises(MigrationError):
                candidate.initialize()
            candidate.close()

    def test_schema4_to5_failure_rolls_back_code_objects_and_retry_is_clean(self) -> None:
        with tempfile.TemporaryDirectory() as migration_root:
            migration_directory = Path(migration_root)
            source_directory = SRC / "harness_gateway" / "storage" / "migrations"
            for name in (
                "0001_core.sql",
                "0002_memory.sql",
                "0003_skill_snapshots.sql",
                "0004_recovery.sql",
            ):
                shutil.copyfile(source_directory / name, migration_directory / name)
            database = Path(migration_root) / "schema4.sqlite3"
            schema4 = SQLiteStorage(database, migration_directory=migration_directory)
            schema4.initialize()
            self.assertEqual(4, schema4.schema_version())
            schema4.close()

            code_source = source_directory / "0005_code_snapshots.sql"
            malformed = code_source.read_text(encoding="utf-8").replace(
                "    capture_provenance TEXT NOT NULL\n",
                "    capture_provenance TEXT NOT NULL UNIQUE\n",
                1,
            )
            (migration_directory / "0005_code_snapshots.sql").write_text(
                malformed,
                encoding="utf-8",
            )
            failed = SQLiteStorage(database, migration_directory=migration_directory)
            with self.assertRaises(MigrationError):
                failed.initialize()
            failed.close()

            with closing(sqlite3.connect(database)) as connection:
                self.assertEqual(
                    [1, 2, 3, 4],
                    [row[0] for row in connection.execute(
                        "SELECT version FROM schema_migrations ORDER BY version"
                    ).fetchall()],
                )
                self.assertEqual(
                    [],
                    connection.execute(
                        "SELECT name FROM sqlite_master WHERE name LIKE 'code_%'"
                    ).fetchall(),
                )

            shutil.copyfile(code_source, migration_directory / "0005_code_snapshots.sql")
            retried = SQLiteStorage(database, migration_directory=migration_directory)
            retried.initialize()
            self.assertEqual(5, retried.schema_version())
            retried.close()


if __name__ == "__main__":
    unittest.main()
