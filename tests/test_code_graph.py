from __future__ import annotations

import ast
import base64
import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
MIGRATIONS = SRC / "harness_gateway" / "storage" / "migrations"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import harness_gateway.core as public_core
from harness_gateway.core.contracts import (
    CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
    CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15,
    CodeEdge,
    CodeEdgeListRequest,
    CodeEdgeListResult,
    CodeFailureCode,
    CodeGraphBuildRequest,
    CodeGraphOmission,
    CodeGraphLookupRequest,
    CodeOmissionListResult,
    CodeOmissionListRequest,
    CodeSnapshotCreateRequest,
    CodeSnapshotError,
    CodeSourceFile,
    CodeSourceSnapshot,
    CodeSymbol,
    CodeSymbolListRequest,
    MAX_SYMBOLS_PER_FILE,
    MigrationError,
    NodeRef,
    ValidationError,
    _decode_code_cursor,
    _encode_code_cursor,
    code_edge_id,
    code_edge_list_result_sha256,
    code_edge_sha256,
    code_file_id,
    code_graph_children_sha256,
    code_omission_id,
    code_omission_list_result_sha256,
    code_omission_sha256,
    code_source_snapshot_sha256,
    code_symbol_sha256,
)
from harness_gateway.core.events import EventLog
from harness_gateway.core.tasks import TaskStore
from harness_gateway.storage import SQLiteStorage


EXACT_RUNTIME = (
    sys.implementation.name == "cpython"
    and sys.version_info[:3] == (3, 11, 15)
)


class CodeGraphStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.database = self.root / "runtime" / "harness.db"
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        self.task = TaskStore(self.storage).create_task(
            self.workspace,
            "graph task",
            "build deterministic code graph",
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
    def _source_file(
        path: str,
        text: str,
        *,
        language: str = "python",
        provenance: str | None = None,
    ) -> CodeSourceFile:
        source_bytes = text.encode("utf-8")
        return CodeSourceFile(
            path_posix=path,
            byte_length=len(source_bytes),
            content_sha256=hashlib.sha256(source_bytes).hexdigest(),
            language=language,
            source_provenance=provenance,
            source_bytes=source_bytes,
        )

    def _snapshot(
        self,
        *files: CodeSourceFile,
        profile: str = CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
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
            parser_profile_id=profile,
            files=ordered,
        )
        return CodeSourceSnapshot(
            project_id="gateway",
            operation_task_id=task_id,
            workspace_root_sha256=workspace_root_sha256,
            capture_provenance="desktop-codex",
            parser_profile_id=profile,
            files=ordered,
            snapshot_sha256=digest,
        )

    def _snapshot_build(self, snapshot: CodeSourceSnapshot):
        return self.storage.create_code_snapshot(
            CodeSnapshotCreateRequest(snapshot, "codex", "snapshot-trace")
        ).build

    def _graph(self, snapshot: CodeSourceSnapshot):
        build = self._snapshot_build(snapshot)
        result = self.storage.build_code_graph(
            CodeGraphBuildRequest(
                build.build_id,
                snapshot,
                self.task.task_id,
                "codex",
                "graph-trace",
            )
        )
        return build, result

    def test_schema6_inventory_and_public_boundary(self) -> None:
        self.assertEqual(8, self.storage.schema_version())
        with closing(sqlite3.connect(self.database)) as connection:
            objects = {
                row[0]: row[1]
                for row in connection.execute(
                    """
                    SELECT name, type FROM sqlite_schema
                    WHERE sql IS NOT NULL
                      AND (name GLOB 'code_graph_*' OR name GLOB 'trg_code_graph_*'
                           OR name GLOB 'idx_code_graph_*' OR name GLOB 'ux_code_graph_*')
                    """
                )
            }
            migrations = connection.execute(
                "SELECT version, name FROM schema_migrations ORDER BY version"
            ).fetchall()
        self.assertEqual(
            {
                "code_graph_builds",
                "code_graph_symbols",
                "code_graph_edges",
                "code_graph_omissions",
            },
            {name for name, kind in objects.items() if kind == "table"},
        )
        self.assertEqual(11, sum(kind == "index" for kind in objects.values()))
        self.assertEqual(12, sum(kind == "trigger" for kind in objects.values()))
        self.assertEqual("trigger", objects.get("trg_code_graph_omission_guard"))
        self.assertEqual(
            (8, "0008_tool_mutation_authorization.sql"), migrations[-1]
        )
        for name in (
            "CodeGraphBuild",
            "CodeGraphBuildRequest",
            "CodeGraphBuildResult",
            "CodeSymbol",
            "CodeEdge",
            "CodeGraphOmission",
            "NodeRef",
        ):
            self.assertTrue(hasattr(public_core, name), name)
        self.assertTrue(hasattr(public_core, "ImpactResult"))
        self.assertTrue(hasattr(public_core, "CodeContextPacket"))

    def test_language_and_profile_precedence(self) -> None:
        unsupported = self._snapshot(
            self._source_file("a.txt", "value = 1\n", language="text"),
            profile="unsupported-profile",
        )
        build = self._snapshot_build(unsupported)
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    build.build_id,
                    unsupported,
                    self.task.task_id,
                    "codex",
                    "graph-trace",
                )
            )
        self.assertEqual(CodeFailureCode.UNSUPPORTED_LANGUAGE, raised.exception.code)

        wrong_profile = self._snapshot(
            self._source_file("a.py", "value = 1\n"),
            profile="unsupported-profile",
        )
        build = self._snapshot_build(wrong_profile)
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    build.build_id,
                    wrong_profile,
                    self.task.task_id,
                    "codex",
                    "graph-trace",
                )
            )
        self.assertEqual(CodeFailureCode.PARSER_PROFILE_UNSUPPORTED, raised.exception.code)

    def test_parser_boundary_precedes_missing_build_lookup(self) -> None:
        missing_build_id = str(uuid4())
        cases = (
            (
                self._snapshot(
                    self._source_file("a.txt", "value = 1\n", language="text")
                ),
                None,
                CodeFailureCode.UNSUPPORTED_LANGUAGE,
            ),
            (
                self._snapshot(
                    self._source_file("a.py", "value = 1\n"),
                    profile="unsupported-profile",
                ),
                None,
                CodeFailureCode.PARSER_PROFILE_UNSUPPORTED,
            ),
            (
                self._snapshot(self._source_file("a.py", "value = 1\n")),
                (3, 11, 14),
                CodeFailureCode.PARSER_RUNTIME_MISMATCH,
            ),
        )
        for snapshot, runtime, expected in cases:
            with self.subTest(expected=expected.value):
                runtime_patch = (
                    patch("harness_gateway.core.code_graph.sys.version_info", runtime)
                    if runtime is not None
                    else patch("harness_gateway.core.code_graph.sys.version_info", sys.version_info)
                )
                with runtime_patch:
                    with self.assertRaises(CodeSnapshotError) as raised:
                        self.storage.build_code_graph(
                            CodeGraphBuildRequest(
                                missing_build_id,
                                snapshot,
                                self.task.task_id,
                                "codex",
                                "graph-trace",
                            )
                        )
                self.assertEqual(expected, raised.exception.code)

        foreign_task = TaskStore(self.storage).create_task(
            self.workspace,
            "foreign parser task",
            "raw scope precedes supplied parser input",
            actor="codex",
            trace_id="foreign-parser-task",
        )
        foreign_root_sha256 = hashlib.sha256(
            foreign_task.workspace_root.encode("utf-8")
        ).hexdigest()
        foreign_snapshot = self._snapshot(
            self._source_file("foreign.py", "value = 1\n"),
            task_id=foreign_task.task_id,
            workspace_root_sha256=foreign_root_sha256,
        )
        foreign_build = self._snapshot_build(foreign_snapshot)
        for snapshot in (cases[0][0], cases[1][0]):
            with self.subTest(foreign_scope=snapshot.parser_profile_id):
                with self.assertRaises(CodeSnapshotError) as raised:
                    self.storage.build_code_graph(
                        CodeGraphBuildRequest(
                            foreign_build.build_id,
                            snapshot,
                            self.task.task_id,
                            "codex",
                            "foreign-parser-scope",
                        )
                    )
                self.assertEqual(CodeFailureCode.INVALID_SCOPE, raised.exception.code)

        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(
                0,
                connection.execute("SELECT count(*) FROM code_graph_builds").fetchone()[0],
            )
            self.assertEqual(
                0,
                connection.execute(
                    "SELECT count(*) FROM harness_events WHERE event_type = 'code.graph_built'"
                ).fetchone()[0],
            )

    def test_runtime_mismatch_occurs_before_parse_or_write(self) -> None:
        snapshot = self._snapshot(self._source_file("a.py", "value = 1\n"))
        build = self._snapshot_build(snapshot)
        with (
            patch("harness_gateway.core.code_graph.sys.version_info", (3, 11, 14)),
            patch(
                "harness_gateway.core.code_graph.ast.parse",
                side_effect=AssertionError("parse must not run"),
            ),
        ):
            with self.assertRaises(CodeSnapshotError) as raised:
                self.storage.build_code_graph(
                    CodeGraphBuildRequest(
                        build.build_id,
                        snapshot,
                        self.task.task_id,
                        "codex",
                        "graph-trace",
                    )
                )
        self.assertEqual(CodeFailureCode.PARSER_RUNTIME_MISMATCH, raised.exception.code)
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(0, connection.execute("SELECT count(*) FROM code_graph_builds").fetchone()[0])
            self.assertEqual(
                0,
                connection.execute(
                    "SELECT count(*) FROM harness_events WHERE event_type = 'code.graph_built'"
                ).fetchone()[0],
            )

    def test_runtime_mismatch_precedes_missing_graph_reads_but_not_foreign_scope(self) -> None:
        snapshot = self._snapshot(self._source_file("a.py", "value = 1\n"))
        build = self._snapshot_build(snapshot)
        missing_snapshot_id = str(uuid4())
        missing_graph_id = str(uuid4())
        lookup_cases = (
            CodeGraphLookupRequest(
                self.task.task_id,
                missing_snapshot_id,
                missing_graph_id,
                "0" * 64,
            ),
            CodeSymbolListRequest(
                self.task.task_id,
                missing_snapshot_id,
                missing_graph_id,
                "0" * 64,
                1,
            ),
            CodeGraphLookupRequest(
                self.task.task_id,
                build.build_id,
                missing_graph_id,
                "0" * 64,
            ),
            CodeSymbolListRequest(
                self.task.task_id,
                build.build_id,
                missing_graph_id,
                "0" * 64,
                1,
            ),
        )
        with patch("harness_gateway.core.code_graph.sys.version_info", (3, 11, 14)):
            for request in lookup_cases:
                operation = (
                    self.storage.get_code_graph
                    if isinstance(request, CodeGraphLookupRequest)
                    else self.storage.list_code_symbols
                )
                with self.subTest(request=type(request).__name__, snapshot=request.snapshot_build_id):
                    with self.assertRaises(CodeSnapshotError) as raised:
                        operation(request)
                    self.assertEqual(
                        CodeFailureCode.PARSER_RUNTIME_MISMATCH,
                        raised.exception.code,
                    )

        other = TaskStore(self.storage).create_task(
            self.workspace,
            "foreign graph task",
            "prove raw snapshot scope precedence",
            actor="codex",
            trace_id="foreign-task-trace",
        )
        other_root_sha256 = hashlib.sha256(
            other.workspace_root.encode("utf-8")
        ).hexdigest()
        foreign_snapshot = self._snapshot(
            self._source_file("foreign.py", "value = 1\n"),
            task_id=other.task_id,
            workspace_root_sha256=other_root_sha256,
        )
        foreign_build = self._snapshot_build(foreign_snapshot)
        foreign_cases = (
            (
                self.storage.get_code_graph,
                CodeGraphLookupRequest(
                    self.task.task_id,
                    foreign_build.build_id,
                    missing_graph_id,
                    "0" * 64,
                ),
            ),
            (
                self.storage.list_code_symbols,
                CodeSymbolListRequest(
                    self.task.task_id,
                    foreign_build.build_id,
                    missing_graph_id,
                    "0" * 64,
                    1,
                ),
            ),
        )
        with patch("harness_gateway.core.code_graph.sys.version_info", (3, 11, 14)):
            for operation, request in foreign_cases:
                with self.subTest(operation=operation.__name__):
                    with self.assertRaises(CodeSnapshotError) as raised:
                        operation(request)
                    self.assertEqual(CodeFailureCode.INVALID_SCOPE, raised.exception.code)

        if EXACT_RUNTIME:
            foreign_graph = self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    foreign_build.build_id,
                    foreign_snapshot,
                    other.task_id,
                    "codex",
                    "foreign-graph-build",
                )
            ).graph
            foreign_graph_cases = (
                (
                    self.storage.get_code_graph,
                    CodeGraphLookupRequest(
                        self.task.task_id,
                        build.build_id,
                        foreign_graph.graph_build_id,
                        foreign_graph.graph_sha256,
                    ),
                ),
                (
                    self.storage.list_code_symbols,
                    CodeSymbolListRequest(
                        self.task.task_id,
                        build.build_id,
                        foreign_graph.graph_build_id,
                        foreign_graph.graph_sha256,
                        1,
                    ),
                ),
            )
            with patch("harness_gateway.core.code_graph.sys.version_info", (3, 11, 14)):
                for operation, request in foreign_graph_cases:
                    with self.subTest(operation=operation.__name__, foreign_graph=True):
                        with self.assertRaises(CodeSnapshotError) as raised:
                            operation(request)
                        self.assertEqual(
                            CodeFailureCode.INVALID_SCOPE,
                            raised.exception.code,
                        )

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_build_is_idempotent_audited_reopenable_and_source_free(self) -> None:
        snapshot = self._snapshot(
            self._source_file("main.py", "value = 'secret_graph_marker'\n")
        )
        build, first = self._graph(snapshot)
        second = self.storage.build_code_graph(
            CodeGraphBuildRequest(
                build.build_id,
                snapshot,
                self.task.task_id,
                "different-actor",
                "different-trace",
            )
        )
        self.assertTrue(first.created)
        self.assertFalse(second.created)
        self.assertEqual(first.graph, second.graph)
        graph_events = [
            event
            for event in EventLog(self.storage).query_events(task_id=self.task.task_id)
            if event.event_type == "code.graph_built"
        ]
        self.assertEqual(1, len(graph_events))
        self.assertEqual(
            {
                "schema_version", "event_kind", "task_id", "parent_event_id", "actor", "trace_id",
                "snapshot_build_id", "graph_build_id", "parser_profile_id", "parser_runtime_id",
                "parser_status", "symbol_count", "edge_count", "omission_count", "symbol_sha256",
                "edge_sha256", "omission_sha256", "graph_sha256",
            },
            set(json.loads(graph_events[0].payload_json)),
        )
        self.storage.close()
        self.assertNotIn(b"secret_graph_marker", self.database.read_bytes())
        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        reopened = self.storage.get_code_graph(
            CodeGraphLookupRequest(
                self.task.task_id,
                build.build_id,
                first.graph.graph_build_id,
                first.graph.graph_sha256,
            )
        )
        self.assertEqual(first.graph, reopened)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_fresh_database_graph_digests_match_identical_snapshot_identity(self) -> None:
        snapshot = self._snapshot(
            self._source_file("a.py", "value = 1\nmissing\n", provenance="same-capture")
        )
        build = self._snapshot_build(snapshot)
        self.storage.close()
        clone_database = self.root / "runtime" / "clone.db"
        shutil.copyfile(self.database, clone_database)
        self.storage = SQLiteStorage(self.database)
        clone = SQLiteStorage(clone_database)
        self.storage.initialize()
        clone.initialize()
        try:
            request = CodeGraphBuildRequest(
                build.build_id,
                snapshot,
                self.task.task_id,
                "codex",
                "graph-parity",
            )
            first = self.storage.build_code_graph(request).graph
            second = clone.build_code_graph(request).graph
            self.assertNotEqual(first.graph_build_id, second.graph_build_id)
            self.assertEqual(first.graph_sha256, second.graph_sha256)
            self.assertEqual(first.symbol_sha256, second.symbol_sha256)
            self.assertEqual(first.edge_sha256, second.edge_sha256)
            self.assertEqual(first.omission_sha256, second.omission_sha256)

            def child_facts(storage: SQLiteStorage, graph) -> tuple[object, ...]:
                common = (
                    self.task.task_id,
                    build.build_id,
                    graph.graph_build_id,
                    graph.graph_sha256,
                    256,
                )
                symbols = storage.list_code_symbols(CodeSymbolListRequest(*common)).items
                edges = storage.list_code_edges(CodeEdgeListRequest(*common)).items
                omissions = storage.list_code_omissions(CodeOmissionListRequest(*common)).items
                return (
                    tuple((item.symbol_id, item.symbol_sha256) for item in symbols),
                    tuple((item.edge_id, item.edge_sha256) for item in edges),
                    tuple((item.omission_id, item.omission_sha256) for item in omissions),
                )

            self.assertEqual(child_facts(self.storage, first), child_facts(clone, second))
        finally:
            clone.close()

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_parser_emits_closed_symbols_edges_and_omissions(self) -> None:
        snapshot = self._snapshot(
            self._source_file("pkg/__init__.py", ""),
            self._source_file("pkg/base.py", "class External:\n    pass\n"),
            self._source_file(
                "pkg/main.py",
                "import pkg.base\n"
                "value = 1\n"
                "class Base:\n"
                "    pass\n"
                "class Child(Base):\n"
                "    def method(self, x):\n"
                "        return x\n"
                "async def af(y):\n"
                "    return y\n"
                "missing\n"
                "obj.attr()\n"
                "getattr(obj, 'x')\n"
                "type('Generated', (), {})\n",
            ),
        )
        build, result = self._graph(snapshot)
        symbol_page = self.storage.list_code_symbols(
            CodeSymbolListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        )
        edge_page = self.storage.list_code_edges(
            CodeEdgeListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        )
        omission_page = self.storage.list_code_omissions(
            CodeOmissionListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        )
        symbol_kinds = {item.kind for item in symbol_page.items}
        self.assertTrue(
            {
                "module", "class", "method", "async_function", "parameter",
                "import_binding", "assignment_binding",
            }.issubset(symbol_kinds)
        )
        self.assertEqual(
            {"contains", "imports", "defines", "references", "inherits"},
            {item.kind for item in edge_page.items},
        )
        omission_reasons = {item.reason for item in omission_page.items}
        self.assertTrue(
            {"unresolved_reference", "dynamic_reference", "reflection", "generated_construct"}.issubset(
                omission_reasons
            )
        )

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_exact_normalized_spans_relations_and_content_ids(self) -> None:
        base_source = "class Base:\r\n    pass\r\n"
        main_source = (
            "import pkg.base\r"
            "value = 1\r"
            "class Local:\r"
            "    pass\r"
            "class Worker(Local):\r"
            "    def method(self, arg):\r"
            "        return arg\r"
            "    async def amethod(self):\r"
            "        return (\"é\", value)\r"
            "missing\r"
        )
        snapshot = self._snapshot(
            self._source_file("pkg/__init__.py", ""),
            self._source_file("pkg/base.py", base_source),
            self._source_file("pkg/main.py", main_source),
        )
        build, result = self._graph(snapshot)
        symbols = self.storage.list_code_symbols(
            CodeSymbolListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items
        edges = self.storage.list_code_edges(
            CodeEdgeListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items
        omissions = self.storage.list_code_omissions(
            CodeOmissionListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items

        file_ids = {
            path: code_file_id(snapshot.manifest_sha256, path)
            for path in ("pkg/__init__.py", "pkg/base.py", "pkg/main.py")
        }
        symbols_by_name = {
            (item.file_id, item.qualified_name, item.kind): item
            for item in symbols
        }
        init_module = symbols_by_name[(file_ids["pkg/__init__.py"], "<module>", "module")]
        base_module = symbols_by_name[(file_ids["pkg/base.py"], "<module>", "module")]
        main_module = symbols_by_name[(file_ids["pkg/main.py"], "<module>", "module")]
        self.assertEqual((1, 0, 1, 0), (
            init_module.start_line, init_module.start_col_utf8,
            init_module.end_line, init_module.end_col_utf8,
        ))
        self.assertEqual((1, 0, 3, 0), (
            base_module.start_line, base_module.start_col_utf8,
            base_module.end_line, base_module.end_col_utf8,
        ))
        self.assertEqual((1, 0, 11, 0), (
            main_module.start_line, main_module.start_col_utf8,
            main_module.end_line, main_module.end_col_utf8,
        ))

        local = symbols_by_name[(file_ids["pkg/main.py"], "Local", "class")]
        worker = symbols_by_name[(file_ids["pkg/main.py"], "Worker", "class")]
        method = symbols_by_name[(file_ids["pkg/main.py"], "Worker.method", "method")]
        async_method = symbols_by_name[(file_ids["pkg/main.py"], "Worker.amethod", "async_method")]
        value = symbols_by_name[(file_ids["pkg/main.py"], "value", "assignment_binding")]
        self.assertEqual(worker.symbol_id, method.parent_symbol_id)
        self.assertEqual(worker.symbol_id, async_method.parent_symbol_id)
        self.assertEqual(1, sum(item.qualified_name == "Worker.method" for item in symbols))
        self.assertEqual(1, sum(item.qualified_name == "Worker.amethod" for item in symbols))

        def edge_matches(
            kind: str,
            source: NodeRef,
            destination: NodeRef,
        ) -> CodeEdge:
            matches = tuple(
                item
                for item in edges
                if item.kind == kind
                and item.source_node == source
                and item.destination_node == destination
            )
            self.assertEqual(1, len(matches), (kind, source, destination))
            return matches[0]

        contains = edge_matches(
            "contains",
            NodeRef("symbol", main_module.symbol_id),
            NodeRef("symbol", worker.symbol_id),
        )
        imports = edge_matches(
            "imports",
            NodeRef("file", file_ids["pkg/main.py"]),
            NodeRef("file", file_ids["pkg/base.py"]),
        )
        defines = edge_matches(
            "defines",
            NodeRef("file", file_ids["pkg/main.py"]),
            NodeRef("symbol", worker.symbol_id),
        )
        references = edge_matches(
            "references",
            NodeRef("symbol", async_method.symbol_id),
            NodeRef("symbol", value.symbol_id),
        )
        inherits = edge_matches(
            "inherits",
            NodeRef("symbol", worker.symbol_id),
            NodeRef("symbol", local.symbol_id),
        )
        self.assertEqual(
            (worker.start_line, worker.start_col_utf8, worker.end_line, worker.end_col_utf8),
            (contains.start_line, contains.start_col_utf8, contains.end_line, contains.end_col_utf8),
        )
        self.assertEqual((1, 0, 1, 15), (
            imports.start_line, imports.start_col_utf8, imports.end_line, imports.end_col_utf8,
        ))
        self.assertEqual(
            (worker.start_line, worker.start_col_utf8, worker.end_line, worker.end_col_utf8),
            (defines.start_line, defines.start_col_utf8, defines.end_line, defines.end_col_utf8),
        )
        self.assertEqual((9, 22, 9, 27), (
            references.start_line, references.start_col_utf8,
            references.end_line, references.end_col_utf8,
        ))
        self.assertEqual((5, 13, 5, 18), (
            inherits.start_line, inherits.start_col_utf8,
            inherits.end_line, inherits.end_col_utf8,
        ))
        self.assertEqual(
            len("        return (\"é\", ".encode("utf-8")),
            references.start_col_utf8,
        )

        self.assertEqual(1, len(omissions))
        missing = omissions[0]
        self.assertEqual((0, "unresolved_reference", 10, 0, 10, 7), (
            missing.omission_ordinal, missing.reason, missing.start_line,
            missing.start_col_utf8, missing.end_line, missing.end_col_utf8,
        ))

        def canonical_digest(value: object) -> str:
            return hashlib.sha256(
                json.dumps(
                    value,
                    ensure_ascii=False,
                    allow_nan=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()

        expected_symbol_id = canonical_digest(
            {
                "file_id": async_method.file_id,
                "file_path": "pkg/main.py",
                "kind": "async_method",
                "parser_runtime_id": CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15,
                "qualified_name": "Worker.amethod",
                "snapshot_manifest_sha256": snapshot.manifest_sha256,
                "span": [
                    async_method.start_line,
                    async_method.start_col_utf8,
                    async_method.end_line,
                    async_method.end_col_utf8,
                ],
            }
        )
        self.assertEqual(expected_symbol_id, async_method.symbol_id)

        expected_edge_id = canonical_digest(
            {
                "certainty": "syntactic",
                "destination_node": {
                    "node_id": file_ids["pkg/base.py"],
                    "node_kind": "file",
                },
                "edge_id_schema_version": 1,
                "kind": "imports",
                "snapshot_manifest_sha256": snapshot.manifest_sha256,
                "source_file_id": file_ids["pkg/main.py"],
                "source_node": {
                    "node_id": file_ids["pkg/main.py"],
                    "node_kind": "file",
                },
                "span": [1, 0, 1, 15],
            }
        )
        self.assertEqual(expected_edge_id, imports.edge_id)

        expected_target = canonical_digest(
            {"normalized_target": "missing", "target_kind": "identifier"}
        )
        self.assertEqual(expected_target, missing.target_sha256)
        expected_omission_id = canonical_digest(
            {
                "file_id": file_ids["pkg/main.py"],
                "omission_id_schema_version": 1,
                "omission_ordinal": 0,
                "reason": "unresolved_reference",
                "snapshot_manifest_sha256": snapshot.manifest_sha256,
                "span": [10, 0, 10, 7],
                "target_sha256": expected_target,
            }
        )
        self.assertEqual(expected_omission_id, missing.omission_id)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_import_alias_spans_are_distinct_but_edges_use_statement_span(self) -> None:
        unresolved = self._snapshot(
            self._source_file("main.py", "import missing_one, missing_two\n")
        )
        build, result = self._graph(unresolved)
        omissions = self.storage.list_code_omissions(
            CodeOmissionListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items
        self.assertEqual(
            (
                (0, "unresolved_import", 1, 7, 1, 18),
                (1, "unresolved_import", 1, 20, 1, 31),
            ),
            tuple(
                (
                    item.omission_ordinal,
                    item.reason,
                    item.start_line,
                    item.start_col_utf8,
                    item.end_line,
                    item.end_col_utf8,
                )
                for item in omissions
            ),
        )

        resolved = self._snapshot(
            self._source_file("first.py", "value = 1\n"),
            self._source_file("main.py", "import first, first\n"),
        )
        build, result = self._graph(resolved)
        imports = tuple(
            item
            for item in self.storage.list_code_edges(
                CodeEdgeListRequest(
                    self.task.task_id,
                    build.build_id,
                    result.graph.graph_build_id,
                    result.graph.graph_sha256,
                    256,
                )
            ).items
            if item.kind == "imports"
        )
        self.assertEqual(1, len(imports))
        self.assertEqual((1, 0, 1, 19), (
            imports[0].start_line,
            imports[0].start_col_utf8,
            imports[0].end_line,
            imports[0].end_col_utf8,
        ))

        no_span_alias = ast.alias(name="first")
        import_statement = ast.Import(names=[no_span_alias])
        import_statement.lineno = 1
        import_statement.col_offset = 0
        import_statement.end_lineno = 1
        import_statement.end_col_offset = 12
        injected_import = ast.Module(body=[import_statement], type_ignores=[])
        injected_empty = ast.Module(body=[], type_ignores=[])

        def parse_without_alias_span(source: str, *args, **kwargs):
            del args, kwargs
            return injected_empty if source.startswith("value") else injected_import

        missing_span = self._snapshot(
            self._source_file("first.py", "value = 1\n"),
            self._source_file("main.py", "import first\n"),
        )
        missing_build = self._snapshot_build(missing_span)
        with patch(
            "harness_gateway.core.code_graph.ast.parse",
            side_effect=parse_without_alias_span,
        ):
            missing_result = self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    missing_build.build_id,
                    missing_span,
                    self.task.task_id,
                    "codex",
                    "missing-alias-span",
                )
            )
        missing_edges = self.storage.list_code_edges(
            CodeEdgeListRequest(
                self.task.task_id,
                missing_build.build_id,
                missing_result.graph.graph_build_id,
                missing_result.graph.graph_sha256,
                256,
            )
        ).items
        self.assertFalse(any(item.kind == "imports" for item in missing_edges))
        missing_omissions = self.storage.list_code_omissions(
            CodeOmissionListRequest(
                self.task.task_id,
                missing_build.build_id,
                missing_result.graph.graph_build_id,
                missing_result.graph.graph_sha256,
                256,
            )
        ).items
        self.assertEqual((0, 1), tuple(item.omission_ordinal for item in missing_omissions))
        self.assertTrue(
            all(
                item.reason == "unsupported_syntax"
                and item.start_line is None
                and item.target_sha256 is None
                for item in missing_omissions
            )
        )

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_import_candidates_require_packages_and_real_path_components(self) -> None:
        namespace_snapshot = self._snapshot(
            self._source_file("main.py", "from pkg import mod\n"),
            self._source_file("pkg/mod.py", "value = 1\n"),
        )
        build, result = self._graph(namespace_snapshot)
        namespace_edges = self.storage.list_code_edges(
            CodeEdgeListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items
        namespace_omissions = self.storage.list_code_omissions(
            CodeOmissionListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items
        self.assertFalse(any(item.kind == "imports" for item in namespace_edges))
        self.assertEqual(("unresolved_import",), tuple(item.reason for item in namespace_omissions))

        package_snapshot = self._snapshot(
            self._source_file("main.py", "from pkg import mod\n"),
            self._source_file("pkg/__init__.py", ""),
            self._source_file("pkg/mod.py", "value = 1\n"),
        )
        build, result = self._graph(package_snapshot)
        imports = tuple(
            item
            for item in self.storage.list_code_edges(
                CodeEdgeListRequest(
                    self.task.task_id,
                    build.build_id,
                    result.graph.graph_build_id,
                    result.graph.graph_sha256,
                    256,
                )
            ).items
            if item.kind == "imports"
        )
        self.assertEqual(1, len(imports))
        self.assertEqual(
            NodeRef("file", code_file_id(package_snapshot.manifest_sha256, "pkg/mod.py")),
            imports[0].destination_node,
        )

        dotted_filename_snapshot = self._snapshot(
            self._source_file("foo.bar.py", "value = 1\n"),
            self._source_file("main.py", "import foo.bar\n"),
        )
        build, result = self._graph(dotted_filename_snapshot)
        dotted_edges = self.storage.list_code_edges(
            CodeEdgeListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items
        dotted_omissions = self.storage.list_code_omissions(
            CodeOmissionListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items
        self.assertFalse(any(item.kind == "imports" for item in dotted_edges))
        self.assertEqual(("unresolved_import",), tuple(item.reason for item in dotted_omissions))

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_all_graph_lists_use_durable_keyset_cursors(self) -> None:
        snapshot = self._snapshot(
            self._source_file(
                "a.py",
                "first = 1\nsecond = first\nmissing\nobj.attr()\n",
            )
        )
        build, result = self._graph(snapshot)
        cases = (
            (CodeSymbolListRequest, self.storage.list_code_symbols, "anchor_symbol_sha256"),
            (CodeEdgeListRequest, self.storage.list_code_edges, "anchor_edge_sha256"),
            (CodeOmissionListRequest, self.storage.list_code_omissions, "anchor_omission_sha256"),
        )
        for request_type, operation, anchor_field in cases:
            with self.subTest(request=request_type.__name__):
                first = operation(
                    request_type(
                        self.task.task_id,
                        build.build_id,
                        result.graph.graph_build_id,
                        result.graph.graph_sha256,
                        1,
                    )
                )
                self.assertEqual(1, first.returned_count)
                self.assertIsNotNone(first.next_cursor)
                second = operation(
                    request_type(
                        self.task.task_id,
                        build.build_id,
                        result.graph.graph_build_id,
                        result.graph.graph_sha256,
                        1,
                        first.next_cursor,
                    )
                )
                self.assertEqual(1, second.returned_count)
                cursor = _decode_code_cursor(first.next_cursor)
                cursor[anchor_field] = "0" * 64
                with self.assertRaises(CodeSnapshotError) as raised:
                    operation(
                        request_type(
                            self.task.task_id,
                            build.build_id,
                            result.graph.graph_build_id,
                            result.graph.graph_sha256,
                            1,
                            _encode_code_cursor(cursor),
                        )
                    )
                self.assertEqual(CodeFailureCode.CURSOR_ANCHOR_MISMATCH, raised.exception.code)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_graph_cursor_shape_errors_are_scope_mismatches(self) -> None:
        snapshot = self._snapshot(
            self._source_file(
                "a.py",
                "first = 1\nsecond = first\nmissing\nobj.attr()\n",
            )
        )
        build, result = self._graph(snapshot)
        cases = (
            (
                CodeSymbolListRequest,
                self.storage.list_code_symbols,
                "after_kind",
                "not-a-symbol-kind",
            ),
            (
                CodeSymbolListRequest,
                self.storage.list_code_symbols,
                "after_qualified_name",
                "bad name",
            ),
            (
                CodeEdgeListRequest,
                self.storage.list_code_edges,
                "after_kind",
                [],
            ),
            (
                CodeOmissionListRequest,
                self.storage.list_code_omissions,
                "after_reason",
                "not-an-omission-reason",
            ),
        )
        for request_type, operation, field, invalid in cases:
            with self.subTest(request=request_type.__name__, field=field):
                first = operation(
                    request_type(
                        self.task.task_id,
                        build.build_id,
                        result.graph.graph_build_id,
                        result.graph.graph_sha256,
                        1,
                    )
                )
                self.assertIsNotNone(first.next_cursor)
                cursor = _decode_code_cursor(first.next_cursor)
                cursor[field] = invalid
                with self.assertRaises(CodeSnapshotError) as raised:
                    operation(
                        request_type(
                            self.task.task_id,
                            build.build_id,
                            result.graph.graph_build_id,
                            result.graph.graph_sha256,
                            1,
                            _encode_code_cursor(cursor),
                        )
                    )
                self.assertEqual(CodeFailureCode.CURSOR_SCOPE_MISMATCH, raised.exception.code)

        for request_type, operation in (
            (CodeSymbolListRequest, self.storage.list_code_symbols),
            (CodeEdgeListRequest, self.storage.list_code_edges),
        ):
            with self.subTest(request=request_type.__name__, field="inverted_span"):
                first = operation(
                    request_type(
                        self.task.task_id,
                        build.build_id,
                        result.graph.graph_build_id,
                        result.graph.graph_sha256,
                        1,
                    )
                )
                cursor = _decode_code_cursor(first.next_cursor)
                cursor["after_start_line"] = 2
                cursor["after_start_col_utf8"] = 1
                cursor["after_end_line"] = 1
                cursor["after_end_col_utf8"] = 0
                with self.assertRaises(CodeSnapshotError) as raised:
                    operation(
                        request_type(
                            self.task.task_id,
                            build.build_id,
                            result.graph.graph_build_id,
                            result.graph.graph_sha256,
                            1,
                            _encode_code_cursor(cursor),
                        )
                    )
                self.assertEqual(CodeFailureCode.CURSOR_SCOPE_MISMATCH, raised.exception.code)

        for request_type, operation in (
            (CodeSymbolListRequest, self.storage.list_code_symbols),
            (CodeEdgeListRequest, self.storage.list_code_edges),
            (CodeOmissionListRequest, self.storage.list_code_omissions),
        ):
            with self.subTest(request=request_type.__name__, field="sqlite_int64"):
                first = operation(
                    request_type(
                        self.task.task_id,
                        build.build_id,
                        result.graph.graph_build_id,
                        result.graph.graph_sha256,
                        1,
                    )
                )
                cursor = _decode_code_cursor(first.next_cursor)
                cursor["after_start_line"] = 1
                cursor["after_start_col_utf8"] = 0
                cursor["after_end_line"] = 10**100
                cursor["after_end_col_utf8"] = 0
                with self.assertRaises(CodeSnapshotError) as raised:
                    operation(
                        request_type(
                            self.task.task_id,
                            build.build_id,
                            result.graph.graph_build_id,
                            result.graph.graph_sha256,
                            1,
                            _encode_code_cursor(cursor),
                        )
                    )
                self.assertEqual(
                    CodeFailureCode.CURSOR_SCOPE_MISMATCH,
                    raised.exception.code,
                )
                self.assertIsNone(raised.exception.__cause__)
                self.assertNotIn(str(10**100), str(raised.exception))

        recursive_json = "[" * 1_200 + "]" * 1_200
        recursive_cursor = base64.urlsafe_b64encode(
            recursive_json.encode("ascii")
        ).decode("ascii").rstrip("=")
        with self.assertRaises(CodeSnapshotError) as raised:
            _decode_code_cursor(recursive_cursor)
        self.assertEqual(CodeFailureCode.CURSOR_SCOPE_MISMATCH, raised.exception.code)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_oversized_symbol_cursor_is_a_finite_bound_failure(self) -> None:
        long_name = "a" * 3_000
        snapshot = self._snapshot(
            self._source_file(
                "a.py",
                f"def {long_name}():\n    pass\n",
            )
        )
        build = self._snapshot_build(snapshot)
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    build.build_id,
                    snapshot,
                    self.task.task_id,
                    "codex",
                    "oversized-symbol-cursor",
                )
            )
        self.assertEqual(CodeFailureCode.BOUND_EXCEEDED, raised.exception.code)
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(
                0,
                connection.execute("SELECT count(*) FROM code_graph_builds").fetchone()[0],
            )
            self.assertEqual(
                0,
                connection.execute(
                    "SELECT count(*) FROM harness_events WHERE event_type = 'code.graph_built'"
                ).fetchone()[0],
            )

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_parse_failure_is_atomic(self) -> None:
        source_marker = "PRIVATE_PARSE_MARKER"
        snapshot = self._snapshot(
            self._source_file("broken.py", f"def broken(: # {source_marker}\n")
        )
        build = self._snapshot_build(snapshot)
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    build.build_id,
                    snapshot,
                    self.task.task_id,
                    "codex",
                    "graph-trace",
                )
            )
        self.assertEqual(CodeFailureCode.PARSE_FAILED, raised.exception.code)
        self.assertIsNone(raised.exception.__cause__)
        self.assertIsNone(raised.exception.__context__)
        self.assertNotIn(source_marker, repr(raised.exception))
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(0, connection.execute("SELECT count(*) FROM code_graph_builds").fetchone()[0])
            self.assertEqual(
                0,
                connection.execute(
                    "SELECT count(*) FROM harness_events WHERE event_type = 'code.graph_built'"
                ).fetchone()[0],
            )

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_deep_parser_recursion_is_finite_source_free_and_atomic(self) -> None:
        source_marker = "PRIVATE_RECURSION_MARKER"
        source = "+".join(["x"] * 5_000) + f" # {source_marker}\n"
        snapshot = self._snapshot(self._source_file("deep.py", source))
        build = self._snapshot_build(snapshot)
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    build.build_id,
                    snapshot,
                    self.task.task_id,
                    "codex",
                    "graph-trace",
                )
            )
        self.assertEqual(CodeFailureCode.PARSE_FAILED, raised.exception.code)
        self.assertIsNone(raised.exception.__cause__)
        self.assertIsNone(raised.exception.__context__)
        self.assertNotIn(source_marker, repr(raised.exception))
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(0, connection.execute("SELECT count(*) FROM code_graph_builds").fetchone()[0])
            self.assertEqual(
                0,
                connection.execute(
                    "SELECT count(*) FROM harness_events WHERE event_type = 'code.graph_built'"
                ).fetchone()[0],
            )

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_parse_failure_precedes_snapshot_digest_mismatch(self) -> None:
        stored_snapshot = self._snapshot(
            self._source_file("a.py", "value = 1\n")
        )
        build = self._snapshot_build(stored_snapshot)
        source_marker = "PRIVATE_DIVERGENT_PARSE_MARKER"
        divergent_snapshot = self._snapshot(
            self._source_file("a.py", f"password = SECRET + # {source_marker}\n")
        )
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    build.build_id,
                    divergent_snapshot,
                    self.task.task_id,
                    "codex",
                    "graph-trace",
                )
            )
        self.assertEqual(CodeFailureCode.PARSE_FAILED, raised.exception.code)
        self.assertIsNone(raised.exception.__cause__)
        self.assertIsNone(raised.exception.__context__)
        self.assertNotIn(source_marker, repr(raised.exception))
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(0, connection.execute("SELECT count(*) FROM code_graph_builds").fetchone()[0])

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_changed_valid_source_or_provenance_is_digest_mismatch(self) -> None:
        stored_snapshot = self._snapshot(
            self._source_file("a.py", "value = 1\n", provenance="capture-one")
        )
        build = self._snapshot_build(stored_snapshot)
        divergent = (
            self._snapshot(
                self._source_file("a.py", "value = 2\n", provenance="capture-one")
            ),
            self._snapshot(
                self._source_file("a.py", "value = 1\n", provenance="capture-two")
            ),
        )
        for snapshot in divergent:
            with self.subTest(manifest=snapshot.manifest_sha256):
                with self.assertRaises(CodeSnapshotError) as raised:
                    self.storage.build_code_graph(
                        CodeGraphBuildRequest(
                            build.build_id,
                            snapshot,
                            self.task.task_id,
                            "codex",
                            "changed-input",
                        )
                    )
                self.assertEqual(CodeFailureCode.DIGEST_MISMATCH, raised.exception.code)
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(0, connection.execute("SELECT count(*) FROM code_graph_builds").fetchone()[0])

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_scope_and_digest_precedence(self) -> None:
        snapshot = self._snapshot(self._source_file("a.py", "value = 1\n"))
        build, result = self._graph(snapshot)
        other = TaskStore(self.storage).create_task(
            self.workspace,
            "other",
            "other",
            actor="codex",
            trace_id="other-trace",
        )
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.get_code_graph(
                CodeGraphLookupRequest(
                    other.task_id,
                    build.build_id,
                    result.graph.graph_build_id,
                    "0" * 64,
                )
            )
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, raised.exception.code)
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.get_code_graph(
                CodeGraphLookupRequest(
                    self.task.task_id,
                    build.build_id,
                    result.graph.graph_build_id,
                    "0" * 64,
                )
            )
        self.assertEqual(CodeFailureCode.DIGEST_MISMATCH, raised.exception.code)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_runtime_drift_fails_reopen_before_graph_is_reported_ready(self) -> None:
        snapshot = self._snapshot(self._source_file("a.py", "value = 1\n"))
        self._graph(snapshot)
        self.storage.close()

        drifted = SQLiteStorage(self.database)
        try:
            with patch("harness_gateway.core.code_graph.sys.version_info", (3, 11, 14)):
                with self.assertRaises(MigrationError):
                    drifted.initialize()
        finally:
            drifted.close()

        self.storage = SQLiteStorage(self.database)
        self.storage.initialize()
        self.assertEqual(8, self.storage.schema_version())

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_graph_reads_revalidate_task_workspace_scope(self) -> None:
        snapshot = self._snapshot(self._source_file("a.py", "value = 1\n"))
        build, result = self._graph(snapshot)
        changed_workspace = str((self.root / "changed-workspace").resolve())
        with self.storage._transaction() as transaction:
            transaction.execute(
                "UPDATE tasks SET workspace_root = ? WHERE task_id = ?",
                (changed_workspace, self.task.task_id),
            )
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.get_code_graph(
                CodeGraphLookupRequest(
                    self.task.task_id,
                    build.build_id,
                    result.graph.graph_build_id,
                    result.graph.graph_sha256,
                )
            )
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, raised.exception.code)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_graph_triggers_reject_orphan_omissions_and_invalid_edge_endpoints(self) -> None:
        snapshot = self._snapshot(
            self._source_file(
                "a.py",
                "class Parent:\n"
                "    def child(self):\n"
                "        pass\n"
                "class Other:\n"
                "    pass\n",
            ),
            self._source_file("b.py", "class Foreign:\n    pass\n"),
        )
        build, result = self._graph(snapshot)
        symbols = self.storage.list_code_symbols(
            CodeSymbolListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items
        modules = {item.file_id: item for item in symbols if item.kind == "module"}
        file_a = code_file_id(snapshot.manifest_sha256, "a.py")
        file_b = code_file_id(snapshot.manifest_sha256, "b.py")
        symbol_a = modules[file_a].symbol_id
        symbol_b = modules[file_b].symbol_id
        symbols_by_name = {
            (item.file_id, item.qualified_name): item
            for item in symbols
        }
        parent = symbols_by_name[(file_a, "Parent")]
        child = symbols_by_name[(file_a, "Parent.child")]
        other = symbols_by_name[(file_a, "Other")]
        foreign = symbols_by_name[(file_b, "Foreign")]

        def span(item: CodeSymbol) -> tuple[int, int, int, int]:
            return (
                item.start_line,
                item.start_col_utf8,
                item.end_line,
                item.end_col_utf8,
            )

        valid_omission = (
            result.graph.graph_build_id,
            hashlib.sha256(b"count-omission-id").hexdigest(),
            file_a,
            0,
            "unresolved_reference",
            1,
            0,
            1,
            1,
            hashlib.sha256(b"count-target").hexdigest(),
            hashlib.sha256(b"count-omission-row").hexdigest(),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            with self.storage._transaction() as transaction:
                transaction.execute(
                    """
                    INSERT INTO code_graph_omissions(
                        graph_build_id, omission_id, file_id, omission_ordinal,
                        reason, start_line, start_col_utf8, end_line, end_col_utf8,
                        target_sha256, omission_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    valid_omission,
                )

        valid_edge = (
            result.graph.graph_build_id,
            hashlib.sha256(b"count-edge-id").hexdigest(),
            "imports",
            "file",
            file_a,
            "file",
            file_b,
            file_a,
            1,
            0,
            1,
            0,
            "syntactic",
            hashlib.sha256(b"count-edge-row").hexdigest(),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            with self.storage._transaction() as transaction:
                transaction.execute(
                    """
                    INSERT INTO code_graph_edges(
                        graph_build_id, edge_id, kind, source_node_kind,
                        source_node_id, destination_node_kind,
                        destination_node_id, source_file_id, start_line,
                        start_col_utf8, end_line, end_col_utf8, certainty,
                        edge_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    valid_edge,
                )

        with self.storage._read_transaction() as transaction:
            trigger_row = transaction.execute(
                "SELECT sql FROM sqlite_schema WHERE type = 'trigger' AND name = 'trg_code_graph_builds_no_update'"
            ).fetchone()
        self.assertIsNotNone(trigger_row)
        trigger_sql = trigger_row["sql"]
        self.assertIsInstance(trigger_sql, str)
        with self.storage._transaction() as transaction:
            transaction.execute("DROP TRIGGER trg_code_graph_builds_no_update")
            transaction.execute(
                """
                UPDATE code_graph_builds
                SET edge_count = edge_count + 16,
                    omission_count = omission_count + 4
                WHERE graph_build_id = ?
                """,
                (result.graph.graph_build_id,),
            )

        orphan_file_id = "f" * 64
        invalid_edges = (
            ("contains-kind", "contains", "file", file_a, "file", file_b, file_a, (1, 0, 1, 0)),
            ("imports-kind", "imports", "symbol", symbol_a, "file", file_b, file_a, (1, 0, 1, 0)),
            ("defines-kind", "defines", "file", file_a, "file", file_b, file_a, (1, 0, 1, 0)),
            ("references-kind", "references", "file", file_a, "symbol", symbol_a, file_a, (1, 0, 1, 0)),
            ("inherits-kind", "inherits", "file", file_a, "symbol", parent.symbol_id, file_a, span(parent)),
            (
                "contains-direct-parent",
                "contains",
                "symbol",
                symbol_a,
                "symbol",
                child.symbol_id,
                file_a,
                span(child),
            ),
            (
                "contains-span",
                "contains",
                "symbol",
                symbol_a,
                "symbol",
                parent.symbol_id,
                file_a,
                (parent.start_line, parent.start_col_utf8 + 1, parent.end_line, parent.end_col_utf8),
            ),
            (
                "defines-direct-parent",
                "defines",
                "symbol",
                other.symbol_id,
                "symbol",
                parent.symbol_id,
                file_a,
                span(parent),
            ),
            (
                "defines-span",
                "defines",
                "file",
                file_a,
                "symbol",
                parent.symbol_id,
                file_a,
                (parent.start_line, parent.start_col_utf8 + 1, parent.end_line, parent.end_col_utf8),
            ),
            (
                "references-cross-file",
                "references",
                "symbol",
                parent.symbol_id,
                "symbol",
                foreign.symbol_id,
                file_a,
                span(parent),
            ),
            (
                "references-source-file",
                "references",
                "symbol",
                parent.symbol_id,
                "symbol",
                foreign.symbol_id,
                file_b,
                span(foreign),
            ),
        )
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                with self.storage._transaction() as transaction:
                    transaction.execute(
                        """
                        INSERT INTO code_graph_omissions(
                            graph_build_id, omission_id, file_id, omission_ordinal,
                            reason, start_line, start_col_utf8, end_line, end_col_utf8,
                            target_sha256, omission_sha256
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            result.graph.graph_build_id,
                            hashlib.sha256(b"orphan-omission-id").hexdigest(),
                            orphan_file_id,
                            0,
                            "unresolved_reference",
                            1,
                            0,
                            1,
                            1,
                            hashlib.sha256(b"orphan-target").hexdigest(),
                            hashlib.sha256(b"orphan-omission-row").hexdigest(),
                        ),
                    )

            for ordinal, edge in enumerate(invalid_edges):
                (
                    label,
                    kind,
                    source_kind,
                    source_id,
                    destination_kind,
                    destination_id,
                    source_file_id,
                    edge_span,
                ) = edge
                with self.subTest(label=label, kind=kind, ordinal=ordinal):
                    with self.assertRaises(sqlite3.IntegrityError):
                        with self.storage._transaction() as transaction:
                            transaction.execute(
                                """
                                INSERT INTO code_graph_edges(
                                    graph_build_id, edge_id, kind, source_node_kind,
                                    source_node_id, destination_node_kind,
                                    destination_node_id, source_file_id, start_line,
                                    start_col_utf8, end_line, end_col_utf8, certainty,
                                    edge_sha256
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    result.graph.graph_build_id,
                                    hashlib.sha256(f"invalid-edge-{ordinal}".encode("ascii")).hexdigest(),
                                    kind,
                                    source_kind,
                                    source_id,
                                    destination_kind,
                                    destination_id,
                                    source_file_id,
                                    *edge_span,
                                    "syntactic",
                                    hashlib.sha256(f"invalid-edge-row-{ordinal}".encode("ascii")).hexdigest(),
                                ),
                            )
        finally:
            with self.storage._transaction() as transaction:
                transaction.execute(trigger_sql)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_graph_write_failures_roll_back_event_build_and_all_children(self) -> None:
        hooks = (
            "_insert_event",
            "_code_graph_symbol_insert_order",
            "_verify_code_graph_rows",
            "_code_graph_precommit_fk_check",
        )
        for ordinal, hook_name in enumerate(hooks):
            snapshot = self._snapshot(
                self._source_file(
                    f"rollback-{ordinal}.py",
                    "value = 1\nmissing\n",
                )
            )
            build = self._snapshot_build(snapshot)
            connection = self.storage._require_connection()
            baseline = tuple(
                connection.execute(query).fetchone()[0]
                for query in (
                    "SELECT count(*) FROM harness_events WHERE event_type = 'code.graph_built'",
                    "SELECT count(*) FROM code_graph_builds",
                    "SELECT count(*) FROM code_graph_symbols",
                    "SELECT count(*) FROM code_graph_edges",
                    "SELECT count(*) FROM code_graph_omissions",
                )
            )
            original = getattr(self.storage, hook_name)

            def fail_after_hook(*args, _original=original, **kwargs):
                _original(*args, **kwargs)
                raise CodeSnapshotError(
                    CodeFailureCode.GRAPH_CORRUPTION,
                    "injected V3.1 rollback failure",
                )

            setattr(self.storage, hook_name, fail_after_hook)
            try:
                with self.assertRaises(CodeSnapshotError) as raised:
                    self.storage.build_code_graph(
                        CodeGraphBuildRequest(
                            build.build_id,
                            snapshot,
                            self.task.task_id,
                            "codex",
                            f"rollback-{hook_name}",
                        )
                    )
                self.assertEqual(CodeFailureCode.GRAPH_CORRUPTION, raised.exception.code)
            finally:
                setattr(self.storage, hook_name, original)
            current = tuple(
                connection.execute(query).fetchone()[0]
                for query in (
                    "SELECT count(*) FROM harness_events WHERE event_type = 'code.graph_built'",
                    "SELECT count(*) FROM code_graph_builds",
                    "SELECT count(*) FROM code_graph_symbols",
                    "SELECT count(*) FROM code_graph_edges",
                    "SELECT count(*) FROM code_graph_omissions",
                )
            )
            self.assertEqual(baseline, current, hook_name)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_per_file_symbol_bound_is_triggered_and_reopen_checked(self) -> None:
        snapshot = self._snapshot(self._source_file("a.py", ""))
        _build, result = self._graph(snapshot)
        module = self.storage.list_code_symbols(
            CodeSymbolListRequest(
                self.task.task_id,
                result.graph.snapshot_build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items[0]
        with self.storage._read_transaction() as transaction:
            build_update_sql = transaction.execute(
                "SELECT sql FROM sqlite_schema WHERE name = 'trg_code_graph_builds_no_update'"
            ).fetchone()[0]
            child_guard_sql = transaction.execute(
                "SELECT sql FROM sqlite_schema WHERE name = 'trg_code_graph_child_guard'"
            ).fetchone()[0]
        with self.storage._transaction() as transaction:
            transaction.execute("DROP TRIGGER trg_code_graph_builds_no_update")
            transaction.execute("DROP TRIGGER trg_code_graph_child_guard")
            transaction.execute(
                "UPDATE code_graph_builds SET symbol_count = ? WHERE graph_build_id = ?",
                (MAX_SYMBOLS_PER_FILE + 1, result.graph.graph_build_id),
            )
            transaction.executemany(
                """
                INSERT INTO code_graph_symbols(
                    graph_build_id, symbol_id, file_id, kind, qualified_name,
                    parent_symbol_id, start_line, start_col_utf8, end_line,
                    end_col_utf8, symbol_sha256
                ) VALUES (?, ?, ?, 'assignment_binding', ?, ?, 1, 0, 1, 0, ?)
                """,
                tuple(
                    (
                        result.graph.graph_build_id,
                        f"{ordinal + 1:064x}",
                        module.file_id,
                        f"s{ordinal}",
                        module.symbol_id,
                        f"{ordinal + MAX_SYMBOLS_PER_FILE + 1:064x}",
                    )
                    for ordinal in range(MAX_SYMBOLS_PER_FILE - 1)
                ),
            )
            transaction.execute(child_guard_sql)
        overflow = (
            result.graph.graph_build_id,
            "f" * 64,
            module.file_id,
            "overflow",
            module.symbol_id,
            "e" * 64,
        )
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                with self.storage._transaction() as transaction:
                    transaction.execute(
                        """
                        INSERT INTO code_graph_symbols(
                            graph_build_id, symbol_id, file_id, kind,
                            qualified_name, parent_symbol_id, start_line,
                            start_col_utf8, end_line, end_col_utf8, symbol_sha256
                        ) VALUES (?, ?, ?, 'assignment_binding', ?, ?, 1, 0, 1, 0, ?)
                        """,
                        overflow,
                    )
            with self.storage._transaction() as transaction:
                transaction.execute("DROP TRIGGER trg_code_graph_child_guard")
                transaction.execute(
                    """
                    INSERT INTO code_graph_symbols(
                        graph_build_id, symbol_id, file_id, kind,
                        qualified_name, parent_symbol_id, start_line,
                        start_col_utf8, end_line, end_col_utf8, symbol_sha256
                    ) VALUES (?, ?, ?, 'assignment_binding', ?, ?, 1, 0, 1, 0, ?)
                    """,
                    overflow,
                )
                transaction.execute(child_guard_sql)
        finally:
            with self.storage._read_transaction() as transaction:
                child_exists = transaction.execute(
                    "SELECT 1 FROM sqlite_schema WHERE name = 'trg_code_graph_child_guard'"
                ).fetchone()
            with self.storage._transaction() as transaction:
                if child_exists is None:
                    transaction.execute(child_guard_sql)
                transaction.execute(build_update_sql)
        self.storage.close()
        corrupt = SQLiteStorage(self.database)
        try:
            with self.assertRaises(MigrationError):
                corrupt.initialize()
        finally:
            corrupt.close()

    def test_graph_contracts_reject_invalid_shapes_before_digest_acceptance(self) -> None:
        graph_build_id = str(uuid4())
        file_id = "a" * 64
        symbol_id = "b" * 64
        parent_symbol_id = "c" * 64
        common_symbol = {
            "symbol_id": symbol_id,
            "file_id": file_id,
            "start_line": 1,
            "start_col_utf8": 0,
            "end_line": 1,
            "end_col_utf8": 1,
        }
        invalid_symbols = (
            {"kind": "module", "qualified_name": "not-module", "parent_symbol_id": None},
            {"kind": "module", "qualified_name": "<module>", "parent_symbol_id": parent_symbol_id},
            {"kind": "function", "qualified_name": "function", "parent_symbol_id": None},
            {"kind": "function", "qualified_name": "bad name", "parent_symbol_id": parent_symbol_id},
            {"kind": "function", "qualified_name": "class", "parent_symbol_id": parent_symbol_id},
            {"kind": "function", "qualified_name": "scope.*", "parent_symbol_id": parent_symbol_id},
            {"kind": "import_binding", "qualified_name": "scope.bad name", "parent_symbol_id": parent_symbol_id},
        )
        for invalid in invalid_symbols:
            with self.subTest(symbol=invalid):
                with self.assertRaises(CodeSnapshotError):
                    code_symbol_sha256(**common_symbol, **invalid)

        with self.assertRaises(CodeSnapshotError):
            code_edge_id(
                snapshot_manifest_sha256="d" * 64,
                kind="imports",
                source_node=NodeRef("symbol", symbol_id),
                destination_node=NodeRef("symbol", parent_symbol_id),
                source_file_id=file_id,
                start_line=1,
                start_col_utf8=0,
                end_line=1,
                end_col_utf8=1,
                certainty="syntactic",
            )

        star_digest = code_symbol_sha256(
            **common_symbol,
            kind="import_binding",
            qualified_name="scope.*",
            parent_symbol_id=parent_symbol_id,
        )
        self.assertEqual(64, len(star_digest))

        with self.assertRaises(CodeSnapshotError):
            code_omission_id(
                snapshot_manifest_sha256="d" * 64,
                file_id=file_id,
                omission_ordinal=0,
                reason="unsupported_syntax",
                start_line=1,
                start_col_utf8=0,
                end_line=1,
                end_col_utf8=1,
                target_sha256=None,
            )
        with self.assertRaises(CodeSnapshotError):
            code_omission_id(
                snapshot_manifest_sha256="d" * 64,
                file_id=file_id,
                omission_ordinal=0,
                reason="unresolved_reference",
                start_line=1,
                start_col_utf8=0,
                end_line=1,
                end_col_utf8=1,
                target_sha256=None,
            )

        # Direct row construction must reject the same invalid module shape
        # even if a caller supplies a syntactically valid digest token.
        with self.assertRaises(ValidationError):
            CodeSymbol(
                symbol_id,
                graph_build_id,
                file_id,
                "module",
                "not-module",
                None,
                1,
                0,
                1,
                1,
                "e" * 64,
            )

    def test_graph_child_aggregate_digest_is_exact_ordered_digest_list(self) -> None:
        for ordered in (
            (),
            (
                hashlib.sha256(b"first-row").hexdigest(),
                hashlib.sha256(b"second-row").hexdigest(),
            ),
        ):
            with self.subTest(row_count=len(ordered)):
                expected = hashlib.sha256(
                    json.dumps(
                        list(ordered),
                        ensure_ascii=False,
                        allow_nan=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest()
                self.assertEqual(
                    expected,
                    code_graph_children_sha256(
                        child_kind="symbol",
                        ordered_row_sha256=ordered,
                    ),
                )

    def test_edge_and_omission_result_byte_bounds_are_contractual(self) -> None:
        graph_build_id = str(uuid4())
        source_node = NodeRef("file", "a" * 64)
        destination_node = NodeRef("file", "b" * 64)
        edge_id = code_edge_id(
            snapshot_manifest_sha256="c" * 64,
            kind="imports",
            source_node=source_node,
            destination_node=destination_node,
            source_file_id="a" * 64,
            start_line=1,
            start_col_utf8=0,
            end_line=1,
            end_col_utf8=1,
            certainty="syntactic",
        )
        edge = CodeEdge(
            edge_id,
            graph_build_id,
            "imports",
            source_node,
            destination_node,
            "a" * 64,
            1,
            0,
            1,
            1,
            "syntactic",
            code_edge_sha256(
                edge_id=edge_id,
                kind="imports",
                source_node=source_node,
                destination_node=destination_node,
                source_file_id="a" * 64,
                start_line=1,
                start_col_utf8=0,
                end_line=1,
                end_col_utf8=1,
                certainty="syntactic",
            ),
        )
        target_sha256 = hashlib.sha256(b"missing").hexdigest()
        omission_id = code_omission_id(
            snapshot_manifest_sha256="c" * 64,
            file_id="a" * 64,
            omission_ordinal=0,
            reason="unresolved_reference",
            start_line=1,
            start_col_utf8=0,
            end_line=1,
            end_col_utf8=1,
            target_sha256=target_sha256,
        )
        omission = CodeGraphOmission(
            omission_id,
            graph_build_id,
            "a" * 64,
            0,
            "unresolved_reference",
            1,
            0,
            1,
            1,
            target_sha256,
            code_omission_sha256(
                omission_id=omission_id,
                file_id="a" * 64,
                omission_ordinal=0,
                reason="unresolved_reference",
                start_line=1,
                start_col_utf8=0,
                end_line=1,
                end_col_utf8=1,
                target_sha256=target_sha256,
            ),
        )
        edge_digest = code_edge_list_result_sha256((edge,), None, 1)
        omission_digest = code_omission_list_result_sha256((omission,), None, 1)

        with patch("harness_gateway.core.contracts.MAX_LOOKUP_BYTES", 1):
            with self.assertRaises(CodeSnapshotError) as raised:
                code_edge_list_result_sha256((edge,), None, 1)
            self.assertEqual(CodeFailureCode.BOUND_EXCEEDED, raised.exception.code)
            with self.assertRaises(CodeSnapshotError) as raised:
                code_omission_list_result_sha256((omission,), None, 1)
            self.assertEqual(CodeFailureCode.BOUND_EXCEEDED, raised.exception.code)
            with self.assertRaises((ValidationError, CodeSnapshotError)):
                CodeEdgeListResult((edge,), None, 1, edge_digest)
            with self.assertRaises((ValidationError, CodeSnapshotError)):
                CodeOmissionListResult((omission,), None, 1, omission_digest)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_no_span_unsupported_syntax_omissions_are_not_deduplicated(self) -> None:
        snapshot = self._snapshot(self._source_file("a.py", "first\nsecond\n"))
        build = self._snapshot_build(snapshot)
        injected = ast.Module(
            body=[
                ast.Expr(value=ast.Name(id="same", ctx=ast.Load())),
                ast.Expr(value=ast.Name(id="same", ctx=ast.Load())),
            ],
            type_ignores=[],
        )
        with patch("harness_gateway.core.code_graph.ast.parse", return_value=injected):
            result = self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    build.build_id,
                    snapshot,
                    self.task.task_id,
                    "codex",
                    "graph-trace",
                )
            )
        omissions = self.storage.list_code_omissions(
            CodeOmissionListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                256,
            )
        ).items
        self.assertEqual((0, 1), tuple(item.omission_ordinal for item in omissions))
        self.assertTrue(all(item.reason == "unsupported_syntax" for item in omissions))
        self.assertTrue(all(item.start_line is None and item.target_sha256 is None for item in omissions))
        self.assertNotEqual(omissions[0].omission_id, omissions[1].omission_id)

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_nullable_omission_cursor_is_null_first_and_durable(self) -> None:
        snapshot = self._snapshot(self._source_file("a.py", "spanned\nno_span\n"))
        build = self._snapshot_build(snapshot)
        spanned = ast.Name(id="spanned", ctx=ast.Load())
        spanned.lineno = 1
        spanned.col_offset = 0
        spanned.end_lineno = 1
        spanned.end_col_offset = 7
        injected = ast.Module(
            body=[
                ast.Expr(value=spanned),
                ast.Expr(value=ast.Name(id="no_span", ctx=ast.Load())),
            ],
            type_ignores=[],
        )
        with patch("harness_gateway.core.code_graph.ast.parse", return_value=injected):
            result = self.storage.build_code_graph(
                CodeGraphBuildRequest(
                    build.build_id,
                    snapshot,
                    self.task.task_id,
                    "codex",
                    "nullable-cursor",
                )
            )
        first = self.storage.list_code_omissions(
            CodeOmissionListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                1,
            )
        )
        self.assertEqual((1,), tuple(item.omission_ordinal for item in first.items))
        self.assertIsNone(first.items[0].start_line)
        cursor = _decode_code_cursor(first.next_cursor)
        self.assertFalse(cursor["after_span_present"])
        self.assertIsNone(cursor["after_start_line"])
        self.assertFalse(cursor["after_target_present"])
        self.assertIsNone(cursor["after_target_sha256"])
        second = self.storage.list_code_omissions(
            CodeOmissionListRequest(
                self.task.task_id,
                build.build_id,
                result.graph.graph_build_id,
                result.graph.graph_sha256,
                1,
                first.next_cursor,
            )
        )
        self.assertEqual((0,), tuple(item.omission_ordinal for item in second.items))
        self.assertEqual((1, 0, 1, 7), (
            second.items[0].start_line,
            second.items[0].start_col_utf8,
            second.items[0].end_line,
            second.items[0].end_col_utf8,
        ))

    def test_schema5_to_6_upgrade_rolls_back_and_retries_cleanly(self) -> None:
        self.storage.close()
        database = self.root / "migration" / "harness.db"
        migration_directory = self.root / "migrations"
        migration_directory.mkdir()
        for version in range(1, 6):
            source = next(MIGRATIONS.glob(f"{version:04d}_*.sql"))
            shutil.copyfile(source, migration_directory / source.name)
        schema5 = SQLiteStorage(database, migration_directory=migration_directory)
        schema5.initialize()
        self.assertEqual(5, schema5.schema_version())
        schema5.close()
        shutil.copyfile(
            MIGRATIONS / "0006_code_graph.sql",
            migration_directory / "0006_code_graph.sql",
        )
        original = SQLiteStorage._execute_sql_script

        def fail_after_ddl(connection: sqlite3.Connection, script: str) -> None:
            original(connection, script)
            raise sqlite3.OperationalError("injected migration failure")

        failed = SQLiteStorage(database, migration_directory=migration_directory)
        with patch.object(SQLiteStorage, "_execute_sql_script", side_effect=fail_after_ddl):
            with self.assertRaises(MigrationError):
                failed.initialize()
        with closing(sqlite3.connect(database)) as connection:
            self.assertEqual(5, connection.execute("SELECT max(version) FROM schema_migrations").fetchone()[0])
            self.assertEqual(
                0,
                connection.execute(
                    "SELECT count(*) FROM sqlite_schema WHERE name GLOB 'code_graph_*'"
                ).fetchone()[0],
            )
        retried = SQLiteStorage(database, migration_directory=migration_directory)
        retried.initialize()
        self.assertEqual(6, retried.schema_version())
        retried.close()

    @unittest.skipUnless(EXACT_RUNTIME, "positive graph parsing requires CPython 3.11.15")
    def test_schema_trigger_loss_and_child_digest_corruption_fail_reopen(self) -> None:
        snapshot = self._snapshot(self._source_file("a.py", "value = 1\n"))
        self._graph(snapshot)
        self.storage.close()

        with closing(sqlite3.connect(self.database)) as connection:
            omission_trigger = connection.execute(
                "SELECT sql FROM sqlite_schema WHERE type = 'trigger' AND name = 'trg_code_graph_omission_guard'"
            ).fetchone()[0]
            edge_update_trigger = connection.execute(
                "SELECT sql FROM sqlite_schema WHERE type = 'trigger' AND name = 'trg_code_graph_edges_no_update'"
            ).fetchone()[0]
            build_update_trigger = connection.execute(
                "SELECT sql FROM sqlite_schema WHERE type = 'trigger' AND name = 'trg_code_graph_builds_no_update'"
            ).fetchone()[0]
            edge_row = connection.execute(
                "SELECT edge_id, edge_sha256 FROM code_graph_edges ORDER BY rowid LIMIT 1"
            ).fetchone()
            connection.execute("DROP TRIGGER trg_code_graph_omission_guard")
            connection.commit()
        missing_trigger = SQLiteStorage(self.database)
        try:
            with self.assertRaises(MigrationError):
                missing_trigger.initialize()
        finally:
            missing_trigger.close()

        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(omission_trigger)
            connection.execute("DROP TRIGGER trg_code_graph_edges_no_update")
            connection.execute(
                """
                UPDATE code_graph_edges SET edge_sha256 = ?
                WHERE rowid = (SELECT min(rowid) FROM code_graph_edges)
                """,
                ("0" * 64,),
            )
            connection.execute(edge_update_trigger)
            connection.commit()
        corrupt = SQLiteStorage(self.database)
        try:
            with self.assertRaises(MigrationError):
                corrupt.initialize()
        finally:
            corrupt.close()

        nested_payload = "[" * 1_200 + "0" + "]" * 1_200
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("DROP TRIGGER trg_code_graph_edges_no_update")
            connection.execute(
                "UPDATE code_graph_edges SET edge_sha256 = ? WHERE edge_id = ?",
                (edge_row[1], edge_row[0]),
            )
            connection.execute(edge_update_trigger)
            connection.execute("DROP TRIGGER trg_code_graph_builds_no_update")
            connection.execute(
                """
                UPDATE code_graph_builds
                SET audit_payload_json = ?, audit_payload_sha256 = ?
                """,
                (
                    nested_payload,
                    hashlib.sha256(nested_payload.encode("utf-8")).hexdigest(),
                ),
            )
            connection.execute(build_update_trigger)
            connection.commit()
        recursive_corrupt = SQLiteStorage(self.database)
        with self.assertRaises(MigrationError) as raised:
            recursive_corrupt.initialize()
        self.assertNotIn("maximum recursion", str(raised.exception).lower())
        self.assertIsNone(recursive_corrupt._connection)
        recursive_corrupt.close()


if __name__ == "__main__":
    unittest.main()
