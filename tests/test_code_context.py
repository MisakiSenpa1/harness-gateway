from __future__ import annotations

import hashlib
import json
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
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import harness_gateway.core as public_core
from harness_gateway.core.contracts import (
    CODE_CONTEXT_FACT_SCHEMA_VERSION,
    CODE_CONTEXT_PACKET_SCHEMA_VERSION,
    CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
    MAX_CONTEXT_BYTES,
    MAX_CONTEXT_CANDIDATES,
    MAX_CONTEXT_ITEMS,
    CodeContextCandidate,
    CodeContextKind,
    CodeContextOmission,
    CodeContextOmissionReason,
    CodeContextPacket,
    CodeContextRequest,
    CodeEdgeListRequest,
    CodeFailureCode,
    CodeFileFact,
    CodeGraphBuildRequest,
    CodeSnapshotCreateRequest,
    CodeSnapshotError,
    CodeSourceFile,
    CodeSourceSnapshot,
    CodeSymbolListRequest,
    CodeSymbol,
    ImpactAnalysisRequest,
    ImpactResult,
    NodeRef,
    ValidationError,
    code_context_omission_sha256,
    code_context_span_id,
    code_file_id,
    code_symbol_sha256,
    code_source_snapshot_sha256,
    impact_result_sha256,
)
from harness_gateway.core.tasks import TaskStore
from harness_gateway.core.code_context import prepare_code_context
from harness_gateway.storage import SQLiteStorage


EXACT_RUNTIME = (
    sys.implementation.name == "cpython"
    and sys.version_info[:3] == (3, 11, 15)
)


class CodeContextContractTests(unittest.TestCase):
    def test_public_boundary_and_frozen_constants(self) -> None:
        for name in (
            "CodeContextRequest",
            "CodeContextCandidate",
            "CodeContextItem",
            "CodeContextOmission",
            "CodeContextPacket",
            "CodeContextKind",
            "CodeContextOmissionReason",
            "CODE_CONTEXT_PACKET_SCHEMA_VERSION",
            "CODE_CONTEXT_FACT_SCHEMA_VERSION",
            "MAX_CONTEXT_CANDIDATES",
            "MAX_CONTEXT_ITEMS",
            "MAX_CONTEXT_BYTES",
            "code_context_span_id",
            "code_context_omission_sha256",
        ):
            self.assertTrue(hasattr(public_core, name), name)
        self.assertEqual(1, CODE_CONTEXT_PACKET_SCHEMA_VERSION)
        self.assertEqual(1, CODE_CONTEXT_FACT_SCHEMA_VERSION)
        self.assertEqual((10_000, 256, 262_144), (
            MAX_CONTEXT_CANDIDATES,
            MAX_CONTEXT_ITEMS,
            MAX_CONTEXT_BYTES,
        ))

    def test_request_xor_order_binding_and_context_limits(self) -> None:
        task_id = str(uuid4())
        graph_id = str(uuid4())
        graph_sha256 = "f" * 64
        roots = (
            NodeRef("symbol", "b" * 64),
            NodeRef("file", "a" * 64),
        )
        explicit = ("1" * 64, "2" * 64)
        request = CodeContextRequest(
            task_id,
            graph_id,
            graph_sha256,
            roots,
            None,
            explicit,
            MAX_CONTEXT_ITEMS,
            MAX_CONTEXT_BYTES,
        )
        self.assertEqual(roots, request.roots)
        self.assertEqual(explicit, request.explicit_symbol_ids)

        for impact_result, explicit_symbol_ids in ((None, None), (object(), ())):
            with self.subTest(impact_result=impact_result), self.assertRaises(CodeSnapshotError) as raised:
                CodeContextRequest(
                    task_id,
                    graph_id,
                    graph_sha256,
                    roots,
                    impact_result,
                    explicit_symbol_ids,
                    1,
                    1,
                )
            self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, raised.exception.code)

        with self.assertRaises(CodeSnapshotError) as unsorted:
            CodeContextRequest(
                task_id,
                graph_id,
                graph_sha256,
                roots,
                None,
                tuple(reversed(explicit)),
                1,
                1,
            )
        self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, unsorted.exception.code)

        for max_items, max_bytes in ((0, 1), (MAX_CONTEXT_ITEMS + 1, 1), (1, 0), (1, MAX_CONTEXT_BYTES + 1)):
            with self.subTest(max_items=max_items, max_bytes=max_bytes), self.assertRaises(CodeSnapshotError) as raised:
                CodeContextRequest(
                    task_id,
                    graph_id,
                    graph_sha256,
                    roots,
                    None,
                    (),
                    max_items,
                    max_bytes,
                )
            self.assertEqual(CodeFailureCode.CONTEXT_LIMIT, raised.exception.code)

        empty_result_sha = impact_result_sha256(
            operation_task_id=task_id,
            graph_build_id=graph_id,
            graph_sha256=graph_sha256,
            roots=(roots[0],),
            direction="forward",
            edge_kinds=("contains",),
            max_depth=1,
            max_nodes=1,
            max_edges=1,
            visited_nodes=(),
            traversed_edges=(),
            omissions=(),
            candidate_count=0,
        )
        empty_result = ImpactResult(
            task_id,
            graph_id,
            graph_sha256,
            (roots[0],),
            "forward",
            ("contains",),
            1,
            1,
            1,
            (),
            (),
            (),
            0,
            empty_result_sha,
        )
        with self.assertRaises(CodeSnapshotError) as mismatch:
            CodeContextRequest(
                task_id,
                graph_id,
                graph_sha256,
                roots,
                empty_result,
                None,
                1,
                1,
            )
        self.assertEqual(CodeFailureCode.IMPACT_RESULT_MISMATCH, mismatch.exception.code)

    def test_tuple_bounds_precede_subclass_iteration(self) -> None:
        class ExplodingTuple(tuple):
            def __len__(self):
                return 1

            def __iter__(self):
                raise AssertionError("oversized tuple must not be iterated")

        task_id = str(uuid4())
        graph_id = str(uuid4())
        with self.assertRaises(CodeSnapshotError) as roots_overflow:
            CodeContextRequest(
                task_id,
                graph_id,
                "a" * 64,
                ExplodingTuple((None,) * (MAX_CONTEXT_CANDIDATES + 1)),
                None,
                (),
                1,
                1,
            )
        self.assertEqual(CodeFailureCode.CONTEXT_LIMIT, roots_overflow.exception.code)

        with self.assertRaises(CodeSnapshotError) as explicit_overflow:
            CodeContextRequest(
                task_id,
                graph_id,
                "a" * 64,
                (NodeRef("file", "b" * 64),),
                None,
                ExplodingTuple((None,) * (MAX_CONTEXT_CANDIDATES + 1)),
                1,
                1,
            )
        self.assertEqual(CodeFailureCode.CONTEXT_LIMIT, explicit_overflow.exception.code)

    def test_candidate_tags_span_identity_and_nullability(self) -> None:
        file_node = NodeRef("file", "a" * 64)
        candidate = CodeContextCandidate(
            "file_node",
            file_node,
            0,
            "file_node",
            "file",
            "pkg/a.py",
            None,
            None,
            None,
            None,
            "b" * 64,
        )
        self.assertEqual(file_node, candidate.candidate_id)
        span_id = code_context_span_id(
            file_id="c" * 64,
            start_line=1,
            start_col_utf8=0,
            end_line=2,
            end_col_utf8=3,
        )
        expected = hashlib.sha256(
            b'{"end_col_utf8":3,"end_line":2,"file_id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","start_col_utf8":0,"start_line":1}'
        ).hexdigest()
        self.assertEqual(expected, span_id)
        with self.assertRaises(ValidationError):
            CodeContextCandidate(
                "file_node",
                file_node,
                0,
                "file_node",
                "file",
                "pkg/a.py",
                1,
                0,
                1,
                1,
                "b" * 64,
            )
        with self.assertRaises(ValidationError):
            CodeContextCandidate(
                "symbol",
                file_node,
                0,
                "symbol",
                "file",
                "pkg/a.py",
                1,
                0,
                1,
                1,
                "b" * 64,
            )
        with self.assertRaises(CodeSnapshotError) as helper_mismatch:
            code_context_omission_sha256(
                reason="item_limit",
                first_candidate_kind="symbol",
                first_candidate_id=file_node,
                first_candidate_ordinal=0,
                omitted_count=1,
            )
        self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, helper_mismatch.exception.code)
        with self.assertRaises(ValidationError):
            CodeContextOmission(
                "item_limit",
                "symbol",
                file_node,
                0,
                1,
                "c" * 64,
            )

    def test_materialized_candidate_cap_counts_root_plus_optional_symbol(self) -> None:
        task_id = str(uuid4())
        graph_id = str(uuid4())
        snapshot_id = str(uuid4())
        files = tuple(
            CodeFileFact(
                snapshot_id,
                ordinal,
                f"{ordinal:064x}",
                f"f{ordinal:05d}.py",
                "python",
                None,
                0,
                "a" * 64,
                "b" * 64,
            )
            for ordinal in range(MAX_CONTEXT_CANDIDATES)
        )
        symbol_id = "f" * 64
        symbol_sha256 = code_symbol_sha256(
            symbol_id=symbol_id,
            file_id=files[0].file_id,
            kind="module",
            qualified_name="<module>",
            parent_symbol_id=None,
            start_line=1,
            start_col_utf8=0,
            end_line=1,
            end_col_utf8=0,
        )
        symbol = CodeSymbol(
            symbol_id,
            graph_id,
            files[0].file_id,
            "module",
            "<module>",
            None,
            1,
            0,
            1,
            0,
            symbol_sha256,
        )
        request = CodeContextRequest(
            task_id,
            graph_id,
            "e" * 64,
            tuple(NodeRef("file", item.file_id) for item in files),
            None,
            (symbol_id,),
            MAX_CONTEXT_ITEMS,
            MAX_CONTEXT_BYTES,
        )
        with self.assertRaises(CodeSnapshotError) as raised:
            prepare_code_context(
                request,
                files=files,
                symbols=(symbol,),
                edges=(),
            )
        self.assertEqual(CodeFailureCode.CONTEXT_LIMIT, raised.exception.code)


@unittest.skipUnless(EXACT_RUNTIME, "code-context fixtures require exact CPython 3.11.15")
class CodeContextStorageTests(unittest.TestCase):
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
            "context task",
            "mechanical bounded code context",
            actor="codex",
            trace_id="task-trace",
        )
        self.workspace_root_sha256 = hashlib.sha256(
            self.task.workspace_root.encode("utf-8")
        ).hexdigest()
        self.snapshot, self.snapshot_build, self.graph = self._build_graph()
        self.symbols = self.storage.list_code_symbols(
            CodeSymbolListRequest(
                self.task.task_id,
                self.snapshot_build.build_id,
                self.graph.graph_build_id,
                self.graph.graph_sha256,
                256,
            )
        ).items
        self.edges = self.storage.list_code_edges(
            CodeEdgeListRequest(
                self.task.task_id,
                self.snapshot_build.build_id,
                self.graph.graph_build_id,
                self.graph.graph_sha256,
                256,
            )
        ).items
        self.file_ids = {
            path: code_file_id(self.snapshot.manifest_sha256, path)
            for path in ("pkg/__init__.py", "pkg/base.py", "pkg/main.py")
        }

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary_directory.cleanup()

    @staticmethod
    def _source_file(path: str, text: str) -> CodeSourceFile:
        source_bytes = text.encode("utf-8")
        return CodeSourceFile(
            path,
            len(source_bytes),
            hashlib.sha256(source_bytes).hexdigest(),
            "python",
            None,
            source_bytes,
        )

    def _build_graph(self):
        files = tuple(
            sorted(
                (
                    self._source_file("pkg/__init__.py", ""),
                    self._source_file(
                        "pkg/base.py",
                        "import pkg.main\nclass Base:\n    pass\n",
                    ),
                    self._source_file(
                        "pkg/main.py",
                        "import pkg.base\nvalue = 1\nclass Worker:\n"
                        "    def method(self):\n        return value\n",
                    ),
                ),
                key=lambda item: item.path_posix.encode("utf-8"),
            )
        )
        snapshot_sha256 = code_source_snapshot_sha256(
            project_id="gateway",
            operation_task_id=self.task.task_id,
            workspace_root_sha256=self.workspace_root_sha256,
            capture_provenance="desktop-codex",
            parser_profile_id=CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
            files=files,
        )
        snapshot = CodeSourceSnapshot(
            "gateway",
            self.task.task_id,
            self.workspace_root_sha256,
            "desktop-codex",
            CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
            files,
            snapshot_sha256,
        )
        snapshot_build = self.storage.create_code_snapshot(
            CodeSnapshotCreateRequest(snapshot, "codex", "snapshot-trace")
        ).build
        graph = self.storage.build_code_graph(
            CodeGraphBuildRequest(
                snapshot_build.build_id,
                snapshot,
                self.task.task_id,
                "codex",
                "graph-trace",
            )
        ).graph
        return snapshot, snapshot_build, graph

    def _symbol(self, qualified_name: str):
        return next(item for item in self.symbols if item.qualified_name == qualified_name)

    def _explicit_request(
        self,
        *,
        roots: tuple[NodeRef, ...] | None = None,
        symbol_ids: tuple[str, ...] = (),
        max_items: int = MAX_CONTEXT_ITEMS,
        max_bytes: int = MAX_CONTEXT_BYTES,
        operation_task_id: str | None = None,
        graph_build_id: str | None = None,
        graph_sha256: str | None = None,
    ) -> CodeContextRequest:
        return CodeContextRequest(
            self.task.task_id if operation_task_id is None else operation_task_id,
            self.graph.graph_build_id if graph_build_id is None else graph_build_id,
            self.graph.graph_sha256 if graph_sha256 is None else graph_sha256,
            roots
            if roots is not None
            else (NodeRef("file", self.file_ids["pkg/main.py"]),),
            None,
            tuple(sorted(symbol_ids)),
            max_items,
            max_bytes,
        )

    def _database_dump(self) -> str:
        with closing(sqlite3.connect(self.database)) as connection:
            return "\n".join(connection.iterdump())

    def test_explicit_selection_exact_wire_digest_repeat_and_read_only(self) -> None:
        worker = self._symbol("Worker")
        request = self._explicit_request(symbol_ids=(worker.symbol_id,))
        before = self._database_dump()
        first = self.storage.build_code_context(request)
        second = self.storage.build_code_context(request)
        after = self._database_dump()
        self.assertEqual(before, after)
        self.assertEqual(first, second)
        self.assertEqual(first.byte_count, len(first.canonical_json.encode("utf-8")))

        packet_value = json.loads(first.canonical_json)
        digest_value = dict(packet_value)
        packet_sha256 = digest_value.pop("packet_sha256")
        unsigned_json = json.dumps(
            digest_value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        self.assertEqual(packet_sha256, hashlib.sha256(unsigned_json.encode("utf-8")).hexdigest())
        self.assertEqual(first.item_count, first.candidate_count)
        self.assertEqual((), first.omissions)
        self.assertEqual("root", first.items[0].item_kind)
        self.assertEqual("symbol", first.items[1].item_kind)

        node_keys = {
            "item_kind", "node_kind", "node_id", "file_path", "start_line",
            "start_col_utf8", "end_line", "end_col_utf8", "fact_json", "fact_sha256",
        }
        relationship_keys = {
            "item_kind", "edge_id", "source_node", "destination_node", "file_path",
            "start_line", "start_col_utf8", "end_line", "end_col_utf8",
            "fact_json", "fact_sha256",
        }
        span_keys = {
            "item_kind", "file_id", "file_path", "start_line", "start_col_utf8",
            "end_line", "end_col_utf8", "fact_json", "fact_sha256",
        }
        for item_value in packet_value["items"]:
            expected = (
                relationship_keys
                if item_value["item_kind"] == "relationship"
                else span_keys
                if item_value["item_kind"] == "file_span"
                else node_keys
            )
            self.assertEqual(expected, set(item_value))
            fact_json = item_value["fact_json"]
            self.assertEqual(item_value["fact_sha256"], hashlib.sha256(fact_json.encode("utf-8")).hexdigest())
            fact = json.loads(fact_json)
            self.assertEqual(item_value["item_kind"], fact["fact_type"])
            self.assertEqual(CODE_CONTEXT_FACT_SCHEMA_VERSION, fact["fact_schema_version"])
            if item_value["item_kind"] == "relationship":
                self.assertEqual("none", fact["direction"])
                self.assertEqual(item_value["source_node"], fact["persisted_source_node"])
                self.assertEqual(item_value["destination_node"], fact["persisted_destination_node"])

    def test_explicit_root_wins_and_roots_do_not_infer_relationships(self) -> None:
        worker = self._symbol("Worker")
        worker_root = NodeRef("symbol", worker.symbol_id)
        selected = self.storage.build_code_context(
            self._explicit_request(
                roots=(worker_root,),
                symbol_ids=(worker.symbol_id,),
            )
        )
        node_items = [item for item in selected.items if item.item_kind in {"root", "symbol", "file_node"}]
        self.assertEqual(1, len(node_items))
        self.assertEqual("root", node_items[0].item_kind)
        self.assertTrue(any(item.item_kind == "relationship" for item in selected.items))

        root_only = self.storage.build_code_context(
            self._explicit_request(roots=(worker_root,), symbol_ids=())
        )
        self.assertEqual(["root", "file_span"], [item.item_kind for item in root_only.items])

    def test_explicit_symbols_follow_persisted_graph_order(self) -> None:
        selected_symbols = (self._symbol("Worker"), self._symbol("Base"))
        selected_ids = tuple(sorted(item.symbol_id for item in selected_symbols))
        packet = self.storage.build_code_context(
            self._explicit_request(symbol_ids=selected_ids)
        )
        actual_ids = tuple(
            item.node_id for item in packet.items if item.item_kind == "symbol"
        )
        expected_ids = tuple(
            item.symbol_id for item in self.symbols if item.symbol_id in set(selected_ids)
        )
        self.assertEqual(expected_ids, actual_ids)

    def test_impact_replay_forward_reverse_and_persisted_orientation(self) -> None:
        main = NodeRef("file", self.file_ids["pkg/main.py"])
        forward = self.storage.analyze_code_impact(
            ImpactAnalysisRequest(
                self.task.task_id,
                self.graph.graph_build_id,
                self.graph.graph_sha256,
                (main,),
                "forward",
                ("imports",),
                8,
                32,
                32,
            )
        )
        forward_packet = self.storage.build_code_context(
            CodeContextRequest(
                self.task.task_id,
                self.graph.graph_build_id,
                self.graph.graph_sha256,
                forward.roots,
                forward,
                None,
                MAX_CONTEXT_ITEMS,
                MAX_CONTEXT_BYTES,
            )
        )
        self.assertEqual("file_node", forward_packet.items[1].item_kind)
        self.assertTrue(any(item.item_kind == "relationship" for item in forward_packet.items))

        reverse = self.storage.analyze_code_impact(
            ImpactAnalysisRequest(
                self.task.task_id,
                self.graph.graph_build_id,
                self.graph.graph_sha256,
                (main,),
                "reverse",
                ("imports",),
                1,
                32,
                32,
            )
        )
        reverse_packet = self.storage.build_code_context(
            CodeContextRequest(
                self.task.task_id,
                self.graph.graph_build_id,
                self.graph.graph_sha256,
                reverse.roots,
                reverse,
                None,
                MAX_CONTEXT_ITEMS,
                MAX_CONTEXT_BYTES,
            )
        )
        relationship = next(item for item in reverse_packet.items if item.item_kind == "relationship")
        fact = json.loads(relationship.fact_json)
        self.assertEqual("reverse", fact["direction"])
        self.assertEqual(relationship.source_node.node_id, fact["persisted_source_node"]["node_id"])
        self.assertEqual(relationship.destination_node.node_id, fact["persisted_destination_node"]["node_id"])
        self.assertEqual(relationship.destination_node.node_id, fact["traversal_from"]["node_id"])
        self.assertEqual(relationship.source_node.node_id, fact["traversal_to"]["node_id"])

    def test_complete_impact_replay_rejects_valid_but_forged_result(self) -> None:
        root = NodeRef("file", self.file_ids["pkg/main.py"])
        digest = impact_result_sha256(
            operation_task_id=self.task.task_id,
            graph_build_id=self.graph.graph_build_id,
            graph_sha256=self.graph.graph_sha256,
            roots=(root,),
            direction="forward",
            edge_kinds=("imports",),
            max_depth=8,
            max_nodes=32,
            max_edges=32,
            visited_nodes=(),
            traversed_edges=(),
            omissions=(),
            candidate_count=0,
        )
        forged = ImpactResult(
            self.task.task_id,
            self.graph.graph_build_id,
            self.graph.graph_sha256,
            (root,),
            "forward",
            ("imports",),
            8,
            32,
            32,
            (),
            (),
            (),
            0,
            digest,
        )
        request = CodeContextRequest(
            self.task.task_id,
            self.graph.graph_build_id,
            self.graph.graph_sha256,
            (root,),
            forged,
            None,
            MAX_CONTEXT_ITEMS,
            MAX_CONTEXT_BYTES,
        )
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.build_code_context(request)
        self.assertEqual(CodeFailureCode.IMPACT_RESULT_MISMATCH, raised.exception.code)

    def test_prefix_item_byte_precedence_and_mandatory_failures(self) -> None:
        worker = self._symbol("Worker")
        base_request = self._explicit_request(symbol_ids=(worker.symbol_id,))
        full = self.storage.build_code_context(base_request)
        self.assertGreater(full.candidate_count, 1)

        item_limited = self.storage.build_code_context(
            self._explicit_request(symbol_ids=(worker.symbol_id,), max_items=1)
        )
        self.assertEqual(1, item_limited.item_count)
        self.assertEqual(CodeContextOmissionReason.ITEM_LIMIT.value, item_limited.omissions[0].reason)
        self.assertEqual(1, item_limited.omissions[0].first_candidate_ordinal)
        self.assertEqual(full.candidate_count - 1, item_limited.omissions[0].omitted_count)

        collision = self.storage.build_code_context(
            self._explicit_request(
                symbol_ids=(worker.symbol_id,),
                max_items=1,
                max_bytes=item_limited.byte_count,
            )
        )
        self.assertEqual(CodeContextOmissionReason.ITEM_LIMIT.value, collision.omissions[0].reason)

        byte_limited = self.storage.build_code_context(
            self._explicit_request(
                symbol_ids=(worker.symbol_id,),
                max_items=MAX_CONTEXT_ITEMS,
                max_bytes=item_limited.byte_count,
            )
        )
        self.assertEqual(1, byte_limited.item_count)
        self.assertEqual(CodeContextOmissionReason.BYTE_LIMIT.value, byte_limited.omissions[0].reason)
        self.assertEqual(item_limited.byte_count, byte_limited.byte_count)

        roots = (
            NodeRef("file", self.file_ids["pkg/main.py"]),
            NodeRef("file", self.file_ids["pkg/base.py"]),
        )
        with self.assertRaises(CodeSnapshotError) as mandatory_items:
            self.storage.build_code_context(
                self._explicit_request(roots=roots, max_items=1)
            )
        self.assertEqual(CodeFailureCode.MANDATORY_ROOT_LIMIT, mandatory_items.exception.code)

        with self.assertRaises(CodeSnapshotError) as mandatory_bytes:
            self.storage.build_code_context(
                self._explicit_request(max_bytes=1)
            )
        self.assertEqual(CodeFailureCode.MANDATORY_ROOT_LIMIT, mandatory_bytes.exception.code)

    def test_every_item_prefix_and_matching_byte_threshold(self) -> None:
        worker = self._symbol("Worker")
        full = self.storage.build_code_context(
            self._explicit_request(symbol_ids=(worker.symbol_id,))
        )
        for prefix_count in range(1, full.candidate_count):
            with self.subTest(prefix_count=prefix_count):
                item_limited = self.storage.build_code_context(
                    self._explicit_request(
                        symbol_ids=(worker.symbol_id,),
                        max_items=prefix_count,
                    )
                )
                self.assertEqual(prefix_count, item_limited.item_count)
                self.assertEqual("item_limit", item_limited.omissions[0].reason)
                self.assertEqual(
                    item_limited.byte_count,
                    len(item_limited.canonical_json.encode("utf-8")),
                )
                byte_limited = self.storage.build_code_context(
                    self._explicit_request(
                        symbol_ids=(worker.symbol_id,),
                        max_bytes=item_limited.byte_count,
                    )
                )
                self.assertEqual(prefix_count, byte_limited.item_count)
                self.assertEqual("byte_limit", byte_limited.omissions[0].reason)
                self.assertEqual(item_limited.byte_count, byte_limited.byte_count)

    def test_packet_factory_bounds_precede_tuple_subclass_iteration(self) -> None:
        class ExplodingTuple(tuple):
            def __len__(self):
                return 1

            def __iter__(self):
                raise AssertionError("oversized tuple must not be iterated")

        worker = self._symbol("Worker")
        packet = self.storage.build_code_context(
            self._explicit_request(symbol_ids=(worker.symbol_id,), max_items=1)
        )
        with self.assertRaises(ValidationError):
            CodeContextPacket.create(
                graph_build_id=packet.graph_build_id,
                operation_task_id=packet.operation_task_id,
                graph_sha256=packet.graph_sha256,
                roots=ExplodingTuple(packet.roots * (MAX_CONTEXT_CANDIDATES + 1)),
                items=packet.items,
                candidate_count=packet.candidate_count,
                omissions=packet.omissions,
            )
        with self.assertRaises(ValidationError):
            CodeContextPacket.create(
                graph_build_id=packet.graph_build_id,
                operation_task_id=packet.operation_task_id,
                graph_sha256=packet.graph_sha256,
                roots=packet.roots,
                items=ExplodingTuple(packet.items * (MAX_CONTEXT_ITEMS + 1)),
                candidate_count=MAX_CONTEXT_ITEMS + 1,
                omissions=packet.omissions,
            )
        with self.assertRaises(ValidationError):
            CodeContextPacket.create(
                graph_build_id=packet.graph_build_id,
                operation_task_id=packet.operation_task_id,
                graph_sha256=packet.graph_sha256,
                roots=packet.roots,
                items=packet.items,
                candidate_count=packet.candidate_count,
                omissions=ExplodingTuple(packet.omissions * 2),
            )

    def test_scope_digest_missing_runtime_and_corruption_failures(self) -> None:
        with self.assertRaises(CodeSnapshotError) as digest:
            self.storage.build_code_context(
                self._explicit_request(graph_sha256="0" * 64)
            )
        self.assertEqual(CodeFailureCode.DIGEST_MISMATCH, digest.exception.code)

        other_workspace = self.root / "other"
        other_workspace.mkdir()
        other_task = TaskStore(self.storage).create_task(
            other_workspace,
            "other",
            "foreign graph scope",
            actor="codex",
            trace_id="other-trace",
        )
        with self.assertRaises(CodeSnapshotError) as scope:
            self.storage.build_code_context(
                self._explicit_request(operation_task_id=other_task.task_id)
            )
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, scope.exception.code)

        with self.assertRaises(CodeSnapshotError) as missing:
            self.storage.build_code_context(
                self._explicit_request(graph_build_id=str(uuid4()))
            )
        self.assertEqual(CodeFailureCode.GRAPH_BUILD_NOT_FOUND, missing.exception.code)

        with patch("harness_gateway.core.code_graph.sys.version_info", (3, 11, 14)):
            with self.assertRaises(CodeSnapshotError) as runtime:
                self.storage.build_code_context(
                    self._explicit_request(graph_build_id=str(uuid4()))
                )
        self.assertEqual(CodeFailureCode.PARSER_RUNTIME_MISMATCH, runtime.exception.code)

        with closing(sqlite3.connect(self.database)) as connection:
            trigger_sql = connection.execute(
                "SELECT sql FROM sqlite_schema WHERE name = 'trg_code_graph_edges_no_update'"
            ).fetchone()[0]
            connection.execute("DROP TRIGGER trg_code_graph_edges_no_update")
            connection.execute(
                "UPDATE code_graph_edges SET edge_sha256 = ? WHERE graph_build_id = ?",
                ("0" * 64, self.graph.graph_build_id),
            )
            connection.execute(trigger_sql)
            connection.commit()
        with self.assertRaises(CodeSnapshotError) as corruption:
            self.storage.build_code_context(self._explicit_request())
        self.assertEqual(CodeFailureCode.GRAPH_CORRUPTION, corruption.exception.code)

    def test_explicit_absent_symbol_is_finite_scope_failure(self) -> None:
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.build_code_context(
                self._explicit_request(symbol_ids=("f" * 64,))
            )
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, raised.exception.code)


if __name__ == "__main__":
    unittest.main()
