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
    CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
    MAX_IMPACT_DEPTH,
    MAX_IMPACT_EDGES,
    MAX_IMPACT_NODES,
    MAX_IMPACT_ROOTS,
    CodeEdgeListRequest,
    CodeFailureCode,
    CodeGraphBuildRequest,
    CodeSnapshotCreateRequest,
    CodeSnapshotError,
    CodeSourceFile,
    CodeSourceSnapshot,
    ImpactAnalysisRequest,
    ImpactCandidate,
    ImpactCandidateKind,
    ImpactDirection,
    ImpactEdgeVisit,
    ImpactOmission,
    ImpactOmissionReason,
    ImpactResult,
    NodeRef,
    ValidationError,
    code_file_id,
    code_source_snapshot_sha256,
    impact_omission_sha256,
    impact_result_sha256,
)
from harness_gateway.core.tasks import TaskStore
from harness_gateway.storage import SQLiteStorage


EXACT_RUNTIME = (
    sys.implementation.name == "cpython"
    and sys.version_info[:3] == (3, 11, 15)
)


class CodeImpactContractTests(unittest.TestCase):
    @staticmethod
    def _omission(reason: str, candidate: ImpactCandidate, count: int = 1) -> ImpactOmission:
        return ImpactOmission(
            reason,
            candidate,
            count,
            impact_omission_sha256(
                reason=reason,
                first_candidate=candidate,
                omitted_count=count,
            ),
        )

    @staticmethod
    def _result(
        *,
        roots: tuple[NodeRef, ...],
        visited_nodes: tuple[ImpactCandidate, ...] = (),
        traversed_edges: tuple[ImpactEdgeVisit, ...] = (),
        omissions: tuple[ImpactOmission, ...] = (),
        max_depth: int = 4,
        max_nodes: int = 16,
        max_edges: int = 16,
    ) -> ImpactResult:
        operation_task_id = str(uuid4())
        graph_build_id = str(uuid4())
        graph_sha256 = "f" * 64
        candidate_count = (
            len(visited_nodes)
            + len(traversed_edges)
            + sum(item.omitted_count for item in omissions)
        )
        result_sha256 = impact_result_sha256(
            operation_task_id=operation_task_id,
            graph_build_id=graph_build_id,
            graph_sha256=graph_sha256,
            roots=roots,
            direction="forward",
            edge_kinds=("contains",),
            max_depth=max_depth,
            max_nodes=max_nodes,
            max_edges=max_edges,
            visited_nodes=visited_nodes,
            traversed_edges=traversed_edges,
            omissions=omissions,
            candidate_count=candidate_count,
        )
        return ImpactResult(
            operation_task_id,
            graph_build_id,
            graph_sha256,
            roots,
            "forward",
            ("contains",),
            max_depth,
            max_nodes,
            max_edges,
            visited_nodes,
            traversed_edges,
            omissions,
            candidate_count,
            result_sha256,
        )

    def test_public_boundary_and_frozen_bounds(self) -> None:
        for name in (
            "ImpactAnalysisRequest",
            "ImpactCandidate",
            "ImpactEdgeVisit",
            "ImpactOmission",
            "ImpactResult",
            "MAX_IMPACT_DEPTH",
            "MAX_IMPACT_NODES",
            "MAX_IMPACT_EDGES",
            "MAX_IMPACT_ROOTS",
            "impact_omission_sha256",
            "impact_result_sha256",
        ):
            self.assertTrue(hasattr(public_core, name), name)
        self.assertFalse(hasattr(public_core, "CodeContextPacket"))
        self.assertEqual((256, 10_000, 20_000, 256), (
            MAX_IMPACT_DEPTH,
            MAX_IMPACT_NODES,
            MAX_IMPACT_EDGES,
            MAX_IMPACT_ROOTS,
        ))

    def test_request_canonicalization_and_limit_failures(self) -> None:
        task_id = str(uuid4())
        graph_id = str(uuid4())
        roots = (NodeRef("symbol", "b" * 64), NodeRef("file", "a" * 64))
        request = ImpactAnalysisRequest(
            task_id,
            graph_id,
            "c" * 64,
            roots,
            ImpactDirection.REVERSE.value,
            ("references", "contains"),
            MAX_IMPACT_DEPTH,
            MAX_IMPACT_NODES,
            MAX_IMPACT_EDGES,
        )
        self.assertEqual(("file", "symbol"), tuple(root.node_kind for root in request.roots))
        self.assertEqual(("contains", "references"), request.edge_kinds)

        with self.assertRaises(CodeSnapshotError) as duplicate:
            ImpactAnalysisRequest(
                task_id, graph_id, "c" * 64,
                (roots[0], roots[0]), "forward", ("contains",), 1, 2, 1,
            )
        self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, duplicate.exception.code)

        for values in (
            (-1, 1, 1),
            (MAX_IMPACT_DEPTH + 1, 1, 1),
            (0, 0, 1),
            (0, 1, MAX_IMPACT_EDGES + 1),
        ):
            with self.subTest(values=values), self.assertRaises(CodeSnapshotError) as raised:
                ImpactAnalysisRequest(
                    task_id, graph_id, "c" * 64,
                    (roots[0],), "forward", ("contains",), *values,
                )
            self.assertEqual(CodeFailureCode.IMPACT_LIMIT, raised.exception.code)

        with self.assertRaises(CodeSnapshotError) as roots_overflow:
            ImpactAnalysisRequest(
                task_id,
                graph_id,
                "c" * 64,
                tuple(NodeRef("symbol", f"{index:064x}") for index in range(MAX_IMPACT_ROOTS + 1)),
                "forward",
                ("contains",),
                1,
                MAX_IMPACT_NODES,
                1,
            )
        self.assertEqual(CodeFailureCode.IMPACT_LIMIT, roots_overflow.exception.code)

        with self.assertRaises(CodeSnapshotError) as mandatory_roots:
            ImpactAnalysisRequest(
                task_id, graph_id, "c" * 64, roots,
                "forward", ("contains",), 1, 1, 1,
            )
        self.assertEqual(CodeFailureCode.IMPACT_LIMIT, mandatory_roots.exception.code)

    def test_request_bounds_precede_item_iteration(self) -> None:
        class ExplodingTuple(tuple):
            def __len__(self):
                return 1

            def __iter__(self):
                raise AssertionError("oversized tuple must not be iterated")

        task_id = str(uuid4())
        graph_id = str(uuid4())
        with self.assertRaises(CodeSnapshotError) as roots_overflow:
            ImpactAnalysisRequest(
                task_id,
                graph_id,
                "c" * 64,
                ExplodingTuple((None,) * (MAX_IMPACT_ROOTS + 1)),
                "forward",
                ("contains",),
                1,
                MAX_IMPACT_NODES,
                1,
            )
        self.assertEqual(CodeFailureCode.IMPACT_LIMIT, roots_overflow.exception.code)

        with self.assertRaises(CodeSnapshotError) as edge_kind_overflow:
            ImpactAnalysisRequest(
                task_id,
                graph_id,
                "c" * 64,
                (NodeRef("file", "a" * 64),),
                "forward",
                ExplodingTuple(("contains",) * 6),
                1,
                1,
                1,
            )
        self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, edge_kind_overflow.exception.code)

        sanitized = ImpactAnalysisRequest(
            task_id,
            graph_id,
            "c" * 64,
            ExplodingTuple((NodeRef("file", "a" * 64),)),
            "forward",
            ExplodingTuple(("contains",)),
            1,
            1,
            1,
        )
        self.assertIs(type(sanitized.roots), tuple)
        self.assertIs(type(sanitized.edge_kinds), tuple)

    def test_result_bounds_precede_tuple_subclass_iteration(self) -> None:
        class ExplodingTuple(tuple):
            def __len__(self):
                return 0

            def __iter__(self):
                raise AssertionError("oversized result tuple must not be iterated")

        root = NodeRef("file", "a" * 64)
        child = NodeRef("symbol", "b" * 64)
        visited = ExplodingTuple((ImpactCandidate("node", child, 1),))
        with self.assertRaises(CodeSnapshotError) as hash_overflow:
            impact_result_sha256(
                operation_task_id=str(uuid4()),
                graph_build_id=str(uuid4()),
                graph_sha256="c" * 64,
                roots=(root,),
                direction="forward",
                edge_kinds=("contains",),
                max_depth=1,
                max_nodes=1,
                max_edges=1,
                visited_nodes=visited,
                traversed_edges=(),
                omissions=(),
                candidate_count=1,
            )
        self.assertEqual(CodeFailureCode.INVALID_SNAPSHOT, hash_overflow.exception.code)

        with self.assertRaises(ValidationError):
            ImpactResult(
                str(uuid4()),
                str(uuid4()),
                "c" * 64,
                (root,),
                "forward",
                ("contains",),
                1,
                1,
                1,
                visited,
                (),
                (),
                1,
                "d" * 64,
            )

        traversed = ExplodingTuple((
            ImpactEdgeVisit("d" * 64, root, child, 0),
            ImpactEdgeVisit("e" * 64, root, child, 0),
        ))
        with self.assertRaises(CodeSnapshotError) as traversed_hash_overflow:
            impact_result_sha256(
                operation_task_id=str(uuid4()), graph_build_id=str(uuid4()),
                graph_sha256="c" * 64, roots=(root,), direction="forward",
                edge_kinds=("contains",), max_depth=1, max_nodes=1,
                max_edges=1, visited_nodes=(), traversed_edges=traversed,
                omissions=(), candidate_count=2,
            )
        self.assertEqual(
            CodeFailureCode.INVALID_SNAPSHOT,
            traversed_hash_overflow.exception.code,
        )
        with self.assertRaises(ValidationError):
            ImpactResult(
                str(uuid4()), str(uuid4()), "c" * 64, (root,), "forward",
                ("contains",), 1, 1, 1, (), traversed, (), 2, "f" * 64,
            )

        omissions = ExplodingTuple((None, None, None, None))
        with self.assertRaises(CodeSnapshotError) as omission_hash_overflow:
            impact_result_sha256(
                operation_task_id=str(uuid4()), graph_build_id=str(uuid4()),
                graph_sha256="c" * 64, roots=(root,), direction="forward",
                edge_kinds=("contains",), max_depth=1, max_nodes=1,
                max_edges=1, visited_nodes=(), traversed_edges=(),
                omissions=omissions, candidate_count=4,
            )
        self.assertEqual(
            CodeFailureCode.INVALID_SNAPSHOT,
            omission_hash_overflow.exception.code,
        )
        with self.assertRaises(ValidationError):
            ImpactResult(
                str(uuid4()), str(uuid4()), "c" * 64, (root,), "forward",
                ("contains",), 1, 1, 1, (), (), omissions, 4, "f" * 64,
            )

    def test_result_requires_destination_closure_and_minimum_depth(self) -> None:
        root = NodeRef("file", "a" * 64)
        child_b = NodeRef("symbol", "b" * 64)
        child_c = NodeRef("symbol", "c" * 64)

        with self.assertRaises(ValidationError):
            self._result(
                roots=(root,),
                traversed_edges=(ImpactEdgeVisit("d" * 64, root, child_b, 0),),
                max_depth=1,
                max_nodes=2,
                max_edges=1,
            )

        with self.assertRaises(ValidationError):
            self._result(
                roots=(root,),
                visited_nodes=(
                    ImpactCandidate("node", child_c, 1),
                    ImpactCandidate("node", child_b, 2),
                ),
                traversed_edges=(
                    ImpactEdgeVisit("d" * 64, root, child_b, 0),
                    ImpactEdgeVisit("e" * 64, root, child_c, 0),
                    ImpactEdgeVisit("f" * 64, child_c, child_b, 1),
                ),
                max_depth=2,
                max_nodes=3,
                max_edges=3,
            )

        missing_b = ImpactCandidate("node", child_b, 1)
        missing_c = ImpactCandidate("node", child_c, 1)
        traversed = (
            ImpactEdgeVisit("d" * 64, root, child_b, 0),
            ImpactEdgeVisit("e" * 64, root, child_c, 0),
        )
        with self.assertRaises(ValidationError):
            self._result(
                roots=(root,),
                traversed_edges=traversed,
                omissions=(self._omission("node_limit", missing_b, 1),),
                max_depth=1,
                max_nodes=1,
                max_edges=2,
            )
        with self.assertRaises(ValidationError):
            self._result(
                roots=(root,),
                traversed_edges=traversed,
                omissions=(self._omission("node_limit", missing_c, 2),),
                max_depth=1,
                max_nodes=1,
                max_edges=2,
            )

        accepted = self._result(
            roots=(root,),
            traversed_edges=traversed,
            omissions=(self._omission("node_limit", missing_b, 2),),
            max_depth=1,
            max_nodes=1,
            max_edges=2,
        )
        self.assertEqual(4, accepted.candidate_count)

    def test_result_rejects_noncanonical_sources_and_unconnected_nodes(self) -> None:
        root_a = NodeRef("file", "a" * 64)
        root_b = NodeRef("file", "b" * 64)
        child_c = NodeRef("symbol", "c" * 64)
        child_d = NodeRef("symbol", "d" * 64)
        visited = (
            ImpactCandidate("node", child_c, 1),
            ImpactCandidate("node", child_d, 1),
        )
        reversed_source_groups = (
            ImpactEdgeVisit("e" * 64, root_b, child_d, 0),
            ImpactEdgeVisit("f" * 64, root_a, child_c, 0),
        )
        with self.assertRaises(ValidationError):
            self._result(
                roots=(root_a, root_b),
                visited_nodes=visited,
                traversed_edges=reversed_source_groups,
                max_depth=1,
                max_nodes=4,
                max_edges=2,
            )

        unconnected = (ImpactCandidate("node", child_c, 1),)
        with self.assertRaises(ValidationError):
            self._result(
                roots=(root_a,),
                visited_nodes=unconnected,
                traversed_edges=(ImpactEdgeVisit("e" * 64, root_a, child_d, 0),),
                max_depth=1,
                max_nodes=2,
                max_edges=1,
            )

        grandchild = NodeRef("symbol", "e" * 64)
        with self.assertRaises(ValidationError):
            self._result(
                roots=(root_a,),
                visited_nodes=(
                    ImpactCandidate("node", child_c, 1),
                    ImpactCandidate("node", grandchild, 2),
                ),
                traversed_edges=(
                    ImpactEdgeVisit("d" * 64, root_a, child_c, 0),
                    ImpactEdgeVisit("e" * 64, child_c, grandchild, 0),
                ),
                max_depth=2,
                max_nodes=3,
                max_edges=2,
            )

    def test_result_rejects_unsaturated_or_invalid_omissions(self) -> None:
        root = NodeRef("file", "a" * 64)
        child = NodeRef("symbol", "b" * 64)
        edge_candidate = ImpactCandidate("edge", "c" * 64, 1)
        unsaturated_edge = self._omission("edge_limit", edge_candidate)
        with self.assertRaises(ValidationError):
            self._result(
                roots=(root,),
                omissions=(unsaturated_edge,),
                max_depth=1,
                max_nodes=1,
                max_edges=2,
            )

        node_candidate = ImpactCandidate("node", child, 1)
        unsaturated_node = self._omission("node_limit", node_candidate)
        with self.assertRaises(ValidationError):
            self._result(
                roots=(root,),
                traversed_edges=(ImpactEdgeVisit("d" * 64, root, child, 0),),
                omissions=(unsaturated_node,),
                max_depth=1,
                max_nodes=2,
                max_edges=1,
            )

        wrong_depth = self._omission("depth_limit", edge_candidate)
        with self.assertRaises(ValidationError):
            self._result(
                roots=(root,),
                omissions=(wrong_depth,),
                max_depth=1,
                max_nodes=1,
                max_edges=1,
            )

    def test_runtime_mismatch_precedes_missing_graph(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            workspace = root / "workspace"
            workspace.mkdir()
            storage = SQLiteStorage(root / "runtime" / "harness.db")
            try:
                storage.initialize()
                task = TaskStore(storage).create_task(
                    workspace,
                    "impact runtime precedence",
                    "missing graph follows the exact parser runtime gate",
                    actor="codex",
                    trace_id="runtime-precedence",
                )
                request = ImpactAnalysisRequest(
                    task.task_id,
                    str(uuid4()),
                    "0" * 64,
                    (NodeRef("file", "a" * 64),),
                    "forward",
                    ("contains",),
                    1,
                    1,
                    1,
                )
                with patch("harness_gateway.core.code_graph.sys.version_info", (3, 11, 14)):
                    with self.assertRaises(CodeSnapshotError) as raised:
                        storage.analyze_code_impact(request)
                self.assertEqual(CodeFailureCode.PARSER_RUNTIME_MISMATCH, raised.exception.code)
            finally:
                storage.close()

    def test_candidate_tagged_identity(self) -> None:
        node = NodeRef("file", "a" * 64)
        self.assertEqual(node, ImpactCandidate("node", node, 1).candidate_id)
        self.assertEqual("b" * 64, ImpactCandidate("edge", "b" * 64, 1).candidate_id)
        with self.assertRaises(Exception):
            ImpactCandidate(ImpactCandidateKind.NODE.value, "b" * 64, 1)
        with self.assertRaises(Exception):
            ImpactCandidate(ImpactCandidateKind.EDGE.value, node, 1)


@unittest.skipUnless(EXACT_RUNTIME, "impact fixtures require exact CPython 3.11.15 graph build")
class CodeImpactStorageTests(unittest.TestCase):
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
            "impact task",
            "bounded deterministic impact traversal",
            actor="codex",
            trace_id="task-trace",
        )
        self.workspace_root_sha256 = hashlib.sha256(
            self.task.workspace_root.encode("utf-8")
        ).hexdigest()
        self.snapshot, self.snapshot_build, self.graph, self.edges = self._build_graph()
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
        edges = self.storage.list_code_edges(
            CodeEdgeListRequest(
                self.task.task_id,
                snapshot_build.build_id,
                graph.graph_build_id,
                graph.graph_sha256,
                256,
            )
        ).items
        return snapshot, snapshot_build, graph, edges

    def _request(
        self,
        root: NodeRef,
        *,
        direction: str = "forward",
        edge_kinds: tuple[str, ...] = ("imports",),
        max_depth: int = 8,
        max_nodes: int = 32,
        max_edges: int = 32,
        operation_task_id: str | None = None,
        graph_build_id: str | None = None,
        graph_sha256: str | None = None,
    ) -> ImpactAnalysisRequest:
        return ImpactAnalysisRequest(
            self.task.task_id if operation_task_id is None else operation_task_id,
            self.graph.graph_build_id if graph_build_id is None else graph_build_id,
            self.graph.graph_sha256 if graph_sha256 is None else graph_sha256,
            (root,),
            direction,
            edge_kinds,
            max_depth,
            max_nodes,
            max_edges,
        )

    def test_forward_reverse_cycles_and_exact_orientation(self) -> None:
        main = NodeRef("file", self.file_ids["pkg/main.py"])
        base = NodeRef("file", self.file_ids["pkg/base.py"])
        forward = self.storage.analyze_code_impact(self._request(main))
        self.assertEqual((base,), tuple(item.candidate_id for item in forward.visited_nodes))
        self.assertEqual(2, len(forward.traversed_edges))
        self.assertEqual(3, forward.candidate_count)
        self.assertEqual((), forward.omissions)
        self.assertEqual((main, base), (
            forward.traversed_edges[0].traversal_from,
            forward.traversed_edges[0].traversal_to,
        ))

        reverse = self.storage.analyze_code_impact(
            self._request(base, direction=ImpactDirection.REVERSE.value)
        )
        self.assertEqual((main,), tuple(item.candidate_id for item in reverse.visited_nodes))
        self.assertEqual(2, len(reverse.traversed_edges))
        self.assertEqual((base, main), (
            reverse.traversed_edges[0].traversal_from,
            reverse.traversed_edges[0].traversal_to,
        ))
        persisted = {edge.edge_id: edge for edge in self.edges}
        for visit in reverse.traversed_edges:
            edge = persisted[visit.edge_id]
            self.assertEqual(edge.destination_node, visit.traversal_from)
            self.assertEqual(edge.source_node, visit.traversal_to)

    def test_multiple_roots_and_reverse_incoming_edge_order(self) -> None:
        main = NodeRef("file", self.file_ids["pkg/main.py"])
        base = NodeRef("file", self.file_ids["pkg/base.py"])
        multiple = self.storage.analyze_code_impact(
            ImpactAnalysisRequest(
                self.task.task_id,
                self.graph.graph_build_id,
                self.graph.graph_sha256,
                (main, base),
                "forward",
                ("imports",),
                8,
                2,
                8,
            )
        )
        self.assertEqual((), multiple.visited_nodes)
        self.assertEqual(2, len(multiple.traversed_edges))
        self.assertEqual(2, multiple.candidate_count)

        worker_edges = tuple(
            edge for edge in self.edges
            if edge.destination_node.node_kind == "symbol"
            and edge.kind in {"contains", "defines"}
            and edge.source_file_id == self.file_ids["pkg/main.py"]
        )
        worker_destination = next(
            edge.destination_node
            for edge in worker_edges
            if edge.kind == "defines"
            and any(
                other.kind == "contains" and other.destination_node == edge.destination_node
                for other in worker_edges
            )
        )
        reverse = self.storage.analyze_code_impact(
            self._request(
                worker_destination,
                direction="reverse",
                edge_kinds=("defines", "contains"),
                max_depth=1,
            )
        )
        persisted = {edge.edge_id: edge for edge in self.edges}
        kinds = tuple(persisted[visit.edge_id].kind for visit in reverse.traversed_edges)
        self.assertEqual(tuple(sorted(kinds)), kinds)
        self.assertEqual(("contains", "defines"), kinds)

    def test_depth_edge_node_limits_and_fixed_omission_order(self) -> None:
        main = NodeRef("file", self.file_ids["pkg/main.py"])

        depth = self.storage.analyze_code_impact(
            self._request(main, max_depth=0, max_nodes=1, max_edges=1)
        )
        self.assertEqual((), depth.visited_nodes)
        self.assertEqual((), depth.traversed_edges)
        self.assertEqual(1, depth.candidate_count)
        self.assertEqual(("depth_limit",), tuple(item.reason for item in depth.omissions))
        self.assertEqual("edge", depth.omissions[0].first_candidate.candidate_kind)

        boundary = self.storage.analyze_code_impact(
            self._request(main, max_depth=1)
        )
        self.assertEqual(1, len(boundary.visited_nodes))
        self.assertEqual(1, len(boundary.traversed_edges))
        self.assertEqual(3, boundary.candidate_count)
        self.assertEqual(("depth_limit",), tuple(item.reason for item in boundary.omissions))
        self.assertEqual(2, boundary.omissions[0].first_candidate.depth)

        edge = self.storage.analyze_code_impact(
            self._request(main, max_edges=1)
        )
        self.assertEqual(("edge_limit",), tuple(item.reason for item in edge.omissions))
        self.assertEqual(3, edge.candidate_count)

        node = self.storage.analyze_code_impact(
            self._request(main, max_nodes=1)
        )
        self.assertEqual((), node.visited_nodes)
        self.assertEqual(1, len(node.traversed_edges))
        self.assertEqual(("node_limit",), tuple(item.reason for item in node.omissions))
        self.assertEqual("node", node.omissions[0].first_candidate.candidate_kind)

        compound = self.storage.analyze_code_impact(
            self._request(
                main,
                edge_kinds=("contains", "imports"),
                max_depth=1,
                max_nodes=1,
                max_edges=1,
            )
        )
        self.assertEqual(
            (ImpactOmissionReason.EDGE_LIMIT.value, ImpactOmissionReason.NODE_LIMIT.value),
            tuple(item.reason for item in compound.omissions),
        )
        self.assertEqual(("edge", "node"), tuple(
            item.first_candidate.candidate_kind for item in compound.omissions
        ))

    def test_allowlist_candidate_dedup_and_repeat_digest_parity(self) -> None:
        main = NodeRef("file", self.file_ids["pkg/main.py"])
        imports_only = self.storage.analyze_code_impact(self._request(main))
        contains_only = self.storage.analyze_code_impact(
            self._request(main, edge_kinds=("contains",), max_depth=2)
        )
        self.assertTrue(all(
            next(edge.kind for edge in self.edges if edge.edge_id == visit.edge_id) == "imports"
            for visit in imports_only.traversed_edges
        ))
        self.assertTrue(all(
            next(edge.kind for edge in self.edges if edge.edge_id == visit.edge_id) == "contains"
            for visit in contains_only.traversed_edges
        ))
        node_ids = [item.candidate_id for item in contains_only.visited_nodes]
        self.assertEqual(len(set(node_ids)), len(node_ids))

        repeated = self.storage.analyze_code_impact(self._request(main))
        self.assertEqual(imports_only, repeated)
        self.assertEqual(
            imports_only.result_sha256,
            impact_result_sha256(
                operation_task_id=imports_only.operation_task_id,
                graph_build_id=imports_only.graph_build_id,
                graph_sha256=imports_only.graph_sha256,
                roots=imports_only.roots,
                direction=imports_only.direction,
                edge_kinds=imports_only.edge_kinds,
                max_depth=imports_only.max_depth,
                max_nodes=imports_only.max_nodes,
                max_edges=imports_only.max_edges,
                visited_nodes=imports_only.visited_nodes,
                traversed_edges=imports_only.traversed_edges,
                omissions=imports_only.omissions,
                candidate_count=imports_only.candidate_count,
            ),
        )

        value = {
            "candidate_count": imports_only.candidate_count,
            "direction": imports_only.direction,
            "edge_kinds": list(imports_only.edge_kinds),
            "graph_build_id": imports_only.graph_build_id,
            "graph_sha256": imports_only.graph_sha256,
            "max_depth": imports_only.max_depth,
            "max_edges": imports_only.max_edges,
            "max_nodes": imports_only.max_nodes,
            "omissions": [],
            "operation_task_id": imports_only.operation_task_id,
            "roots": [
                {"node_id": root.node_id, "node_kind": root.node_kind}
                for root in imports_only.roots
            ],
            "traversed_edges": [
                {
                    "edge_id": visit.edge_id,
                    "source_depth": visit.source_depth,
                    "traversal_from": {
                        "node_id": visit.traversal_from.node_id,
                        "node_kind": visit.traversal_from.node_kind,
                    },
                    "traversal_to": {
                        "node_id": visit.traversal_to.node_id,
                        "node_kind": visit.traversal_to.node_kind,
                    },
                }
                for visit in imports_only.traversed_edges
            ],
            "visited_nodes": [
                {
                    "candidate_id": {
                        "node_id": item.candidate_id.node_id,
                        "node_kind": item.candidate_id.node_kind,
                    },
                    "candidate_kind": item.candidate_kind,
                    "depth": item.depth,
                }
                for item in imports_only.visited_nodes
            ],
        }
        manual = hashlib.sha256(json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        self.assertEqual(manual, imports_only.result_sha256)

        newer_files = (self._source_file("other.py", "class Newer:\n    pass\n"),)
        newer_sha256 = code_source_snapshot_sha256(
            project_id="gateway",
            operation_task_id=self.task.task_id,
            workspace_root_sha256=self.workspace_root_sha256,
            capture_provenance="desktop-codex-newer",
            parser_profile_id=CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
            files=newer_files,
        )
        newer_snapshot = CodeSourceSnapshot(
            "gateway",
            self.task.task_id,
            self.workspace_root_sha256,
            "desktop-codex-newer",
            CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
            newer_files,
            newer_sha256,
        )
        newer_build = self.storage.create_code_snapshot(
            CodeSnapshotCreateRequest(newer_snapshot, "codex", "newer-snapshot")
        ).build
        self.storage.build_code_graph(
            CodeGraphBuildRequest(
                newer_build.build_id,
                newer_snapshot,
                self.task.task_id,
                "codex",
                "newer-graph",
            )
        )
        self.assertEqual(
            imports_only,
            self.storage.analyze_code_impact(self._request(main)),
        )

    def test_exact_scope_digest_root_and_absent_build_failures(self) -> None:
        main = NodeRef("file", self.file_ids["pkg/main.py"])
        foreign_workspace = self.root / "foreign"
        foreign_workspace.mkdir()
        foreign_task = TaskStore(self.storage).create_task(
            foreign_workspace,
            "foreign",
            "foreign scope",
            actor="codex",
            trace_id="foreign-trace",
        )
        cases = (
            (self._request(main, operation_task_id=foreign_task.task_id), CodeFailureCode.INVALID_SCOPE),
            (self._request(main, graph_sha256="0" * 64), CodeFailureCode.DIGEST_MISMATCH),
            (self._request(main, graph_build_id=str(uuid4())), CodeFailureCode.GRAPH_BUILD_NOT_FOUND),
            (self._request(NodeRef("symbol", "f" * 64)), CodeFailureCode.INVALID_SCOPE),
        )
        for request, expected in cases:
            with self.subTest(expected=expected), self.assertRaises(CodeSnapshotError) as raised:
                self.storage.analyze_code_impact(request)
            self.assertEqual(expected, raised.exception.code)

        with patch("harness_gateway.core.code_graph.sys.version_info", (3, 11, 14)):
            with self.assertRaises(CodeSnapshotError) as foreign_scope:
                self.storage.analyze_code_impact(
                    self._request(main, operation_task_id=foreign_task.task_id)
                )
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, foreign_scope.exception.code)

        missing_task = self._request(
            main,
            operation_task_id=str(uuid4()),
            graph_build_id=str(uuid4()),
        )
        with self.assertRaises(CodeSnapshotError) as missing_task_failure:
            self.storage.analyze_code_impact(missing_task)
        self.assertEqual(CodeFailureCode.INVALID_SCOPE, missing_task_failure.exception.code)

    def test_graph_corruption_is_detected_before_traversal(self) -> None:
        main = NodeRef("file", self.file_ids["pkg/main.py"])
        with self.storage._transaction() as transaction:
            transaction.execute("DROP TRIGGER trg_code_graph_edges_no_update")
            transaction.execute(
                """
                UPDATE code_graph_edges SET edge_sha256 = ?
                WHERE graph_build_id = ? AND rowid = (
                    SELECT min(rowid) FROM code_graph_edges WHERE graph_build_id = ?
                )
                """,
                ("0" * 64, self.graph.graph_build_id, self.graph.graph_build_id),
            )
        with self.assertRaises(CodeSnapshotError) as raised:
            self.storage.analyze_code_impact(self._request(main))
        self.assertEqual(CodeFailureCode.GRAPH_CORRUPTION, raised.exception.code)

    def test_read_only_operation_does_not_mutate_database(self) -> None:
        main = NodeRef("file", self.file_ids["pkg/main.py"])
        with closing(sqlite3.connect(self.database)) as connection:
            before = {
                table: connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                for table in (
                    "tasks", "harness_events", "code_snapshot_builds",
                    "code_snapshot_files", "code_graph_builds",
                    "code_graph_symbols", "code_graph_edges", "code_graph_omissions",
                )
            }
        self.storage.analyze_code_impact(self._request(main))
        with closing(sqlite3.connect(self.database)) as connection:
            after = {
                table: connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                for table in before
            }
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
