"""Private deterministic V3.2 bounded graph traversal."""

from __future__ import annotations

import heapq
from collections import defaultdict

from harness_gateway.core.contracts import (
    CodeEdge,
    CodeFailureCode,
    CodeSnapshotError,
    CodeSymbol,
    ImpactAnalysisRequest,
    ImpactCandidate,
    ImpactCandidateKind,
    ImpactDirection,
    ImpactEdgeVisit,
    ImpactOmission,
    ImpactOmissionReason,
    ImpactResult,
    NodeRef,
    _impact_candidate_sort_key,
    impact_omission_sha256,
    impact_result_sha256,
)


def _node_key(node: NodeRef) -> tuple[str, str]:
    return (node.node_kind, node.node_id)


def prepare_code_impact(
    request: ImpactAnalysisRequest,
    *,
    file_ids: tuple[str, ...],
    symbols: tuple[CodeSymbol, ...],
    edges: tuple[CodeEdge, ...],
) -> ImpactResult:
    """Traverse one already verified exact graph without persistence changes."""

    if not isinstance(request, ImpactAnalysisRequest):
        raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "impact request is invalid")
    if not isinstance(file_ids, tuple) or not all(isinstance(item, str) for item in file_ids):
        raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "impact file nodes are invalid")
    if not isinstance(symbols, tuple) or not all(isinstance(item, CodeSymbol) for item in symbols):
        raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "impact symbol nodes are invalid")
    if not isinstance(edges, tuple) or not all(isinstance(item, CodeEdge) for item in edges):
        raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "impact graph edges are invalid")

    node_keys = {("file", file_id) for file_id in file_ids}
    node_keys.update(("symbol", symbol.symbol_id) for symbol in symbols)
    if any(_node_key(root) not in node_keys for root in request.roots):
        raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "impact root scope differs")

    allowed_edge_kinds = frozenset(request.edge_kinds)
    adjacency: dict[tuple[str, str], list[tuple[CodeEdge, NodeRef]]] = defaultdict(list)
    for edge in edges:
        if edge.kind not in allowed_edge_kinds:
            continue
        if request.direction == ImpactDirection.FORWARD.value:
            traversal_from = edge.source_node
            traversal_to = edge.destination_node
        else:
            traversal_from = edge.destination_node
            traversal_to = edge.source_node
        adjacency[_node_key(traversal_from)].append((edge, traversal_to))
    for entries in adjacency.values():
        entries.sort(
            key=lambda item: (
                item[0].kind,
                item[0].edge_id,
                item[1].node_kind,
                item[1].node_id,
            )
        )

    examined_edges: set[str] = set()
    examined_nodes = {_node_key(root) for root in request.roots}
    admitted_nodes = set(examined_nodes)
    frontier: list[tuple[int, str, str]] = [
        (0, root.node_kind, root.node_id) for root in request.roots
    ]
    heapq.heapify(frontier)
    visited_nodes: list[ImpactCandidate] = []
    traversed: list[tuple[ImpactEdgeVisit, str]] = []
    rejected: dict[str, list[ImpactCandidate]] = defaultdict(list)
    candidate_count = 0

    while frontier:
        source_depth, node_kind, node_id = heapq.heappop(frontier)
        traversal_from = NodeRef(node_kind, node_id)
        for edge, traversal_to in adjacency.get((node_kind, node_id), ()):
            candidate_depth = source_depth + 1
            if edge.edge_id in examined_edges:
                continue
            examined_edges.add(edge.edge_id)
            edge_candidate = ImpactCandidate(
                ImpactCandidateKind.EDGE.value,
                edge.edge_id,
                candidate_depth,
            )
            candidate_count += 1
            if candidate_depth > request.max_depth:
                rejected[ImpactOmissionReason.DEPTH_LIMIT.value].append(edge_candidate)
                continue
            if len(traversed) >= request.max_edges:
                rejected[ImpactOmissionReason.EDGE_LIMIT.value].append(edge_candidate)
                continue

            visit = ImpactEdgeVisit(
                edge.edge_id,
                traversal_from,
                traversal_to,
                source_depth,
            )
            traversed.append((visit, edge.kind))

            destination_key = _node_key(traversal_to)
            if destination_key in examined_nodes:
                continue
            examined_nodes.add(destination_key)
            node_candidate = ImpactCandidate(
                ImpactCandidateKind.NODE.value,
                traversal_to,
                candidate_depth,
            )
            candidate_count += 1
            if len(admitted_nodes) >= request.max_nodes:
                rejected[ImpactOmissionReason.NODE_LIMIT.value].append(node_candidate)
                continue
            admitted_nodes.add(destination_key)
            visited_nodes.append(node_candidate)
            heapq.heappush(
                frontier,
                (candidate_depth, traversal_to.node_kind, traversal_to.node_id),
            )

    visited_tuple = tuple(
        sorted(
            visited_nodes,
            key=lambda item: (
                item.depth,
                item.candidate_id.node_kind,
                item.candidate_id.node_id,
            ),
        )
    )
    traversed_tuple = tuple(
        item[0]
        for item in sorted(
            traversed,
            key=lambda item: (
                item[0].source_depth,
                item[0].traversal_from.node_kind,
                item[0].traversal_from.node_id,
                item[1],
                item[0].edge_id,
            ),
        )
    )
    omissions: list[ImpactOmission] = []
    for reason in (
        ImpactOmissionReason.DEPTH_LIMIT.value,
        ImpactOmissionReason.EDGE_LIMIT.value,
        ImpactOmissionReason.NODE_LIMIT.value,
    ):
        candidates = rejected.get(reason)
        if not candidates:
            continue
        first_candidate = min(candidates, key=_impact_candidate_sort_key)
        omission_digest = impact_omission_sha256(
            reason=reason,
            first_candidate=first_candidate,
            omitted_count=len(candidates),
        )
        omissions.append(
            ImpactOmission(
                reason,
                first_candidate,
                len(candidates),
                omission_digest,
            )
        )
    omission_tuple = tuple(omissions)
    result_digest = impact_result_sha256(
        operation_task_id=request.operation_task_id,
        graph_build_id=request.graph_build_id,
        graph_sha256=request.graph_sha256,
        roots=request.roots,
        direction=request.direction,
        edge_kinds=request.edge_kinds,
        max_depth=request.max_depth,
        max_nodes=request.max_nodes,
        max_edges=request.max_edges,
        visited_nodes=visited_tuple,
        traversed_edges=traversed_tuple,
        omissions=omission_tuple,
        candidate_count=candidate_count,
    )
    return ImpactResult(
        request.operation_task_id,
        request.graph_build_id,
        request.graph_sha256,
        request.roots,
        request.direction,
        request.edge_kinds,
        request.max_depth,
        request.max_nodes,
        request.max_edges,
        visited_tuple,
        traversed_tuple,
        omission_tuple,
        candidate_count,
        result_digest,
    )
