"""Private deterministic V3.3 mechanical code-context selection."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import cast

from harness_gateway.core.contracts import (
    CODE_CONTEXT_FACT_SCHEMA_VERSION,
    CODE_CONTEXT_PACKET_SCHEMA_VERSION,
    MAX_CONTEXT_CANDIDATES,
    CodeContextCandidate,
    CodeContextItem,
    CodeContextKind,
    CodeContextOmission,
    CodeContextOmissionReason,
    CodeContextPacket,
    CodeContextRequest,
    CodeEdge,
    CodeFailureCode,
    CodeFileFact,
    CodeNodeKind,
    CodeSnapshotError,
    CodeSymbol,
    ImpactCandidateKind,
    ImpactDirection,
    NodeRef,
    ValidationError,
    _CodeContextFileSpanItem,
    _CodeContextNodeItem,
    _CodeContextRelationshipItem,
    _code_canonical_json,
    _code_context_item_value,
    _code_context_omission_value,
    _code_context_packet_value,
    _code_graph_node_value,
    code_context_omission_sha256,
    code_context_span_id,
)


@dataclass(frozen=True, slots=True)
class _PreparedContextCandidate:
    candidate: CodeContextCandidate
    item: CodeContextItem


def _node_key(node: NodeRef) -> tuple[str, str]:
    return (node.node_kind, node.node_id)


def _span_tuple(value: CodeSymbol | CodeEdge) -> tuple[int, int, int, int]:
    return (
        value.start_line,
        value.start_col_utf8,
        value.end_line,
        value.end_col_utf8,
    )


def _fact(payload: dict[str, object]) -> tuple[str, str]:
    fact_json = _code_canonical_json(payload)
    return fact_json, hashlib.sha256(fact_json.encode("utf-8")).hexdigest()


def _candidate_omission(
    reason: str,
    candidate: CodeContextCandidate,
    omitted_count: int,
) -> CodeContextOmission:
    digest = code_context_omission_sha256(
        reason=reason,
        first_candidate_kind=candidate.candidate_kind,
        first_candidate_id=candidate.candidate_id,
        first_candidate_ordinal=candidate.ordinal,
        omitted_count=omitted_count,
    )
    return CodeContextOmission(
        reason,
        candidate.candidate_kind,
        candidate.candidate_id,
        candidate.ordinal,
        omitted_count,
        digest,
    )


def _packet_size_function(
    *,
    request: CodeContextRequest,
    prepared: tuple[_PreparedContextCandidate, ...],
):
    item_json_lengths = tuple(
        len(_code_canonical_json(_code_context_item_value(entry.item)).encode("utf-8"))
        for entry in prepared
    )
    prefix_lengths = [0]
    for length in item_json_lengths:
        prefix_lengths.append(prefix_lengths[-1] + length)
    base_value = _code_context_packet_value(
        packet_schema_version=CODE_CONTEXT_PACKET_SCHEMA_VERSION,
        graph_build_id=request.graph_build_id,
        operation_task_id=request.operation_task_id,
        graph_sha256=request.graph_sha256,
        roots=request.roots,
        items=(),
        item_count=0,
        byte_count=0,
        candidate_count=len(prepared),
        omissions=(),
        packet_sha256="0" * 64,
    )
    base_size = len(_code_canonical_json(base_value).encode("utf-8"))
    omission_cache: dict[tuple[str, int], tuple[CodeContextOmission, int]] = {}

    def omission_for(reason: str, prefix_count: int) -> CodeContextOmission:
        key = (reason, prefix_count)
        cached = omission_cache.get(key)
        if cached is not None:
            return cached[0]
        omission = _candidate_omission(
            reason,
            prepared[prefix_count].candidate,
            len(prepared) - prefix_count,
        )
        omission_size = len(
            _code_canonical_json(_code_context_omission_value(omission)).encode("utf-8")
        )
        omission_cache[key] = (omission, omission_size)
        return omission

    def packet_size(prefix_count: int, omission: CodeContextOmission | None) -> int:
        items_array_size = (
            2
            if prefix_count == 0
            else 2 + prefix_lengths[prefix_count] + prefix_count - 1
        )
        if omission is None:
            omissions_array_size = 2
        else:
            key = (omission.reason, prefix_count)
            cached = omission_cache.get(key)
            if cached is None:
                omission_for(omission.reason, prefix_count)
                cached = omission_cache[key]
            omissions_array_size = 2 + cached[1]
        size_without_byte_count = (
            base_size
            + (items_array_size - 2)
            + (omissions_array_size - 2)
            + (len(str(prefix_count)) - 1)
        )
        byte_count = size_without_byte_count
        for _ in range(16):
            next_count = size_without_byte_count + len(str(byte_count)) - 1
            if next_count == byte_count:
                return byte_count
            byte_count = next_count
        raise ValidationError("byte_count", "did not reach a stable prefix size")

    return omission_for, packet_size


def _select_prefix(
    request: CodeContextRequest,
    prepared: tuple[_PreparedContextCandidate, ...],
) -> tuple[tuple[CodeContextItem, ...], tuple[CodeContextOmission, ...]]:
    root_count = len(request.roots)
    candidate_count = len(prepared)
    if root_count > request.max_items:
        raise CodeSnapshotError(
            CodeFailureCode.MANDATORY_ROOT_LIMIT,
            "mandatory code context roots exceed the item bound",
        )
    omission_for, packet_size = _packet_size_function(request=request, prepared=prepared)
    mandatory_omission = (
        omission_for(CodeContextOmissionReason.BYTE_LIMIT.value, root_count)
        if root_count < candidate_count
        else None
    )
    if packet_size(root_count, mandatory_omission) > request.max_bytes:
        raise CodeSnapshotError(
            CodeFailureCode.MANDATORY_ROOT_LIMIT,
            "mandatory code context roots exceed the byte bound",
        )

    included = root_count
    final_omission: CodeContextOmission | None = None
    while included < candidate_count:
        if included + 1 > request.max_items:
            final_omission = omission_for(
                CodeContextOmissionReason.ITEM_LIMIT.value,
                included,
            )
            break
        next_count = included + 1
        next_omission = (
            omission_for(CodeContextOmissionReason.BYTE_LIMIT.value, next_count)
            if next_count < candidate_count
            else None
        )
        if packet_size(next_count, next_omission) > request.max_bytes:
            final_omission = omission_for(
                CodeContextOmissionReason.BYTE_LIMIT.value,
                included,
            )
            break
        included = next_count

    items = tuple(entry.item for entry in prepared[:included])
    omissions = () if final_omission is None else (final_omission,)
    return items, omissions


def prepare_code_context(
    request: CodeContextRequest,
    *,
    files: tuple[CodeFileFact, ...],
    symbols: tuple[CodeSymbol, ...],
    edges: tuple[CodeEdge, ...],
) -> CodeContextPacket:
    """Build one bounded packet from already verified exact graph facts."""

    if not isinstance(request, CodeContextRequest):
        raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "context request is invalid")
    if not isinstance(files, tuple) or not all(isinstance(item, CodeFileFact) for item in files):
        raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "context file facts are invalid")
    if not isinstance(symbols, tuple) or not all(isinstance(item, CodeSymbol) for item in symbols):
        raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "context symbol facts are invalid")
    if not isinstance(edges, tuple) or not all(isinstance(item, CodeEdge) for item in edges):
        raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "context edge facts are invalid")

    files_by_id = {item.file_id: item for item in files}
    symbols_by_id = {item.symbol_id: item for item in symbols}
    edges_by_id = {item.edge_id: item for item in edges}
    if (
        len(files_by_id) != len(files)
        or len(symbols_by_id) != len(symbols)
        or len(edges_by_id) != len(edges)
    ):
        raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "context graph identities differ")
    if any(item.graph_build_id != request.graph_build_id for item in symbols) or any(
        item.graph_build_id != request.graph_build_id for item in edges
    ):
        raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "context graph scope differs")

    prepared: list[_PreparedContextCandidate] = []
    seen_nodes: set[tuple[str, str]] = set()
    seen_edges: set[str] = set()
    span_records: dict[
        tuple[str, int, int, int, int],
        tuple[str, str, tuple[int, int, int, int], str],
    ] = {}

    def ensure_capacity(extra: int = 1) -> None:
        if len(prepared) + len(span_records) + extra > MAX_CONTEXT_CANDIDATES:
            raise CodeSnapshotError(
                CodeFailureCode.CONTEXT_LIMIT,
                "code context candidates exceed their bound",
            )

    def record_span(file_id: str, span: tuple[int, int, int, int]) -> None:
        file_fact = files_by_id.get(file_id)
        if file_fact is None:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "context span file is absent")
        key = (file_id, *span)
        if key in span_records:
            return
        ensure_capacity()
        span_records[key] = (
            file_id,
            file_fact.path_posix,
            span,
            code_context_span_id(
                file_id=file_id,
                start_line=span[0],
                start_col_utf8=span[1],
                end_line=span[2],
                end_col_utf8=span[3],
            ),
        )

    def add_node(node: NodeRef, fact_type: str) -> None:
        key = _node_key(node)
        if key in seen_nodes:
            return
        ensure_capacity()
        seen_nodes.add(key)
        if node.node_kind == CodeNodeKind.FILE.value:
            file_fact = files_by_id.get(node.node_id)
            if file_fact is None:
                raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "context file node is outside the graph")
            file_id = file_fact.file_id
            file_path = file_fact.path_posix
            span = None
            if fact_type == CodeContextKind.SYMBOL.value:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "symbol fact uses a file node")
            payload = {
                "fact_schema_version": CODE_CONTEXT_FACT_SCHEMA_VERSION,
                "fact_type": fact_type,
                "file_id": file_id,
                "file_path": file_path,
                "node_id": node.node_id,
                "node_kind": node.node_kind,
                "span": None,
            }
        else:
            symbol = symbols_by_id.get(node.node_id)
            if symbol is None:
                raise CodeSnapshotError(CodeFailureCode.INVALID_SCOPE, "context symbol node is outside the graph")
            file_fact = files_by_id.get(symbol.file_id)
            if file_fact is None:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "context symbol file is absent")
            file_id = symbol.file_id
            file_path = file_fact.path_posix
            span = _span_tuple(symbol)
            if fact_type == CodeContextKind.FILE_NODE.value:
                raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "file fact uses a symbol node")
            if fact_type == CodeContextKind.SYMBOL.value:
                payload = {
                    "fact_schema_version": CODE_CONTEXT_FACT_SCHEMA_VERSION,
                    "fact_type": fact_type,
                    "file_id": symbol.file_id,
                    "kind": symbol.kind,
                    "parent_symbol_id": symbol.parent_symbol_id,
                    "qualified_name": symbol.qualified_name,
                    "span": list(span),
                    "symbol_id": symbol.symbol_id,
                    "symbol_sha256": symbol.symbol_sha256,
                }
            else:
                payload = {
                    "fact_schema_version": CODE_CONTEXT_FACT_SCHEMA_VERSION,
                    "fact_type": fact_type,
                    "file_id": file_id,
                    "file_path": file_path,
                    "node_id": node.node_id,
                    "node_kind": node.node_kind,
                    "span": list(span),
                }
        fact_json, fact_sha256 = _fact(payload)
        coordinates = (None, None, None, None) if span is None else span
        item = _CodeContextNodeItem(
            item_kind=fact_type,
            fact_json=fact_json,
            fact_sha256=fact_sha256,
            node_kind=node.node_kind,
            node_id=node.node_id,
            file_path=file_path,
            start_line=coordinates[0],
            start_col_utf8=coordinates[1],
            end_line=coordinates[2],
            end_col_utf8=coordinates[3],
        )
        candidate = CodeContextCandidate(
            fact_type,
            node,
            len(prepared),
            fact_type,
            node.node_kind,
            file_path,
            coordinates[0],
            coordinates[1],
            coordinates[2],
            coordinates[3],
            fact_sha256,
        )
        prepared.append(_PreparedContextCandidate(candidate, item))
        if span is not None:
            record_span(file_id, span)

    def add_edge(
        edge: CodeEdge,
        *,
        direction: str,
        traversal_from: NodeRef,
        traversal_to: NodeRef,
    ) -> None:
        if edge.edge_id in seen_edges:
            return
        ensure_capacity()
        seen_edges.add(edge.edge_id)
        file_fact = files_by_id.get(edge.source_file_id)
        if file_fact is None:
            raise CodeSnapshotError(CodeFailureCode.GRAPH_CORRUPTION, "context edge file is absent")
        span = _span_tuple(edge)
        payload = {
            "certainty": edge.certainty,
            "direction": direction,
            "edge_id": edge.edge_id,
            "edge_sha256": edge.edge_sha256,
            "fact_schema_version": CODE_CONTEXT_FACT_SCHEMA_VERSION,
            "fact_type": CodeContextKind.RELATIONSHIP.value,
            "kind": edge.kind,
            "persisted_destination_node": _code_graph_node_value(edge.destination_node),
            "persisted_source_node": _code_graph_node_value(edge.source_node),
            "source_file_id": edge.source_file_id,
            "span": list(span),
            "traversal_from": _code_graph_node_value(traversal_from),
            "traversal_to": _code_graph_node_value(traversal_to),
        }
        fact_json, fact_sha256 = _fact(payload)
        item = _CodeContextRelationshipItem(
            item_kind=CodeContextKind.RELATIONSHIP.value,
            fact_json=fact_json,
            fact_sha256=fact_sha256,
            edge_id=edge.edge_id,
            source_node=edge.source_node,
            destination_node=edge.destination_node,
            file_path=file_fact.path_posix,
            start_line=span[0],
            start_col_utf8=span[1],
            end_line=span[2],
            end_col_utf8=span[3],
        )
        candidate = CodeContextCandidate(
            CodeContextKind.RELATIONSHIP.value,
            edge.edge_id,
            len(prepared),
            CodeContextKind.RELATIONSHIP.value,
            None,
            file_fact.path_posix,
            span[0],
            span[1],
            span[2],
            span[3],
            fact_sha256,
        )
        prepared.append(_PreparedContextCandidate(candidate, item))
        record_span(edge.source_file_id, span)

    for root in request.roots:
        add_node(root, CodeContextKind.ROOT.value)

    if request.impact_result is not None:
        impact = request.impact_result
        for visited in impact.visited_nodes:
            if visited.candidate_kind != ImpactCandidateKind.NODE.value:
                raise CodeSnapshotError(
                    CodeFailureCode.IMPACT_RESULT_MISMATCH,
                    "impact result contains a non-node visit",
                )
            node = cast(NodeRef, visited.candidate_id)
            add_node(
                node,
                CodeContextKind.FILE_NODE.value
                if node.node_kind == CodeNodeKind.FILE.value
                else CodeContextKind.SYMBOL.value,
            )
        for visit in impact.traversed_edges:
            edge = edges_by_id.get(visit.edge_id)
            if edge is None:
                raise CodeSnapshotError(
                    CodeFailureCode.IMPACT_RESULT_MISMATCH,
                    "impact edge is outside the exact graph",
                )
            expected = (
                (edge.source_node, edge.destination_node)
                if impact.direction == ImpactDirection.FORWARD.value
                else (edge.destination_node, edge.source_node)
            )
            if (visit.traversal_from, visit.traversal_to) != expected:
                raise CodeSnapshotError(
                    CodeFailureCode.IMPACT_RESULT_MISMATCH,
                    "impact traversal orientation differs",
                )
            add_edge(
                edge,
                direction=impact.direction,
                traversal_from=visit.traversal_from,
                traversal_to=visit.traversal_to,
            )
    else:
        assert request.explicit_symbol_ids is not None
        explicit_ids = frozenset(request.explicit_symbol_ids)
        if any(symbol_id not in symbols_by_id for symbol_id in explicit_ids):
            raise CodeSnapshotError(
                CodeFailureCode.INVALID_SCOPE,
                "explicit context symbol is outside the exact graph",
            )
        for symbol in symbols:
            if symbol.symbol_id in explicit_ids:
                add_node(NodeRef(CodeNodeKind.SYMBOL.value, symbol.symbol_id), CodeContextKind.SYMBOL.value)
        for edge in edges:
            incident = (
                edge.source_node.node_kind == CodeNodeKind.SYMBOL.value
                and edge.source_node.node_id in explicit_ids
            ) or (
                edge.destination_node.node_kind == CodeNodeKind.SYMBOL.value
                and edge.destination_node.node_id in explicit_ids
            )
            if incident:
                add_edge(
                    edge,
                    direction="none",
                    traversal_from=edge.source_node,
                    traversal_to=edge.destination_node,
                )

    for file_id, file_path, span, span_id in sorted(
        span_records.values(),
        key=lambda value: (value[0], *value[2], value[3]),
    ):
        payload = {
            "fact_schema_version": CODE_CONTEXT_FACT_SCHEMA_VERSION,
            "fact_type": CodeContextKind.FILE_SPAN.value,
            "file_id": file_id,
            "file_path": file_path,
            "span": list(span),
        }
        fact_json, fact_sha256 = _fact(payload)
        item = _CodeContextFileSpanItem(
            item_kind=CodeContextKind.FILE_SPAN.value,
            fact_json=fact_json,
            fact_sha256=fact_sha256,
            file_id=file_id,
            file_path=file_path,
            start_line=span[0],
            start_col_utf8=span[1],
            end_line=span[2],
            end_col_utf8=span[3],
        )
        candidate = CodeContextCandidate(
            CodeContextKind.FILE_SPAN.value,
            span_id,
            len(prepared),
            CodeContextKind.FILE_SPAN.value,
            None,
            file_path,
            span[0],
            span[1],
            span[2],
            span[3],
            fact_sha256,
        )
        prepared.append(_PreparedContextCandidate(candidate, item))

    prepared_tuple = tuple(prepared)
    items, omissions = _select_prefix(request, prepared_tuple)
    packet = CodeContextPacket.create(
        graph_build_id=request.graph_build_id,
        operation_task_id=request.operation_task_id,
        graph_sha256=request.graph_sha256,
        roots=request.roots,
        items=items,
        candidate_count=len(prepared_tuple),
        omissions=omissions,
    )
    if packet.byte_count > request.max_bytes:
        raise CodeSnapshotError(CodeFailureCode.CONTEXT_LIMIT, "context packet exceeds its byte bound")
    return packet
