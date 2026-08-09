"""Private, deterministic V3.1 Python AST graph preparation.

This module deliberately consumes caller-provided ``CodeSourceSnapshot`` data
only.  It never reads a live path, follows a link, invokes a subprocess, or
retains source text after graph facts have been materialized.
"""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field

from .contracts import (
    CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1,
    CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15,
    CodeEdge,
    CodeEdgeKind,
    CodeFailureCode,
    CodeFileFact,
    CodeGraphOmission,
    CodeGraphOmissionReason,
    CodeSnapshotError,
    CodeSourceFile,
    CodeSourceSnapshot,
    CodeSymbol,
    CodeSymbolKind,
    MAX_EDGES_PER_BUILD,
    MAX_GRAPH_OMISSIONS_PER_BUILD,
    MAX_SYMBOLS_PER_BUILD,
    MAX_SYMBOLS_PER_FILE,
    NodeRef,
    code_edge_id,
    code_edge_sha256,
    code_graph_target_sha256,
    code_omission_id,
    code_omission_sha256,
    code_symbol_id,
    code_symbol_sha256,
)


@dataclass(frozen=True, slots=True)
class PreparedCodeGraph:
    """Fully derived graph facts with no raw source payload."""

    symbols: tuple[CodeSymbol, ...]
    edges: tuple[CodeEdge, ...]
    omissions: tuple[CodeGraphOmission, ...]


@dataclass(slots=True)
class _Scope:
    owner: CodeSymbol
    qualifier_parts: tuple[str, ...]
    parent: "_Scope | None"
    bindings: dict[str, list[CodeSymbol]] = field(default_factory=dict)


class _FileGraphExtractor:
    """Build one file's closed syntactic graph without source persistence."""

    def __init__(
        self,
        *,
        graph_build_id: str,
        snapshot: CodeSourceSnapshot,
        source_file: CodeSourceFile,
        file_fact: CodeFileFact,
        module: ast.Module,
        normalized_source: str,
        import_candidates: dict[str, tuple[CodeFileFact, ...]],
    ) -> None:
        self._graph_build_id = graph_build_id
        self._snapshot_manifest_sha256 = snapshot.manifest_sha256
        self._source_file = source_file
        self._file_fact = file_fact
        self._module = module
        self._normalized_source = normalized_source
        self._import_candidates = import_candidates
        self._symbols: list[CodeSymbol] = []
        self._edges_by_id: dict[str, CodeEdge] = {}
        self._omissions: list[CodeGraphOmission] = []
        self._node_symbols: dict[int, CodeSymbol] = {}
        self._node_scopes: dict[int, _Scope] = {}
        self._omission_ordinal = 0

    @staticmethod
    def _module_span(source: str) -> tuple[int, int, int, int]:
        lines = source.split("\n")
        return (1, 0, len(lines), len(lines[-1].encode("utf-8")))

    @staticmethod
    def _node_span(node: ast.AST) -> tuple[int, int, int, int] | None:
        fields = (
            getattr(node, "lineno", None),
            getattr(node, "col_offset", None),
            getattr(node, "end_lineno", None),
            getattr(node, "end_col_offset", None),
        )
        if any(type(value) is not int for value in fields):
            return None
        start_line, start_col, end_line, end_col = fields
        if start_line < 1 or start_col < 0 or end_line < 1 or end_col < 0:
            return None
        if (end_line, end_col) < (start_line, start_col):
            return None
        return (start_line, start_col, end_line, end_col)

    @staticmethod
    def _binding_name(alias: ast.alias, *, import_from: bool) -> str:
        if alias.asname is not None:
            return alias.asname
        if import_from:
            return alias.name
        return alias.name.split(".", 1)[0]

    def _new_symbol(
        self,
        *,
        node: ast.AST,
        scope: _Scope,
        kind: str,
        simple_name: str,
    ) -> CodeSymbol | None:
        span = self._node_span(node)
        if span is None:
            return None
        qualified_name = ".".join((*scope.qualifier_parts, simple_name))
        symbol_id = code_symbol_id(
            snapshot_manifest_sha256=self._snapshot_manifest_sha256,
            parser_runtime_id=CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15,
            file_id=self._file_fact.file_id,
            file_path=self._file_fact.path_posix,
            qualified_name=qualified_name,
            kind=kind,
            start_line=span[0],
            start_col_utf8=span[1],
            end_line=span[2],
            end_col_utf8=span[3],
        )
        symbol_sha256 = code_symbol_sha256(
            symbol_id=symbol_id,
            file_id=self._file_fact.file_id,
            kind=kind,
            qualified_name=qualified_name,
            parent_symbol_id=scope.owner.symbol_id,
            start_line=span[0],
            start_col_utf8=span[1],
            end_line=span[2],
            end_col_utf8=span[3],
        )
        symbol = CodeSymbol(
            symbol_id=symbol_id,
            graph_build_id=self._graph_build_id,
            file_id=self._file_fact.file_id,
            kind=kind,
            qualified_name=qualified_name,
            parent_symbol_id=scope.owner.symbol_id,
            start_line=span[0],
            start_col_utf8=span[1],
            end_line=span[2],
            end_col_utf8=span[3],
            symbol_sha256=symbol_sha256,
        )
        self._symbols.append(symbol)
        scope.bindings.setdefault(simple_name, []).append(symbol)
        self._add_edge(
            kind=CodeEdgeKind.CONTAINS.value,
            source_node=NodeRef("symbol", scope.owner.symbol_id),
            destination_node=NodeRef("symbol", symbol.symbol_id),
            span=span,
        )
        definition_source = (
            NodeRef("file", self._file_fact.file_id)
            if scope.parent is None
            else NodeRef("symbol", scope.owner.symbol_id)
        )
        self._add_edge(
            kind=CodeEdgeKind.DEFINES.value,
            source_node=definition_source,
            destination_node=NodeRef("symbol", symbol.symbol_id),
            span=span,
        )
        return symbol

    def _add_edge(
        self,
        *,
        kind: str,
        source_node: NodeRef,
        destination_node: NodeRef,
        span: tuple[int, int, int, int],
    ) -> None:
        edge_id = code_edge_id(
            snapshot_manifest_sha256=self._snapshot_manifest_sha256,
            kind=kind,
            source_node=source_node,
            destination_node=destination_node,
            source_file_id=self._file_fact.file_id,
            start_line=span[0],
            start_col_utf8=span[1],
            end_line=span[2],
            end_col_utf8=span[3],
            certainty="syntactic",
        )
        edge = CodeEdge(
            edge_id=edge_id,
            graph_build_id=self._graph_build_id,
            kind=kind,
            source_node=source_node,
            destination_node=destination_node,
            source_file_id=self._file_fact.file_id,
            start_line=span[0],
            start_col_utf8=span[1],
            end_line=span[2],
            end_col_utf8=span[3],
            certainty="syntactic",
            edge_sha256=code_edge_sha256(
                edge_id=edge_id,
                kind=kind,
                source_node=source_node,
                destination_node=destination_node,
                source_file_id=self._file_fact.file_id,
                start_line=span[0],
                start_col_utf8=span[1],
                end_line=span[2],
                end_col_utf8=span[3],
                certainty="syntactic",
            ),
        )
        existing = self._edges_by_id.get(edge.edge_id)
        if existing is None:
            self._edges_by_id[edge.edge_id] = edge
        elif existing != edge:
            raise CodeSnapshotError(
                CodeFailureCode.PARSE_FAILED,
                "deterministic graph edge identity differs",
            )

    def _emit_omission(
        self,
        *,
        node: ast.AST,
        reason: str,
        target_kind: str | None = None,
        normalized_target: str | None = None,
    ) -> None:
        span = self._node_span(node)
        if reason == CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value or span is None:
            reason = CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value
            target_sha256 = None
            coordinates: tuple[int | None, int | None, int | None, int | None] = (
                None,
                None,
                None,
                None,
            )
        else:
            target_sha256 = (
                code_graph_target_sha256(
                    target_kind=target_kind,
                    normalized_target=normalized_target,
                )
                if target_kind is not None and normalized_target is not None
                else None
            )
            coordinates = span
        omission_id = code_omission_id(
            snapshot_manifest_sha256=self._snapshot_manifest_sha256,
            file_id=self._file_fact.file_id,
            omission_ordinal=self._omission_ordinal,
            reason=reason,
            start_line=coordinates[0],
            start_col_utf8=coordinates[1],
            end_line=coordinates[2],
            end_col_utf8=coordinates[3],
            target_sha256=target_sha256,
        )
        omission = CodeGraphOmission(
            omission_id=omission_id,
            graph_build_id=self._graph_build_id,
            file_id=self._file_fact.file_id,
            omission_ordinal=self._omission_ordinal,
            reason=reason,
            start_line=coordinates[0],
            start_col_utf8=coordinates[1],
            end_line=coordinates[2],
            end_col_utf8=coordinates[3],
            target_sha256=target_sha256,
            omission_sha256=code_omission_sha256(
                omission_id=omission_id,
                file_id=self._file_fact.file_id,
                omission_ordinal=self._omission_ordinal,
                reason=reason,
                start_line=coordinates[0],
                start_col_utf8=coordinates[1],
                end_line=coordinates[2],
                end_col_utf8=coordinates[3],
                target_sha256=target_sha256,
            ),
        )
        self._omissions.append(omission)
        self._omission_ordinal += 1

    def _collect_alias(self, alias: ast.alias, scope: _Scope, *, import_from: bool) -> None:
        self._node_scopes[id(alias)] = scope
        symbol = self._new_symbol(
            node=alias,
            scope=scope,
            kind=CodeSymbolKind.IMPORT_BINDING.value,
            simple_name=self._binding_name(alias, import_from=import_from),
        )
        if symbol is not None:
            self._node_symbols[id(alias)] = symbol

    def _collect_function_arguments(self, arguments: ast.arguments, scope: _Scope) -> None:
        self._node_scopes[id(arguments)] = scope
        values = (
            *arguments.posonlyargs,
            *arguments.args,
            *((arguments.vararg,) if arguments.vararg is not None else ()),
            *arguments.kwonlyargs,
            *((arguments.kwarg,) if arguments.kwarg is not None else ()),
        )
        for argument in values:
            self._collect_node(argument, scope)

    def _collect_node(self, node: ast.AST, scope: _Scope) -> None:
        self._node_scopes[id(node)] = scope
        if isinstance(node, ast.ClassDef):
            symbol = self._new_symbol(
                node=node,
                scope=scope,
                kind=CodeSymbolKind.CLASS.value,
                simple_name=node.name,
            )
            if symbol is not None:
                self._node_symbols[id(node)] = symbol
                inner_scope = _Scope(
                    owner=symbol,
                    qualifier_parts=(*scope.qualifier_parts, node.name),
                    parent=scope,
                )
            else:
                inner_scope = scope
            for decorator in node.decorator_list:
                self._collect_node(decorator, scope)
            for base in node.bases:
                self._collect_node(base, scope)
            for keyword in node.keywords:
                self._collect_node(keyword.value, scope)
            for child in node.body:
                self._collect_node(child, inner_scope)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            nearest_is_class = scope.owner.kind == CodeSymbolKind.CLASS.value
            kind = (
                CodeSymbolKind.ASYNC_METHOD.value
                if isinstance(node, ast.AsyncFunctionDef) and nearest_is_class
                else CodeSymbolKind.METHOD.value
                if nearest_is_class
                else CodeSymbolKind.ASYNC_FUNCTION.value
                if isinstance(node, ast.AsyncFunctionDef)
                else CodeSymbolKind.FUNCTION.value
            )
            symbol = self._new_symbol(node=node, scope=scope, kind=kind, simple_name=node.name)
            if symbol is not None:
                self._node_symbols[id(node)] = symbol
                inner_scope = _Scope(
                    owner=symbol,
                    qualifier_parts=(*scope.qualifier_parts, node.name),
                    parent=scope,
                )
            else:
                inner_scope = scope
            for decorator in node.decorator_list:
                self._collect_node(decorator, scope)
            self._collect_function_arguments(node.args, inner_scope)
            for default in (*node.args.defaults, *node.args.kw_defaults):
                if default is not None:
                    self._collect_node(default, scope)
            if node.returns is not None:
                self._collect_node(node.returns, scope)
            for child in node.body:
                self._collect_node(child, inner_scope)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                self._collect_alias(alias, scope, import_from=False)
            return
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                self._collect_alias(alias, scope, import_from=True)
            return
        if isinstance(node, ast.arg):
            symbol = self._new_symbol(
                node=node,
                scope=scope,
                kind=CodeSymbolKind.PARAMETER.value,
                simple_name=node.arg,
            )
            if symbol is not None:
                self._node_symbols[id(node)] = symbol
            if node.annotation is not None:
                self._collect_node(node.annotation, scope)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            symbol = self._new_symbol(
                node=node,
                scope=scope,
                kind=CodeSymbolKind.ASSIGNMENT_BINDING.value,
                simple_name=node.id,
            )
            if symbol is not None:
                self._node_symbols[id(node)] = symbol
            return
        for child in ast.iter_child_nodes(node):
            self._collect_node(child, scope)

    def _resolve(
        self,
        *,
        scope: _Scope,
        identifier: str,
        class_only: bool = False,
    ) -> tuple[str, CodeSymbol | None]:
        current: _Scope | None = scope
        while current is not None:
            bindings = current.bindings.get(identifier)
            if bindings:
                candidates = (
                    [item for item in bindings if item.kind == CodeSymbolKind.CLASS.value]
                    if class_only
                    else bindings
                )
                if len(candidates) == 1:
                    return "resolved", candidates[0]
                if len(candidates) > 1:
                    return "ambiguous", None
                return "unresolved", None
            current = current.parent
        return "unresolved", None

    def _inspect_import(self, statement: ast.Import | ast.ImportFrom, alias: ast.alias) -> None:
        if self._node_span(alias) is None:
            self._emit_omission(
                node=alias,
                reason=CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value,
            )
            return
        level = statement.level if isinstance(statement, ast.ImportFrom) else 0
        if isinstance(statement, ast.ImportFrom):
            base = statement.module or ""
            target = f"{base}.{alias.name}" if base else alias.name
        else:
            target = alias.name
        normalized_target = f"{'.' * level}{target}"
        if level:
            self._emit_omission(
                node=alias,
                reason=CodeGraphOmissionReason.UNRESOLVED_IMPORT.value,
                target_kind="import",
                normalized_target=normalized_target,
            )
            return
        candidates = self._import_candidates.get(target, ())
        if len(candidates) == 0:
            self._emit_omission(
                node=alias,
                reason=CodeGraphOmissionReason.UNRESOLVED_IMPORT.value,
                target_kind="import",
                normalized_target=normalized_target,
            )
            return
        if len(candidates) != 1:
            self._emit_omission(
                node=alias,
                reason=CodeGraphOmissionReason.AMBIGUOUS_IMPORT.value,
                target_kind="import",
                normalized_target=normalized_target,
            )
            return
        span = self._node_span(statement)
        if span is None:
            self._emit_omission(
                node=statement,
                reason=CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value,
            )
            return
        self._add_edge(
            kind=CodeEdgeKind.IMPORTS.value,
            source_node=NodeRef("file", self._file_fact.file_id),
            destination_node=NodeRef("file", candidates[0].file_id),
            span=span,
        )

    def _inspect_inheritance(self, node: ast.ClassDef, base: ast.AST) -> None:
        class_symbol = self._node_symbols.get(id(node))
        if class_symbol is None:
            self._emit_omission(
                node=base,
                reason=CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value,
            )
            return
        if not isinstance(base, ast.Name):
            self._emit_omission(
                node=base,
                reason=CodeGraphOmissionReason.DYNAMIC_REFERENCE.value,
                target_kind="ast_node",
                normalized_target=type(base).__name__,
            )
            return
        scope = self._node_scopes[id(base)]
        status, destination = self._resolve(scope=scope, identifier=base.id, class_only=True)
        if status != "resolved" or destination is None:
            self._emit_omission(
                node=base,
                reason=(
                    CodeGraphOmissionReason.AMBIGUOUS_REFERENCE.value
                    if status == "ambiguous"
                    else CodeGraphOmissionReason.UNRESOLVED_REFERENCE.value
                ),
                target_kind="identifier",
                normalized_target=base.id,
            )
            return
        span = self._node_span(base)
        if span is None:
            self._emit_omission(node=base, reason=CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value)
            return
        self._add_edge(
            kind=CodeEdgeKind.INHERITS.value,
            source_node=NodeRef("symbol", class_symbol.symbol_id),
            destination_node=NodeRef("symbol", destination.symbol_id),
            span=span,
        )

    def _inspect_reference(self, node: ast.Name) -> None:
        span = self._node_span(node)
        if span is None:
            self._emit_omission(node=node, reason=CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value)
            return
        scope = self._node_scopes[id(node)]
        status, destination = self._resolve(scope=scope, identifier=node.id)
        if status != "resolved" or destination is None:
            self._emit_omission(
                node=node,
                reason=(
                    CodeGraphOmissionReason.AMBIGUOUS_REFERENCE.value
                    if status == "ambiguous"
                    else CodeGraphOmissionReason.UNRESOLVED_REFERENCE.value
                ),
                target_kind="identifier",
                normalized_target=node.id,
            )
            return
        self._add_edge(
            kind=CodeEdgeKind.REFERENCES.value,
            source_node=NodeRef("symbol", scope.owner.symbol_id),
            destination_node=NodeRef("symbol", destination.symbol_id),
            span=span,
        )

    def _inspect_call_target(self, node: ast.Call) -> None:
        target = node.func
        if isinstance(target, ast.Name):
            if self._node_span(target) is None:
                self._emit_omission(node=target, reason=CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value)
                return
            if target.id in {"getattr", "setattr", "globals", "locals", "eval", "exec", "__import__"}:
                self._emit_omission(
                    node=target,
                    reason=CodeGraphOmissionReason.REFLECTION.value,
                    target_kind="identifier",
                    normalized_target=target.id,
                )
            elif target.id in {"type", "namedtuple", "make_dataclass"}:
                self._emit_omission(
                    node=target,
                    reason=CodeGraphOmissionReason.GENERATED_CONSTRUCT.value,
                    target_kind="identifier",
                    normalized_target=target.id,
                )
            return
        self._emit_omission(
            node=target,
            reason=CodeGraphOmissionReason.DYNAMIC_REFERENCE.value,
            target_kind="ast_node",
            normalized_target=type(target).__name__,
        )

    def _inspect_node(self, node: ast.AST) -> None:
        modeled_symbol = (
            isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.arg, ast.alias))
            or (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store))
        )
        if modeled_symbol and id(node) not in self._node_symbols:
            self._emit_omission(node=node, reason=CodeGraphOmissionReason.UNSUPPORTED_SYNTAX.value)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                self._inspect_import(node, alias)
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                self._inspect_inheritance(node, base)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            self._inspect_reference(node)
        if isinstance(node, ast.Call):
            self._inspect_call_target(node)
        for child in ast.iter_child_nodes(node):
            self._inspect_node(child)

    def extract(self) -> tuple[tuple[CodeSymbol, ...], tuple[CodeEdge, ...], tuple[CodeGraphOmission, ...]]:
        module_span = self._module_span(self._normalized_source)
        module_id = code_symbol_id(
            snapshot_manifest_sha256=self._snapshot_manifest_sha256,
            parser_runtime_id=CODE_PARSER_RUNTIME_ID_CPYTHON_3_11_15,
            file_id=self._file_fact.file_id,
            file_path=self._file_fact.path_posix,
            qualified_name="<module>",
            kind=CodeSymbolKind.MODULE.value,
            start_line=module_span[0],
            start_col_utf8=module_span[1],
            end_line=module_span[2],
            end_col_utf8=module_span[3],
        )
        module_symbol = CodeSymbol(
            symbol_id=module_id,
            graph_build_id=self._graph_build_id,
            file_id=self._file_fact.file_id,
            kind=CodeSymbolKind.MODULE.value,
            qualified_name="<module>",
            parent_symbol_id=None,
            start_line=module_span[0],
            start_col_utf8=module_span[1],
            end_line=module_span[2],
            end_col_utf8=module_span[3],
            symbol_sha256=code_symbol_sha256(
                symbol_id=module_id,
                file_id=self._file_fact.file_id,
                kind=CodeSymbolKind.MODULE.value,
                qualified_name="<module>",
                parent_symbol_id=None,
                start_line=module_span[0],
                start_col_utf8=module_span[1],
                end_line=module_span[2],
                end_col_utf8=module_span[3],
            ),
        )
        self._symbols.append(module_symbol)
        self._node_symbols[id(self._module)] = module_symbol
        module_scope = _Scope(owner=module_symbol, qualifier_parts=(), parent=None)
        self._node_scopes[id(self._module)] = module_scope
        self._add_edge(
            kind=CodeEdgeKind.CONTAINS.value,
            source_node=NodeRef("file", self._file_fact.file_id),
            destination_node=NodeRef("symbol", module_symbol.symbol_id),
            span=module_span,
        )
        for child in self._module.body:
            self._collect_node(child, module_scope)
        self._inspect_node(self._module)
        if len(self._symbols) > MAX_SYMBOLS_PER_FILE:
            raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "code graph symbol bound exceeded")
        return tuple(self._symbols), tuple(self._edges_by_id.values()), tuple(self._omissions)


def _runtime_is_exact() -> bool:
    return (
        sys.implementation.name == "cpython"
        and sys.version_info[:3] == (3, 11, 15)
    )


def validate_code_graph_runtime() -> None:
    """Require the one frozen CPython runtime without consulting a snapshot."""

    if not _runtime_is_exact():
        raise CodeSnapshotError(
            CodeFailureCode.PARSER_RUNTIME_MISMATCH,
            "code graph parser runtime differs",
        )


def validate_code_graph_parser_boundary(snapshot: CodeSourceSnapshot) -> None:
    """Reject unsupported language/profile/runtime before any parse or write."""

    if any(source_file.language != "python" for source_file in snapshot.files):
        raise CodeSnapshotError(
            CodeFailureCode.UNSUPPORTED_LANGUAGE,
            "code graph language is unsupported",
        )
    if snapshot.parser_profile_id != CODE_PARSER_PROFILE_PYTHON_AST_3_11_15_CANONICAL_V1:
        raise CodeSnapshotError(
            CodeFailureCode.PARSER_PROFILE_UNSUPPORTED,
            "code graph parser profile is unsupported",
        )
    validate_code_graph_runtime()


def _import_candidate_map(files: tuple[CodeFileFact, ...]) -> dict[str, tuple[CodeFileFact, ...]]:
    """Return only exact regular-package candidates for the dotted-name rule."""

    paths = {fact.path_posix for fact in files}
    candidates: dict[str, list[CodeFileFact]] = {}

    def add_candidate(module_parts: tuple[str, ...], fact: CodeFileFact) -> None:
        if not module_parts or any(not part.isidentifier() for part in module_parts):
            return
        for prefix_length in range(1, len(module_parts)):
            package_init = "/".join(module_parts[:prefix_length]) + "/__init__.py"
            if package_init not in paths:
                return
        candidates.setdefault(".".join(module_parts), []).append(fact)

    for fact in files:
        path = fact.path_posix
        if path.endswith(".py"):
            add_candidate(tuple(path[:-3].split("/")), fact)
        if path.endswith("/__init__.py"):
            add_candidate(tuple(path[: -len("/__init__.py")].split("/")), fact)
    return {key: tuple(value) for key, value in candidates.items()}


def _parse_code_graph_source(source_file: CodeSourceFile) -> tuple[str, ast.Module]:
    """Normalize and parse one exact source file without leaking parser details."""

    parse_failed = False
    try:
        source_text = source_file.source_bytes.decode("utf-8")
        normalized_source = source_text.replace("\r\n", "\n").replace("\r", "\n")
        module = ast.parse(
            normalized_source,
            filename="<harness-code>",
            mode="exec",
            type_comments=False,
            feature_version=(3, 11),
        )
        return normalized_source, module
    except Exception:
        parse_failed = True
    if parse_failed:
        raise CodeSnapshotError(
            CodeFailureCode.PARSE_FAILED,
            "code graph parsing failed",
        ) from None
    raise AssertionError("unreachable parser state")


def validate_code_graph_preparse(snapshot: CodeSourceSnapshot) -> None:
    """Apply all finite parser failures before storage identity comparisons."""

    validate_code_graph_parser_boundary(snapshot)
    for source_file in snapshot.files:
        normalized_source, module = _parse_code_graph_source(source_file)
        del module
        del normalized_source


def prepare_code_graph(
    *,
    graph_build_id: str,
    snapshot: CodeSourceSnapshot,
    snapshot_files: tuple[CodeFileFact, ...],
) -> PreparedCodeGraph:
    """Parse the exact caller snapshot before any SQLite write transaction."""

    validate_code_graph_parser_boundary(snapshot)
    if (
        not isinstance(snapshot_files, tuple)
        or len(snapshot.files) != len(snapshot_files)
        or any(not isinstance(fact, CodeFileFact) for fact in snapshot_files)
    ):
        raise CodeSnapshotError(CodeFailureCode.DIGEST_MISMATCH, "code graph files differ")
    candidates = _import_candidate_map(snapshot_files)
    all_symbols: list[CodeSymbol] = []
    all_edges: list[CodeEdge] = []
    all_omissions: list[CodeGraphOmission] = []
    for source_file, file_fact in zip(snapshot.files, snapshot_files, strict=True):
        normalized_source, module = _parse_code_graph_source(source_file)
        extractor = _FileGraphExtractor(
            graph_build_id=graph_build_id,
            snapshot=snapshot,
            source_file=source_file,
            file_fact=file_fact,
            module=module,
            normalized_source=normalized_source,
            import_candidates=candidates,
        )
        extraction_failed = False
        try:
            symbols, edges, omissions = extractor.extract()
        except CodeSnapshotError:
            raise
        except RecursionError:
            extraction_failed = True
        if extraction_failed:
            raise CodeSnapshotError(
                CodeFailureCode.PARSE_FAILED,
                "code graph parsing failed",
            ) from None
        all_symbols.extend(symbols)
        all_edges.extend(edges)
        all_omissions.extend(omissions)
        del extractor
        del module
        del normalized_source
        if len(all_symbols) > MAX_SYMBOLS_PER_BUILD:
            raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "code graph symbol bound exceeded")
        if len(all_edges) > MAX_EDGES_PER_BUILD:
            raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "code graph edge bound exceeded")
        if len(all_omissions) > MAX_GRAPH_OMISSIONS_PER_BUILD:
            raise CodeSnapshotError(CodeFailureCode.BOUND_EXCEEDED, "code graph omission bound exceeded")
    return PreparedCodeGraph(
        symbols=tuple(
            sorted(
                all_symbols,
                key=lambda item: (
                    item.file_id,
                    item.start_line,
                    item.start_col_utf8,
                    item.end_line,
                    item.end_col_utf8,
                    item.kind,
                    item.qualified_name,
                    item.symbol_id,
                ),
            )
        ),
        edges=tuple(
            sorted(
                all_edges,
                key=lambda item: (
                    item.source_file_id,
                    item.start_line,
                    item.start_col_utf8,
                    item.end_line,
                    item.end_col_utf8,
                    item.kind,
                    item.source_node.node_kind,
                    item.source_node.node_id,
                    item.destination_node.node_kind,
                    item.destination_node.node_id,
                    item.edge_id,
                ),
            )
        ),
        omissions=tuple(
            sorted(
                all_omissions,
                key=lambda item: (
                    item.file_id,
                    1 if item.start_line is not None else 0,
                    item.start_line if item.start_line is not None else 0,
                    item.start_col_utf8 if item.start_col_utf8 is not None else 0,
                    item.end_line if item.end_line is not None else 0,
                    item.end_col_utf8 if item.end_col_utf8 is not None else 0,
                    item.reason,
                    1 if item.target_sha256 is not None else 0,
                    item.target_sha256 or "",
                    item.omission_ordinal,
                    item.omission_id,
                ),
            )
        ),
    )
