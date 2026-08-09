CREATE TABLE code_graph_builds (
    graph_build_id TEXT PRIMARY KEY
        CHECK (typeof(graph_build_id) = 'text')
        CHECK (length(graph_build_id) = 36)
        CHECK (instr(graph_build_id, char(0)) = 0),
    snapshot_build_id TEXT NOT NULL
        CHECK (typeof(snapshot_build_id) = 'text')
        REFERENCES code_snapshot_builds(build_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (length(snapshot_build_id) = 36),
    operation_task_id TEXT NOT NULL
        CHECK (typeof(operation_task_id) = 'text')
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (length(operation_task_id) = 36),
    parser_profile_id TEXT NOT NULL
        CHECK (typeof(parser_profile_id) = 'text')
        CHECK (parser_profile_id = 'python-ast-3.11.15-canonical-v1'),
    parser_runtime_id TEXT NOT NULL
        CHECK (typeof(parser_runtime_id) = 'text')
        CHECK (parser_runtime_id = 'cpython-3.11.15'),
    parser_status TEXT NOT NULL
        CHECK (typeof(parser_status) = 'text')
        CHECK (parser_status = 'parsed'),
    symbol_count INTEGER NOT NULL
        CHECK (typeof(symbol_count) = 'integer')
        CHECK (symbol_count BETWEEN 0 AND 200000),
    edge_count INTEGER NOT NULL
        CHECK (typeof(edge_count) = 'integer')
        CHECK (edge_count BETWEEN 0 AND 200000),
    omission_count INTEGER NOT NULL
        CHECK (typeof(omission_count) = 'integer')
        CHECK (omission_count BETWEEN 0 AND 200000),
    symbol_sha256 TEXT NOT NULL
        CHECK (typeof(symbol_sha256) = 'text')
        CHECK (length(symbol_sha256) = 64)
        CHECK (symbol_sha256 GLOB '[0-9a-f]*')
        CHECK (symbol_sha256 NOT GLOB '*[^0-9a-f]*'),
    edge_sha256 TEXT NOT NULL
        CHECK (typeof(edge_sha256) = 'text')
        CHECK (length(edge_sha256) = 64)
        CHECK (edge_sha256 GLOB '[0-9a-f]*')
        CHECK (edge_sha256 NOT GLOB '*[^0-9a-f]*'),
    omission_sha256 TEXT NOT NULL
        CHECK (typeof(omission_sha256) = 'text')
        CHECK (length(omission_sha256) = 64)
        CHECK (omission_sha256 GLOB '[0-9a-f]*')
        CHECK (omission_sha256 NOT GLOB '*[^0-9a-f]*'),
    graph_sha256 TEXT NOT NULL
        CHECK (typeof(graph_sha256) = 'text')
        CHECK (length(graph_sha256) = 64)
        CHECK (graph_sha256 GLOB '[0-9a-f]*')
        CHECK (graph_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL
        CHECK (typeof(created_at) = 'text')
        CHECK (length(CAST(created_at AS BLOB)) BETWEEN 1 AND 32)
        CHECK (instr(created_at, char(0)) = 0),
    audit_event_id TEXT NOT NULL
        CHECK (typeof(audit_event_id) = 'text')
        REFERENCES harness_events(event_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (length(audit_event_id) = 36),
    actor TEXT NOT NULL
        CHECK (typeof(actor) = 'text')
        CHECK (length(CAST(actor AS BLOB)) BETWEEN 1 AND 256)
        CHECK (instr(actor, char(0)) = 0),
    trace_id TEXT NOT NULL
        CHECK (typeof(trace_id) = 'text')
        CHECK (length(CAST(trace_id AS BLOB)) BETWEEN 1 AND 256)
        CHECK (instr(trace_id, char(0)) = 0),
    audit_payload_json TEXT NOT NULL
        CHECK (typeof(audit_payload_json) = 'text')
        CHECK (length(CAST(audit_payload_json AS BLOB)) BETWEEN 1 AND 65536)
        CHECK (instr(audit_payload_json, char(0)) = 0),
    audit_payload_sha256 TEXT NOT NULL
        CHECK (typeof(audit_payload_sha256) = 'text')
        CHECK (length(audit_payload_sha256) = 64)
        CHECK (audit_payload_sha256 GLOB '[0-9a-f]*')
        CHECK (audit_payload_sha256 NOT GLOB '*[^0-9a-f]*')
);

CREATE TABLE code_graph_symbols (
    graph_build_id TEXT NOT NULL
        CHECK (typeof(graph_build_id) = 'text')
        REFERENCES code_graph_builds(graph_build_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (length(graph_build_id) = 36),
    symbol_id TEXT NOT NULL
        CHECK (typeof(symbol_id) = 'text')
        CHECK (length(symbol_id) = 64)
        CHECK (symbol_id GLOB '[0-9a-f]*')
        CHECK (symbol_id NOT GLOB '*[^0-9a-f]*'),
    file_id TEXT NOT NULL
        CHECK (typeof(file_id) = 'text')
        CHECK (length(file_id) = 64)
        CHECK (file_id GLOB '[0-9a-f]*')
        CHECK (file_id NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL
        CHECK (typeof(kind) = 'text')
        CHECK (kind IN ('module', 'class', 'function', 'async_function', 'method', 'async_method', 'import_binding', 'assignment_binding', 'parameter')),
    qualified_name TEXT NOT NULL
        CHECK (typeof(qualified_name) = 'text')
        CHECK (length(CAST(qualified_name AS BLOB)) BETWEEN 1 AND 4096)
        CHECK (instr(qualified_name, char(0)) = 0),
    parent_symbol_id TEXT
        CHECK (parent_symbol_id IS NULL OR typeof(parent_symbol_id) = 'text')
        CHECK (parent_symbol_id IS NULL OR (length(parent_symbol_id) = 64 AND parent_symbol_id GLOB '[0-9a-f]*' AND parent_symbol_id NOT GLOB '*[^0-9a-f]*')),
    start_line INTEGER NOT NULL
        CHECK (typeof(start_line) = 'integer')
        CHECK (start_line >= 1),
    start_col_utf8 INTEGER NOT NULL
        CHECK (typeof(start_col_utf8) = 'integer')
        CHECK (start_col_utf8 >= 0),
    end_line INTEGER NOT NULL
        CHECK (typeof(end_line) = 'integer')
        CHECK (end_line >= 1),
    end_col_utf8 INTEGER NOT NULL
        CHECK (typeof(end_col_utf8) = 'integer')
        CHECK (end_col_utf8 >= 0)
        CHECK (end_line > start_line OR (end_line = start_line AND end_col_utf8 >= start_col_utf8)),
    symbol_sha256 TEXT NOT NULL
        CHECK (typeof(symbol_sha256) = 'text')
        CHECK (length(symbol_sha256) = 64)
        CHECK (symbol_sha256 GLOB '[0-9a-f]*')
        CHECK (symbol_sha256 NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY (graph_build_id, symbol_id)
);

CREATE TABLE code_graph_edges (
    graph_build_id TEXT NOT NULL
        CHECK (typeof(graph_build_id) = 'text')
        REFERENCES code_graph_builds(graph_build_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (length(graph_build_id) = 36),
    edge_id TEXT NOT NULL
        CHECK (typeof(edge_id) = 'text')
        CHECK (length(edge_id) = 64)
        CHECK (edge_id GLOB '[0-9a-f]*')
        CHECK (edge_id NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL
        CHECK (typeof(kind) = 'text')
        CHECK (kind IN ('contains', 'imports', 'defines', 'references', 'inherits')),
    source_node_kind TEXT NOT NULL
        CHECK (typeof(source_node_kind) = 'text')
        CHECK (source_node_kind IN ('file', 'symbol')),
    source_node_id TEXT NOT NULL
        CHECK (typeof(source_node_id) = 'text')
        CHECK (length(source_node_id) = 64)
        CHECK (source_node_id GLOB '[0-9a-f]*')
        CHECK (source_node_id NOT GLOB '*[^0-9a-f]*'),
    destination_node_kind TEXT NOT NULL
        CHECK (typeof(destination_node_kind) = 'text')
        CHECK (destination_node_kind IN ('file', 'symbol')),
    destination_node_id TEXT NOT NULL
        CHECK (typeof(destination_node_id) = 'text')
        CHECK (length(destination_node_id) = 64)
        CHECK (destination_node_id GLOB '[0-9a-f]*')
        CHECK (destination_node_id NOT GLOB '*[^0-9a-f]*'),
    source_file_id TEXT NOT NULL
        CHECK (typeof(source_file_id) = 'text')
        CHECK (length(source_file_id) = 64)
        CHECK (source_file_id GLOB '[0-9a-f]*')
        CHECK (source_file_id NOT GLOB '*[^0-9a-f]*'),
    start_line INTEGER NOT NULL
        CHECK (typeof(start_line) = 'integer')
        CHECK (start_line >= 1),
    start_col_utf8 INTEGER NOT NULL
        CHECK (typeof(start_col_utf8) = 'integer')
        CHECK (start_col_utf8 >= 0),
    end_line INTEGER NOT NULL
        CHECK (typeof(end_line) = 'integer')
        CHECK (end_line >= 1),
    end_col_utf8 INTEGER NOT NULL
        CHECK (typeof(end_col_utf8) = 'integer')
        CHECK (end_col_utf8 >= 0)
        CHECK (end_line > start_line OR (end_line = start_line AND end_col_utf8 >= start_col_utf8)),
    certainty TEXT NOT NULL
        CHECK (typeof(certainty) = 'text')
        CHECK (certainty = 'syntactic'),
    edge_sha256 TEXT NOT NULL
        CHECK (typeof(edge_sha256) = 'text')
        CHECK (length(edge_sha256) = 64)
        CHECK (edge_sha256 GLOB '[0-9a-f]*')
        CHECK (edge_sha256 NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY (graph_build_id, edge_id)
);

CREATE TABLE code_graph_omissions (
    graph_build_id TEXT NOT NULL
        CHECK (typeof(graph_build_id) = 'text')
        REFERENCES code_graph_builds(graph_build_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (length(graph_build_id) = 36),
    omission_id TEXT NOT NULL
        CHECK (typeof(omission_id) = 'text')
        CHECK (length(omission_id) = 64)
        CHECK (omission_id GLOB '[0-9a-f]*')
        CHECK (omission_id NOT GLOB '*[^0-9a-f]*'),
    file_id TEXT NOT NULL
        CHECK (typeof(file_id) = 'text')
        CHECK (length(file_id) = 64)
        CHECK (file_id GLOB '[0-9a-f]*')
        CHECK (file_id NOT GLOB '*[^0-9a-f]*'),
    omission_ordinal INTEGER NOT NULL
        CHECK (typeof(omission_ordinal) = 'integer')
        CHECK (omission_ordinal BETWEEN 0 AND 199999),
    reason TEXT NOT NULL
        CHECK (typeof(reason) = 'text')
        CHECK (reason IN ('unresolved_import', 'ambiguous_import', 'unresolved_reference', 'ambiguous_reference', 'dynamic_reference', 'reflection', 'generated_construct', 'unsupported_syntax')),
    start_line INTEGER
        CHECK (start_line IS NULL OR typeof(start_line) = 'integer')
        CHECK (start_line IS NULL OR start_line >= 1),
    start_col_utf8 INTEGER
        CHECK (start_col_utf8 IS NULL OR typeof(start_col_utf8) = 'integer')
        CHECK (start_col_utf8 IS NULL OR start_col_utf8 >= 0),
    end_line INTEGER
        CHECK (end_line IS NULL OR typeof(end_line) = 'integer')
        CHECK (end_line IS NULL OR end_line >= 1),
    end_col_utf8 INTEGER
        CHECK (end_col_utf8 IS NULL OR typeof(end_col_utf8) = 'integer')
        CHECK (end_col_utf8 IS NULL OR end_col_utf8 >= 0),
    target_sha256 TEXT
        CHECK (target_sha256 IS NULL OR typeof(target_sha256) = 'text')
        CHECK (target_sha256 IS NULL OR (length(target_sha256) = 64 AND target_sha256 GLOB '[0-9a-f]*' AND target_sha256 NOT GLOB '*[^0-9a-f]*')),
    omission_sha256 TEXT NOT NULL
        CHECK (typeof(omission_sha256) = 'text')
        CHECK (length(omission_sha256) = 64)
        CHECK (omission_sha256 GLOB '[0-9a-f]*')
        CHECK (omission_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK (
        (reason = 'unsupported_syntax' AND start_line IS NULL AND start_col_utf8 IS NULL AND end_line IS NULL AND end_col_utf8 IS NULL AND target_sha256 IS NULL)
        OR
        (reason <> 'unsupported_syntax' AND start_line IS NOT NULL AND start_col_utf8 IS NOT NULL AND end_line IS NOT NULL AND end_col_utf8 IS NOT NULL AND target_sha256 IS NOT NULL AND (end_line > start_line OR (end_line = start_line AND end_col_utf8 >= start_col_utf8)))
    ),
    PRIMARY KEY (graph_build_id, omission_id)
);

CREATE INDEX idx_code_graph_builds_scope_order
    ON code_graph_builds(operation_task_id, snapshot_build_id, created_at, graph_build_id);

CREATE INDEX idx_code_graph_symbols_graph_order
    ON code_graph_symbols(graph_build_id, file_id, start_line, start_col_utf8, end_line, end_col_utf8, kind, qualified_name, symbol_id);

CREATE INDEX idx_code_graph_edges_graph_order
    ON code_graph_edges(graph_build_id, source_file_id, start_line, start_col_utf8, end_line, end_col_utf8, kind, source_node_kind, source_node_id, destination_node_kind, destination_node_id, edge_id);

CREATE INDEX idx_code_graph_omissions_graph_order
    ON code_graph_omissions(graph_build_id, file_id, (start_line IS NOT NULL), COALESCE(start_line, 0), COALESCE(start_col_utf8, 0), COALESCE(end_line, 0), COALESCE(end_col_utf8, 0), reason, (target_sha256 IS NOT NULL), COALESCE(target_sha256, ''), omission_ordinal, omission_id);

CREATE UNIQUE INDEX ux_code_graph_builds_snapshot
    ON code_graph_builds(snapshot_build_id);

CREATE UNIQUE INDEX ux_code_graph_builds_digest
    ON code_graph_builds(graph_sha256);

CREATE UNIQUE INDEX ux_code_graph_builds_audit_event
    ON code_graph_builds(audit_event_id);

CREATE UNIQUE INDEX ux_code_graph_symbols_id
    ON code_graph_symbols(graph_build_id, symbol_id);

CREATE UNIQUE INDEX ux_code_graph_edges_id
    ON code_graph_edges(graph_build_id, edge_id);

CREATE UNIQUE INDEX ux_code_graph_omissions_id
    ON code_graph_omissions(graph_build_id, omission_id);

CREATE UNIQUE INDEX ux_code_graph_omissions_ordinal
    ON code_graph_omissions(graph_build_id, file_id, omission_ordinal);

CREATE TRIGGER trg_code_graph_builds_no_update
BEFORE UPDATE ON code_graph_builds
BEGIN
    SELECT RAISE(ABORT, 'code graph builds are immutable');
END;

CREATE TRIGGER trg_code_graph_builds_no_delete
BEFORE DELETE ON code_graph_builds
BEGIN
    SELECT RAISE(ABORT, 'code graph builds are immutable');
END;

CREATE TRIGGER trg_code_graph_symbols_no_update
BEFORE UPDATE ON code_graph_symbols
BEGIN
    SELECT RAISE(ABORT, 'code graph symbols are immutable');
END;

CREATE TRIGGER trg_code_graph_symbols_no_delete
BEFORE DELETE ON code_graph_symbols
BEGIN
    SELECT RAISE(ABORT, 'code graph symbols are immutable');
END;

CREATE TRIGGER trg_code_graph_edges_no_update
BEFORE UPDATE ON code_graph_edges
BEGIN
    SELECT RAISE(ABORT, 'code graph edges are immutable');
END;

CREATE TRIGGER trg_code_graph_edges_no_delete
BEFORE DELETE ON code_graph_edges
BEGIN
    SELECT RAISE(ABORT, 'code graph edges are immutable');
END;

CREATE TRIGGER trg_code_graph_omissions_no_update
BEFORE UPDATE ON code_graph_omissions
BEGIN
    SELECT RAISE(ABORT, 'code graph omissions are immutable');
END;

CREATE TRIGGER trg_code_graph_omissions_no_delete
BEFORE DELETE ON code_graph_omissions
BEGIN
    SELECT RAISE(ABORT, 'code graph omissions are immutable');
END;

CREATE TRIGGER trg_code_graph_builds_task_guard
BEFORE INSERT ON code_graph_builds
WHEN NOT EXISTS (
        SELECT 1
        FROM tasks AS task
        JOIN code_snapshot_builds AS snapshot ON snapshot.build_id = NEW.snapshot_build_id
        WHERE task.task_id = NEW.operation_task_id
          AND task.status IN ('created', 'active', 'blocked')
          AND snapshot.operation_task_id = NEW.operation_task_id
          AND harness_sha256_utf8(task.workspace_root) = snapshot.workspace_root_sha256
          AND snapshot.parser_profile_id = NEW.parser_profile_id
    )
    OR NOT EXISTS (
        SELECT 1
        FROM harness_events AS event
        WHERE event.event_id = NEW.audit_event_id
          AND event.task_id = NEW.operation_task_id
          AND event.event_type = 'code.graph_built'
          AND event.schema_version = 1
          AND event.actor = NEW.actor
          AND event.trace_id = NEW.trace_id
          AND event.occurred_at = NEW.created_at
          AND event.payload_json = NEW.audit_payload_json
          AND harness_sha256_utf8(event.payload_json) = NEW.audit_payload_sha256
          AND harness_canonical_json(event.payload_json) IS event.payload_json
          AND json_valid(event.payload_json)
          AND (SELECT count(*) FROM json_each(event.payload_json)) = 18
          AND NOT EXISTS (
              SELECT 1 FROM json_each(event.payload_json)
              WHERE key NOT IN (
                  'schema_version', 'event_kind', 'task_id', 'parent_event_id', 'actor', 'trace_id',
                  'snapshot_build_id', 'graph_build_id', 'parser_profile_id', 'parser_runtime_id',
                  'parser_status', 'symbol_count', 'edge_count', 'omission_count', 'symbol_sha256',
                  'edge_sha256', 'omission_sha256', 'graph_sha256'
              )
          )
          AND json_type(event.payload_json, '$.schema_version') = 'integer'
          AND json_type(event.payload_json, '$.symbol_count') = 'integer'
          AND json_type(event.payload_json, '$.edge_count') = 'integer'
          AND json_type(event.payload_json, '$.omission_count') = 'integer'
          AND json_extract(event.payload_json, '$.schema_version') = 1
          AND json_extract(event.payload_json, '$.event_kind') = 'code.graph_built'
          AND json_extract(event.payload_json, '$.task_id') = NEW.operation_task_id
          AND json_extract(event.payload_json, '$.parent_event_id') IS (SELECT parent_event_id FROM harness_events WHERE event_id = NEW.audit_event_id)
          AND json_extract(event.payload_json, '$.actor') = NEW.actor
          AND json_extract(event.payload_json, '$.trace_id') = NEW.trace_id
          AND json_extract(event.payload_json, '$.snapshot_build_id') = NEW.snapshot_build_id
          AND json_extract(event.payload_json, '$.graph_build_id') = NEW.graph_build_id
          AND json_extract(event.payload_json, '$.parser_profile_id') = NEW.parser_profile_id
          AND json_extract(event.payload_json, '$.parser_runtime_id') = NEW.parser_runtime_id
          AND json_extract(event.payload_json, '$.parser_status') = NEW.parser_status
          AND json_extract(event.payload_json, '$.symbol_count') = NEW.symbol_count
          AND json_extract(event.payload_json, '$.edge_count') = NEW.edge_count
          AND json_extract(event.payload_json, '$.omission_count') = NEW.omission_count
          AND json_extract(event.payload_json, '$.symbol_sha256') = NEW.symbol_sha256
          AND json_extract(event.payload_json, '$.edge_sha256') = NEW.edge_sha256
          AND json_extract(event.payload_json, '$.omission_sha256') = NEW.omission_sha256
          AND json_extract(event.payload_json, '$.graph_sha256') = NEW.graph_sha256
          AND COALESCE((SELECT parent_event_id FROM harness_events WHERE event_id = NEW.audit_event_id), '') = COALESCE((
              SELECT prior.event_id
              FROM harness_events AS prior
              WHERE prior.task_id = NEW.operation_task_id
                AND prior.event_id <> NEW.audit_event_id
              ORDER BY prior.sequence DESC
              LIMIT 1
          ), '')
    )
    OR harness_sha256_utf8(NEW.audit_payload_json) <> NEW.audit_payload_sha256
    OR harness_canonical_json(NEW.audit_payload_json) IS NOT NEW.audit_payload_json
BEGIN
    SELECT RAISE(ABORT, 'code graph build audit guard failed');
END;

CREATE TRIGGER trg_code_graph_endpoint_guard
BEFORE INSERT ON code_graph_edges
WHEN NOT EXISTS (
        SELECT 1
        FROM code_graph_builds AS graph
        JOIN code_snapshot_files AS source_file
          ON source_file.build_id = graph.snapshot_build_id
         AND source_file.file_id = NEW.source_file_id
        WHERE graph.graph_build_id = NEW.graph_build_id
          AND (
              SELECT count(*)
              FROM code_graph_edges AS existing
              WHERE existing.graph_build_id = NEW.graph_build_id
          ) < graph.edge_count
    )
    OR NOT (
        (NEW.source_node_kind = 'file' AND NEW.source_node_id = NEW.source_file_id)
        OR
        (NEW.source_node_kind = 'symbol' AND EXISTS (
            SELECT 1 FROM code_graph_symbols AS source_symbol
            WHERE source_symbol.graph_build_id = NEW.graph_build_id
              AND source_symbol.symbol_id = NEW.source_node_id
              AND source_symbol.file_id = NEW.source_file_id
        ))
    )
    OR NOT (
        (NEW.destination_node_kind = 'file' AND EXISTS (
            SELECT 1 FROM code_graph_builds AS graph
            JOIN code_snapshot_files AS destination_file
              ON destination_file.build_id = graph.snapshot_build_id
            WHERE graph.graph_build_id = NEW.graph_build_id
              AND destination_file.file_id = NEW.destination_node_id
        ))
        OR
        (NEW.destination_node_kind = 'symbol' AND EXISTS (
            SELECT 1 FROM code_graph_symbols
            WHERE graph_build_id = NEW.graph_build_id AND symbol_id = NEW.destination_node_id
        ))
    )
    OR NOT (
        (
            NEW.kind = 'contains'
            AND (
                (
                    NEW.source_node_kind = 'file'
                    AND NEW.destination_node_kind = 'symbol'
                    AND EXISTS (
                        SELECT 1 FROM code_graph_symbols AS destination_symbol
                        WHERE destination_symbol.graph_build_id = NEW.graph_build_id
                          AND destination_symbol.symbol_id = NEW.destination_node_id
                          AND destination_symbol.file_id = NEW.source_file_id
                          AND destination_symbol.kind = 'module'
                          AND destination_symbol.parent_symbol_id IS NULL
                          AND destination_symbol.start_line = NEW.start_line
                          AND destination_symbol.start_col_utf8 = NEW.start_col_utf8
                          AND destination_symbol.end_line = NEW.end_line
                          AND destination_symbol.end_col_utf8 = NEW.end_col_utf8
                    )
                )
                OR (
                    NEW.source_node_kind = 'symbol'
                    AND NEW.destination_node_kind = 'symbol'
                    AND EXISTS (
                        SELECT 1 FROM code_graph_symbols AS destination_symbol
                        WHERE destination_symbol.graph_build_id = NEW.graph_build_id
                          AND destination_symbol.symbol_id = NEW.destination_node_id
                          AND destination_symbol.file_id = NEW.source_file_id
                          AND destination_symbol.parent_symbol_id = NEW.source_node_id
                          AND destination_symbol.start_line = NEW.start_line
                          AND destination_symbol.start_col_utf8 = NEW.start_col_utf8
                          AND destination_symbol.end_line = NEW.end_line
                          AND destination_symbol.end_col_utf8 = NEW.end_col_utf8
                    )
                )
            )
        )
        OR (
            NEW.kind = 'defines'
            AND NEW.destination_node_kind = 'symbol'
            AND EXISTS (
                SELECT 1 FROM code_graph_symbols AS destination_symbol
                WHERE destination_symbol.graph_build_id = NEW.graph_build_id
                  AND destination_symbol.symbol_id = NEW.destination_node_id
                  AND destination_symbol.file_id = NEW.source_file_id
                  AND destination_symbol.kind <> 'module'
                  AND destination_symbol.start_line = NEW.start_line
                  AND destination_symbol.start_col_utf8 = NEW.start_col_utf8
                  AND destination_symbol.end_line = NEW.end_line
                  AND destination_symbol.end_col_utf8 = NEW.end_col_utf8
                  AND (
                      (
                          NEW.source_node_kind = 'file'
                          AND EXISTS (
                              SELECT 1 FROM code_graph_symbols AS module
                              WHERE module.graph_build_id = NEW.graph_build_id
                                AND module.symbol_id = destination_symbol.parent_symbol_id
                                AND module.file_id = NEW.source_file_id
                                AND module.kind = 'module'
                          )
                      )
                      OR (
                          NEW.source_node_kind = 'symbol'
                          AND destination_symbol.parent_symbol_id = NEW.source_node_id
                      )
                  )
            )
        )
        OR (
            NEW.kind = 'imports'
            AND NEW.source_node_kind = 'file'
            AND NEW.destination_node_kind = 'file'
        )
        OR (
            NEW.kind = 'references'
            AND NEW.source_node_kind = 'symbol'
            AND NEW.destination_node_kind = 'symbol'
            AND EXISTS (
                SELECT 1 FROM code_graph_symbols AS destination_symbol
                WHERE destination_symbol.graph_build_id = NEW.graph_build_id
                  AND destination_symbol.symbol_id = NEW.destination_node_id
                  AND destination_symbol.file_id = NEW.source_file_id
            )
        )
        OR (
            NEW.kind = 'inherits'
            AND NEW.source_node_kind = 'symbol'
            AND NEW.destination_node_kind = 'symbol'
            AND EXISTS (
                SELECT 1 FROM code_graph_symbols AS source_symbol
                WHERE source_symbol.graph_build_id = NEW.graph_build_id
                  AND source_symbol.symbol_id = NEW.source_node_id
                  AND source_symbol.kind = 'class'
            )
            AND EXISTS (
                SELECT 1 FROM code_graph_symbols AS destination_symbol
                WHERE destination_symbol.graph_build_id = NEW.graph_build_id
                  AND destination_symbol.symbol_id = NEW.destination_node_id
                  AND destination_symbol.kind = 'class'
                  AND destination_symbol.file_id = NEW.source_file_id
            )
        )
    )
BEGIN
    SELECT RAISE(ABORT, 'code graph endpoint guard failed');
END;

CREATE TRIGGER trg_code_graph_child_guard
BEFORE INSERT ON code_graph_symbols
WHEN NOT EXISTS (
        SELECT 1
        FROM code_graph_builds AS graph
        JOIN code_snapshot_files AS file
          ON file.build_id = graph.snapshot_build_id
         AND file.file_id = NEW.file_id
        WHERE graph.graph_build_id = NEW.graph_build_id
          AND (
              SELECT count(*)
              FROM code_graph_symbols AS existing
              WHERE existing.graph_build_id = NEW.graph_build_id
          ) < graph.symbol_count
    )
    OR (
        SELECT count(*)
        FROM code_graph_symbols AS existing
        WHERE existing.graph_build_id = NEW.graph_build_id
          AND existing.file_id = NEW.file_id
    ) >= 20000
    OR (
        NEW.kind = 'module'
        AND (
            NEW.parent_symbol_id IS NOT NULL
            OR NEW.qualified_name <> '<module>'
            OR EXISTS (
                SELECT 1 FROM code_graph_symbols AS module
                WHERE module.graph_build_id = NEW.graph_build_id
                  AND module.file_id = NEW.file_id
                  AND module.kind = 'module'
            )
        )
    )
    OR (
        NEW.kind <> 'module'
        AND (
            NEW.parent_symbol_id IS NULL
            OR NOT EXISTS (
                SELECT 1 FROM code_graph_symbols AS parent
                WHERE parent.graph_build_id = NEW.graph_build_id
                  AND parent.symbol_id = NEW.parent_symbol_id
                  AND parent.file_id = NEW.file_id
                  AND parent.kind IN ('module', 'class', 'function', 'async_function', 'method', 'async_method')
                  AND (
                      (
                          parent.kind = 'module'
                          AND instr(NEW.qualified_name, '.') = 0
                          AND NEW.qualified_name <> '<module>'
                      )
                      OR (
                          parent.kind <> 'module'
                          AND substr(NEW.qualified_name, 1, length(parent.qualified_name) + 1) = parent.qualified_name || '.'
                          AND length(NEW.qualified_name) > length(parent.qualified_name) + 1
                          AND instr(substr(NEW.qualified_name, length(parent.qualified_name) + 2), '.') = 0
                      )
                  )
            )
        )
    )
BEGIN
    SELECT RAISE(ABORT, 'code graph child guard failed');
END;

CREATE TRIGGER trg_code_graph_omission_guard
BEFORE INSERT ON code_graph_omissions
WHEN NOT EXISTS (
        SELECT 1
        FROM code_graph_builds AS graph
        JOIN code_snapshot_files AS file
          ON file.build_id = graph.snapshot_build_id
         AND file.file_id = NEW.file_id
        WHERE graph.graph_build_id = NEW.graph_build_id
          AND (
              SELECT count(*)
              FROM code_graph_omissions AS existing
              WHERE existing.graph_build_id = NEW.graph_build_id
          ) < graph.omission_count
    )
    OR NEW.omission_ordinal <> (
        SELECT count(*)
        FROM code_graph_omissions AS existing
        WHERE existing.graph_build_id = NEW.graph_build_id
          AND existing.file_id = NEW.file_id
    )
BEGIN
    SELECT RAISE(ABORT, 'code graph omission guard failed');
END;
