CREATE TABLE code_snapshot_builds (
    build_id TEXT PRIMARY KEY
        CHECK (typeof(build_id) = 'text')
        CHECK (length(build_id) = 36)
        CHECK (instr(build_id, char(0)) = 0),
    project_id TEXT NOT NULL
        CHECK (typeof(project_id) = 'text')
        CHECK (length(CAST(project_id AS BLOB)) BETWEEN 1 AND 256)
        CHECK (instr(project_id, char(0)) = 0),
    operation_task_id TEXT NOT NULL
        CHECK (typeof(operation_task_id) = 'text')
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (length(operation_task_id) = 36),
    workspace_root_sha256 TEXT NOT NULL
        CHECK (typeof(workspace_root_sha256) = 'text')
        CHECK (length(workspace_root_sha256) = 64)
        CHECK (workspace_root_sha256 GLOB '[0-9a-f]*')
        CHECK (workspace_root_sha256 NOT GLOB '*[^0-9a-f]*'),
    capture_provenance TEXT NOT NULL
        CHECK (typeof(capture_provenance) = 'text')
        CHECK (length(CAST(capture_provenance AS BLOB)) BETWEEN 1 AND 128)
        CHECK (instr(capture_provenance, char(0)) = 0),
    parser_profile_id TEXT NOT NULL
        CHECK (typeof(parser_profile_id) = 'text')
        CHECK (length(CAST(parser_profile_id AS BLOB)) BETWEEN 1 AND 128)
        CHECK (instr(parser_profile_id, char(0)) = 0),
    manifest_sha256 TEXT NOT NULL
        CHECK (typeof(manifest_sha256) = 'text')
        CHECK (length(manifest_sha256) = 64)
        CHECK (manifest_sha256 GLOB '[0-9a-f]*')
        CHECK (manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
    file_count INTEGER NOT NULL
        CHECK (typeof(file_count) = 'integer')
        CHECK (file_count BETWEEN 0 AND 10000),
    total_bytes INTEGER NOT NULL
        CHECK (typeof(total_bytes) = 'integer')
        CHECK (total_bytes BETWEEN 0 AND 33554432),
    build_sha256 TEXT NOT NULL
        CHECK (typeof(build_sha256) = 'text')
        CHECK (length(build_sha256) = 64)
        CHECK (build_sha256 GLOB '[0-9a-f]*')
        CHECK (build_sha256 NOT GLOB '*[^0-9a-f]*'),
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

CREATE TABLE code_snapshot_files (
    build_id TEXT NOT NULL
        CHECK (typeof(build_id) = 'text')
        REFERENCES code_snapshot_builds(build_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    file_ordinal INTEGER NOT NULL
        CHECK (typeof(file_ordinal) = 'integer')
        CHECK (file_ordinal BETWEEN 0 AND 9999),
    file_id TEXT NOT NULL
        CHECK (typeof(file_id) = 'text')
        CHECK (length(file_id) = 64)
        CHECK (file_id GLOB '[0-9a-f]*')
        CHECK (file_id NOT GLOB '*[^0-9a-f]*'),
    path_posix TEXT NOT NULL
        CHECK (typeof(path_posix) = 'text')
        CHECK (length(CAST(path_posix AS BLOB)) BETWEEN 1 AND 4096)
        CHECK (instr(path_posix, char(0)) = 0),
    language TEXT NOT NULL
        CHECK (typeof(language) = 'text')
        CHECK (length(CAST(language AS BLOB)) BETWEEN 1 AND 32)
        CHECK (instr(language, char(0)) = 0),
    source_provenance_sha256 TEXT
        CHECK (source_provenance_sha256 IS NULL OR typeof(source_provenance_sha256) = 'text')
        CHECK (source_provenance_sha256 IS NULL OR (length(source_provenance_sha256) = 64 AND source_provenance_sha256 GLOB '[0-9a-f]*' AND source_provenance_sha256 NOT GLOB '*[^0-9a-f]*')),
    byte_length INTEGER NOT NULL
        CHECK (typeof(byte_length) = 'integer')
        CHECK (byte_length BETWEEN 0 AND 1048576),
    content_sha256 TEXT NOT NULL
        CHECK (typeof(content_sha256) = 'text')
        CHECK (length(content_sha256) = 64)
        CHECK (content_sha256 GLOB '[0-9a-f]*')
        CHECK (content_sha256 NOT GLOB '*[^0-9a-f]*'),
    file_sha256 TEXT NOT NULL
        CHECK (typeof(file_sha256) = 'text')
        CHECK (length(file_sha256) = 64)
        CHECK (file_sha256 GLOB '[0-9a-f]*')
        CHECK (file_sha256 NOT GLOB '*[^0-9a-f]*'),
    parser_status TEXT NOT NULL
        CHECK (typeof(parser_status) = 'text')
        CHECK (parser_status = 'snapshot_only'),
    PRIMARY KEY (build_id, file_ordinal)
);

CREATE TABLE code_snapshot_audit_links (
    build_id TEXT PRIMARY KEY
        CHECK (typeof(build_id) = 'text')
        REFERENCES code_snapshot_builds(build_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    event_id TEXT NOT NULL
        CHECK (typeof(event_id) = 'text')
        REFERENCES harness_events(event_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (length(event_id) = 36),
    task_id TEXT NOT NULL
        CHECK (typeof(task_id) = 'text')
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (length(task_id) = 36),
    build_sha256 TEXT NOT NULL
        CHECK (typeof(build_sha256) = 'text')
        CHECK (length(build_sha256) = 64)
        CHECK (build_sha256 GLOB '[0-9a-f]*')
        CHECK (build_sha256 NOT GLOB '*[^0-9a-f]*'),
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

CREATE INDEX idx_code_snapshot_builds_scope_order
    ON code_snapshot_builds(operation_task_id, project_id, workspace_root_sha256, created_at, build_id);

CREATE INDEX idx_code_snapshot_files_build_order
    ON code_snapshot_files(build_id, file_ordinal, file_id);

CREATE INDEX idx_code_snapshot_files_build_path
    ON code_snapshot_files(build_id, path_posix);

CREATE UNIQUE INDEX ux_code_snapshot_builds_build_digest
    ON code_snapshot_builds(build_sha256);

CREATE UNIQUE INDEX ux_code_snapshot_builds_audit_event
    ON code_snapshot_builds(audit_event_id);

CREATE UNIQUE INDEX ux_code_snapshot_files_build_file_id
    ON code_snapshot_files(build_id, file_id);

CREATE UNIQUE INDEX ux_code_snapshot_files_build_path
    ON code_snapshot_files(build_id, path_posix);

CREATE UNIQUE INDEX ux_code_snapshot_audit_links_event_id
    ON code_snapshot_audit_links(event_id);

CREATE TRIGGER trg_code_snapshot_builds_no_update
BEFORE UPDATE ON code_snapshot_builds
BEGIN
    SELECT RAISE(ABORT, 'code snapshot builds are immutable');
END;

CREATE TRIGGER trg_code_snapshot_builds_no_delete
BEFORE DELETE ON code_snapshot_builds
BEGIN
    SELECT RAISE(ABORT, 'code snapshot builds are immutable');
END;

CREATE TRIGGER trg_code_snapshot_files_no_update
BEFORE UPDATE ON code_snapshot_files
BEGIN
    SELECT RAISE(ABORT, 'code snapshot files are immutable');
END;

CREATE TRIGGER trg_code_snapshot_files_no_delete
BEFORE DELETE ON code_snapshot_files
BEGIN
    SELECT RAISE(ABORT, 'code snapshot files are immutable');
END;

CREATE TRIGGER trg_code_snapshot_audit_links_no_update
BEFORE UPDATE ON code_snapshot_audit_links
BEGIN
    SELECT RAISE(ABORT, 'code snapshot audit links are immutable');
END;

CREATE TRIGGER trg_code_snapshot_audit_links_no_delete
BEFORE DELETE ON code_snapshot_audit_links
BEGIN
    SELECT RAISE(ABORT, 'code snapshot audit links are immutable');
END;

CREATE TRIGGER trg_code_snapshot_builds_task_guard
BEFORE INSERT ON code_snapshot_builds
WHEN NOT EXISTS (
        SELECT 1 FROM tasks
        WHERE task_id = NEW.operation_task_id
          AND status IN ('created', 'active', 'blocked')
          AND harness_sha256_utf8(workspace_root) = NEW.workspace_root_sha256
    )
    OR NOT EXISTS (
        SELECT 1
        FROM harness_events AS event
        WHERE event.event_id = NEW.audit_event_id
          AND event.task_id = NEW.operation_task_id
          AND event.event_type = 'code.snapshot_built'
          AND event.schema_version = 1
          AND event.actor = NEW.actor
          AND event.trace_id = NEW.trace_id
          AND event.occurred_at = NEW.created_at
          AND event.payload_json = NEW.audit_payload_json
          AND harness_sha256_utf8(event.payload_json) = NEW.audit_payload_sha256
          AND harness_canonical_json(event.payload_json) IS event.payload_json
          AND json_valid(event.payload_json)
          AND (SELECT count(*) FROM json_each(event.payload_json)) = 12
          AND NOT EXISTS (
              SELECT 1 FROM json_each(event.payload_json)
              WHERE key NOT IN (
                  'schema_version', 'event_kind', 'task_id', 'parent_event_id',
                  'actor', 'trace_id', 'project_id', 'build_id', 'manifest_sha256',
                  'file_count', 'total_bytes', 'build_sha256'
              )
          )
          AND json_type(event.payload_json, '$.schema_version') = 'integer'
          AND json_type(event.payload_json, '$.file_count') = 'integer'
          AND json_type(event.payload_json, '$.total_bytes') = 'integer'
          AND json_extract(event.payload_json, '$.schema_version') = 1
          AND json_extract(event.payload_json, '$.event_kind') = 'code.snapshot_built'
          AND json_extract(event.payload_json, '$.task_id') = NEW.operation_task_id
          AND json_extract(event.payload_json, '$.parent_event_id') IS (
              SELECT parent_event_id FROM harness_events WHERE event_id = NEW.audit_event_id
          )
          AND json_extract(event.payload_json, '$.actor') = NEW.actor
          AND json_extract(event.payload_json, '$.trace_id') = NEW.trace_id
          AND json_extract(event.payload_json, '$.project_id') = NEW.project_id
          AND json_extract(event.payload_json, '$.build_id') = NEW.build_id
          AND json_extract(event.payload_json, '$.manifest_sha256') = NEW.manifest_sha256
          AND json_extract(event.payload_json, '$.file_count') = NEW.file_count
          AND json_extract(event.payload_json, '$.total_bytes') = NEW.total_bytes
          AND json_extract(event.payload_json, '$.build_sha256') = NEW.build_sha256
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
    SELECT RAISE(ABORT, 'code snapshot build audit guard failed');
END;

CREATE TRIGGER trg_code_snapshot_audit_links_exact_guard
BEFORE INSERT ON code_snapshot_audit_links
WHEN NOT EXISTS (
        SELECT 1
        FROM code_snapshot_builds AS build
        JOIN harness_events AS event ON event.event_id = NEW.event_id
        WHERE build.build_id = NEW.build_id
          AND build.audit_event_id = NEW.event_id
          AND build.operation_task_id = NEW.task_id
          AND build.build_sha256 = NEW.build_sha256
          AND build.actor = NEW.actor
          AND build.trace_id = NEW.trace_id
          AND build.audit_payload_json = NEW.audit_payload_json
          AND build.audit_payload_sha256 = NEW.audit_payload_sha256
          AND event.task_id = NEW.task_id
          AND event.event_id = NEW.event_id
          AND event.payload_json = NEW.audit_payload_json
          AND event.event_type = 'code.snapshot_built'
          AND event.schema_version = 1
          AND event.actor = NEW.actor
          AND event.trace_id = NEW.trace_id
          AND harness_sha256_utf8(NEW.audit_payload_json) = NEW.audit_payload_sha256
          AND harness_canonical_json(NEW.audit_payload_json) IS NEW.audit_payload_json
    )
BEGIN
    SELECT RAISE(ABORT, 'code snapshot audit link guard failed');
END;
