CREATE TABLE tasks (
    task_id TEXT PRIMARY KEY
        CHECK (length(task_id) = 36),
    workspace_root TEXT NOT NULL
        CHECK (length(CAST(workspace_root AS BLOB)) BETWEEN 1 AND 4096)
        CHECK (instr(workspace_root, char(0)) = 0),
    title TEXT NOT NULL
        CHECK (length(CAST(title AS BLOB)) BETWEEN 1 AND 512)
        CHECK (instr(title, char(0)) = 0),
    objective TEXT NOT NULL
        CHECK (length(CAST(objective AS BLOB)) BETWEEN 1 AND 16384)
        CHECK (instr(objective, char(0)) = 0),
    parent_task_id TEXT
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    status TEXT NOT NULL
        CHECK (status IN (
            'created', 'active', 'blocked', 'completed', 'failed', 'cancelled'
        )),
    version INTEGER NOT NULL
        CHECK (version >= 0),
    created_at TEXT NOT NULL
        CHECK (length(CAST(created_at AS BLOB)) BETWEEN 1 AND 32)
        CHECK (instr(created_at, char(0)) = 0),
    updated_at TEXT NOT NULL
        CHECK (length(CAST(updated_at AS BLOB)) BETWEEN 1 AND 32)
        CHECK (instr(updated_at, char(0)) = 0)
);

CREATE INDEX idx_tasks_parent_task_id ON tasks(parent_task_id);

CREATE TABLE harness_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE
        CHECK (length(event_id) = 36),
    task_id TEXT NOT NULL
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    event_type TEXT NOT NULL
        CHECK (length(CAST(event_type AS BLOB)) BETWEEN 1 AND 128)
        CHECK (instr(event_type, char(0)) = 0),
    actor TEXT NOT NULL
        CHECK (length(CAST(actor AS BLOB)) BETWEEN 1 AND 256)
        CHECK (instr(actor, char(0)) = 0),
    trace_id TEXT NOT NULL
        CHECK (length(CAST(trace_id AS BLOB)) BETWEEN 1 AND 256)
        CHECK (instr(trace_id, char(0)) = 0),
    parent_event_id TEXT
        REFERENCES harness_events(event_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    payload_json TEXT NOT NULL
        CHECK (length(CAST(payload_json AS BLOB)) <= 65536)
        CHECK (instr(payload_json, char(0)) = 0),
    occurred_at TEXT NOT NULL
        CHECK (length(CAST(occurred_at AS BLOB)) BETWEEN 1 AND 32)
        CHECK (instr(occurred_at, char(0)) = 0),
    schema_version INTEGER NOT NULL
        CHECK (schema_version BETWEEN 1 AND 2147483647)
);

CREATE INDEX idx_harness_events_task_sequence
    ON harness_events(task_id, sequence);

CREATE INDEX idx_harness_events_type_sequence
    ON harness_events(event_type, sequence);

CREATE INDEX idx_harness_events_trace_sequence
    ON harness_events(trace_id, sequence);

CREATE TRIGGER harness_events_prevent_update
BEFORE UPDATE ON harness_events
BEGIN
    SELECT RAISE(ABORT, 'harness events are append-only');
END;

CREATE TRIGGER harness_events_prevent_delete
BEFORE DELETE ON harness_events
BEGIN
    SELECT RAISE(ABORT, 'harness events are append-only');
END;
