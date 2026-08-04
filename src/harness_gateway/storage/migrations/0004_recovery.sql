CREATE TABLE recovery_task_snapshots (
    task_id TEXT NOT NULL
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    task_version INTEGER NOT NULL
        CHECK (typeof(task_version) = 'integer')
        CHECK (task_version >= 0),
    canonical_task_json TEXT NOT NULL
        CHECK (length(CAST(canonical_task_json AS BLOB)) BETWEEN 1 AND 65536)
        CHECK (instr(canonical_task_json, char(0)) = 0),
    content_sha256 TEXT NOT NULL
        CHECK (length(content_sha256) = 64)
        CHECK (content_sha256 = lower(content_sha256))
        CHECK (content_sha256 NOT GLOB '*[^0-9a-f]*'),
    first_captured_at TEXT NOT NULL
        CHECK (length(CAST(first_captured_at AS BLOB)) = 27)
        CHECK (first_captured_at GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]Z')
        CHECK (instr(first_captured_at, char(0)) = 0),
    PRIMARY KEY (task_id, task_version)
);

CREATE TABLE recovery_manifests (
    manifest_id TEXT PRIMARY KEY
        CHECK (length(manifest_id) = 36)
        CHECK (manifest_id = lower(manifest_id))
        CHECK (instr(manifest_id, char(0)) = 0),
    manifest_schema_version INTEGER NOT NULL
        CHECK (typeof(manifest_schema_version) = 'integer')
        CHECK (manifest_schema_version = 1),
    task_id TEXT NOT NULL
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    task_version INTEGER NOT NULL
        CHECK (typeof(task_version) = 'integer')
        CHECK (task_version >= 0),
    workspace_root_sha256 TEXT NOT NULL
        CHECK (length(workspace_root_sha256) = 64)
        CHECK (workspace_root_sha256 = lower(workspace_root_sha256))
        CHECK (workspace_root_sha256 NOT GLOB '*[^0-9a-f]*'),
    event_count INTEGER NOT NULL
        CHECK (typeof(event_count) = 'integer')
        CHECK (event_count >= 0),
    event_watermark INTEGER NOT NULL
        CHECK (typeof(event_watermark) = 'integer')
        CHECK (event_watermark >= 0),
    packet_schema_version INTEGER NOT NULL
        CHECK (typeof(packet_schema_version) = 'integer')
        CHECK (packet_schema_version IN (1, 2, 3)),
    reference_count INTEGER NOT NULL
        CHECK (typeof(reference_count) = 'integer')
        CHECK (reference_count BETWEEN 1 AND 256),
    omission_count INTEGER NOT NULL
        CHECK (typeof(omission_count) = 'integer')
        CHECK (omission_count BETWEEN 0 AND 4),
    expected_packet_sha256 TEXT NOT NULL
        CHECK (length(expected_packet_sha256) = 64)
        CHECK (expected_packet_sha256 = lower(expected_packet_sha256))
        CHECK (expected_packet_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL
        CHECK (length(CAST(created_at AS BLOB)) = 27)
        CHECK (created_at GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]Z')
        CHECK (instr(created_at, char(0)) = 0),
    created_event_id TEXT NOT NULL UNIQUE
        CHECK (length(created_event_id) = 36)
        CHECK (created_event_id = lower(created_event_id))
        CHECK (instr(created_event_id, char(0)) = 0),
    created_event_sequence INTEGER NOT NULL UNIQUE
        CHECK (typeof(created_event_sequence) = 'integer')
        CHECK (created_event_sequence >= 1),
    manifest_sha256 TEXT NOT NULL UNIQUE
        CHECK (length(manifest_sha256) = 64)
        CHECK (manifest_sha256 = lower(manifest_sha256))
        CHECK (manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
    FOREIGN KEY (task_id, task_version)
        REFERENCES recovery_task_snapshots(task_id, task_version)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (created_event_sequence, created_event_id, task_id)
        REFERENCES harness_events(sequence, event_id, task_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE recovery_manifest_references (
    manifest_id TEXT NOT NULL
        REFERENCES recovery_manifests(manifest_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL
        CHECK (typeof(ordinal) = 'integer')
        CHECK (ordinal BETWEEN 0 AND 255),
    source_kind TEXT NOT NULL
        CHECK (source_kind IN ('task', 'event', 'memory', 'skill')),
    source_id TEXT NOT NULL
        CHECK (length(CAST(source_id AS BLOB)) BETWEEN 1 AND 512)
        CHECK (instr(source_id, char(0)) = 0),
    source_version INTEGER NOT NULL
        CHECK (typeof(source_version) = 'integer')
        CHECK (source_version >= 0),
    content_sha256 TEXT NOT NULL
        CHECK (length(content_sha256) = 64)
        CHECK (content_sha256 = lower(content_sha256))
        CHECK (content_sha256 NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY (manifest_id, ordinal),
    UNIQUE (manifest_id, source_kind, source_id)
);

CREATE TABLE recovery_manifest_omissions (
    manifest_id TEXT NOT NULL
        REFERENCES recovery_manifests(manifest_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL
        CHECK (typeof(ordinal) = 'integer')
        CHECK (ordinal BETWEEN 0 AND 3),
    source_kind TEXT NOT NULL
        CHECK (source_kind IN ('event', 'memory', 'skill')),
    reason TEXT NOT NULL
        CHECK (reason IN ('item_limit', 'byte_limit', 'candidate_limit')),
    omitted_item_count INTEGER NOT NULL
        CHECK (typeof(omitted_item_count) = 'integer')
        CHECK (omitted_item_count >= 1),
    first_omitted_source_id TEXT NOT NULL
        CHECK (length(CAST(first_omitted_source_id AS BLOB)) BETWEEN 1 AND 512)
        CHECK (instr(first_omitted_source_id, char(0)) = 0),
    first_omitted_source_version INTEGER NOT NULL
        CHECK (typeof(first_omitted_source_version) = 'integer')
        CHECK (first_omitted_source_version >= 0),
    first_omitted_position INTEGER
        CHECK (first_omitted_position IS NULL OR (
            typeof(first_omitted_position) = 'integer'
            AND first_omitted_position >= 0
        )),
    PRIMARY KEY (manifest_id, ordinal),
    UNIQUE (manifest_id, source_kind, first_omitted_source_id)
);

CREATE INDEX idx_tasks_recovery_order
    ON tasks(workspace_root, created_at, task_id)
    WHERE status IN ('created', 'active', 'blocked');

CREATE UNIQUE INDEX ux_harness_events_recovery_identity
    ON harness_events(sequence, event_id, task_id);

CREATE INDEX idx_recovery_manifests_task_sequence
    ON recovery_manifests(task_id, created_event_sequence, manifest_id);

CREATE INDEX idx_recovery_manifests_snapshot
    ON recovery_manifests(task_id, task_version, manifest_id);

CREATE INDEX idx_recovery_manifest_references_source
    ON recovery_manifest_references(source_kind, source_id, source_version, manifest_id, ordinal);

CREATE INDEX idx_recovery_manifest_omissions_anchor
    ON recovery_manifest_omissions(source_kind, first_omitted_source_id, first_omitted_source_version, manifest_id, ordinal);

CREATE TRIGGER recovery_task_snapshots_validate_insert
BEFORE INSERT ON recovery_task_snapshots
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM tasks
        WHERE task_id = NEW.task_id
          AND version = NEW.task_version
          AND NEW.first_captured_at >= created_at
    ) THEN RAISE(ABORT, 'invalid recovery task snapshot identity') END;
END;

CREATE TRIGGER recovery_manifests_validate_insert
BEFORE INSERT ON recovery_manifests
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM recovery_task_snapshots
        WHERE task_id = NEW.task_id AND task_version = NEW.task_version
    ) THEN RAISE(ABORT, 'invalid recovery manifest snapshot') END;
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM harness_events
        WHERE sequence = NEW.created_event_sequence
          AND event_id = NEW.created_event_id
          AND task_id = NEW.task_id
          AND event_type = 'recovery.manifest_created'
          AND schema_version = 1
          AND occurred_at = NEW.created_at
          AND parent_event_id IS NULL
          AND sequence > NEW.event_watermark
    ) THEN RAISE(ABORT, 'invalid recovery audit event') END;
END;

CREATE TRIGGER recovery_manifest_references_validate_insert
BEFORE INSERT ON recovery_manifest_references
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM recovery_manifests
        WHERE manifest_id = NEW.manifest_id AND NEW.ordinal < reference_count
    ) THEN RAISE(ABORT, 'invalid recovery reference ordinal') END;
END;

CREATE TRIGGER recovery_manifest_omissions_validate_insert
BEFORE INSERT ON recovery_manifest_omissions
BEGIN
    SELECT CASE WHEN NOT EXISTS (
        SELECT 1 FROM recovery_manifests
        WHERE manifest_id = NEW.manifest_id AND NEW.ordinal < omission_count
    ) THEN RAISE(ABORT, 'invalid recovery omission ordinal') END;
    SELECT CASE WHEN NEW.reason = 'candidate_limit' AND NEW.source_kind != 'event'
        THEN RAISE(ABORT, 'candidate omission must be event scoped') END;
END;

CREATE TRIGGER recovery_task_snapshots_prevent_update
BEFORE UPDATE ON recovery_task_snapshots
BEGIN SELECT RAISE(ABORT, 'recovery task snapshots are immutable'); END;

CREATE TRIGGER recovery_task_snapshots_prevent_delete
BEFORE DELETE ON recovery_task_snapshots
BEGIN SELECT RAISE(ABORT, 'recovery task snapshots cannot be deleted'); END;

CREATE TRIGGER recovery_manifests_prevent_update
BEFORE UPDATE ON recovery_manifests
BEGIN SELECT RAISE(ABORT, 'recovery manifests are immutable'); END;

CREATE TRIGGER recovery_manifests_prevent_delete
BEFORE DELETE ON recovery_manifests
BEGIN SELECT RAISE(ABORT, 'recovery manifests cannot be deleted'); END;

CREATE TRIGGER recovery_manifest_references_prevent_update
BEFORE UPDATE ON recovery_manifest_references
BEGIN SELECT RAISE(ABORT, 'recovery manifest references are immutable'); END;

CREATE TRIGGER recovery_manifest_references_prevent_delete
BEFORE DELETE ON recovery_manifest_references
BEGIN SELECT RAISE(ABORT, 'recovery manifest references cannot be deleted'); END;

CREATE TRIGGER recovery_manifest_omissions_prevent_update
BEFORE UPDATE ON recovery_manifest_omissions
BEGIN SELECT RAISE(ABORT, 'recovery manifest omissions are immutable'); END;

CREATE TRIGGER recovery_manifest_omissions_prevent_delete
BEFORE DELETE ON recovery_manifest_omissions
BEGIN SELECT RAISE(ABORT, 'recovery manifest omissions cannot be deleted'); END;
