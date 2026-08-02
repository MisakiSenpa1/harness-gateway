CREATE UNIQUE INDEX ux_harness_events_event_task
    ON harness_events(event_id, task_id);

CREATE TABLE memory_records (
    memory_id TEXT PRIMARY KEY
        CHECK (length(memory_id) = 36)
        CHECK (memory_id = lower(memory_id))
        CHECK (substr(memory_id, 9, 1) = '-')
        CHECK (substr(memory_id, 14, 1) = '-')
        CHECK (substr(memory_id, 19, 1) = '-')
        CHECK (substr(memory_id, 24, 1) = '-')
        CHECK (length(replace(memory_id, '-', '')) = 32)
        CHECK (memory_id NOT GLOB '*[^0-9a-f-]*'),
    project_root TEXT NOT NULL
        CHECK (length(CAST(project_root AS BLOB)) BETWEEN 1 AND 4096)
        CHECK (instr(project_root, char(0)) = 0),
    scope TEXT NOT NULL
        CHECK (scope IN ('project', 'task')),
    scope_task_id TEXT
        CHECK (scope_task_id IS NULL OR (
            length(scope_task_id) = 36
            AND scope_task_id = lower(scope_task_id)
            AND substr(scope_task_id, 9, 1) = '-'
            AND substr(scope_task_id, 14, 1) = '-'
            AND substr(scope_task_id, 19, 1) = '-'
            AND substr(scope_task_id, 24, 1) = '-'
            AND length(replace(scope_task_id, '-', '')) = 32
            AND scope_task_id NOT GLOB '*[^0-9a-f-]*'
        ))
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    origin_task_id TEXT NOT NULL
        CHECK (length(origin_task_id) = 36)
        CHECK (origin_task_id = lower(origin_task_id))
        CHECK (substr(origin_task_id, 9, 1) = '-')
        CHECK (substr(origin_task_id, 14, 1) = '-')
        CHECK (substr(origin_task_id, 19, 1) = '-')
        CHECK (substr(origin_task_id, 24, 1) = '-')
        CHECK (length(replace(origin_task_id, '-', '')) = 32)
        CHECK (origin_task_id NOT GLOB '*[^0-9a-f-]*')
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    origin_event_id TEXT
        CHECK (origin_event_id IS NULL OR (
            length(origin_event_id) = 36
            AND origin_event_id = lower(origin_event_id)
            AND substr(origin_event_id, 9, 1) = '-'
            AND substr(origin_event_id, 14, 1) = '-'
            AND substr(origin_event_id, 19, 1) = '-'
            AND substr(origin_event_id, 24, 1) = '-'
            AND length(replace(origin_event_id, '-', '')) = 32
            AND origin_event_id NOT GLOB '*[^0-9a-f-]*'
        )),
    provenance_actor TEXT NOT NULL
        CHECK (length(CAST(provenance_actor AS BLOB)) BETWEEN 1 AND 256)
        CHECK (length(trim(provenance_actor)) > 0)
        CHECK (instr(provenance_actor, char(0)) = 0),
    source_label TEXT NOT NULL
        CHECK (length(CAST(source_label AS BLOB)) BETWEEN 1 AND 128)
        CHECK (length(trim(source_label)) > 0)
        CHECK (instr(source_label, char(0)) = 0),
    created_at TEXT NOT NULL
        CHECK (length(CAST(created_at AS BLOB)) = 27)
        CHECK (created_at GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]Z')
        CHECK (instr(created_at, char(0)) = 0),
    current_version INTEGER NOT NULL
        CHECK (typeof(current_version) = 'integer' AND current_version >= 1),
    CHECK (
        (scope = 'project' AND scope_task_id IS NULL)
        OR
        (scope = 'task' AND scope_task_id IS NOT NULL)
    ),
    CHECK (scope != 'task' OR scope_task_id = origin_task_id),
    FOREIGN KEY (origin_event_id, origin_task_id)
        REFERENCES harness_events(event_id, task_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (memory_id, current_version)
        REFERENCES memory_revisions(memory_id, version)
        ON UPDATE RESTRICT ON DELETE RESTRICT
        DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX idx_memory_records_scope
    ON memory_records(project_root, scope, scope_task_id, memory_id);

CREATE INDEX idx_memory_records_origin_task
    ON memory_records(origin_task_id, memory_id);

CREATE INDEX idx_memory_records_origin_event
    ON memory_records(origin_event_id)
    WHERE origin_event_id IS NOT NULL;

CREATE TABLE memory_revisions (
    memory_id TEXT NOT NULL
        REFERENCES memory_records(memory_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    version INTEGER NOT NULL
        CHECK (typeof(version) = 'integer' AND version >= 1),
    title TEXT NOT NULL
        CHECK (length(CAST(title AS BLOB)) BETWEEN 1 AND 512)
        CHECK (length(trim(title)) > 0)
        CHECK (instr(title, char(0)) = 0),
    body TEXT NOT NULL
        CHECK (length(CAST(body AS BLOB)) BETWEEN 1 AND 32768)
        CHECK (length(trim(body)) > 0)
        CHECK (instr(body, char(0)) = 0),
    content_sha256 TEXT NOT NULL
        CHECK (length(content_sha256) = 64)
        CHECK (content_sha256 = lower(content_sha256))
        CHECK (content_sha256 NOT GLOB '*[^0-9a-f]*'),
    revision_sha256 TEXT NOT NULL
        CHECK (length(revision_sha256) = 64)
        CHECK (revision_sha256 = lower(revision_sha256))
        CHECK (revision_sha256 NOT GLOB '*[^0-9a-f]*'),
    revision_created_at TEXT NOT NULL
        CHECK (length(CAST(revision_created_at AS BLOB)) = 27)
        CHECK (revision_created_at GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]Z')
        CHECK (instr(revision_created_at, char(0)) = 0),
    PRIMARY KEY (memory_id, version),
    UNIQUE (memory_id, version, revision_sha256)
);

CREATE INDEX idx_memory_revisions_created_memory
    ON memory_revisions(revision_created_at DESC, memory_id ASC);

CREATE TABLE memory_revision_tags (
    memory_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    ordinal INTEGER NOT NULL
        CHECK (typeof(ordinal) = 'integer' AND ordinal BETWEEN 0 AND 31),
    normalized_tag TEXT NOT NULL
        CHECK (length(CAST(normalized_tag AS BLOB)) BETWEEN 1 AND 128)
        CHECK (trim(normalized_tag) = normalized_tag)
        CHECK (instr(normalized_tag, char(0)) = 0),
    PRIMARY KEY (memory_id, version, ordinal),
    UNIQUE (memory_id, version, normalized_tag),
    FOREIGN KEY (memory_id, version)
        REFERENCES memory_revisions(memory_id, version)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE INDEX idx_memory_revision_tags_lookup
    ON memory_revision_tags(normalized_tag, memory_id, version);

CREATE TABLE memory_search_documents (
    search_document_id INTEGER PRIMARY KEY
        CHECK (search_document_id >= 1),
    memory_id TEXT NOT NULL UNIQUE
        REFERENCES memory_records(memory_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    current_version INTEGER NOT NULL
        CHECK (typeof(current_version) = 'integer' AND current_version >= 1),
    title_tokens TEXT NOT NULL
        CHECK (instr(title_tokens, char(0)) = 0),
    body_tokens TEXT NOT NULL
        CHECK (instr(body_tokens, char(0)) = 0),
    tag_tokens TEXT NOT NULL
        CHECK (instr(tag_tokens, char(0)) = 0),
    cjk_tokens TEXT NOT NULL
        CHECK (instr(cjk_tokens, char(0)) = 0),
    content_sha256 TEXT NOT NULL
        CHECK (length(content_sha256) = 64)
        CHECK (content_sha256 = lower(content_sha256))
        CHECK (content_sha256 NOT GLOB '*[^0-9a-f]*'),
    revision_sha256 TEXT NOT NULL
        CHECK (length(revision_sha256) = 64)
        CHECK (revision_sha256 = lower(revision_sha256))
        CHECK (revision_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK (
        length(CAST(title_tokens AS BLOB))
        + length(CAST(body_tokens AS BLOB))
        + length(CAST(tag_tokens AS BLOB))
        + length(CAST(cjk_tokens AS BLOB)) <= 262144
    ),
    CHECK (
        (title_tokens = '' OR (
            substr(title_tokens, 1, 1) != ' '
            AND substr(title_tokens, -1, 1) != ' '
            AND instr(title_tokens, '  ') = 0
        ))
        AND (body_tokens = '' OR (
            substr(body_tokens, 1, 1) != ' '
            AND substr(body_tokens, -1, 1) != ' '
            AND instr(body_tokens, '  ') = 0
        ))
        AND (tag_tokens = '' OR (
            substr(tag_tokens, 1, 1) != ' '
            AND substr(tag_tokens, -1, 1) != ' '
            AND instr(tag_tokens, '  ') = 0
        ))
        AND (cjk_tokens = '' OR (
            substr(cjk_tokens, 1, 1) != ' '
            AND substr(cjk_tokens, -1, 1) != ' '
            AND instr(cjk_tokens, '  ') = 0
        ))
    ),
    CHECK (
        CASE WHEN title_tokens = '' THEN 0
             ELSE 1 + length(title_tokens)
                    - length(replace(title_tokens, ' ', '')) END
        + CASE WHEN body_tokens = '' THEN 0
               ELSE 1 + length(body_tokens)
                      - length(replace(body_tokens, ' ', '')) END
        + CASE WHEN tag_tokens = '' THEN 0
               ELSE 1 + length(tag_tokens)
                      - length(replace(tag_tokens, ' ', '')) END
        + CASE WHEN cjk_tokens = '' THEN 0
               ELSE 1 + length(cjk_tokens)
                      - length(replace(cjk_tokens, ' ', '')) END
        <= 32768
    ),
    FOREIGN KEY (memory_id, current_version)
        REFERENCES memory_revisions(memory_id, version)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE VIRTUAL TABLE memory_search_fts USING fts5(
    title_tokens,
    body_tokens,
    tag_tokens,
    cjk_tokens,
    content='memory_search_documents',
    content_rowid='search_document_id',
    tokenize='unicode61 remove_diacritics 0'
);

CREATE TRIGGER memory_records_validate_identity_insert
BEFORE INSERT ON memory_records
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1
            FROM tasks
            WHERE task_id = NEW.origin_task_id
              AND workspace_root = NEW.project_root
        )
        THEN RAISE(ABORT, 'invalid memory origin task identity')
    END;
    SELECT CASE
        WHEN NEW.scope = 'task' AND NOT EXISTS (
            SELECT 1
            FROM tasks
            WHERE task_id = NEW.scope_task_id
              AND workspace_root = NEW.project_root
        )
        THEN RAISE(ABORT, 'invalid memory scope task identity')
    END;
    SELECT CASE
        WHEN NEW.origin_event_id IS NOT NULL AND NOT EXISTS (
            SELECT 1
            FROM harness_events
            WHERE event_id = NEW.origin_event_id
              AND task_id = NEW.origin_task_id
        )
        THEN RAISE(ABORT, 'invalid memory origin event identity')
    END;
END;

CREATE TRIGGER memory_records_prevent_delete
BEFORE DELETE ON memory_records
BEGIN
    SELECT RAISE(ABORT, 'memory identities cannot be deleted');
END;

CREATE TRIGGER memory_records_protect_identity
BEFORE UPDATE ON memory_records
WHEN NEW.memory_id IS NOT OLD.memory_id
  OR NEW.project_root IS NOT OLD.project_root
  OR NEW.scope IS NOT OLD.scope
  OR NEW.scope_task_id IS NOT OLD.scope_task_id
  OR NEW.origin_task_id IS NOT OLD.origin_task_id
  OR NEW.origin_event_id IS NOT OLD.origin_event_id
  OR NEW.provenance_actor IS NOT OLD.provenance_actor
  OR NEW.source_label IS NOT OLD.source_label
  OR NEW.created_at IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'memory identity is immutable');
END;

CREATE TRIGGER memory_revisions_validate_insert
BEFORE INSERT ON memory_revisions
WHEN NOT (
    (
        NEW.version = 1
        AND EXISTS (
            SELECT 1
            FROM memory_records AS record
            WHERE record.memory_id = NEW.memory_id
              AND record.current_version = 1
              AND NEW.revision_created_at >= record.created_at
        )
        AND NOT EXISTS (
            SELECT 1
            FROM memory_revisions
            WHERE memory_id = NEW.memory_id
        )
    )
    OR
    (
        NEW.version > 1
        AND EXISTS (
            SELECT 1
            FROM memory_records AS record
            JOIN memory_revisions AS current_revision
              ON current_revision.memory_id = record.memory_id
             AND current_revision.version = record.current_version
            WHERE record.memory_id = NEW.memory_id
              AND record.current_version + 1 = NEW.version
              AND NEW.revision_created_at
                  >= current_revision.revision_created_at
        )
    )
)
BEGIN
    SELECT RAISE(ABORT, 'memory revision version is not append-only');
END;

CREATE TRIGGER memory_revisions_prevent_update
BEFORE UPDATE ON memory_revisions
BEGIN
    SELECT RAISE(ABORT, 'memory revisions are immutable');
END;

CREATE TRIGGER memory_revisions_prevent_delete
BEFORE DELETE ON memory_revisions
BEGIN
    SELECT RAISE(ABORT, 'memory revisions cannot be deleted');
END;

CREATE TRIGGER memory_revision_tags_prevent_update
BEFORE UPDATE ON memory_revision_tags
BEGIN
    SELECT RAISE(ABORT, 'memory revision tags are immutable');
END;

CREATE TRIGGER memory_revision_tags_prevent_delete
BEFORE DELETE ON memory_revision_tags
BEGIN
    SELECT RAISE(ABORT, 'memory revision tags cannot be deleted');
END;

CREATE TRIGGER memory_records_validate_current_version_update
BEFORE UPDATE OF current_version ON memory_records
WHEN NEW.current_version != OLD.current_version + 1
  OR NOT EXISTS (
      SELECT 1
      FROM memory_revisions
      WHERE memory_id = NEW.memory_id
        AND version = NEW.current_version
  )
  OR (
      SELECT COUNT(*)
      FROM memory_search_documents
      WHERE memory_id = NEW.memory_id
  ) != 1
  OR NOT EXISTS (
      SELECT 1
      FROM memory_search_documents AS document
      JOIN memory_revisions AS revision
        ON revision.memory_id = document.memory_id
       AND revision.version = document.current_version
      WHERE document.memory_id = NEW.memory_id
        AND document.current_version = NEW.current_version
        AND document.content_sha256 = revision.content_sha256
        AND document.revision_sha256 = revision.revision_sha256
  )
BEGIN
    SELECT RAISE(ABORT, 'invalid memory current-version transition');
END;

CREATE TRIGGER memory_search_documents_fts_insert
AFTER INSERT ON memory_search_documents
BEGIN
    INSERT INTO memory_search_fts(
        rowid, title_tokens, body_tokens, tag_tokens, cjk_tokens
    ) VALUES (
        NEW.search_document_id,
        NEW.title_tokens,
        NEW.body_tokens,
        NEW.tag_tokens,
        NEW.cjk_tokens
    );
END;

CREATE TRIGGER memory_search_documents_fts_delete
AFTER DELETE ON memory_search_documents
BEGIN
    INSERT INTO memory_search_fts(
        memory_search_fts,
        rowid,
        title_tokens,
        body_tokens,
        tag_tokens,
        cjk_tokens
    ) VALUES (
        'delete',
        OLD.search_document_id,
        OLD.title_tokens,
        OLD.body_tokens,
        OLD.tag_tokens,
        OLD.cjk_tokens
    );
END;

CREATE TRIGGER memory_search_documents_fts_update
AFTER UPDATE ON memory_search_documents
BEGIN
    INSERT INTO memory_search_fts(
        memory_search_fts,
        rowid,
        title_tokens,
        body_tokens,
        tag_tokens,
        cjk_tokens
    ) VALUES (
        'delete',
        OLD.search_document_id,
        OLD.title_tokens,
        OLD.body_tokens,
        OLD.tag_tokens,
        OLD.cjk_tokens
    );
    INSERT INTO memory_search_fts(
        rowid, title_tokens, body_tokens, tag_tokens, cjk_tokens
    ) VALUES (
        NEW.search_document_id,
        NEW.title_tokens,
        NEW.body_tokens,
        NEW.tag_tokens,
        NEW.cjk_tokens
    );
END;
