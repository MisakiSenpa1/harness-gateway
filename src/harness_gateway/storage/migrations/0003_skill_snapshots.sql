CREATE TABLE skill_snapshots (
    snapshot_id TEXT PRIMARY KEY
        CHECK (length(snapshot_id) = 64)
        CHECK (snapshot_id = lower(snapshot_id))
        CHECK (snapshot_id NOT GLOB '*[^0-9a-f]*'),
    metadata_schema_version INTEGER NOT NULL
        CHECK (typeof(metadata_schema_version) = 'integer')
        CHECK (metadata_schema_version = 1),
    name TEXT NOT NULL
        CHECK (length(CAST(name AS BLOB)) BETWEEN 1 AND 128)
        CHECK (name = lower(name))
        CHECK (name GLOB '[a-z]*')
        CHECK (name NOT GLOB '*[^a-z0-9._-]*')
        CHECK (instr(name, char(0)) = 0),
    version TEXT NOT NULL
        CHECK (length(CAST(version AS BLOB)) BETWEEN 1 AND 64)
        CHECK (version NOT GLOB '*[^0-9A-Za-z.+-]*')
        CHECK (instr(version, char(0)) = 0),
    description TEXT NOT NULL
        CHECK (length(CAST(description AS BLOB)) BETWEEN 1 AND 2048)
        CHECK (length(trim(description)) > 0)
        CHECK (instr(description, char(0)) = 0),
    scope TEXT NOT NULL
        CHECK (scope IN ('repository', 'administrator')),
    source_relative_path TEXT NOT NULL
        CHECK (length(CAST(source_relative_path AS BLOB)) BETWEEN 1 AND 4096)
        CHECK (instr(source_relative_path, char(0)) = 0),
    canonical_metadata_json TEXT NOT NULL
        CHECK (length(CAST(canonical_metadata_json AS BLOB)) BETWEEN 1 AND 8192)
        CHECK (instr(canonical_metadata_json, char(0)) = 0),
    source_content_sha256 TEXT NOT NULL
        CHECK (length(source_content_sha256) = 64)
        CHECK (source_content_sha256 = lower(source_content_sha256))
        CHECK (source_content_sha256 NOT GLOB '*[^0-9a-f]*'),
    markdown_content TEXT NOT NULL
        CHECK (length(CAST(markdown_content AS BLOB)) BETWEEN 1 AND 65536)
        CHECK (length(trim(markdown_content)) > 0)
        CHECK (instr(markdown_content, char(0)) = 0),
    permission_count INTEGER NOT NULL
        CHECK (typeof(permission_count) = 'integer')
        CHECK (permission_count BETWEEN 0 AND 32),
    created_at TEXT NOT NULL
        CHECK (length(CAST(created_at AS BLOB)) = 27)
        CHECK (created_at GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]Z')
        CHECK (instr(created_at, char(0)) = 0),
    UNIQUE (snapshot_id, scope, source_relative_path, name, version)
);

CREATE UNIQUE INDEX ux_skill_snapshots_reference
    ON skill_snapshots(snapshot_id, scope, source_relative_path, name, version);

CREATE INDEX idx_skill_snapshots_order
    ON skill_snapshots(scope, source_relative_path, name, version, snapshot_id);

CREATE INDEX idx_skill_snapshots_name_version
    ON skill_snapshots(name, version, snapshot_id);

CREATE TABLE skill_snapshot_permissions (
    snapshot_id TEXT NOT NULL
        REFERENCES skill_snapshots(snapshot_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL
        CHECK (typeof(ordinal) = 'integer')
        CHECK (ordinal BETWEEN 0 AND 31),
    permission TEXT NOT NULL
        CHECK (length(CAST(permission AS BLOB)) BETWEEN 1 AND 128)
        CHECK (permission IN (
            'workspace.read',
            'workspace.write',
            'command.execute',
            'git.read',
            'git.write',
            'network.access'
        ))
        CHECK (instr(permission, char(0)) = 0),
    PRIMARY KEY (snapshot_id, ordinal),
    UNIQUE (snapshot_id, permission)
);

CREATE INDEX idx_skill_snapshot_permissions_permission
    ON skill_snapshot_permissions(permission, snapshot_id, ordinal);

CREATE TABLE skill_configured_roots (
    configured_root_id TEXT PRIMARY KEY
        CHECK (length(CAST(configured_root_id AS BLOB)) BETWEEN 1 AND 128)
        CHECK (configured_root_id = lower(configured_root_id))
        CHECK (configured_root_id GLOB '[a-z]*')
        CHECK (configured_root_id NOT GLOB '*[^a-z0-9._-]*')
        CHECK (instr(configured_root_id, char(0)) = 0),
    configured_root_sha256 TEXT NOT NULL
        CHECK (length(configured_root_sha256) = 64)
        CHECK (configured_root_sha256 = lower(configured_root_sha256))
        CHECK (configured_root_sha256 NOT GLOB '*[^0-9a-f]*'),
    scope TEXT NOT NULL
        CHECK (scope IN ('repository', 'administrator')),
    UNIQUE (configured_root_id, scope, configured_root_sha256)
);

CREATE UNIQUE INDEX ux_skill_configured_roots_identity
    ON skill_configured_roots(configured_root_id, scope, configured_root_sha256);

CREATE TABLE skill_source_bindings (
    source_binding_id TEXT PRIMARY KEY
        CHECK (length(source_binding_id) = 64)
        CHECK (source_binding_id = lower(source_binding_id))
        CHECK (source_binding_id NOT GLOB '*[^0-9a-f]*'),
    configured_root_id TEXT NOT NULL,
    configured_root_sha256 TEXT NOT NULL
        CHECK (length(configured_root_sha256) = 64)
        CHECK (configured_root_sha256 = lower(configured_root_sha256))
        CHECK (configured_root_sha256 NOT GLOB '*[^0-9a-f]*'),
    scope TEXT NOT NULL
        CHECK (scope IN ('repository', 'administrator')),
    project_root TEXT
        CHECK (project_root IS NULL OR (
            length(CAST(project_root AS BLOB)) BETWEEN 1 AND 4096
            AND instr(project_root, char(0)) = 0
        )),
    source_relative_path TEXT NOT NULL
        CHECK (length(CAST(source_relative_path AS BLOB)) BETWEEN 1 AND 4096)
        CHECK (instr(source_relative_path, char(0)) = 0),
    name TEXT NOT NULL
        CHECK (length(CAST(name AS BLOB)) BETWEEN 1 AND 128)
        CHECK (name = lower(name))
        CHECK (name GLOB '[a-z]*')
        CHECK (name NOT GLOB '*[^a-z0-9._-]*')
        CHECK (instr(name, char(0)) = 0),
    version TEXT NOT NULL
        CHECK (length(CAST(version AS BLOB)) BETWEEN 1 AND 64)
        CHECK (version NOT GLOB '*[^0-9A-Za-z.+-]*')
        CHECK (instr(version, char(0)) = 0),
    snapshot_id TEXT NOT NULL,
    CHECK (
        (scope = 'repository' AND project_root IS NOT NULL)
        OR
        (scope = 'administrator' AND project_root IS NULL)
    ),
    FOREIGN KEY (configured_root_id, scope, configured_root_sha256)
        REFERENCES skill_configured_roots(
            configured_root_id, scope, configured_root_sha256
        ) ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (snapshot_id, scope, source_relative_path, name, version)
        REFERENCES skill_snapshots(
            snapshot_id, scope, source_relative_path, name, version
        ) ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE UNIQUE INDEX ux_skill_source_bindings_repository_identity
    ON skill_source_bindings(
        configured_root_id,
        project_root,
        source_relative_path,
        name,
        version
    ) WHERE scope = 'repository';

CREATE UNIQUE INDEX ux_skill_source_bindings_administrator_identity
    ON skill_source_bindings(
        configured_root_id,
        source_relative_path,
        name,
        version
    ) WHERE scope = 'administrator';

CREATE INDEX idx_skill_source_bindings_repository_public_version
    ON skill_source_bindings(project_root, source_relative_path, name, version)
    WHERE scope = 'repository';

CREATE INDEX idx_skill_source_bindings_administrator_public_version
    ON skill_source_bindings(source_relative_path, name, version)
    WHERE scope = 'administrator';

CREATE INDEX idx_skill_source_bindings_snapshot_access
    ON skill_source_bindings(snapshot_id, scope, project_root, source_binding_id);

CREATE INDEX idx_skill_source_bindings_root_configuration
    ON skill_source_bindings(
        configured_root_id, scope, configured_root_sha256, source_binding_id
    );

CREATE TABLE skill_source_observations (
    observation_id TEXT PRIMARY KEY
        CHECK (length(observation_id) = 64)
        CHECK (observation_id = lower(observation_id))
        CHECK (observation_id NOT GLOB '*[^0-9a-f]*'),
    source_binding_id TEXT NOT NULL
        REFERENCES skill_source_bindings(source_binding_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    configuration_sha256 TEXT NOT NULL
        CHECK (length(configuration_sha256) = 64)
        CHECK (configuration_sha256 = lower(configuration_sha256))
        CHECK (configuration_sha256 NOT GLOB '*[^0-9a-f]*'),
    first_observed_task_id TEXT NOT NULL
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    first_observed_at TEXT NOT NULL
        CHECK (length(CAST(first_observed_at AS BLOB)) = 27)
        CHECK (first_observed_at GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]Z')
        CHECK (instr(first_observed_at, char(0)) = 0),
    UNIQUE (configuration_sha256, source_binding_id)
);

CREATE UNIQUE INDEX ux_skill_source_observations_configuration_binding
    ON skill_source_observations(configuration_sha256, source_binding_id);

CREATE INDEX idx_skill_source_observations_binding
    ON skill_source_observations(source_binding_id, observation_id);

CREATE INDEX idx_skill_source_observations_first_task
    ON skill_source_observations(first_observed_task_id, observation_id);

CREATE TABLE skill_registry_builds (
    build_id TEXT PRIMARY KEY
        CHECK (length(build_id) = 64)
        CHECK (build_id = lower(build_id))
        CHECK (build_id NOT GLOB '*[^0-9a-f]*'),
    configuration_sha256 TEXT NOT NULL
        CHECK (length(configuration_sha256) = 64)
        CHECK (configuration_sha256 = lower(configuration_sha256))
        CHECK (configuration_sha256 NOT GLOB '*[^0-9a-f]*'),
    project_root TEXT NOT NULL
        CHECK (length(CAST(project_root AS BLOB)) BETWEEN 1 AND 4096)
        CHECK (instr(project_root, char(0)) = 0),
    root_count INTEGER NOT NULL
        CHECK (typeof(root_count) = 'integer')
        CHECK (root_count BETWEEN 1 AND 32),
    entry_count INTEGER NOT NULL
        CHECK (typeof(entry_count) = 'integer')
        CHECK (entry_count BETWEEN 0 AND 256),
    created_at TEXT NOT NULL
        CHECK (length(CAST(created_at AS BLOB)) = 27)
        CHECK (created_at GLOB
            '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]Z')
        CHECK (instr(created_at, char(0)) = 0),
    origin_task_id TEXT NOT NULL
        REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    origin_event_id TEXT NOT NULL,
    FOREIGN KEY (origin_event_id, origin_task_id)
        REFERENCES harness_events(event_id, task_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE INDEX idx_skill_registry_builds_project
    ON skill_registry_builds(project_root, build_id);

CREATE INDEX idx_skill_registry_builds_origin_task
    ON skill_registry_builds(origin_task_id, build_id);

CREATE TABLE skill_registry_build_roots (
    build_id TEXT NOT NULL
        REFERENCES skill_registry_builds(build_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL
        CHECK (typeof(ordinal) = 'integer')
        CHECK (ordinal BETWEEN 0 AND 31),
    configured_root_id TEXT NOT NULL,
    configured_root_sha256 TEXT NOT NULL
        CHECK (length(configured_root_sha256) = 64)
        CHECK (configured_root_sha256 = lower(configured_root_sha256))
        CHECK (configured_root_sha256 NOT GLOB '*[^0-9a-f]*'),
    scope TEXT NOT NULL
        CHECK (scope IN ('repository', 'administrator')),
    PRIMARY KEY (build_id, ordinal),
    UNIQUE (build_id, configured_root_id),
    FOREIGN KEY (configured_root_id, scope, configured_root_sha256)
        REFERENCES skill_configured_roots(
            configured_root_id, scope, configured_root_sha256
        ) ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE INDEX idx_skill_registry_build_roots_root
    ON skill_registry_build_roots(configured_root_id, build_id, ordinal);

CREATE TABLE skill_registry_build_entries (
    build_id TEXT NOT NULL
        REFERENCES skill_registry_builds(build_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL
        CHECK (typeof(ordinal) = 'integer')
        CHECK (ordinal BETWEEN 0 AND 255),
    observation_id TEXT NOT NULL
        REFERENCES skill_source_observations(observation_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    PRIMARY KEY (build_id, ordinal),
    UNIQUE (build_id, observation_id)
);

CREATE INDEX idx_skill_registry_entries_observation
    ON skill_registry_build_entries(observation_id, build_id, ordinal);

CREATE TRIGGER skill_snapshot_permissions_validate_insert
BEFORE INSERT ON skill_snapshot_permissions
WHEN NOT EXISTS (
    SELECT 1
    FROM skill_snapshots
    WHERE snapshot_id = NEW.snapshot_id
      AND NEW.ordinal < permission_count
)
BEGIN
    SELECT RAISE(ABORT, 'invalid skill permission ordinal');
END;

CREATE TRIGGER skill_configured_roots_validate_insert
BEFORE INSERT ON skill_configured_roots
WHEN EXISTS (
    SELECT 1
    FROM skill_configured_roots
    WHERE configured_root_id = NEW.configured_root_id
      AND (
          scope != NEW.scope
          OR configured_root_sha256 != NEW.configured_root_sha256
      )
)
BEGIN
    SELECT RAISE(ABORT, 'skill configured root identity is reused');
END;

CREATE TRIGGER skill_source_bindings_validate_insert
BEFORE INSERT ON skill_source_bindings
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1
            FROM skill_configured_roots
            WHERE configured_root_id = NEW.configured_root_id
              AND scope = NEW.scope
              AND configured_root_sha256 = NEW.configured_root_sha256
        )
        THEN RAISE(ABORT, 'invalid skill binding root identity')
    END;
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1
            FROM skill_snapshots
            WHERE snapshot_id = NEW.snapshot_id
              AND scope = NEW.scope
              AND source_relative_path = NEW.source_relative_path
              AND name = NEW.name
              AND version = NEW.version
        )
        THEN RAISE(ABORT, 'invalid skill binding snapshot identity')
    END;
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM skill_source_bindings AS existing
            WHERE existing.scope = NEW.scope
              AND existing.source_relative_path = NEW.source_relative_path
              AND existing.name = NEW.name
              AND existing.version = NEW.version
              AND (
                  (NEW.scope = 'repository'
                   AND existing.project_root = NEW.project_root)
                  OR NEW.scope = 'administrator'
              )
              AND existing.snapshot_id != NEW.snapshot_id
        )
        THEN RAISE(ABORT, 'skill source version content differs')
    END;
END;

CREATE TRIGGER skill_source_observations_validate_insert
BEFORE INSERT ON skill_source_observations
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1
            FROM skill_source_bindings
            WHERE source_binding_id = NEW.source_binding_id
        )
        THEN RAISE(ABORT, 'invalid skill observation binding')
    END;
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM skill_source_bindings AS binding
            WHERE binding.source_binding_id = NEW.source_binding_id
              AND binding.scope = 'repository'
              AND NOT EXISTS (
                  SELECT 1
                  FROM tasks
                  WHERE task_id = NEW.first_observed_task_id
                    AND workspace_root = binding.project_root
              )
        )
        THEN RAISE(ABORT, 'invalid skill observation task identity')
    END;
END;

CREATE TRIGGER skill_registry_builds_validate_insert
BEFORE INSERT ON skill_registry_builds
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1
            FROM tasks
            WHERE task_id = NEW.origin_task_id
              AND workspace_root = NEW.project_root
        )
        THEN RAISE(ABORT, 'invalid skill build task identity')
    END;
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1
            FROM harness_events
            WHERE event_id = NEW.origin_event_id
              AND task_id = NEW.origin_task_id
              AND event_type = 'skill.registry_built'
        )
        THEN RAISE(ABORT, 'invalid skill build event identity')
    END;
END;

CREATE TRIGGER skill_registry_build_roots_validate_insert
BEFORE INSERT ON skill_registry_build_roots
WHEN NOT EXISTS (
    SELECT 1
    FROM skill_registry_builds
    WHERE build_id = NEW.build_id
      AND NEW.ordinal < root_count
)
BEGIN
    SELECT RAISE(ABORT, 'invalid skill build root ordinal');
END;

CREATE TRIGGER skill_registry_build_entries_validate_insert
BEFORE INSERT ON skill_registry_build_entries
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1
            FROM skill_registry_builds AS build
            JOIN skill_source_observations AS observation
              ON observation.observation_id = NEW.observation_id
            JOIN skill_source_bindings AS binding
              ON binding.source_binding_id = observation.source_binding_id
            WHERE build.build_id = NEW.build_id
              AND NEW.ordinal < build.entry_count
              AND observation.configuration_sha256 = build.configuration_sha256
              AND (
                  (binding.scope = 'repository'
                   AND binding.project_root = build.project_root)
                  OR
                  (binding.scope = 'administrator'
                   AND binding.project_root IS NULL)
              )
              AND EXISTS (
                  SELECT 1
                  FROM skill_registry_build_roots AS build_root
                  WHERE build_root.build_id = build.build_id
                    AND build_root.configured_root_id = binding.configured_root_id
                    AND build_root.configured_root_sha256 = binding.configured_root_sha256
                    AND build_root.scope = binding.scope
              )
        )
        THEN RAISE(ABORT, 'invalid skill build entry identity')
    END;
    SELECT CASE
        WHEN EXISTS (
            SELECT 1
            FROM skill_registry_build_entries AS existing_entry
            JOIN skill_source_observations AS existing_observation
              ON existing_observation.observation_id = existing_entry.observation_id
            JOIN skill_source_bindings AS existing_binding
              ON existing_binding.source_binding_id = existing_observation.source_binding_id
            JOIN skill_source_observations AS proposed_observation
              ON proposed_observation.observation_id = NEW.observation_id
            JOIN skill_source_bindings AS proposed_binding
              ON proposed_binding.source_binding_id = proposed_observation.source_binding_id
            WHERE existing_entry.build_id = NEW.build_id
              AND (
                  existing_binding.snapshot_id = proposed_binding.snapshot_id
                  OR (
                      existing_binding.scope = proposed_binding.scope
                      AND existing_binding.source_relative_path = proposed_binding.source_relative_path
                      AND existing_binding.name = proposed_binding.name
                      AND existing_binding.version = proposed_binding.version
                  )
              )
        )
        THEN RAISE(ABORT, 'duplicate skill build entry identity')
    END;
END;

CREATE TRIGGER skill_snapshots_prevent_update
BEFORE UPDATE ON skill_snapshots
BEGIN
    SELECT RAISE(ABORT, 'skill snapshots are immutable');
END;

CREATE TRIGGER skill_snapshots_prevent_delete
BEFORE DELETE ON skill_snapshots
BEGIN
    SELECT RAISE(ABORT, 'skill snapshots cannot be deleted');
END;

CREATE TRIGGER skill_snapshot_permissions_prevent_update
BEFORE UPDATE ON skill_snapshot_permissions
BEGIN
    SELECT RAISE(ABORT, 'skill snapshot permissions are immutable');
END;

CREATE TRIGGER skill_snapshot_permissions_prevent_delete
BEFORE DELETE ON skill_snapshot_permissions
BEGIN
    SELECT RAISE(ABORT, 'skill snapshot permissions cannot be deleted');
END;

CREATE TRIGGER skill_configured_roots_prevent_update
BEFORE UPDATE ON skill_configured_roots
BEGIN
    SELECT RAISE(ABORT, 'skill configured roots are immutable');
END;

CREATE TRIGGER skill_configured_roots_prevent_delete
BEFORE DELETE ON skill_configured_roots
BEGIN
    SELECT RAISE(ABORT, 'skill configured roots cannot be deleted');
END;

CREATE TRIGGER skill_source_bindings_prevent_update
BEFORE UPDATE ON skill_source_bindings
BEGIN
    SELECT RAISE(ABORT, 'skill source bindings are immutable');
END;

CREATE TRIGGER skill_source_bindings_prevent_delete
BEFORE DELETE ON skill_source_bindings
BEGIN
    SELECT RAISE(ABORT, 'skill source bindings cannot be deleted');
END;

CREATE TRIGGER skill_source_observations_prevent_update
BEFORE UPDATE ON skill_source_observations
BEGIN
    SELECT RAISE(ABORT, 'skill source observations are immutable');
END;

CREATE TRIGGER skill_source_observations_prevent_delete
BEFORE DELETE ON skill_source_observations
BEGIN
    SELECT RAISE(ABORT, 'skill source observations cannot be deleted');
END;

CREATE TRIGGER skill_registry_builds_prevent_update
BEFORE UPDATE ON skill_registry_builds
BEGIN
    SELECT RAISE(ABORT, 'skill registry builds are immutable');
END;

CREATE TRIGGER skill_registry_builds_prevent_delete
BEFORE DELETE ON skill_registry_builds
BEGIN
    SELECT RAISE(ABORT, 'skill registry builds cannot be deleted');
END;

CREATE TRIGGER skill_registry_build_roots_prevent_update
BEFORE UPDATE ON skill_registry_build_roots
BEGIN
    SELECT RAISE(ABORT, 'skill registry build roots are immutable');
END;

CREATE TRIGGER skill_registry_build_roots_prevent_delete
BEFORE DELETE ON skill_registry_build_roots
BEGIN
    SELECT RAISE(ABORT, 'skill registry build roots cannot be deleted');
END;

CREATE TRIGGER skill_registry_build_entries_prevent_update
BEFORE UPDATE ON skill_registry_build_entries
BEGIN
    SELECT RAISE(ABORT, 'skill registry build entries are immutable');
END;

CREATE TRIGGER skill_registry_build_entries_prevent_delete
BEFORE DELETE ON skill_registry_build_entries
BEGIN
    SELECT RAISE(ABORT, 'skill registry build entries cannot be deleted');
END;
