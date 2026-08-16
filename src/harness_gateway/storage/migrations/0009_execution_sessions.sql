-- E4 completion is additive. Migrations 0001--0008 remain immutable.
-- Raw upstream process-session identifiers never enter SQLite.

CREATE TABLE tool_execution_sessions (
    session_handle TEXT NOT NULL PRIMARY KEY,
    session_schema_version INTEGER NOT NULL CHECK (session_schema_version = 1),
    root_invocation_id TEXT NOT NULL UNIQUE REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    project_id TEXT NOT NULL,
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    tool_binding_sha256 TEXT NOT NULL,
    upstream_session_id_sha256 TEXT NOT NULL UNIQUE,
    owner_instance_hmac_sha256 TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active','exited','killed','outcome_unknown')),
    state_version INTEGER NOT NULL CHECK (state_version >= 0),
    current_child_invocation_id TEXT REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    terminal_child_invocation_id TEXT REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    exit_code INTEGER,
    terminal_result_sha256 TEXT,
    unknown_reason TEXT CHECK (unknown_reason IN ('crash_after_dispatch','connection_lost_after_dispatch','response_timeout','cancel_unconfirmed','response_malformed_after_dispatch','response_oversize_after_dispatch','upstream_ambiguous_error','session_lost_after_dispatch','catalog_drift_after_dispatch','terminal_persistence_failed','dispatch_claim_expired','input_required_unsupported')),
    session_sha256 TEXT NOT NULL UNIQUE
);

CREATE TABLE tool_execution_session_events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    event_schema_version INTEGER NOT NULL CHECK (event_schema_version = 1),
    session_handle TEXT NOT NULL REFERENCES tool_execution_sessions(session_handle) ON UPDATE RESTRICT ON DELETE RESTRICT,
    event_kind TEXT NOT NULL CHECK (event_kind IN ('started','output_read','exit_observed','kill_confirmed','outcome_unknown','access_denied')),
    from_state TEXT NOT NULL CHECK (from_state IN ('active','exited','killed','outcome_unknown')),
    to_state TEXT NOT NULL CHECK (to_state IN ('active','exited','killed','outcome_unknown')),
    child_invocation_id TEXT REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    request_sha256 TEXT,
    result_sha256 TEXT,
    detail_code TEXT,
    occurred_at TEXT NOT NULL,
    event_sha256 TEXT NOT NULL UNIQUE
);

CREATE INDEX idx_tool_execution_sessions_task_state ON tool_execution_sessions(operation_task_id ASC, state ASC, created_at ASC, session_handle ASC);
CREATE UNIQUE INDEX ux_tool_execution_sessions_one_active_task ON tool_execution_sessions(operation_task_id) WHERE state = 'active';
CREATE INDEX idx_tool_execution_session_events_session_order ON tool_execution_session_events(session_handle ASC, sequence ASC);

CREATE TRIGGER trg_tool_execution_sessions_insert_guard BEFORE INSERT ON tool_execution_sessions BEGIN SELECT CASE WHEN NEW.session_schema_version <> 1 OR NEW.state <> 'active' OR NEW.state_version <> 0 OR NEW.current_child_invocation_id IS NOT NULL OR NEW.terminal_child_invocation_id IS NOT NULL OR NEW.exit_code IS NOT NULL OR NEW.terminal_result_sha256 IS NOT NULL OR NEW.unknown_reason IS NOT NULL OR NOT (NEW.created_at = NEW.updated_at AND NEW.created_at < NEW.expires_at) OR NOT EXISTS (SELECT 1 FROM tool_invocations i WHERE i.invocation_id = NEW.root_invocation_id AND i.tool_name = 'coding_exec_command' AND i.effect = 'mutating' AND i.state = 'succeeded' AND i.operation_task_id = NEW.operation_task_id AND i.project_id = NEW.project_id AND i.stable_principal_binding_id = NEW.stable_principal_binding_id AND i.principal_binding_hmac_key_id = NEW.principal_binding_hmac_key_id AND i.principal_binding_hmac_sha256 = NEW.principal_binding_hmac_sha256 AND i.execution_target_id = NEW.execution_target_id AND i.workspace_root_sha256 = NEW.workspace_root_sha256 AND i.tool_binding_sha256 = NEW.tool_binding_sha256) THEN RAISE(ABORT,'schema9 session invariant failed') END; END;
CREATE TRIGGER trg_tool_execution_sessions_update_cas BEFORE UPDATE ON tool_execution_sessions BEGIN SELECT CASE WHEN NEW.session_handle <> OLD.session_handle OR NEW.session_schema_version <> OLD.session_schema_version OR NEW.root_invocation_id <> OLD.root_invocation_id OR NEW.operation_task_id <> OLD.operation_task_id OR NEW.project_id <> OLD.project_id OR NEW.stable_principal_binding_id <> OLD.stable_principal_binding_id OR NEW.principal_binding_hmac_key_id <> OLD.principal_binding_hmac_key_id OR NEW.principal_binding_hmac_sha256 <> OLD.principal_binding_hmac_sha256 OR NEW.execution_target_id <> OLD.execution_target_id OR NEW.workspace_root_sha256 <> OLD.workspace_root_sha256 OR NEW.tool_binding_sha256 <> OLD.tool_binding_sha256 OR NEW.upstream_session_id_sha256 <> OLD.upstream_session_id_sha256 OR NEW.owner_instance_hmac_sha256 <> OLD.owner_instance_hmac_sha256 OR NEW.created_at <> OLD.created_at OR NEW.expires_at <> OLD.expires_at OR NEW.session_sha256 <> OLD.session_sha256 OR NEW.state_version <> OLD.state_version + 1 OR NEW.updated_at < OLD.updated_at OR OLD.state <> 'active' OR NOT ((NEW.state = 'active' AND NEW.terminal_child_invocation_id IS NULL AND NEW.exit_code IS NULL AND NEW.terminal_result_sha256 IS NULL AND NEW.unknown_reason IS NULL) OR (NEW.state = 'exited' AND NEW.current_child_invocation_id IS NULL AND NEW.terminal_child_invocation_id IS NOT NULL AND NEW.terminal_result_sha256 IS NOT NULL AND NEW.unknown_reason IS NULL) OR (NEW.state = 'killed' AND NEW.current_child_invocation_id IS NULL AND NEW.terminal_child_invocation_id IS NOT NULL AND NEW.exit_code IS NULL AND NEW.terminal_result_sha256 IS NOT NULL AND NEW.unknown_reason IS NULL) OR (NEW.state = 'outcome_unknown' AND NEW.current_child_invocation_id IS NULL AND NEW.exit_code IS NULL AND NEW.unknown_reason IS NOT NULL)) THEN RAISE(ABORT,'schema9 session CAS failed') END; END;
CREATE TRIGGER trg_tool_execution_sessions_no_delete BEFORE DELETE ON tool_execution_sessions BEGIN SELECT RAISE(ABORT,'schema9 append-only identity failed'); END;
CREATE TRIGGER trg_tool_execution_session_events_insert_guard BEFORE INSERT ON tool_execution_session_events BEGIN SELECT CASE WHEN NEW.event_schema_version <> 1 OR NOT EXISTS (SELECT 1 FROM tool_execution_sessions s WHERE s.session_handle = NEW.session_handle) OR (NEW.event_kind = 'started' AND (NEW.from_state <> 'active' OR NEW.to_state <> 'active' OR NEW.child_invocation_id IS NOT NULL)) OR (NEW.event_kind = 'output_read' AND (NEW.from_state <> 'active' OR NEW.to_state <> 'active' OR NEW.child_invocation_id IS NULL OR NEW.result_sha256 IS NULL)) OR (NEW.event_kind = 'exit_observed' AND (NEW.from_state <> 'active' OR NEW.to_state <> 'exited' OR NEW.child_invocation_id IS NULL OR NEW.result_sha256 IS NULL)) OR (NEW.event_kind = 'kill_confirmed' AND (NEW.from_state <> 'active' OR NEW.to_state <> 'killed' OR NEW.child_invocation_id IS NULL OR NEW.result_sha256 IS NULL)) OR (NEW.event_kind = 'outcome_unknown' AND (NEW.from_state <> 'active' OR NEW.to_state <> 'outcome_unknown' OR NEW.detail_code IS NULL)) THEN RAISE(ABORT,'schema9 session event invariant failed') END; END;
CREATE TRIGGER trg_tool_execution_session_events_no_update BEFORE UPDATE ON tool_execution_session_events BEGIN SELECT RAISE(ABORT,'schema9 append-only event failed'); END;
CREATE TRIGGER trg_tool_execution_session_events_no_delete BEFORE DELETE ON tool_execution_session_events BEGIN SELECT RAISE(ABORT,'schema9 append-only event failed'); END;

DROP TRIGGER trg_tool_mutation_fences_insert_guard;
DROP TRIGGER trg_tool_invocations_schema8_mutation_guard;
DROP TRIGGER trg_tool_invocation_outcomes_schema8_mutation_fence_parity;

CREATE TRIGGER trg_tool_mutation_fences_insert_guard BEFORE INSERT ON tool_mutation_fences BEGIN SELECT CASE WHEN NEW.fence_schema_version <> 1 OR NOT EXISTS (SELECT 1 FROM tool_invocations i WHERE i.invocation_id = NEW.invocation_id AND i.effect = 'mutating' AND i.tool_name IN ('coding_apply_patch','coding_exec_command') AND i.request_sha256 = NEW.request_sha256 AND i.project_id = NEW.project_id AND i.operation_task_id = NEW.operation_task_id AND i.operation_task_version = NEW.operation_task_version AND i.stable_principal_binding_id = NEW.stable_principal_binding_id AND i.principal_binding_hmac_key_id = NEW.principal_binding_hmac_key_id AND i.principal_binding_hmac_sha256 = NEW.principal_binding_hmac_sha256 AND i.execution_target_id = NEW.execution_target_id AND i.workspace_root_sha256 = NEW.workspace_root_sha256 AND i.tool_binding_sha256 = NEW.tool_binding_sha256 AND i.required_grants_sha256 = NEW.required_grants_sha256 AND i.required_grants_count = NEW.required_grants_count) OR NOT EXISTS (SELECT 1 FROM tool_invocation_transitions t WHERE t.transition_id = NEW.terminal_transition_id AND t.invocation_id = NEW.invocation_id AND t.to_state = 'outcome_unknown' AND t.transition_sha256 = NEW.terminal_transition_sha256 AND t.outcome_sha256 = NEW.outcome_sha256 AND t.occurred_at = NEW.opened_at) THEN RAISE(ABORT,'schema9 mutation fence invariant failed') END; END;
CREATE TRIGGER trg_tool_invocations_schema8_mutation_guard BEFORE INSERT ON tool_invocations WHEN NEW.effect = 'mutating' BEGIN SELECT CASE WHEN NEW.tool_name NOT IN ('coding_apply_patch','coding_exec_command') OR NEW.retry_of_invocation_id IS NOT NULL OR EXISTS (SELECT 1 FROM tool_mutation_fences f WHERE f.operation_task_id = NEW.operation_task_id AND f.workspace_root_sha256 = NEW.workspace_root_sha256 AND NOT EXISTS (SELECT 1 FROM tool_mutation_reconciliations r WHERE r.fence_id = f.fence_id)) THEN RAISE(ABORT,'schema9 mutation fence active') END; END;
CREATE TRIGGER trg_tool_invocation_outcomes_schema8_mutation_fence_parity BEFORE INSERT ON tool_invocation_outcomes WHEN NEW.terminal_state = 'outcome_unknown' AND EXISTS (SELECT 1 FROM tool_invocations i WHERE i.invocation_id = NEW.invocation_id AND i.effect = 'mutating') BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM tool_mutation_fences f WHERE f.invocation_id = NEW.invocation_id AND f.terminal_transition_id = NEW.terminal_transition_id AND f.outcome_sha256 = NEW.outcome_sha256 AND f.unknown_reason = NEW.unknown_reason AND f.opened_at = NEW.completed_at) THEN RAISE(ABORT,'schema9 mutation fence missing') END; END;
CREATE TRIGGER trg_tool_invocations_schema9_session_fence BEFORE INSERT ON tool_invocations BEGIN SELECT CASE WHEN (NEW.tool_name IN ('coding_apply_patch','coding_exec_command') AND EXISTS (SELECT 1 FROM tool_execution_sessions s WHERE s.operation_task_id = NEW.operation_task_id AND s.state = 'active')) OR (NEW.tool_name IN ('coding_apply_patch','coding_exec_command','coding_read_output','coding_kill_session') AND EXISTS (SELECT 1 FROM tool_execution_sessions s WHERE s.operation_task_id = NEW.operation_task_id AND s.state = 'outcome_unknown')) THEN RAISE(ABORT,'schema9 session fence active') END; END;
