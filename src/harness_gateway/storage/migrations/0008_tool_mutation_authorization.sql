-- Schema 8 is additive. Migrations 0001--0007 are immutable.
-- E0-R removed the historical per-invocation approval authority. This schema
-- stores project task-create authority, Gateway-local operation facts and
-- receipts, and apply-patch-only mutation fences. It creates no session or
-- approval-registrar tables.

CREATE TABLE project_task_create_grants (
    grant_id TEXT NOT NULL PRIMARY KEY,
    grant_schema_version INTEGER NOT NULL CHECK (grant_schema_version = 1),
    create_invocation_id TEXT NOT NULL UNIQUE,
    create_request_sha256 TEXT NOT NULL UNIQUE,
    project_id TEXT NOT NULL,
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    provider_key_id TEXT NOT NULL,
    evidence_id_sha256 TEXT NOT NULL UNIQUE,
    nonce_sha256 TEXT NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    issued_at TEXT NOT NULL,
    not_before TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    grant_sha256 TEXT NOT NULL UNIQUE
);

CREATE TABLE project_task_create_grant_revocations (
    revocation_id TEXT NOT NULL PRIMARY KEY,
    revocation_schema_version INTEGER NOT NULL CHECK (revocation_schema_version = 1),
    grant_id TEXT NOT NULL UNIQUE REFERENCES project_task_create_grants(grant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    provider_id TEXT NOT NULL,
    provider_key_id TEXT NOT NULL,
    evidence_id_sha256 TEXT NOT NULL UNIQUE,
    nonce_sha256 TEXT NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    revoked_at TEXT NOT NULL,
    revocation_sha256 TEXT NOT NULL UNIQUE
);

CREATE TABLE gateway_local_operation_authorizations (
    operation_id TEXT NOT NULL PRIMARY KEY,
    fact_schema_version INTEGER NOT NULL CHECK (fact_schema_version = 1),
    wrapper_name TEXT NOT NULL CHECK (wrapper_name IN ('harness_task_get','harness_event_list','harness_task_transition')),
    decision TEXT NOT NULL CHECK (decision IN ('allow','deny')),
    request_sha256 TEXT NOT NULL,
    project_id TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_task_version INTEGER NOT NULL CHECK (operation_task_version >= 0),
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    lease_family_id TEXT,
    lease_version_id TEXT REFERENCES task_capability_lease_versions(lease_version_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    lease_sha256 TEXT,
    lease_version INTEGER,
    head_kind TEXT CHECK (head_kind IN ('active','revoked','expired_observed')),
    head_ordinal INTEGER,
    head_transition_id TEXT REFERENCES task_capability_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    head_transition_sha256 TEXT,
    required_grants_json TEXT NOT NULL,
    required_grants_sha256 TEXT NOT NULL,
    required_grants_count INTEGER NOT NULL CHECK (required_grants_count BETWEEN 1 AND 32),
    effective_grants_json TEXT NOT NULL,
    effective_grants_sha256 TEXT NOT NULL,
    effective_grants_count INTEGER NOT NULL CHECK (effective_grants_count BETWEEN 0 AND 32),
    missing_grants_json TEXT NOT NULL,
    missing_grants_sha256 TEXT NOT NULL,
    missing_grants_count INTEGER NOT NULL CHECK (missing_grants_count BETWEEN 0 AND 32),
    public_reason TEXT,
    internal_reason TEXT,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    evaluated_at TEXT NOT NULL,
    fact_sha256 TEXT NOT NULL UNIQUE
);

CREATE TABLE gateway_local_write_denials (
    denial_id TEXT NOT NULL PRIMARY KEY,
    denial_schema_version INTEGER NOT NULL CHECK (denial_schema_version = 1),
    local_write_invocation_id TEXT NOT NULL,
    wrapper_name TEXT NOT NULL CHECK (wrapper_name = 'harness_task_create'),
    request_sha256 TEXT NOT NULL,
    project_id TEXT NOT NULL,
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    arguments_sha256 TEXT NOT NULL,
    arguments_byte_count INTEGER NOT NULL CHECK (arguments_byte_count >= 1),
    arguments_item_count INTEGER NOT NULL CHECK (arguments_item_count >= 1),
    parent_task_id TEXT REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    parent_expected_version INTEGER,
    create_grant_id TEXT REFERENCES project_task_create_grants(grant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    reason TEXT NOT NULL CHECK (reason IN ('grant_required','grant_expired','grant_revoked','quota')),
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    denied_at TEXT NOT NULL,
    denial_sha256 TEXT NOT NULL UNIQUE
);

CREATE TABLE gateway_local_write_receipts (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt_id TEXT NOT NULL UNIQUE,
    receipt_schema_version INTEGER NOT NULL CHECK (receipt_schema_version = 1),
    local_write_invocation_id TEXT NOT NULL UNIQUE,
    wrapper_name TEXT NOT NULL CHECK (wrapper_name IN ('harness_task_create','harness_task_transition')),
    request_sha256 TEXT NOT NULL,
    project_id TEXT NOT NULL,
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    arguments_sha256 TEXT NOT NULL,
    arguments_byte_count INTEGER NOT NULL CHECK (arguments_byte_count >= 1),
    arguments_item_count INTEGER NOT NULL CHECK (arguments_item_count >= 1),
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    expected_operation_task_version INTEGER,
    target_status TEXT CHECK (target_status IN ('active','blocked','completed','failed','cancelled')),
    parent_task_id TEXT REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    parent_expected_version INTEGER,
    create_grant_id TEXT UNIQUE REFERENCES project_task_create_grants(grant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    local_authorization_operation_id TEXT UNIQUE REFERENCES gateway_local_operation_authorizations(operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    task_event_id TEXT NOT NULL,
    task_event_sequence INTEGER NOT NULL CHECK (task_event_sequence >= 1),
    result_kind TEXT NOT NULL CHECK (result_kind IN ('task_created','task_transitioned')),
    result_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    result_task_status TEXT NOT NULL CHECK (result_task_status IN ('created','active','blocked','completed','failed','cancelled')),
    result_task_version INTEGER NOT NULL CHECK (result_task_version >= 0),
    result_sha256 TEXT NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    actor TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL UNIQUE,
    FOREIGN KEY (task_event_sequence, task_event_id, operation_task_id)
      REFERENCES harness_events(sequence, event_id, task_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE tool_mutation_fences (
    fence_id TEXT NOT NULL PRIMARY KEY,
    fence_schema_version INTEGER NOT NULL CHECK (fence_schema_version = 1),
    invocation_id TEXT NOT NULL UNIQUE REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    request_sha256 TEXT NOT NULL,
    project_id TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_task_version INTEGER NOT NULL CHECK (operation_task_version >= 0),
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    tool_binding_sha256 TEXT NOT NULL,
    required_grants_sha256 TEXT NOT NULL,
    required_grants_count INTEGER NOT NULL CHECK (required_grants_count BETWEEN 1 AND 32),
    terminal_transition_id TEXT NOT NULL UNIQUE REFERENCES tool_invocation_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    terminal_transition_sha256 TEXT NOT NULL,
    outcome_sha256 TEXT NOT NULL UNIQUE,
    unknown_reason TEXT NOT NULL,
    opened_at TEXT NOT NULL,
    fence_sha256 TEXT NOT NULL UNIQUE,
    FOREIGN KEY (invocation_id) REFERENCES tool_invocation_outcomes(invocation_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE tool_mutation_reconciliations (
    reconciliation_id TEXT NOT NULL PRIMARY KEY,
    reconciliation_schema_version INTEGER NOT NULL CHECK (reconciliation_schema_version = 1),
    fence_id TEXT NOT NULL UNIQUE REFERENCES tool_mutation_fences(fence_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    provider_id TEXT NOT NULL,
    provider_key_id TEXT NOT NULL,
    evidence_id_sha256 TEXT NOT NULL UNIQUE,
    nonce_sha256 TEXT NOT NULL,
    evidence_issued_at TEXT NOT NULL,
    evidence_expires_at TEXT NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL UNIQUE CHECK (authority_time_version >= 1),
    reconciled_at TEXT NOT NULL,
    reconciliation_sha256 TEXT NOT NULL UNIQUE
);

CREATE INDEX idx_project_task_create_grants_binding_expiry ON project_task_create_grants(project_id ASC, stable_principal_binding_id ASC, execution_target_id ASC, workspace_root_sha256 ASC, expires_at ASC);
CREATE UNIQUE INDEX ux_project_task_create_grants_provider_nonce ON project_task_create_grants(provider_id ASC, provider_key_id ASC, nonce_sha256 ASC);
CREATE UNIQUE INDEX ux_project_task_create_grant_revocations_provider_nonce ON project_task_create_grant_revocations(provider_id ASC, provider_key_id ASC, nonce_sha256 ASC);
CREATE INDEX idx_gateway_local_operation_authorizations_task_order ON gateway_local_operation_authorizations(operation_task_id ASC, evaluated_at ASC, operation_id ASC);
CREATE INDEX idx_gateway_local_operation_authorizations_time ON gateway_local_operation_authorizations(authority_time_version ASC, operation_id ASC);
CREATE INDEX idx_gateway_local_write_denials_project_order ON gateway_local_write_denials(project_id ASC, denied_at ASC, denial_id ASC);
CREATE INDEX idx_gateway_local_write_denials_time ON gateway_local_write_denials(authority_time_version ASC, denial_id ASC);
CREATE INDEX idx_gateway_local_write_receipts_project_order ON gateway_local_write_receipts(project_id ASC, sequence ASC);
CREATE INDEX idx_gateway_local_write_receipts_task_order ON gateway_local_write_receipts(operation_task_id ASC, sequence ASC);
CREATE UNIQUE INDEX ux_gateway_local_write_receipts_event ON gateway_local_write_receipts(task_event_id ASC);
CREATE INDEX idx_tool_mutation_fences_scope_order ON tool_mutation_fences(operation_task_id ASC, workspace_root_sha256 ASC, opened_at ASC, fence_id ASC);
CREATE UNIQUE INDEX ux_tool_mutation_reconciliations_provider_nonce ON tool_mutation_reconciliations(provider_id ASC, provider_key_id ASC, nonce_sha256 ASC);
CREATE INDEX idx_tool_mutation_reconciliations_time ON tool_mutation_reconciliations(authority_time_version ASC, reconciliation_id ASC);

CREATE TRIGGER trg_project_task_create_grants_insert_guard BEFORE INSERT ON project_task_create_grants BEGIN SELECT CASE WHEN NEW.grant_schema_version <> 1 OR NEW.issued_at <> NEW.not_before OR NEW.issued_at <> NEW.effective_authority_at OR NEW.authority_time_high_water_after <> NEW.effective_authority_at OR NEW.authority_time_version < 1 THEN RAISE(ABORT,'schema8 canonical invariant failed') END; END;
CREATE TRIGGER trg_project_task_create_grants_no_update BEFORE UPDATE ON project_task_create_grants BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_project_task_create_grants_no_delete BEFORE DELETE ON project_task_create_grants BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_project_task_create_grant_revocations_insert_guard BEFORE INSERT ON project_task_create_grant_revocations BEGIN SELECT CASE WHEN NEW.revocation_schema_version <> 1 OR NEW.revoked_at <> NEW.effective_authority_at OR NEW.authority_time_high_water_after <> NEW.effective_authority_at OR NEW.authority_time_version < 1 THEN RAISE(ABORT,'schema8 canonical invariant failed') END; END;
CREATE TRIGGER trg_project_task_create_grant_revocations_no_update BEFORE UPDATE ON project_task_create_grant_revocations BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_project_task_create_grant_revocations_no_delete BEFORE DELETE ON project_task_create_grant_revocations BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_gateway_local_operation_authorizations_insert_guard BEFORE INSERT ON gateway_local_operation_authorizations BEGIN SELECT CASE WHEN NEW.fact_schema_version <> 1 OR NEW.evaluated_at <> NEW.effective_authority_at OR NEW.authority_time_high_water_after <> NEW.effective_authority_at OR ((NEW.lease_family_id IS NULL) <> (NEW.lease_version_id IS NULL)) OR ((NEW.lease_family_id IS NULL) <> (NEW.lease_sha256 IS NULL)) OR ((NEW.lease_family_id IS NULL) <> (NEW.lease_version IS NULL)) OR ((NEW.lease_family_id IS NULL) <> (NEW.head_kind IS NULL)) OR ((NEW.lease_family_id IS NULL) <> (NEW.head_ordinal IS NULL)) OR ((NEW.lease_family_id IS NULL) <> (NEW.head_transition_id IS NULL)) OR ((NEW.lease_family_id IS NULL) <> (NEW.head_transition_sha256 IS NULL)) OR (NEW.decision = 'allow' AND (NEW.lease_family_id IS NULL OR NEW.missing_grants_count <> 0 OR NEW.public_reason IS NOT NULL OR NEW.internal_reason IS NOT NULL)) OR (NEW.decision = 'deny' AND (NEW.missing_grants_count = 0 OR NEW.public_reason IS NULL OR NEW.internal_reason IS NULL OR NOT ((NEW.public_reason = 'capability_required' AND NEW.internal_reason = 'grant_missing') OR (NEW.public_reason = 'operation_unavailable' AND NEW.internal_reason = 'future_activation') OR (NEW.public_reason = 'authority_unavailable' AND NEW.internal_reason IN ('missing_family_or_head','untrusted_clock','audit_failure','quota'))))) THEN RAISE(ABORT,'schema8 canonical invariant failed') END; END;
CREATE TRIGGER trg_gateway_local_operation_authorizations_no_update BEFORE UPDATE ON gateway_local_operation_authorizations BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_gateway_local_operation_authorizations_no_delete BEFORE DELETE ON gateway_local_operation_authorizations BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_gateway_local_write_denials_insert_guard BEFORE INSERT ON gateway_local_write_denials BEGIN SELECT CASE WHEN NEW.denial_schema_version <> 1 OR NEW.denied_at <> NEW.effective_authority_at OR NEW.authority_time_high_water_after <> NEW.effective_authority_at OR ((NEW.parent_task_id IS NULL) <> (NEW.parent_expected_version IS NULL)) OR (NEW.reason IN ('grant_required','quota') AND NEW.create_grant_id IS NOT NULL) OR (NEW.reason IN ('grant_expired','grant_revoked') AND NEW.create_grant_id IS NULL) THEN RAISE(ABORT,'schema8 canonical invariant failed') END; END;
CREATE TRIGGER trg_gateway_local_write_denials_no_update BEFORE UPDATE ON gateway_local_write_denials BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_gateway_local_write_denials_no_delete BEFORE DELETE ON gateway_local_write_denials BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_gateway_local_write_receipts_insert_guard BEFORE INSERT ON gateway_local_write_receipts BEGIN SELECT CASE WHEN NEW.receipt_schema_version <> 1 OR NEW.completed_at <> NEW.effective_authority_at OR NEW.authority_time_high_water_after <> NEW.effective_authority_at OR NEW.operation_task_id <> NEW.result_task_id OR (NEW.wrapper_name = 'harness_task_create' AND (NEW.result_kind <> 'task_created' OR NEW.result_task_status <> 'created' OR NEW.result_task_version <> 0 OR NEW.expected_operation_task_version IS NOT NULL OR NEW.target_status IS NOT NULL OR NEW.create_grant_id IS NULL OR NEW.local_authorization_operation_id IS NOT NULL OR ((NEW.parent_task_id IS NULL) <> (NEW.parent_expected_version IS NULL)) OR NOT EXISTS (SELECT 1 FROM project_task_create_grants g WHERE g.grant_id = NEW.create_grant_id AND g.create_invocation_id = NEW.local_write_invocation_id AND g.create_request_sha256 = NEW.request_sha256 AND g.project_id = NEW.project_id AND g.stable_principal_binding_id = NEW.stable_principal_binding_id AND g.principal_binding_hmac_key_id = NEW.principal_binding_hmac_key_id AND g.principal_binding_hmac_sha256 = NEW.principal_binding_hmac_sha256 AND g.execution_target_id = NEW.execution_target_id AND g.workspace_root_sha256 = NEW.workspace_root_sha256 AND g.not_before <= NEW.effective_authority_at AND NEW.effective_authority_at < g.expires_at AND NOT EXISTS (SELECT 1 FROM project_task_create_grant_revocations r WHERE r.grant_id = g.grant_id AND r.revoked_at <= NEW.effective_authority_at)))) OR (NEW.wrapper_name = 'harness_task_transition' AND (NEW.result_kind <> 'task_transitioned' OR NEW.expected_operation_task_version IS NULL OR NEW.target_status IS NULL OR NEW.parent_task_id IS NOT NULL OR NEW.parent_expected_version IS NOT NULL OR NEW.create_grant_id IS NOT NULL OR NEW.local_authorization_operation_id IS NULL OR NEW.result_task_status <> NEW.target_status OR NEW.result_task_version <> NEW.expected_operation_task_version + 1 OR NOT EXISTS (SELECT 1 FROM gateway_local_operation_authorizations a WHERE a.operation_id = NEW.local_authorization_operation_id AND a.wrapper_name = 'harness_task_transition' AND a.decision = 'allow' AND a.request_sha256 = NEW.request_sha256 AND a.project_id = NEW.project_id AND a.operation_task_id = NEW.operation_task_id AND a.operation_task_version = NEW.expected_operation_task_version AND a.stable_principal_binding_id = NEW.stable_principal_binding_id AND a.principal_binding_hmac_key_id = NEW.principal_binding_hmac_key_id AND a.principal_binding_hmac_sha256 = NEW.principal_binding_hmac_sha256 AND a.execution_target_id = NEW.execution_target_id AND a.workspace_root_sha256 = NEW.workspace_root_sha256 AND a.source_now = NEW.source_now AND a.authority_time_high_water_before = NEW.authority_time_high_water_before AND a.effective_authority_at = NEW.effective_authority_at AND a.authority_time_high_water_after = NEW.authority_time_high_water_after AND a.authority_time_version = NEW.authority_time_version))) THEN RAISE(ABORT,'schema8 canonical invariant failed') END; END;
CREATE TRIGGER trg_gateway_local_write_receipts_no_update BEFORE UPDATE ON gateway_local_write_receipts BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_gateway_local_write_receipts_no_delete BEFORE DELETE ON gateway_local_write_receipts BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_mutation_fences_insert_guard BEFORE INSERT ON tool_mutation_fences BEGIN SELECT CASE WHEN NEW.fence_schema_version <> 1 OR NOT EXISTS (SELECT 1 FROM tool_invocations i WHERE i.invocation_id = NEW.invocation_id AND i.effect = 'mutating' AND i.tool_name = 'coding_apply_patch' AND i.request_sha256 = NEW.request_sha256 AND i.project_id = NEW.project_id AND i.operation_task_id = NEW.operation_task_id AND i.operation_task_version = NEW.operation_task_version AND i.stable_principal_binding_id = NEW.stable_principal_binding_id AND i.principal_binding_hmac_key_id = NEW.principal_binding_hmac_key_id AND i.principal_binding_hmac_sha256 = NEW.principal_binding_hmac_sha256 AND i.execution_target_id = NEW.execution_target_id AND i.workspace_root_sha256 = NEW.workspace_root_sha256 AND i.tool_binding_sha256 = NEW.tool_binding_sha256 AND i.required_grants_sha256 = NEW.required_grants_sha256 AND i.required_grants_count = NEW.required_grants_count) OR NOT EXISTS (SELECT 1 FROM tool_invocation_transitions t WHERE t.transition_id = NEW.terminal_transition_id AND t.invocation_id = NEW.invocation_id AND t.to_state = 'outcome_unknown' AND t.transition_sha256 = NEW.terminal_transition_sha256 AND t.outcome_sha256 = NEW.outcome_sha256 AND t.occurred_at = NEW.opened_at) THEN RAISE(ABORT,'schema8 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_mutation_fences_no_update BEFORE UPDATE ON tool_mutation_fences BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_mutation_fences_no_delete BEFORE DELETE ON tool_mutation_fences BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_mutation_reconciliations_insert_guard BEFORE INSERT ON tool_mutation_reconciliations BEGIN SELECT CASE WHEN NEW.reconciliation_schema_version <> 1 OR NEW.reconciled_at <> NEW.effective_authority_at OR NEW.authority_time_high_water_after <> NEW.effective_authority_at OR NEW.authority_time_version < 1 OR NOT (NEW.evidence_issued_at <= NEW.effective_authority_at AND NEW.effective_authority_at < NEW.evidence_expires_at) OR EXISTS (SELECT 1 FROM project_task_create_grants g WHERE g.evidence_id_sha256 = NEW.evidence_id_sha256 OR (g.provider_id = NEW.provider_id AND g.provider_key_id = NEW.provider_key_id AND g.nonce_sha256 = NEW.nonce_sha256)) OR EXISTS (SELECT 1 FROM project_task_create_grant_revocations r WHERE r.evidence_id_sha256 = NEW.evidence_id_sha256 OR (r.provider_id = NEW.provider_id AND r.provider_key_id = NEW.provider_key_id AND r.nonce_sha256 = NEW.nonce_sha256)) OR NOT EXISTS (SELECT 1 FROM tool_mutation_fences f WHERE f.fence_id = NEW.fence_id AND f.opened_at <= NEW.reconciled_at) THEN RAISE(ABORT,'schema8 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_mutation_reconciliations_no_update BEFORE UPDATE ON tool_mutation_reconciliations BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_mutation_reconciliations_no_delete BEFORE DELETE ON tool_mutation_reconciliations BEGIN SELECT RAISE(ABORT,'schema8 append-only invariant failed'); END;

CREATE TRIGGER trg_project_task_create_grants_evidence_conflict BEFORE INSERT ON project_task_create_grants BEGIN SELECT CASE WHEN EXISTS (SELECT 1 FROM project_task_create_grant_revocations r WHERE r.evidence_id_sha256 = NEW.evidence_id_sha256) OR EXISTS (SELECT 1 FROM tool_mutation_reconciliations m WHERE m.evidence_id_sha256 = NEW.evidence_id_sha256) THEN RAISE(ABORT,'schema8 evidence conflict') END; END;
CREATE TRIGGER trg_project_task_create_grant_revocations_evidence_conflict BEFORE INSERT ON project_task_create_grant_revocations BEGIN SELECT CASE WHEN EXISTS (SELECT 1 FROM project_task_create_grants g WHERE g.evidence_id_sha256 = NEW.evidence_id_sha256) OR EXISTS (SELECT 1 FROM tool_mutation_reconciliations m WHERE m.evidence_id_sha256 = NEW.evidence_id_sha256) THEN RAISE(ABORT,'schema8 evidence conflict') END; END;
CREATE TRIGGER trg_project_task_create_grants_nonce_conflict BEFORE INSERT ON project_task_create_grants BEGIN SELECT CASE WHEN EXISTS (SELECT 1 FROM project_task_create_grant_revocations r WHERE r.provider_id = NEW.provider_id AND r.provider_key_id = NEW.provider_key_id AND r.nonce_sha256 = NEW.nonce_sha256) OR EXISTS (SELECT 1 FROM tool_mutation_reconciliations m WHERE m.provider_id = NEW.provider_id AND m.provider_key_id = NEW.provider_key_id AND m.nonce_sha256 = NEW.nonce_sha256) THEN RAISE(ABORT,'schema8 evidence replay') END; END;
CREATE TRIGGER trg_project_task_create_grant_revocations_nonce_conflict BEFORE INSERT ON project_task_create_grant_revocations BEGIN SELECT CASE WHEN EXISTS (SELECT 1 FROM project_task_create_grants g WHERE g.provider_id = NEW.provider_id AND g.provider_key_id = NEW.provider_key_id AND g.nonce_sha256 = NEW.nonce_sha256) OR EXISTS (SELECT 1 FROM tool_mutation_reconciliations m WHERE m.provider_id = NEW.provider_id AND m.provider_key_id = NEW.provider_key_id AND m.nonce_sha256 = NEW.nonce_sha256) THEN RAISE(ABORT,'schema8 evidence replay') END; END;
CREATE TRIGGER trg_gateway_local_write_receipts_event_parity AFTER INSERT ON gateway_local_write_receipts BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM harness_events e WHERE e.sequence = NEW.task_event_sequence AND e.event_id = NEW.task_event_id AND e.task_id = NEW.operation_task_id AND e.actor = NEW.actor AND e.trace_id = NEW.trace_id AND e.occurred_at = NEW.completed_at AND ((NEW.wrapper_name = 'harness_task_create' AND e.event_type = 'task.created') OR (NEW.wrapper_name = 'harness_task_transition' AND e.event_type = 'task.status_changed'))) THEN RAISE(ABORT,'schema8 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_invocations_schema8_mutation_guard BEFORE INSERT ON tool_invocations WHEN NEW.effect = 'mutating' BEGIN SELECT CASE WHEN NEW.tool_name <> 'coding_apply_patch' OR NEW.retry_of_invocation_id IS NOT NULL OR EXISTS (SELECT 1 FROM tool_mutation_fences f WHERE f.operation_task_id = NEW.operation_task_id AND f.workspace_root_sha256 = NEW.workspace_root_sha256 AND NOT EXISTS (SELECT 1 FROM tool_mutation_reconciliations r WHERE r.fence_id = f.fence_id)) THEN RAISE(ABORT,'schema8 mutation fence active') END; END;
CREATE TRIGGER trg_tool_invocation_outcomes_schema8_mutation_fence_parity BEFORE INSERT ON tool_invocation_outcomes WHEN NEW.terminal_state = 'outcome_unknown' AND EXISTS (SELECT 1 FROM tool_invocations i WHERE i.invocation_id = NEW.invocation_id AND i.effect = 'mutating') BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM tool_mutation_fences f WHERE f.invocation_id = NEW.invocation_id AND f.terminal_transition_id = NEW.terminal_transition_id AND f.outcome_sha256 = NEW.outcome_sha256 AND f.unknown_reason = NEW.unknown_reason AND f.opened_at = NEW.completed_at) THEN RAISE(ABORT,'schema8 mutation fence missing') END; END;
CREATE TRIGGER trg_tool_mutation_reconciliations_parent_parity AFTER INSERT ON tool_mutation_reconciliations BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM tool_mutation_fences f JOIN tool_invocation_outcomes o ON o.invocation_id = f.invocation_id AND o.outcome_sha256 = f.outcome_sha256 WHERE f.fence_id = NEW.fence_id AND o.terminal_state = 'outcome_unknown') THEN RAISE(ABORT,'schema8 canonical invariant failed') END; END;
