-- Schema 7 is additive.  Migrations 0001--0006 are immutable.
-- All rows in this migration are repository-owned and append-only.  The
-- migration intentionally contains DDL only; data and projections are created
-- by the E1 repositories inside explicit BEGIN IMMEDIATE transactions.

CREATE TABLE task_capability_lease_versions (
    lease_version_id TEXT NOT NULL PRIMARY KEY,
    lease_schema_version INTEGER NOT NULL CHECK (lease_schema_version = 1),
    lease_family_id TEXT NOT NULL,
    lease_version INTEGER NOT NULL CHECK (lease_version >= 1),
    project_id TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    grants_json TEXT NOT NULL,
    grants_sha256 TEXT NOT NULL,
    grants_count INTEGER NOT NULL CHECK (grants_count BETWEEN 1 AND 32),
    issued_at TEXT NOT NULL,
    not_before TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    receipt_id TEXT NOT NULL REFERENCES authority_receipts(receipt_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    previous_lease_sha256 TEXT,
    lease_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (lease_family_id, lease_version)
);

CREATE TABLE task_capability_lease_heads (
    lease_family_id TEXT NOT NULL PRIMARY KEY,
    head_schema_version INTEGER NOT NULL CHECK (head_schema_version = 1),
    project_id TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    stable_principal_binding_id TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    selected_lease_version_id TEXT NOT NULL REFERENCES task_capability_lease_versions(lease_version_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    selected_lease_sha256 TEXT NOT NULL,
    selected_lease_version INTEGER NOT NULL CHECK (selected_lease_version >= 1),
    head_kind TEXT NOT NULL CHECK (head_kind IN ('active','revoked','expired_observed')),
    head_ordinal INTEGER NOT NULL CHECK (head_ordinal >= 0),
    head_transition_id TEXT NOT NULL REFERENCES task_capability_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    head_transition_sha256 TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (project_id, operation_task_id, stable_principal_binding_id,
            execution_target_id, workspace_root_sha256)
);

CREATE TABLE task_capability_transitions (
    transition_id TEXT NOT NULL PRIMARY KEY,
    transition_schema_version INTEGER NOT NULL CHECK (transition_schema_version = 1),
    sequence INTEGER NOT NULL UNIQUE,
    lease_family_id TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    head_ordinal INTEGER NOT NULL CHECK (head_ordinal >= 0),
    from_head_kind TEXT,
    to_head_kind TEXT NOT NULL CHECK (to_head_kind IN ('active','revoked','expired_observed')),
    action TEXT NOT NULL CHECK (action IN ('issue','replace','grant','restrict','renew','reissue','revoke','observe_expiry')),
    expected_head_json TEXT NOT NULL,
    expected_head_sha256 TEXT NOT NULL,
    result_head_json TEXT NOT NULL,
    result_head_sha256 TEXT NOT NULL,
    selected_lease_version_id TEXT NOT NULL REFERENCES task_capability_lease_versions(lease_version_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    selected_lease_sha256 TEXT NOT NULL,
    receipt_id TEXT,
    expiry_observation_id TEXT,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    actor TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_sequence INTEGER NOT NULL,
    previous_sha256 TEXT,
    transition_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (lease_family_id, head_ordinal),
    FOREIGN KEY (lease_family_id) REFERENCES task_capability_lease_heads(lease_family_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (receipt_id) REFERENCES authority_receipts(receipt_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (expiry_observation_id) REFERENCES authority_expiry_observations(observation_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (event_sequence, event_id, operation_task_id)
      REFERENCES harness_events(sequence, event_id, task_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE authority_receipts (
    receipt_id TEXT NOT NULL PRIMARY KEY,
    receipt_schema_version INTEGER NOT NULL CHECK (receipt_schema_version = 1),
    provider_id TEXT NOT NULL,
    provider_key_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('issue','replace','grant','restrict','renew','reissue','revoke')),
    lease_family_id TEXT NOT NULL,
    expected_head_transition_sha256 TEXT NOT NULL,
    project_id TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    prior_selected_grants_json TEXT NOT NULL,
    prior_selected_grants_sha256 TEXT NOT NULL,
    prior_selected_grants_count INTEGER NOT NULL CHECK (prior_selected_grants_count >= 0),
    prior_effective_grants_json TEXT NOT NULL,
    prior_effective_grants_sha256 TEXT NOT NULL,
    prior_effective_grants_count INTEGER NOT NULL CHECK (prior_effective_grants_count >= 0),
    result_selected_grants_json TEXT NOT NULL,
    result_selected_grants_sha256 TEXT NOT NULL,
    result_selected_grants_count INTEGER NOT NULL CHECK (result_selected_grants_count >= 0),
    result_effective_grants_json TEXT NOT NULL,
    result_effective_grants_sha256 TEXT NOT NULL,
    result_effective_grants_count INTEGER NOT NULL CHECK (result_effective_grants_count >= 0),
    proposed_grants_json TEXT NOT NULL,
    proposed_grants_sha256 TEXT NOT NULL,
    proposed_grants_count INTEGER NOT NULL CHECK (proposed_grants_count >= 0),
    old_lease_sha256 TEXT,
    new_lease_sha256 TEXT,
    result_selected_lease_sha256 TEXT NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    evidence_issued_at TEXT NOT NULL,
    evidence_expires_at TEXT NOT NULL,
    evidence_id_sha256 TEXT NOT NULL UNIQUE,
    nonce_sha256 TEXT NOT NULL,
    presented_bytes_sha256 TEXT NOT NULL,
    evidence_comparison_sha256 TEXT NOT NULL,
    consumption_outcome TEXT NOT NULL CHECK (consumption_outcome = 'accepted_once'),
    authority_transition_id TEXT NOT NULL REFERENCES task_capability_transitions(transition_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    authority_audit_event_id TEXT NOT NULL,
    authority_audit_event_sequence INTEGER NOT NULL,
    external_reference TEXT,
    receipt_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (provider_id, provider_key_id, nonce_sha256),
    FOREIGN KEY (authority_audit_event_sequence, authority_audit_event_id, operation_task_id)
      REFERENCES harness_events(sequence, event_id, task_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE authority_expiry_observations (
    observation_id TEXT NOT NULL PRIMARY KEY,
    observation_schema_version INTEGER NOT NULL CHECK (observation_schema_version = 1),
    lease_family_id TEXT NOT NULL REFERENCES task_capability_lease_heads(lease_family_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    expected_head_json TEXT NOT NULL,
    expected_head_sha256 TEXT NOT NULL,
    result_head_json TEXT NOT NULL,
    result_head_sha256 TEXT NOT NULL,
    prior_selected_grants_json TEXT NOT NULL,
    prior_selected_grants_sha256 TEXT NOT NULL,
    prior_selected_grants_count INTEGER NOT NULL CHECK (prior_selected_grants_count >= 0),
    prior_effective_grants_json TEXT NOT NULL,
    prior_effective_grants_sha256 TEXT NOT NULL,
    prior_effective_grants_count INTEGER NOT NULL CHECK (prior_effective_grants_count >= 0),
    result_selected_grants_json TEXT NOT NULL,
    result_selected_grants_sha256 TEXT NOT NULL,
    result_selected_grants_count INTEGER NOT NULL CHECK (result_selected_grants_count >= 0),
    result_effective_grants_json TEXT NOT NULL,
    result_effective_grants_sha256 TEXT NOT NULL,
    result_effective_grants_count INTEGER NOT NULL CHECK (result_effective_grants_count >= 0),
    expired_lease_sha256 TEXT NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    observation_ordinal INTEGER NOT NULL CHECK (observation_ordinal >= 0),
    previous_sha256 TEXT,
    authority_transition_id TEXT NOT NULL REFERENCES task_capability_transitions(transition_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    authority_audit_event_id TEXT NOT NULL,
    authority_audit_event_sequence INTEGER NOT NULL,
    observation_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (lease_family_id, observation_ordinal),
    FOREIGN KEY (authority_audit_event_sequence, authority_audit_event_id, operation_task_id)
      REFERENCES harness_events(sequence, event_id, task_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE authority_evidence_observations (
    observation_id TEXT NOT NULL PRIMARY KEY,
    observation_schema_version INTEGER NOT NULL CHECK (observation_schema_version = 1),
    evidence_id_sha256 TEXT NOT NULL,
    nonce_sha256 TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    provider_key_id TEXT NOT NULL,
    presented_bytes_sha256 TEXT NOT NULL,
    action TEXT NOT NULL,
    lease_family_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    stable_principal_binding_id TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    expected_head_transition_sha256 TEXT NOT NULL,
    presented_comparison_sha256 TEXT NOT NULL,
    original_match_domain TEXT NOT NULL CHECK (original_match_domain IN ('evidence_id','provider_key_nonce','self')),
    original_record_kind TEXT NOT NULL CHECK (original_record_kind IN ('receipt','rejected_original_observation','self')),
    original_receipt_id TEXT REFERENCES authority_receipts(receipt_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    original_observation_id TEXT REFERENCES authority_evidence_observations(observation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    original_comparison_sha256 TEXT NOT NULL,
    proposed_grants_sha256 TEXT NOT NULL,
    proposed_grants_count INTEGER NOT NULL CHECK (proposed_grants_count >= 0),
    evidence_issued_at TEXT NOT NULL,
    evidence_expires_at TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    observation_kind TEXT NOT NULL CHECK (observation_kind IN ('rejected_original','idempotent_duplicate','conflicting_reuse','replay_rejected')),
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    evidence_ordinal INTEGER NOT NULL CHECK (evidence_ordinal >= 0),
    previous_sha256 TEXT,
    linked_block_audit_id TEXT,
    event_id TEXT NOT NULL,
    event_sequence INTEGER NOT NULL,
    observation_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (evidence_id_sha256, evidence_ordinal),
    FOREIGN KEY (linked_block_audit_id) REFERENCES authority_block_audits(audit_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (event_sequence, event_id, operation_task_id)
      REFERENCES harness_events(sequence, event_id, task_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE principal_binding_observations (
    observation_id TEXT NOT NULL PRIMARY KEY,
    observation_schema_version INTEGER NOT NULL CHECK (observation_schema_version = 1),
    lease_family_id TEXT NOT NULL REFERENCES task_capability_lease_heads(lease_family_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    project_id TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    stable_principal_binding_id TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    old_provider_id TEXT NOT NULL,
    old_provider_key_id TEXT NOT NULL,
    old_principal_binding_hmac_key_id TEXT NOT NULL,
    old_principal_binding_hmac_sha256 TEXT NOT NULL,
    new_provider_id TEXT NOT NULL,
    new_provider_key_id TEXT NOT NULL,
    new_principal_binding_hmac_key_id TEXT NOT NULL,
    new_principal_binding_hmac_sha256 TEXT NOT NULL,
    trusted_equality_evidence_sha256 TEXT NOT NULL,
    current_head_json TEXT NOT NULL,
    current_head_sha256 TEXT NOT NULL,
    current_head_ordinal INTEGER NOT NULL,
    current_head_transition_id TEXT NOT NULL REFERENCES task_capability_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    current_head_transition_sha256 TEXT NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL CHECK (authority_time_version >= 1),
    actor TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    observation_ordinal INTEGER NOT NULL CHECK (observation_ordinal >= 0),
    previous_sha256 TEXT,
    event_id TEXT NOT NULL,
    event_sequence INTEGER NOT NULL,
    observation_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (lease_family_id, observation_ordinal),
    FOREIGN KEY (event_sequence, event_id, operation_task_id)
      REFERENCES harness_events(sequence, event_id, task_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE authority_time_high_water (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    high_water_schema_version INTEGER NOT NULL CHECK (high_water_schema_version = 1),
    high_water_at TEXT NOT NULL,
    last_fact_kind TEXT NOT NULL,
    last_fact_id TEXT NOT NULL,
    last_fact_sha256 TEXT NOT NULL,
    version INTEGER NOT NULL UNIQUE CHECK (version >= 1)
);

CREATE TABLE task_authorization_decisions (
    authorization_id TEXT NOT NULL PRIMARY KEY,
    authorization_domain TEXT NOT NULL,
    authorization_schema_version INTEGER NOT NULL CHECK (authorization_schema_version = 1),
    authorization_phase TEXT NOT NULL CHECK (authorization_phase IN ('prepare','dispatch')),
    invocation_id TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_task_version INTEGER NOT NULL,
    invocation_expected_state TEXT NOT NULL,
    invocation_expected_version INTEGER NOT NULL,
    invocation_authorized_state TEXT NOT NULL,
    invocation_authorized_version INTEGER NOT NULL,
    invocation_transition_id TEXT NOT NULL,
    authorized_transition_intent_sha256 TEXT NOT NULL,
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    capability_lease_family_id TEXT NOT NULL,
    capability_lease_version_id TEXT NOT NULL REFERENCES task_capability_lease_versions(lease_version_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    capability_lease_version INTEGER NOT NULL,
    capability_lease_sha256 TEXT NOT NULL,
    current_head_ordinal INTEGER NOT NULL,
    current_head_transition_id TEXT NOT NULL REFERENCES task_capability_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    current_head_transition_sha256 TEXT NOT NULL,
    tool_binding_sha256 TEXT NOT NULL,
    required_grants_json TEXT NOT NULL,
    required_grants_sha256 TEXT NOT NULL,
    required_grants_count INTEGER NOT NULL,
    effective_grants_json TEXT NOT NULL,
    effective_grants_sha256 TEXT NOT NULL,
    effective_grants_count INTEGER NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL,
    decision TEXT NOT NULL CHECK (decision = 'allow'),
    authorization_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (invocation_id, authorization_phase),
    UNIQUE (invocation_transition_id),
    FOREIGN KEY (invocation_id) REFERENCES tool_invocations(invocation_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (invocation_transition_id) REFERENCES tool_invocation_transitions(transition_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE tool_admission_decisions (
    admission_id TEXT NOT NULL PRIMARY KEY,
    admission_schema_version INTEGER NOT NULL CHECK (admission_schema_version = 1),
    invocation_id TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('prepare','dispatch')),
    request_sha256 TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_task_version INTEGER NOT NULL,
    invocation_expected_state TEXT NOT NULL,
    invocation_expected_version INTEGER NOT NULL,
    invocation_authorized_state TEXT NOT NULL,
    invocation_authorized_version INTEGER NOT NULL,
    invocation_transition_id TEXT NOT NULL,
    transition_intent_sha256 TEXT NOT NULL,
    evaluated_at TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL,
    decision_code TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    evidence_count INTEGER NOT NULL,
    admission_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (invocation_id, phase),
    UNIQUE (invocation_transition_id),
    FOREIGN KEY (invocation_id) REFERENCES tool_invocations(invocation_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (invocation_transition_id) REFERENCES tool_invocation_transitions(transition_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE authority_block_audits (
    audit_id TEXT NOT NULL PRIMARY KEY,
    audit_schema_version INTEGER NOT NULL CHECK (audit_schema_version = 1),
    record_kind TEXT NOT NULL CHECK (record_kind IN ('tool_authorization_denial','authority_change_denial')),
    record_shape TEXT NOT NULL CHECK (record_shape IN ('full','delta','saturation')),
    window_start TEXT NOT NULL,
    aggregation_key_sha256 TEXT NOT NULL,
    aggregation_ordinal INTEGER NOT NULL CHECK (aggregation_ordinal >= 0),
    public_reason TEXT NOT NULL CHECK (public_reason IN ('capability_required','authority_unavailable','operation_unavailable')),
    internal_reason TEXT NOT NULL,
    project_sha256 TEXT NOT NULL,
    operation_task_sha256 TEXT NOT NULL,
    stable_principal_binding_sha256 TEXT NOT NULL,
    execution_target_sha256 TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    binding_sha256 TEXT NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL,
    previous_sha256 TEXT,
    global_sequence INTEGER NOT NULL UNIQUE,
    occurrence_count INTEGER NOT NULL CHECK (occurrence_count BETWEEN 1 AND 255),
    invocation_id_sha256 TEXT,
    request_sha256 TEXT,
    tool_binding_sha256 TEXT,
    required_grants_sha256 TEXT,
    required_grants_count INTEGER,
    missing_grants_sha256 TEXT,
    missing_grants_count INTEGER,
    authority_action TEXT,
    provider_id_sha256 TEXT,
    provider_key_id_sha256 TEXT,
    expected_head_transition_sha256 TEXT,
    receipt_id_sha256 TEXT,
    presented_receipt_sha256 TEXT,
    evidence_id_sha256 TEXT,
    nonce_sha256 TEXT,
    evidence_observation_sha256 TEXT,
    created_at TEXT NOT NULL,
    event_id TEXT NOT NULL REFERENCES harness_events(event_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    event_sequence INTEGER NOT NULL,
    record_sha256 TEXT NOT NULL UNIQUE
);

CREATE TABLE containment_requests (
    request_id TEXT NOT NULL PRIMARY KEY,
    request_schema_version INTEGER NOT NULL CHECK (request_schema_version = 1),
    request_sequence INTEGER NOT NULL UNIQUE,
    operation_kind TEXT NOT NULL CHECK (operation_kind = 'tool_invocation'),
    operation_id TEXT NOT NULL REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_state TEXT NOT NULL,
    operation_state_version INTEGER NOT NULL,
    operation_transition_id TEXT NOT NULL REFERENCES tool_invocation_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_transition_sha256 TEXT NOT NULL,
    project_id TEXT NOT NULL,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_task_version INTEGER NOT NULL,
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    dispatch_claim_id TEXT NOT NULL REFERENCES tool_dispatch_claims(claim_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    dispatch_claim_sha256 TEXT NOT NULL,
    dispatch_claim_expires_at TEXT NOT NULL,
    capability_lease_family_id TEXT NOT NULL,
    capability_lease_version_id TEXT NOT NULL REFERENCES task_capability_lease_versions(lease_version_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    capability_lease_sha256 TEXT NOT NULL,
    current_head_kind TEXT NOT NULL,
    current_head_ordinal INTEGER NOT NULL,
    current_head_transition_id TEXT NOT NULL REFERENCES task_capability_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    current_head_transition_sha256 TEXT NOT NULL,
    required_grants_json TEXT NOT NULL,
    required_grants_sha256 TEXT NOT NULL,
    required_grants_count INTEGER NOT NULL,
    trigger_kind TEXT NOT NULL,
    source_fact_kind TEXT NOT NULL,
    source_fact_id TEXT NOT NULL,
    source_fact_sha256 TEXT NOT NULL,
    trigger_sha256 TEXT NOT NULL,
    head_evidence_sha256 TEXT NOT NULL,
    source_now TEXT NOT NULL,
    authority_time_high_water_before TEXT NOT NULL,
    effective_authority_at TEXT NOT NULL,
    authority_time_high_water_after TEXT NOT NULL,
    authority_time_version INTEGER NOT NULL,
    requested_at TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_sequence INTEGER NOT NULL,
    previous_request_sha256 TEXT,
    request_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (operation_id, dispatch_claim_sha256),
    FOREIGN KEY (event_sequence, event_id, operation_task_id)
      REFERENCES harness_events(sequence, event_id, task_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE containment_attempts (
    attempt_id TEXT NOT NULL PRIMARY KEY,
    attempt_schema_version INTEGER NOT NULL CHECK (attempt_schema_version = 1),
    request_id TEXT NOT NULL REFERENCES containment_requests(request_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    request_sha256 TEXT NOT NULL,
    operation_id TEXT NOT NULL REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    dispatch_claim_id TEXT NOT NULL REFERENCES tool_dispatch_claims(claim_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    dispatch_claim_sha256 TEXT NOT NULL,
    attempt_ordinal INTEGER NOT NULL CHECK (attempt_ordinal = 0),
    backend_attempt_claim_sha256 TEXT,
    state TEXT NOT NULL CHECK (state IN ('already_terminal','confirmed_stopped','outcome_unknown')),
    attempted_at TEXT NOT NULL,
    terminal_transition_id TEXT REFERENCES tool_invocation_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    terminal_outcome_sha256 TEXT,
    outcome_sha256 TEXT NOT NULL UNIQUE,
    attempt_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (request_id),
    UNIQUE (operation_id, dispatch_claim_sha256)
);

CREATE TABLE tool_invocations (
    invocation_id TEXT NOT NULL PRIMARY KEY,
    invocation_schema_version INTEGER NOT NULL CHECK (invocation_schema_version = 1),
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_task_version INTEGER NOT NULL,
    project_id TEXT NOT NULL,
    stable_principal_binding_id TEXT NOT NULL,
    principal_binding_hmac_key_id TEXT NOT NULL,
    principal_binding_hmac_sha256 TEXT NOT NULL,
    execution_target_id TEXT NOT NULL,
    workspace_root_sha256 TEXT NOT NULL,
    adapter_id TEXT NOT NULL CHECK (adapter_id IN ('offline_fake','coding_tools_vps')),
    tool_name TEXT NOT NULL,
    effect TEXT NOT NULL CHECK (effect IN ('read_only','mutating','session_control')),
    arguments_sha256 TEXT NOT NULL,
    arguments_byte_count INTEGER NOT NULL,
    arguments_item_count INTEGER NOT NULL,
    request_sha256 TEXT NOT NULL,
    tool_binding_sha256 TEXT NOT NULL,
    required_grants_json TEXT NOT NULL,
    required_grants_sha256 TEXT NOT NULL,
    required_grants_count INTEGER NOT NULL,
    deadline_at TEXT NOT NULL,
    prepared_expires_at TEXT NOT NULL,
    retry_of_invocation_id TEXT REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    prepare_authorization_id TEXT NOT NULL REFERENCES task_authorization_decisions(authorization_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    prepare_authorization_sha256 TEXT NOT NULL,
    prepare_admission_id TEXT NOT NULL REFERENCES tool_admission_decisions(admission_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    prepare_admission_sha256 TEXT NOT NULL,
    prepare_capability_lease_family_id TEXT NOT NULL,
    prepare_capability_lease_version_id TEXT NOT NULL,
    prepare_capability_lease_version INTEGER NOT NULL,
    prepare_capability_lease_sha256 TEXT NOT NULL,
    prepare_current_head_ordinal INTEGER NOT NULL,
    prepare_current_head_transition_id TEXT NOT NULL,
    prepare_current_head_transition_sha256 TEXT NOT NULL,
    dispatch_authorization_id TEXT REFERENCES task_authorization_decisions(authorization_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    dispatch_authorization_sha256 TEXT,
    dispatch_admission_id TEXT REFERENCES tool_admission_decisions(admission_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    dispatch_admission_sha256 TEXT,
    dispatch_capability_lease_family_id TEXT,
    dispatch_capability_lease_version_id TEXT,
    dispatch_capability_lease_version INTEGER,
    dispatch_capability_lease_sha256 TEXT,
    dispatch_current_head_ordinal INTEGER,
    dispatch_current_head_transition_id TEXT,
    dispatch_current_head_transition_sha256 TEXT,
    state TEXT NOT NULL CHECK (state IN ('prepared','dispatching','rejected','cancelled','timed_out','succeeded','tool_error','protocol_error','outcome_unknown')),
    state_version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    dispatched_at TEXT,
    terminal_at TEXT,
    actor TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    current_transition_ordinal INTEGER NOT NULL,
    UNIQUE (invocation_id)
);

CREATE TABLE tool_invocation_transitions (
    transition_id TEXT NOT NULL PRIMARY KEY,
    transition_schema_version INTEGER NOT NULL CHECK (transition_schema_version = 1),
    transition_sequence INTEGER NOT NULL UNIQUE,
    invocation_id TEXT NOT NULL REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    from_state TEXT,
    to_state TEXT NOT NULL,
    reason TEXT NOT NULL,
    dispatch_proof TEXT,
    authorization_id TEXT REFERENCES task_authorization_decisions(authorization_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    authorization_sha256 TEXT,
    admission_id TEXT REFERENCES tool_admission_decisions(admission_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    admission_sha256 TEXT,
    occurred_at TEXT NOT NULL,
    claim_source_now TEXT,
    claim_high_water_before TEXT,
    claim_effective_at TEXT,
    claim_high_water_after TEXT,
    claim_authority_time_version INTEGER,
    actor TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    harness_event_id TEXT NOT NULL,
    harness_event_sequence INTEGER NOT NULL,
    previous_transition_sha256 TEXT,
    outcome_sha256 TEXT,
    transition_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (invocation_id, ordinal),
    FOREIGN KEY (harness_event_sequence, harness_event_id, operation_task_id)
      REFERENCES harness_events(sequence, event_id, task_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE tool_invocation_outcomes (
    invocation_id TEXT NOT NULL PRIMARY KEY REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    outcome_schema_version INTEGER NOT NULL CHECK (outcome_schema_version = 1),
    operation_task_id TEXT NOT NULL REFERENCES tasks(task_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    terminal_transition_id TEXT NOT NULL UNIQUE REFERENCES tool_invocation_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    dispatch_claim_id TEXT,
    dispatch_claim_sha256 TEXT,
    terminal_state TEXT NOT NULL,
    result_schema_version INTEGER,
    digest_kind TEXT NOT NULL,
    failure_code TEXT,
    tool_is_error INTEGER,
    complete_response_sha256 TEXT,
    complete_response_byte_count INTEGER,
    complete_response_item_count INTEGER,
    untrusted_fragment_sha256 TEXT,
    untrusted_fragment_byte_count INTEGER,
    protocol_code INTEGER,
    unknown_reason TEXT,
    http_status_class INTEGER,
    upstream_session_id_sha256 TEXT,
    json_rpc_id_sha256 TEXT,
    adapter_id TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    outcome_sha256 TEXT NOT NULL UNIQUE,
    FOREIGN KEY (dispatch_claim_id) REFERENCES tool_dispatch_claims(claim_id) ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TABLE tool_dispatch_claims (
    claim_id TEXT NOT NULL PRIMARY KEY,
    claim_schema_version INTEGER NOT NULL CHECK (claim_schema_version = 1),
    invocation_id TEXT NOT NULL REFERENCES tool_invocations(invocation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    worker_instance_hmac_sha256 TEXT NOT NULL,
    nonce_sha256 TEXT NOT NULL,
    claim_seconds INTEGER NOT NULL CHECK (claim_seconds > 0 AND claim_seconds <= 1260),
    claimed_at TEXT NOT NULL,
    dispatch_claim_expires_at TEXT NOT NULL,
    released_at TEXT,
    release_kind TEXT,
    dispatch_transition_id TEXT NOT NULL REFERENCES tool_invocation_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    release_transition_id TEXT REFERENCES tool_invocation_transitions(transition_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    release_transition_sha256 TEXT,
    previous_claim_sha256 TEXT,
    claim_sha256 TEXT NOT NULL UNIQUE,
    UNIQUE (invocation_id)
);

-- Explicit access paths.  Names and key order are part of readiness.
CREATE UNIQUE INDEX ux_task_capability_lease_versions_family_version ON task_capability_lease_versions(lease_family_id ASC, lease_version ASC);
CREATE UNIQUE INDEX ux_task_capability_lease_versions_digest ON task_capability_lease_versions(lease_sha256 ASC);
CREATE UNIQUE INDEX ux_task_capability_lease_heads_binding ON task_capability_lease_heads(project_id ASC, operation_task_id ASC, stable_principal_binding_id ASC, execution_target_id ASC, workspace_root_sha256 ASC);
CREATE UNIQUE INDEX ux_task_capability_transitions_family_ordinal ON task_capability_transitions(lease_family_id ASC, head_ordinal ASC);
CREATE UNIQUE INDEX ux_task_capability_transitions_event ON task_capability_transitions(event_id ASC);
CREATE UNIQUE INDEX ux_authority_receipts_evidence_identity ON authority_receipts(evidence_id_sha256 ASC);
CREATE UNIQUE INDEX ux_authority_receipts_provider_key_nonce ON authority_receipts(provider_id ASC, provider_key_id ASC, nonce_sha256 ASC);
CREATE UNIQUE INDEX ux_authority_receipts_transition ON authority_receipts(authority_transition_id ASC);
CREATE UNIQUE INDEX ux_authority_receipts_event ON authority_receipts(authority_audit_event_id ASC);
CREATE UNIQUE INDEX ux_authority_expiry_observations_family_ordinal ON authority_expiry_observations(lease_family_id ASC, observation_ordinal ASC);
CREATE UNIQUE INDEX ux_authority_expiry_observations_transition ON authority_expiry_observations(authority_transition_id ASC);
CREATE UNIQUE INDEX ux_authority_expiry_observations_event ON authority_expiry_observations(authority_audit_event_id ASC);
CREATE UNIQUE INDEX ux_authority_evidence_observations_evidence_ordinal ON authority_evidence_observations(evidence_id_sha256 ASC, evidence_ordinal ASC);
CREATE UNIQUE INDEX ux_authority_evidence_observations_original_identity ON authority_evidence_observations(evidence_id_sha256 ASC) WHERE observation_kind = 'rejected_original';
CREATE UNIQUE INDEX ux_authority_evidence_observations_original_provider_key_nonce ON authority_evidence_observations(provider_id ASC, provider_key_id ASC, nonce_sha256 ASC) WHERE observation_kind = 'rejected_original';
CREATE UNIQUE INDEX ux_authority_evidence_observations_event ON authority_evidence_observations(event_id ASC);
CREATE UNIQUE INDEX ux_principal_binding_observations_family_ordinal ON principal_binding_observations(lease_family_id ASC, observation_ordinal ASC);
CREATE UNIQUE INDEX ux_principal_binding_observations_event ON principal_binding_observations(event_id ASC);
CREATE INDEX idx_authority_block_audits_window_kind_binding ON authority_block_audits(window_start ASC, record_kind ASC, record_shape ASC, binding_sha256 ASC, aggregation_key_sha256 ASC);
CREATE UNIQUE INDEX ux_authority_block_audits_aggregation_ordinal ON authority_block_audits(window_start ASC, record_kind ASC, aggregation_key_sha256 ASC, aggregation_ordinal ASC);
CREATE UNIQUE INDEX ux_authority_block_audits_event ON authority_block_audits(event_id ASC);
CREATE INDEX idx_authority_block_audits_global_sequence ON authority_block_audits(global_sequence ASC);
CREATE UNIQUE INDEX ux_task_authorization_decisions_invocation_phase ON task_authorization_decisions(invocation_id ASC, authorization_phase ASC);
CREATE UNIQUE INDEX ux_task_authorization_decisions_transition ON task_authorization_decisions(invocation_transition_id ASC);
CREATE UNIQUE INDEX ux_tool_admission_decisions_invocation_phase ON tool_admission_decisions(invocation_id ASC, phase ASC);
CREATE UNIQUE INDEX ux_tool_admission_decisions_transition ON tool_admission_decisions(invocation_transition_id ASC);
CREATE UNIQUE INDEX ux_containment_requests_operation_claim ON containment_requests(operation_id ASC, dispatch_claim_sha256 ASC);
CREATE UNIQUE INDEX ux_containment_requests_event ON containment_requests(event_id ASC);
CREATE INDEX idx_containment_requests_sequence ON containment_requests(request_sequence ASC);
CREATE UNIQUE INDEX ux_containment_attempts_request ON containment_attempts(request_id ASC);
CREATE UNIQUE INDEX ux_containment_attempts_operation_claim ON containment_attempts(operation_id ASC, dispatch_claim_sha256 ASC);
CREATE INDEX idx_tool_invocations_task_state_order ON tool_invocations(operation_task_id ASC, state ASC, created_at ASC, invocation_id ASC);
CREATE INDEX idx_tool_invocations_state_order ON tool_invocations(state ASC, prepared_expires_at ASC, invocation_id ASC);
CREATE INDEX idx_tool_invocations_retry ON tool_invocations(retry_of_invocation_id ASC, invocation_id ASC) WHERE retry_of_invocation_id IS NOT NULL;
CREATE UNIQUE INDEX ux_tool_invocations_task_mutating_root_nonterminal ON tool_invocations(operation_task_id ASC) WHERE effect = 'mutating' AND state IN ('prepared','dispatching');
CREATE UNIQUE INDEX ux_tool_invocation_transitions_invocation_ordinal ON tool_invocation_transitions(invocation_id ASC, ordinal ASC);
CREATE UNIQUE INDEX ux_tool_invocation_transitions_event ON tool_invocation_transitions(harness_event_id ASC);
CREATE INDEX idx_tool_invocation_transitions_task_sequence ON tool_invocation_transitions(operation_task_id ASC, transition_sequence ASC);
CREATE UNIQUE INDEX ux_tool_invocation_outcomes_transition ON tool_invocation_outcomes(terminal_transition_id ASC);
CREATE UNIQUE INDEX ux_tool_dispatch_claims_invocation ON tool_dispatch_claims(invocation_id ASC);
CREATE INDEX idx_tool_dispatch_claims_expiry ON tool_dispatch_claims(dispatch_claim_expires_at ASC, invocation_id ASC);

-- Append-only and projection guards.  The repository performs semantic checks;
-- these SQL guards make direct mutation fail closed as well.
CREATE TRIGGER trg_task_capability_lease_versions_insert_guard BEFORE INSERT ON task_capability_lease_versions BEGIN SELECT CASE WHEN NEW.lease_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_task_capability_lease_versions_no_update BEFORE UPDATE ON task_capability_lease_versions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_task_capability_lease_versions_no_delete BEFORE DELETE ON task_capability_lease_versions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_task_capability_lease_heads_insert_guard BEFORE INSERT ON task_capability_lease_heads BEGIN SELECT CASE WHEN NEW.head_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_task_capability_lease_heads_update_cas BEFORE UPDATE ON task_capability_lease_heads BEGIN SELECT CASE WHEN NEW.lease_family_id <> OLD.lease_family_id OR NEW.head_ordinal <> OLD.head_ordinal + 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_task_capability_lease_heads_no_delete BEFORE DELETE ON task_capability_lease_heads BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_task_capability_transitions_insert_guard BEFORE INSERT ON task_capability_transitions BEGIN SELECT CASE WHEN NEW.transition_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_task_capability_transitions_no_update BEFORE UPDATE ON task_capability_transitions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_task_capability_transitions_no_delete BEFORE DELETE ON task_capability_transitions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_authority_receipts_insert_guard BEFORE INSERT ON authority_receipts BEGIN SELECT CASE WHEN NEW.receipt_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_receipts_no_update BEFORE UPDATE ON authority_receipts BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_authority_receipts_no_delete BEFORE DELETE ON authority_receipts BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_authority_expiry_observations_insert_guard BEFORE INSERT ON authority_expiry_observations BEGIN SELECT CASE WHEN NEW.observation_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_expiry_observations_no_update BEFORE UPDATE ON authority_expiry_observations BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_authority_expiry_observations_no_delete BEFORE DELETE ON authority_expiry_observations BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_authority_evidence_observations_insert_guard BEFORE INSERT ON authority_evidence_observations BEGIN SELECT CASE WHEN NEW.observation_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_evidence_observations_no_update BEFORE UPDATE ON authority_evidence_observations BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_authority_evidence_observations_no_delete BEFORE DELETE ON authority_evidence_observations BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_principal_binding_observations_insert_guard BEFORE INSERT ON principal_binding_observations BEGIN SELECT CASE WHEN NEW.observation_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_principal_binding_observations_no_update BEFORE UPDATE ON principal_binding_observations BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_principal_binding_observations_no_delete BEFORE DELETE ON principal_binding_observations BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_authority_time_high_water_insert_guard BEFORE INSERT ON authority_time_high_water BEGIN SELECT CASE WHEN NEW.singleton <> 1 OR NEW.high_water_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_time_high_water_update_cas BEFORE UPDATE ON authority_time_high_water BEGIN SELECT CASE WHEN NEW.singleton <> OLD.singleton OR NEW.version <> OLD.version + 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_time_high_water_no_delete BEFORE DELETE ON authority_time_high_water BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_task_authorization_decisions_insert_guard BEFORE INSERT ON task_authorization_decisions BEGIN SELECT CASE WHEN NEW.authorization_schema_version <> 1 OR NEW.decision <> 'allow' THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_task_authorization_decisions_no_update BEFORE UPDATE ON task_authorization_decisions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_task_authorization_decisions_no_delete BEFORE DELETE ON task_authorization_decisions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_admission_decisions_insert_guard BEFORE INSERT ON tool_admission_decisions BEGIN SELECT CASE WHEN NEW.admission_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_admission_decisions_no_update BEFORE UPDATE ON tool_admission_decisions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_admission_decisions_no_delete BEFORE DELETE ON tool_admission_decisions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_authority_block_audits_insert_guard BEFORE INSERT ON authority_block_audits BEGIN SELECT CASE WHEN NEW.audit_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_block_audits_no_update BEFORE UPDATE ON authority_block_audits BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_authority_block_audits_no_delete BEFORE DELETE ON authority_block_audits BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_containment_requests_insert_guard BEFORE INSERT ON containment_requests BEGIN SELECT CASE WHEN NEW.request_schema_version <> 1 OR NEW.operation_kind <> 'tool_invocation' OR NEW.request_sequence < 1 OR NEW.operation_state NOT IN ('dispatching','succeeded','tool_error','protocol_error','outcome_unknown') OR NEW.operation_state_version < 1 OR NEW.operation_task_version < 0 OR NEW.current_head_kind NOT IN ('active','revoked','expired_observed') OR NEW.current_head_ordinal < 0 OR NEW.required_grants_count < 1 OR NEW.required_grants_count > 32 OR NEW.authority_time_version < 1 OR NEW.requested_at <> NEW.effective_authority_at OR (NEW.request_sequence = 1) <> (NEW.previous_request_sha256 IS NULL) OR NEW.trigger_kind = 'kill_switch' OR (NEW.trigger_kind = 'authority_grant_loss' AND NEW.source_fact_kind <> 'authority_transition') OR (NEW.trigger_kind = 'authority_time_expired' AND NEW.source_fact_kind NOT IN ('authority_expiry_observation','selected_head_expiry_proof')) OR (NEW.trigger_kind = 'dispatch_claim_expired' AND NEW.source_fact_kind <> 'tool_transition') OR (NEW.trigger_kind = 'restart_orphan' AND (NEW.source_fact_kind <> 'restart_scan' OR NEW.source_fact_id <> NEW.operation_id)) OR NEW.trigger_kind NOT IN ('authority_grant_loss','authority_time_expired','dispatch_claim_expired','restart_orphan') THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_containment_requests_no_update BEFORE UPDATE ON containment_requests BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_containment_requests_no_delete BEFORE DELETE ON containment_requests BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_containment_attempts_insert_guard BEFORE INSERT ON containment_attempts BEGIN SELECT CASE WHEN NEW.attempt_schema_version <> 1 OR NEW.attempt_ordinal <> 0 OR NEW.state <> 'already_terminal' OR NEW.backend_attempt_claim_sha256 IS NOT NULL OR NEW.terminal_transition_id IS NULL OR NEW.terminal_outcome_sha256 IS NULL THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_containment_attempts_no_update BEFORE UPDATE ON containment_attempts BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_containment_attempts_no_delete BEFORE DELETE ON containment_attempts BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_invocations_insert_guard BEFORE INSERT ON tool_invocations BEGIN SELECT CASE WHEN NEW.invocation_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_invocations_update_cas BEFORE UPDATE ON tool_invocations BEGIN SELECT CASE WHEN NEW.invocation_id <> OLD.invocation_id OR NEW.state_version < OLD.state_version OR NEW.current_transition_ordinal <> NEW.state_version THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_invocations_no_delete BEFORE DELETE ON tool_invocations BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_invocation_transitions_insert_guard BEFORE INSERT ON tool_invocation_transitions BEGIN SELECT CASE WHEN NEW.transition_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_invocation_transitions_no_update BEFORE UPDATE ON tool_invocation_transitions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_invocation_transitions_no_delete BEFORE DELETE ON tool_invocation_transitions BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_invocation_outcomes_insert_guard BEFORE INSERT ON tool_invocation_outcomes BEGIN SELECT CASE WHEN NEW.outcome_schema_version <> 1 THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_invocation_outcomes_no_update BEFORE UPDATE ON tool_invocation_outcomes BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_invocation_outcomes_no_delete BEFORE DELETE ON tool_invocation_outcomes BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_tool_dispatch_claims_insert_guard BEFORE INSERT ON tool_dispatch_claims BEGIN SELECT CASE WHEN NEW.claim_schema_version <> 1 OR NEW.claim_seconds < 1 OR NEW.claim_seconds > 1260 OR NEW.dispatch_claim_expires_at <> harness_add_seconds(NEW.claimed_at, NEW.claim_seconds) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_dispatch_claims_release_cas BEFORE UPDATE ON tool_dispatch_claims BEGIN SELECT CASE WHEN OLD.released_at IS NOT NULL OR NEW.invocation_id <> OLD.invocation_id OR NEW.claimed_at <> OLD.claimed_at THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_dispatch_claims_no_delete BEFORE DELETE ON tool_dispatch_claims BEGIN SELECT RAISE(ABORT,'schema7 append-only invariant failed'); END;
CREATE TRIGGER trg_harness_events_schema7_reserved_insert_guard BEFORE INSERT ON harness_events WHEN NEW.event_type IN ('authority.lifecycle_transitioned','authority.principal_binding_observed','authority.evidence_observed','authority.block_recorded','authority.containment_requested','tool.invocation_transitioned') AND harness_schema7_event_write_allowed() IS NOT 1 BEGIN SELECT RAISE(ABORT,'schema7 canonical invariant failed'); END;

-- Named parity hooks.  Repository writes satisfy these contracts; the hooks
-- reject obvious orphan/mismatch rows while keeping all names explicit for
-- readiness.  Full semantic parity is reconstructed by sqlite.py on reopen.
CREATE TRIGGER trg_authority_receipts_evidence_conflict BEFORE INSERT ON authority_receipts BEGIN SELECT CASE WHEN EXISTS (SELECT 1 FROM authority_receipts WHERE evidence_id_sha256 = NEW.evidence_id_sha256) OR EXISTS (SELECT 1 FROM authority_evidence_observations WHERE evidence_id_sha256 = NEW.evidence_id_sha256 AND observation_kind = 'rejected_original') THEN RAISE(ABORT,'schema7 evidence conflict') END; END;
CREATE TRIGGER trg_authority_evidence_observations_evidence_conflict BEFORE INSERT ON authority_evidence_observations BEGIN SELECT CASE WHEN NEW.observation_kind = 'rejected_original' AND EXISTS (SELECT 1 FROM authority_receipts WHERE evidence_id_sha256 = NEW.evidence_id_sha256) THEN RAISE(ABORT,'schema7 evidence conflict') END; END;
CREATE TRIGGER trg_authority_receipts_nonce_conflict BEFORE INSERT ON authority_receipts BEGIN SELECT CASE WHEN EXISTS (SELECT 1 FROM authority_receipts WHERE provider_id = NEW.provider_id AND provider_key_id = NEW.provider_key_id AND nonce_sha256 = NEW.nonce_sha256) OR EXISTS (SELECT 1 FROM authority_evidence_observations WHERE provider_id = NEW.provider_id AND provider_key_id = NEW.provider_key_id AND nonce_sha256 = NEW.nonce_sha256 AND observation_kind = 'rejected_original') THEN RAISE(ABORT,'schema7 evidence replay') END; END;
CREATE TRIGGER trg_authority_evidence_observations_nonce_conflict BEFORE INSERT ON authority_evidence_observations BEGIN SELECT CASE WHEN NEW.observation_kind = 'rejected_original' AND EXISTS (SELECT 1 FROM authority_receipts WHERE provider_id = NEW.provider_id AND provider_key_id = NEW.provider_key_id AND nonce_sha256 = NEW.nonce_sha256) THEN RAISE(ABORT,'schema7 evidence replay') END; END;
CREATE TRIGGER trg_authority_receipts_transition_event_parity AFTER INSERT ON authority_receipts BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM harness_events e WHERE e.event_id = NEW.authority_audit_event_id AND e.sequence = NEW.authority_audit_event_sequence AND e.task_id = NEW.operation_task_id AND e.event_type = 'authority.lifecycle_transitioned') THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_expiry_observations_transition_event_parity AFTER INSERT ON authority_expiry_observations BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM harness_events e WHERE e.event_id = NEW.authority_audit_event_id AND e.sequence = NEW.authority_audit_event_sequence AND e.task_id = NEW.operation_task_id AND e.event_type = 'authority.lifecycle_transitioned') THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_evidence_observations_pair_parity AFTER INSERT ON authority_evidence_observations BEGIN SELECT CASE WHEN NEW.observation_kind IN ('rejected_original','conflicting_reuse','replay_rejected') AND NEW.linked_block_audit_id IS NULL THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_principal_binding_observations_head_event_parity AFTER INSERT ON principal_binding_observations BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM task_capability_transitions WHERE transition_id = NEW.current_head_transition_id AND transition_sha256 = NEW.current_head_transition_sha256) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_block_audits_record_kind_matrix BEFORE INSERT ON authority_block_audits BEGIN SELECT CASE WHEN (NEW.record_kind = 'tool_authorization_denial' AND NEW.invocation_id_sha256 IS NULL) OR (NEW.record_kind = 'authority_change_denial' AND NEW.authority_action IS NULL) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_task_authorization_decisions_phase_parity AFTER INSERT ON task_authorization_decisions BEGIN SELECT CASE WHEN NEW.authorization_phase NOT IN ('prepare','dispatch') THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_admission_decisions_phase_parity AFTER INSERT ON tool_admission_decisions BEGIN SELECT CASE WHEN NEW.phase NOT IN ('prepare','dispatch') THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_containment_requests_parent_parity AFTER INSERT ON containment_requests BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM tool_invocations i WHERE i.invocation_id = NEW.operation_id AND i.project_id = NEW.project_id AND i.operation_task_id = NEW.operation_task_id AND i.operation_task_version = NEW.operation_task_version AND i.stable_principal_binding_id = NEW.stable_principal_binding_id AND i.principal_binding_hmac_key_id = NEW.principal_binding_hmac_key_id AND i.principal_binding_hmac_sha256 = NEW.principal_binding_hmac_sha256 AND i.execution_target_id = NEW.execution_target_id AND i.workspace_root_sha256 = NEW.workspace_root_sha256 AND i.required_grants_json = NEW.required_grants_json AND i.required_grants_sha256 = NEW.required_grants_sha256 AND i.required_grants_count = NEW.required_grants_count) OR NOT EXISTS (SELECT 1 FROM tool_invocation_transitions t WHERE t.transition_id = NEW.operation_transition_id AND t.invocation_id = NEW.operation_id AND t.ordinal = NEW.operation_state_version AND t.to_state = NEW.operation_state AND t.transition_sha256 = NEW.operation_transition_sha256) OR NOT EXISTS (SELECT 1 FROM tool_dispatch_claims c WHERE c.claim_id = NEW.dispatch_claim_id AND c.invocation_id = NEW.operation_id AND c.claim_sha256 = NEW.dispatch_claim_sha256 AND c.dispatch_claim_expires_at = NEW.dispatch_claim_expires_at) OR NOT EXISTS (SELECT 1 FROM task_capability_lease_versions l WHERE l.lease_family_id = NEW.capability_lease_family_id AND l.lease_version_id = NEW.capability_lease_version_id AND l.lease_sha256 = NEW.capability_lease_sha256) OR NOT EXISTS (SELECT 1 FROM task_capability_transitions h WHERE h.transition_id = NEW.current_head_transition_id AND h.lease_family_id = NEW.capability_lease_family_id AND h.head_ordinal = NEW.current_head_ordinal AND h.to_head_kind = NEW.current_head_kind AND h.selected_lease_version_id = NEW.capability_lease_version_id AND h.selected_lease_sha256 = NEW.capability_lease_sha256 AND h.transition_sha256 = NEW.current_head_transition_sha256) OR NOT EXISTS (SELECT 1 FROM harness_events e WHERE e.event_id = NEW.event_id AND e.sequence = NEW.event_sequence AND e.task_id = NEW.operation_task_id AND e.event_type = 'authority.containment_requested' AND e.parent_event_id IS NULL AND e.occurred_at = NEW.requested_at) OR (NEW.request_sequence > 1 AND NOT EXISTS (SELECT 1 FROM containment_requests p WHERE p.request_sequence = NEW.request_sequence - 1 AND p.request_sha256 = NEW.previous_request_sha256)) OR (NEW.source_fact_kind = 'authority_transition' AND NOT EXISTS (SELECT 1 FROM task_capability_transitions s WHERE s.transition_id = NEW.source_fact_id AND s.transition_sha256 = NEW.source_fact_sha256)) OR (NEW.source_fact_kind = 'authority_expiry_observation' AND NOT EXISTS (SELECT 1 FROM authority_expiry_observations s WHERE s.observation_id = NEW.source_fact_id AND s.observation_sha256 = NEW.source_fact_sha256)) OR (NEW.source_fact_kind = 'tool_transition' AND NOT EXISTS (SELECT 1 FROM tool_invocation_transitions s WHERE s.transition_id = NEW.source_fact_id AND s.invocation_id = NEW.operation_id AND s.transition_sha256 = NEW.source_fact_sha256)) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_containment_attempts_request_parity AFTER INSERT ON containment_attempts BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM containment_requests r WHERE r.request_id = NEW.request_id AND r.request_sha256 = NEW.request_sha256 AND r.operation_id = NEW.operation_id AND r.dispatch_claim_id = NEW.dispatch_claim_id AND r.dispatch_claim_sha256 = NEW.dispatch_claim_sha256) OR NOT EXISTS (SELECT 1 FROM tool_invocation_outcomes o JOIN tool_invocation_transitions t ON t.transition_id = o.terminal_transition_id AND t.invocation_id = o.invocation_id WHERE o.invocation_id = NEW.operation_id AND o.terminal_transition_id = NEW.terminal_transition_id AND o.outcome_sha256 = NEW.terminal_outcome_sha256 AND o.dispatch_claim_id = NEW.dispatch_claim_id AND o.dispatch_claim_sha256 = NEW.dispatch_claim_sha256 AND o.terminal_state <> 'outcome_unknown' AND t.occurred_at = NEW.attempted_at) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_invocation_transitions_parent_parity AFTER INSERT ON tool_invocation_transitions BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM tool_invocations WHERE invocation_id = NEW.invocation_id AND operation_task_id = NEW.operation_task_id) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_task_capability_transitions_receipt_expiry_after_insert AFTER INSERT ON task_capability_transitions BEGIN SELECT CASE WHEN (NEW.receipt_id IS NULL AND NEW.expiry_observation_id IS NULL) OR (NEW.receipt_id IS NOT NULL AND NEW.expiry_observation_id IS NOT NULL) OR (NEW.receipt_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM authority_receipts r WHERE r.receipt_id = NEW.receipt_id AND r.authority_transition_id = NEW.transition_id AND r.authority_audit_event_id = NEW.event_id AND r.authority_audit_event_sequence = NEW.event_sequence AND r.operation_task_id = NEW.operation_task_id)) OR (NEW.expiry_observation_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM authority_expiry_observations o WHERE o.observation_id = NEW.expiry_observation_id AND o.authority_transition_id = NEW.transition_id AND o.authority_audit_event_id = NEW.event_id AND o.authority_audit_event_sequence = NEW.event_sequence AND o.operation_task_id = NEW.operation_task_id)) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_invocation_outcomes_parent_parity AFTER INSERT ON tool_invocation_outcomes BEGIN SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM tool_invocation_transitions WHERE transition_id = NEW.terminal_transition_id AND outcome_sha256 = NEW.outcome_sha256) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_dispatch_claims_release_parity AFTER UPDATE ON tool_dispatch_claims BEGIN SELECT CASE WHEN NEW.released_at IS NOT NULL AND (NEW.release_transition_id IS NULL OR NEW.release_transition_sha256 IS NULL) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_tool_invocations_authorization_after_insert AFTER INSERT ON tool_invocations BEGIN SELECT CASE WHEN NEW.prepare_authorization_id IS NULL OR NEW.prepare_admission_id IS NULL THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
CREATE TRIGGER trg_authority_block_audits_evidence_after_insert AFTER INSERT ON authority_block_audits BEGIN SELECT CASE WHEN NEW.evidence_observation_sha256 IS NOT NULL AND NOT EXISTS (SELECT 1 FROM authority_evidence_observations WHERE observation_sha256 = NEW.evidence_observation_sha256) THEN RAISE(ABORT,'schema7 canonical invariant failed') END; END;
