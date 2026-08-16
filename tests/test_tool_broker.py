from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

import harness_gateway.tools as tool_package
from harness_gateway.authority import (
    AuthorityService as RuntimeAuthorityService,
    OfflineTrustedAuthorityProvider,
)
from harness_gateway.core.contracts import (
    EXPECTED_EMPTY_HEAD_SHA256,
    AuthorityAction,
    AuthorityBinding,
    AuthorityResourceKind,
    StorageError,
    TaskCapability,
    TaskCapabilityGrant,
    ToolAdapterId,
    ToolAuthorizationBlock,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    ToolBinding,
    ToolBrokerError,
    ToolDispatchResponse,
    ToolEffect,
    ToolFailureCode,
    ToolInvocation,
    ToolInvocationRequest,
    ToolInvocationState,
    ToolOutcome,
    ToolOutcomeDigestKind,
    ToolResult,
    ToolUnknownReason,
    ValidationError,
    authority_evidence_id_sha256,
    operation_task_resource_sha256,
    task_capability_grant_facts,
    tool_argument_facts,
    workspace_root_resource_sha256,
)
from harness_gateway.storage import SQLiteStorage
from harness_gateway.tools import (
    AuthorityServiceProtocol,
    CodingToolsAdapter,
    OfflineFakeAdapter,
    OfflineFakeBindingProvider,
    OfflinePrincipalBindingHasher,
    OfflinePrincipalBindingProvider,
    ToolAdapterOutcomeUnknown,
    ToolAdapterNonExecution,
    ToolBroker,
)
from harness_gateway.tools.coding_tools_catalog import (
    CatalogAccumulator,
    CatalogLock,
    CatalogLockState,
    CatalogSessionBinding,
    load_catalog_policy,
)
from harness_gateway.tools.coding_tools_client import (
    LEGACY_MODE,
    CodingToolsClientError,
    CodingToolsClientFailure,
    CodingToolsConnectionMetadata,
    CodingToolsToolCallResult,
    CodingToolsToolDescriptor,
    CodingToolsToolListResult,
    CodingToolsWireObservation,
)


TASK_ID = "00000000-0000-4000-8000-000000000001"
INVOCATION_ID = "22222222-2222-4222-8222-222222222222"
PREPARED_AT = "2026-08-14T00:00:00.000000Z"
DISPATCHED_AT = "2026-08-14T00:00:01.000000Z"
TERMINAL_AT = "2026-08-14T00:00:02.000000Z"
OFFLINE_VERIFY_KEY = b"broker-provider-verify-key-v1".ljust(32, b"!")
LEASE_FAMILY_ID = "33333333-3333-4333-8333-333333333333"
RECEIPT_ID = "44444444-4444-4444-8444-444444444444"


class _Clock:
    def __init__(self, *values: str) -> None:
        self.values = iter(values)
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        return next(self.values)


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _issue_presentation(
    binding: AuthorityBinding,
    *,
    issued_at: str,
    evidence_expires_at: str,
    grants: tuple[TaskCapabilityGrant, ...] | None = None,
) -> bytes:
    """Sign one deterministic task-read lease for the real SQLite path."""

    if grants is None:
        grants = OfflineFakeBindingProvider().resolve(
            "offline.echo",
            operation_task_id=binding.operation_task_id,
        ).required_grants
    canonical_grants, _, grants_sha256, grants_count = (
        task_capability_grant_facts(grants)
    )
    nonce = b"p" * 32
    nonce_sha256 = hashlib.sha256(nonce).hexdigest()
    evidence_id = authority_evidence_id_sha256(
        provider_id="offline-provider",
        provider_key_id="offline-key-1",
        action=AuthorityAction.ISSUE,
        lease_family_id=LEASE_FAMILY_ID,
        expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
        project_id=binding.project_id,
        operation_task_id=binding.operation_task_id,
        stable_principal_binding_id=binding.stable_principal_binding_id,
        principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
        principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
        execution_target_id=binding.execution_target_id,
        workspace_root_sha256=binding.workspace_root_sha256,
        proposed_grants_sha256=grants_sha256,
        proposed_grants_count=grants_count,
        evidence_issued_at=issued_at,
        evidence_expires_at=evidence_expires_at,
        nonce_sha256=nonce_sha256,
    )
    receipt = {
        "receipt_id": RECEIPT_ID,
        "action": AuthorityAction.ISSUE.value,
        "lease_family_id": LEASE_FAMILY_ID,
        "expected_head_transition_sha256": EXPECTED_EMPTY_HEAD_SHA256,
        "binding": {
            "project_id": binding.project_id,
            "operation_task_id": binding.operation_task_id,
            "stable_principal_binding_id": (
                binding.stable_principal_binding_id
            ),
            "principal_binding_hmac_key_id": (
                binding.principal_binding_hmac_key_id
            ),
            "principal_binding_hmac_sha256": (
                binding.principal_binding_hmac_sha256
            ),
            "execution_target_id": binding.execution_target_id,
            "workspace_root_sha256": binding.workspace_root_sha256,
        },
        "proposed_grants": [
            grant.canonical_value for grant in canonical_grants
        ],
        "evidence_issued_at": issued_at,
        "evidence_expires_at": evidence_expires_at,
        "evidence_id_sha256": evidence_id,
        "nonce_hex": nonce.hex(),
        "external_reference": None,
    }
    signature_preimage = {
        "schema_version": 1,
        "digest_domain": (
            "harness.gateway.authority.offline-presentation-signature.v1"
        ),
        "provider_id": "offline-provider",
        "provider_key_id": "offline-key-1",
        "signature_algorithm": "hmac-sha256",
        "receipt": receipt,
    }
    signature = hmac.new(
        OFFLINE_VERIFY_KEY,
        _canonical_json_bytes(signature_preimage),
        hashlib.sha256,
    ).hexdigest()
    return _canonical_json_bytes(
        {
            "schema_version": 1,
            "digest_domain": (
                "harness.gateway.authority.offline-presentation.v1"
            ),
            "provider_id": "offline-provider",
            "provider_key_id": "offline-key-1",
            "signature_algorithm": "hmac-sha256",
            "receipt": receipt,
            "signature_sha256": signature,
        }
    )


class _AllowAuthority:
    def __init__(self) -> None:
        self.prepare_calls = 0
        self.dispatch_calls = 0

    def authorize_prepare(self, **kwargs: object) -> object:
        del kwargs
        self.prepare_calls += 1
        return object()

    def authorize_dispatch(self, **kwargs: object) -> object:
        del kwargs
        self.dispatch_calls += 1
        return object()


class _DenyAuthority(_AllowAuthority):
    def __init__(self, *, deny_dispatch: bool = False) -> None:
        super().__init__()
        self.deny_dispatch = deny_dispatch

    @staticmethod
    def _block(kwargs: dict[str, object]) -> ToolAuthorizationBlock:
        binding = kwargs["binding"]
        return ToolAuthorizationBlock(
            ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            ToolAuthorizationInternalReason.GRANT_MISSING,
            (binding.required_grants[0],),
        )

    def authorize_prepare(self, **kwargs: object) -> object:
        self.prepare_calls += 1
        if not self.deny_dispatch:
            return self._block(kwargs)
        return object()

    def authorize_dispatch(self, **kwargs: object) -> object:
        self.dispatch_calls += 1
        if self.deny_dispatch:
            return self._block(kwargs)
        return object()


class _RaisingAuthority:
    def authorize_prepare(self, **kwargs: object) -> object:
        del kwargs
        raise RuntimeError("untrusted authority detail")

    def authorize_dispatch(self, **kwargs: object) -> object:
        del kwargs
        raise RuntimeError("untrusted authority detail")


def _unsafe_invocation(
    request: ToolInvocationRequest,
    *,
    binding: object,
    principal: object,
    state: ToolInvocationState,
    state_version: int,
) -> ToolInvocation:
    """Build a repository-seam receipt without duplicating contract factories."""

    _, arguments_sha256, arguments_byte_count, arguments_item_count = (
        tool_argument_facts(request.arguments_json)
    )
    invocation = object.__new__(ToolInvocation)
    postdispatch = state in {
        ToolInvocationState.DISPATCHING,
        ToolInvocationState.SUCCEEDED,
        ToolInvocationState.TOOL_ERROR,
        ToolInvocationState.PROTOCOL_ERROR,
        ToolInvocationState.OUTCOME_UNKNOWN,
    }
    values = {
        "invocation_schema_version": 1,
        "invocation_id": request.invocation_id,
        "operation_task_id": request.operation_task_id,
        "operation_task_version": 3,
        "project_id": principal.project_id,
        "stable_principal_binding_id": principal.stable_principal_binding_id,
        "principal_binding_hmac_key_id": principal.principal_binding_hmac_key_id,
        "principal_binding_hmac_sha256": principal.principal_binding_hmac_sha256,
        "execution_target_id": principal.execution_target_id,
        "workspace_root_sha256": principal.workspace_root_sha256,
        "adapter_id": ToolAdapterId.OFFLINE_FAKE,
        "tool_name": request.tool_name,
        "effect": ToolEffect.READ_ONLY,
        "arguments_sha256": arguments_sha256,
        "arguments_byte_count": arguments_byte_count,
        "arguments_item_count": arguments_item_count,
        "request_sha256": "d" * 64,
        "tool_binding_sha256": binding.tool_binding_sha256,
        "required_grants_json": binding.required_grants_json,
        "required_grants_sha256": binding.required_grants_sha256,
        "required_grants_count": binding.required_grants_count,
        "deadline_at": request.deadline_at,
        "prepared_expires_at": "2026-08-14T00:05:00.000000Z",
        "retry_of_invocation_id": request.retry_of_invocation_id,
        "prepare_authorization_id": (
            "33333333-3333-4333-8333-333333333333"
        ),
        "prepare_authorization_sha256": "3" * 64,
        "prepare_admission_id": "44444444-4444-4444-8444-444444444444",
        "prepare_admission_sha256": "4" * 64,
        "prepare_capability_lease_family_id": (
            "55555555-5555-4555-8555-555555555555"
        ),
        "prepare_capability_lease_version_id": (
            "66666666-6666-4666-8666-666666666666"
        ),
        "prepare_capability_lease_version": 1,
        "prepare_capability_lease_sha256": "5" * 64,
        "prepare_current_head_ordinal": 0,
        "prepare_current_head_transition_id": (
            "77777777-7777-4777-8777-777777777777"
        ),
        "prepare_current_head_transition_sha256": "6" * 64,
        "dispatch_authorization_id": (
            "88888888-8888-4888-8888-888888888888"
            if postdispatch
            else None
        ),
        "dispatch_authorization_sha256": (
            "7" * 64 if postdispatch else None
        ),
        "dispatch_admission_id": (
            "99999999-9999-4999-8999-999999999999"
            if postdispatch
            else None
        ),
        "dispatch_admission_sha256": (
            "8" * 64 if postdispatch else None
        ),
        "dispatch_capability_lease_family_id": (
            "55555555-5555-4555-8555-555555555555"
            if postdispatch
            else None
        ),
        "dispatch_capability_lease_version_id": (
            "66666666-6666-4666-8666-666666666666"
            if postdispatch
            else None
        ),
        "dispatch_capability_lease_version": (
            1 if postdispatch else None
        ),
        "dispatch_capability_lease_sha256": (
            "5" * 64 if postdispatch else None
        ),
        "dispatch_current_head_ordinal": (
            0 if postdispatch else None
        ),
        "dispatch_current_head_transition_id": (
            "77777777-7777-4777-8777-777777777777"
            if postdispatch
            else None
        ),
        "dispatch_current_head_transition_sha256": (
            "6" * 64 if postdispatch else None
        ),
        "state": state,
        "state_version": state_version,
        "created_at": PREPARED_AT,
        "updated_at": (
            PREPARED_AT
            if state is ToolInvocationState.PREPARED
            else DISPATCHED_AT
            if state is ToolInvocationState.DISPATCHING
            else TERMINAL_AT
        ),
        "dispatched_at": DISPATCHED_AT if postdispatch else None,
        "terminal_at": (
            TERMINAL_AT
            if state
            in {
                ToolInvocationState.REJECTED,
                ToolInvocationState.SUCCEEDED,
                ToolInvocationState.TOOL_ERROR,
                ToolInvocationState.OUTCOME_UNKNOWN,
            }
            else None
        ),
        "actor": request.actor,
        "trace_id": request.trace_id,
        "current_transition_ordinal": state_version,
    }
    for name, value in values.items():
        object.__setattr__(invocation, name, value)
    return invocation


def _unsafe_response(
    request: ToolInvocationRequest,
    *,
    binding: object,
    principal: object,
    state: ToolInvocationState,
    result: ToolResult | None = None,
    failure_code: ToolFailureCode | None = None,
    unknown_reason: ToolUnknownReason | None = None,
) -> ToolDispatchResponse:
    version = 0 if state is ToolInvocationState.PREPARED else 1
    if state not in {ToolInvocationState.PREPARED, ToolInvocationState.DISPATCHING}:
        version = 2
    invocation = _unsafe_invocation(
        request,
        binding=binding,
        principal=principal,
        state=state,
        state_version=version,
    )
    if state in {ToolInvocationState.PREPARED, ToolInvocationState.DISPATCHING}:
        return ToolDispatchResponse(invocation, None, False)
    outcome = object.__new__(ToolOutcome)
    outcome_values = {
        "invocation_id": request.invocation_id,
        "operation_task_id": request.operation_task_id,
        "terminal_state": state,
        "completed_at": TERMINAL_AT,
        "digest_kind": (
            ToolOutcomeDigestKind.NORMALIZED_RESULT
            if result is not None
            else ToolOutcomeDigestKind.NONE
        ),
        "failure_code": failure_code,
        "tool_is_error": None if result is None else result.is_error,
        "complete_response_sha256": (
            None if result is None else result.result_sha256
        ),
        "complete_response_byte_count": None if result is None else result.byte_count,
        "complete_response_item_count": None if result is None else result.item_count,
        "unknown_reason": unknown_reason,
    }
    for name, value in outcome_values.items():
        object.__setattr__(outcome, name, value)
    return ToolDispatchResponse(invocation, outcome, False)


class _Repository:
    """Repository seam that owns callbacks and exposes commit crash points."""

    def __init__(self) -> None:
        self.current: ToolDispatchResponse | None = None
        self.sequence: list[str] = []
        self.prepare_calls = 0
        self.claim_calls = 0
        self.result_calls = 0
        self.unknown_calls = 0
        self.recovery_calls = 0
        self.reopen_calls = 0
        self.result_mode = "normal"
        self.unknown_mode = "normal"
        self.last_prepare_kwargs: dict[str, object] = {}
        self.last_claim_kwargs: dict[str, object] = {}
        self.last_recovery_kwargs: dict[str, object] = {}
        self.ephemeral_result: ToolResult | None = None
        self.in_transaction = False

    def _evaluate(
        self,
        kwargs: dict[str, object],
        *,
        phase: str,
        invocation: ToolInvocation | None = None,
    ) -> object:
        request = kwargs["request"]
        callback_kwargs = {
            "request": request,
            "binding": kwargs["binding"],
            "principal_binding": kwargs["principal_binding"],
            "principal_binding_hmac_key_id": kwargs[
                "principal_binding_hmac_key_id"
            ],
            "principal_binding_hmac_sha256": kwargs[
                "principal_binding_hmac_sha256"
            ],
            "operation_task_version": 3,
            "arguments_sha256": kwargs.get("arguments_sha256"),
            "arguments_byte_count": kwargs.get("arguments_byte_count"),
            "arguments_item_count": kwargs.get("arguments_item_count"),
            "invocation": invocation,
        }
        decision = kwargs["authorize"](**callback_kwargs)
        if isinstance(decision, ToolAuthorizationBlock):
            return decision
        admission = kwargs["admit"](
            authorization=decision,
            phase=phase,
            **callback_kwargs,
        )
        return decision if admission is None else admission

    def read_tool_invocation(self, invocation_id: str) -> ToolDispatchResponse | None:
        self.sequence.append("read")
        if self.current is not None:
            self.assert_invocation_id(invocation_id)
        return self.current

    def assert_invocation_id(self, invocation_id: str) -> None:
        if self.current is None or self.current.invocation.invocation_id != invocation_id:
            raise AssertionError("repository lookup identity differs")

    def prepare_tool_invocation(self, **kwargs: object) -> object:
        self.prepare_calls += 1
        self.last_prepare_kwargs = dict(kwargs)
        self.sequence.append("prepare_begin")
        self.in_transaction = True
        try:
            decision = self._evaluate(self.last_prepare_kwargs, phase="prepare")
            if isinstance(decision, ToolAuthorizationBlock):
                self.sequence.append("prepare_denied_commit")
                return decision
            request = kwargs["request"]
            self.current = _unsafe_response(
                request,
                binding=kwargs["binding"],
                principal=kwargs["principal_binding"],
                state=ToolInvocationState.PREPARED,
            )
            self.sequence.append("prepare_commit")
            return self.current, True
        finally:
            self.in_transaction = False

    def claim_tool_invocation_dispatch(self, **kwargs: object) -> object:
        self.claim_calls += 1
        self.last_claim_kwargs = dict(kwargs)
        self.sequence.append("claim_begin")
        self.in_transaction = True
        try:
            if self.current is None:
                raise AssertionError("claim requires a prepared receipt")
            decision = self._evaluate(
                self.last_claim_kwargs,
                phase="dispatch",
                invocation=self.current.invocation,
            )
            if isinstance(decision, ToolAuthorizationBlock):
                self.sequence.append("claim_denied_commit")
                return decision
            request = kwargs["request"]
            self.current = _unsafe_response(
                request,
                binding=kwargs["binding"],
                principal=kwargs["principal_binding"],
                state=ToolInvocationState.DISPATCHING,
            )
            self.sequence.append("claim_commit")
            return self.current, True
        finally:
            self.in_transaction = False

    def reject_prepared_tool_invocation(self, **kwargs: object) -> ToolDispatchResponse:
        self.sequence.append("reject_commit")
        if self.current is None:
            raise AssertionError("reject requires a prepared receipt")
        request = self.last_prepare_kwargs["request"]
        self.current = _unsafe_response(
            request,
            binding=self.last_prepare_kwargs["binding"],
            principal=self.last_prepare_kwargs["principal_binding"],
            state=ToolInvocationState.REJECTED,
            failure_code=kwargs["failure_code"],
        )
        return self.current

    def commit_tool_invocation_result(self, **kwargs: object) -> object:
        self.result_calls += 1
        self.sequence.append("result_begin")
        if self.current is None:
            raise AssertionError("result requires a dispatch claim")
        if "result" in kwargs or self.ephemeral_result is None:
            raise AssertionError("repository receives result facts, not raw bytes")
        result = self.ephemeral_result
        if (
            kwargs["result_sha256"] != result.result_sha256
            or kwargs["result_byte_count"] != result.byte_count
            or kwargs["result_item_count"] != result.item_count
            or kwargs["tool_is_error"] != result.is_error
        ):
            raise AssertionError("repository result facts differ")
        terminal = _unsafe_response(
            self.last_claim_kwargs["request"],
            binding=self.last_claim_kwargs["binding"],
            principal=self.last_claim_kwargs["principal_binding"],
            state=(
                ToolInvocationState.TOOL_ERROR
                if result.is_error
                else ToolInvocationState.SUCCEEDED
            ),
            result=result,
            failure_code=(ToolFailureCode.TOOL_ERROR if result.is_error else None),
        )
        if self.result_mode == "losing_cas" and self.result_calls == 1:
            return self.current, False
        if self.result_mode == "before_commit_error" and self.result_calls == 1:
            raise StorageError("uncertain result commit")
        self.current = terminal
        self.sequence.append("result_commit")
        if self.result_mode == "after_commit_error" and self.result_calls == 1:
            raise StorageError("uncertain result commit")
        return terminal, True

    def commit_tool_invocation_unknown(self, **kwargs: object) -> object:
        self.unknown_calls += 1
        self.sequence.append("unknown_begin")
        if self.current is None:
            raise AssertionError("unknown requires a dispatch claim")
        if self.unknown_mode == "losing_cas" and self.unknown_calls == 1:
            return self.current, False
        terminal = _unsafe_response(
            self.last_claim_kwargs["request"],
            binding=self.last_claim_kwargs["binding"],
            principal=self.last_claim_kwargs["principal_binding"],
            state=ToolInvocationState.OUTCOME_UNKNOWN,
            failure_code=kwargs["failure_code"],
            unknown_reason=kwargs["unknown_reason"],
        )
        if self.unknown_mode == "before_commit_error" and self.unknown_calls == 1:
            raise StorageError("uncertain unknown commit")
        self.current = terminal
        self.sequence.append("unknown_commit")
        if self.unknown_mode == "after_commit_error" and self.unknown_calls == 1:
            raise StorageError("uncertain unknown commit")
        return terminal, True

    def reopen_after_uncertain_tool_commit(self) -> None:
        self.reopen_calls += 1
        self.sequence.append("reopen")

    def recover_expired_tool_invocations(self, **kwargs: object) -> tuple[object, ...]:
        self.recovery_calls += 1
        self.last_recovery_kwargs = dict(kwargs)
        self.sequence.append("recover")
        return ()


class _IdentityDriftRepository(_Repository):
    def claim_tool_invocation_dispatch(self, **kwargs: object) -> object:
        value = super().claim_tool_invocation_dispatch(**kwargs)
        if type(value) is tuple and isinstance(value[0], ToolDispatchResponse):
            object.__setattr__(
                value[0].invocation,
                "stable_principal_binding_id",
                "foreign-principal",
            )
        return value


class _RecordingAdapter:
    adapter_id = ToolAdapterId.OFFLINE_FAKE

    def __init__(
        self,
        repository: _Repository,
        scripted: tuple[ToolResult | ToolAdapterOutcomeUnknown, ...] = (),
    ) -> None:
        self.repository = repository
        self.fake = OfflineFakeAdapter(scripted)

    @property
    def call_count(self) -> int:
        return self.fake.call_count

    def dispatch(self, **kwargs: object) -> ToolResult:
        if self.repository.in_transaction:
            raise AssertionError("adapter entered before repository commit")
        self.repository.sequence.append("adapter")
        result = self.fake.dispatch(**kwargs)
        self.repository.ephemeral_result = result
        return result


class _MalformedAdapter:
    adapter_id = ToolAdapterId.OFFLINE_FAKE

    def __init__(self) -> None:
        self.call_count = 0

    def dispatch(self, **kwargs: object) -> object:
        del kwargs
        self.call_count += 1
        return object()


class _UntypedBindingProvider:
    def resolve(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        return object()


class _DriftingBindingProvider:
    def __init__(self) -> None:
        self.calls = 0
        self._provider = OfflineFakeBindingProvider()

    def resolve(self, *args: object, **kwargs: object) -> object:
        self.calls += 1
        binding = self._provider.resolve(*args, **kwargs)
        if self.calls == 1:
            return binding
        return type(binding).create(
            adapter_id=binding.adapter_id,
            tool_name=binding.tool_name,
            effect=binding.effect,
            execution_target_id="offline-drifted",
            required_grants=binding.required_grants,
        )


class _CodingReadBindingProvider:
    def resolve(
        self,
        tool_name: str,
        *,
        operation_task_id: str | None = None,
        request: object | None = None,
    ) -> ToolBinding:
        if operation_task_id is None and request is not None:
            operation_task_id = getattr(request, "operation_task_id", None)
        if tool_name != "read_file" or not isinstance(operation_task_id, str):
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        return ToolBinding.create(
            adapter_id=ToolAdapterId.CODING_TOOLS_VPS.value,
            tool_name=tool_name,
            effect=ToolEffect.READ_ONLY,
            execution_target_id="offline-local",
            required_grants=(
                TaskCapabilityGrant(
                    capability=TaskCapability.TASK_READ,
                    resource_kind=AuthorityResourceKind.OPERATION_TASK,
                    resource_identity_digest=operation_task_resource_sha256(
                        operation_task_id
                    ),
                ),
            ),
            endpoint_sha256=hashlib.sha256(
                b"https://mcp.oceanode.space/mcp"
            ).hexdigest(),
            profile_id="legacy_2025_11_25",
            protocol_version="2025-11-25",
            catalog_lock_sha256="b" * 64,
            policy_sha256="c" * 64,
            dispatch_claim_seconds=660,
        )


class _CodingNonExecutionAdapter:
    adapter_id = ToolAdapterId.CODING_TOOLS_VPS

    def __init__(self) -> None:
        self.call_count = 0

    def dispatch(self, **kwargs: object) -> ToolResult:
        invocation = kwargs.get("invocation")
        if not isinstance(invocation, ToolInvocation):
            raise AssertionError("claimed invocation was not passed to adapter")
        self.call_count += 1
        body = b'{"error":"method unavailable"}'
        raise ToolAdapterNonExecution(
            ToolFailureCode.RESPONSE_SCHEMA_INVALID,
            digest_kind=ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR,
            complete_response_sha256=hashlib.sha256(body).hexdigest(),
            complete_response_byte_count=len(body),
            protocol_code=-32601,
            http_status_class=4,
            upstream_session_id_sha256="d" * 64,
            json_rpc_id_sha256="e" * 64,
        )


class _SQLiteRepositoryProbe:
    """Delegate to real SQLite while exposing commit/uncertainty boundaries."""

    def __init__(
        self,
        storage: SQLiteStorage,
        *,
        fail_first_result_before_commit: bool = False,
        fail_first_result_after_commit: bool = False,
    ) -> None:
        self.storage = storage
        self.claim_returned = False
        self.reopen_calls = 0
        self.result_calls = 0
        self.fail_first_result_before_commit = fail_first_result_before_commit
        self.fail_first_result_after_commit = fail_first_result_after_commit

    def __getattr__(self, name: str) -> object:
        return getattr(self.storage, name)

    def claim_tool_invocation_dispatch(self, **kwargs: object) -> object:
        value = self.storage.claim_tool_invocation_dispatch(**kwargs)
        if (
            type(value) is tuple
            and len(value) == 2
            and isinstance(value[0], ToolDispatchResponse)
            and value[1] is True
        ):
            if self.storage._require_connection().in_transaction:
                raise AssertionError("claim returned before SQLite commit")
            self.claim_returned = True
        return value

    def commit_tool_invocation_result(self, **kwargs: object) -> object:
        self.result_calls += 1
        if self.fail_first_result_before_commit and self.result_calls == 1:
            raise StorageError("injected ambiguous result transaction")
        value = self.storage.commit_tool_invocation_result(**kwargs)
        if self.fail_first_result_after_commit and self.result_calls == 1:
            raise StorageError("injected lost acknowledgement after commit")
        return value

    def reopen_after_uncertain_tool_commit(self) -> None:
        self.reopen_calls += 1
        self.storage.reopen_after_uncertain_tool_commit()


class _SQLiteRecordingAdapter:
    adapter_id = ToolAdapterId.OFFLINE_FAKE

    def __init__(
        self,
        repository: _SQLiteRepositoryProbe,
        invocation_id: str,
        scripted: tuple[ToolResult | ToolAdapterOutcomeUnknown, ...] = (),
    ) -> None:
        self.repository = repository
        self.invocation_id = invocation_id
        self.fake = OfflineFakeAdapter(scripted)

    @property
    def call_count(self) -> int:
        return self.fake.call_count

    def dispatch(self, **kwargs: object) -> ToolResult:
        connection = self.repository.storage._require_connection()
        if not self.repository.claim_returned or connection.in_transaction:
            raise AssertionError("adapter entered before committed dispatch claim")
        durable = self.repository.storage.read_tool_invocation(self.invocation_id)
        if (
            durable is None
            or durable.invocation.state is not ToolInvocationState.DISPATCHING
        ):
            raise AssertionError("adapter entered without durable dispatching row")
        return self.fake.dispatch(**kwargs)


def _coding_catalog_fixture() -> tuple[str, CatalogLock]:
    policy = load_catalog_policy()
    integer_fields = {
        "end_line",
        "limit",
        "max_bytes",
        "max_decoded_bytes",
        "max_entries",
        "max_results",
        "start_line",
        "timeout_ms",
    }
    tools: list[dict[str, object]] = []
    for wrapper in policy.active_wrappers:
        properties = {
            projection.upstream_name: {
                "type": (
                    "integer"
                    if projection.upstream_name in integer_fields
                    else "string"
                )
            }
            for projection in wrapper.argument_projection
        }
        tool: dict[str, object] = {
            "name": wrapper.upstream_tool_name,
            "inputSchema": {"type": "object", "properties": properties},
        }
        if wrapper.wrapper_name == "coding_read_file":
            tool["outputSchema"] = {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
                "additionalProperties": False,
            }
        tools.append(tool)
    page_json = _canonical_json_bytes({"tools": tools}).decode("utf-8")
    accumulator = CatalogAccumulator(
        profile_id=policy.profile_id,
        protocol_version=policy.protocol_version,
        server_name="coding-tools",
        server_version="1.0.0",
        tools_capability={"listChanged": False},
        policy=policy,
    )
    accumulator.add_page(page_json.encode("utf-8"))
    observation = accumulator.finish()
    server_json = _canonical_json_bytes(
        {
            "name": observation.server_name,
            "tools_capability": json.loads(observation.tools_capability_json),
            "version": observation.server_version,
        }
    ).decode("utf-8")
    tools_json = _canonical_json_bytes(
        [tool.canonical_value for tool in observation.tools]
    ).decode("utf-8")
    return page_json, CatalogLock(
        profile_id=observation.profile_id,
        protocol_version=observation.protocol_version,
        execution_target_id=observation.execution_target_id,
        policy_sha256=observation.policy_sha256,
        observation_state=CatalogLockState.OBSERVED,
        catalog_sha256=observation.catalog_sha256,
        server_json=server_json,
        tools_json=tools_json,
        file_sha256="f" * 64,
        canonical_json="{}",
    )


class _FakeCodingClient:
    def __init__(
        self,
        page_json: str,
        call_result: CodingToolsToolCallResult | None,
        call_error: CodingToolsClientError | None,
    ) -> None:
        self.page_json = page_json
        self.call_result = call_result
        self.call_error = call_error
        self.list_calls = 0
        self.tool_calls = 0
        self._gate: object | None = None
        self.catalog_session_binding = CatalogSessionBinding(
            profile_id="legacy_2025_11_25",
            resource_audience="https://mcp.oceanode.space/mcp",
            credential_generation=1,
            outbound_principal_hmac_sha256="c" * 64,
            granted_scopes=(),
            credential_expires_at_monotonic=1_000_000_000.0,
            session_generation=1,
            list_changed_generation=0,
        )
        connection_json = _canonical_json_bytes(
            {
                "capabilities": {"tools": {"listChanged": False}},
                "protocolVersion": "2025-11-25",
                "serverInfo": {"name": "coding-tools", "version": "1.0.0"},
            }
        ).decode("utf-8")
        self.connection_metadata = CodingToolsConnectionMetadata(
            mode=LEGACY_MODE,
            protocol_version="2025-11-25",
            canonical_json=connection_json,
            sha256=hashlib.sha256(connection_json.encode("utf-8")).hexdigest(),
        )

    async def __aenter__(self) -> "_FakeCodingClient":
        return self

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        del exc_type, exc_value, traceback

    def install_catalog_gate(self, gate: object) -> None:
        if self._gate is not None:
            raise AssertionError("fake client catalog gate was installed twice")
        self._gate = gate

    async def list_tools(self, *, cursor: str | None = None) -> CodingToolsToolListResult:
        if cursor is not None or self._gate is None:
            raise AssertionError("fake catalog traversal is invalid")
        self.list_calls += 1
        value = json.loads(self.page_json)
        descriptors = tuple(
            CodingToolsToolDescriptor(
                name=tool["name"],
                canonical_json=(tool_json := _canonical_json_bytes(tool).decode("utf-8")),
                sha256=hashlib.sha256(tool_json.encode("utf-8")).hexdigest(),
            )
            for tool in value["tools"]
        )
        result = CodingToolsToolListResult(
            tools=descriptors,
            next_cursor=None,
            ttl_ms=0,
            cache_scope="private",
            canonical_json=self.page_json,
            sha256=hashlib.sha256(self.page_json.encode("utf-8")).hexdigest(),
        )
        return self._gate.validate_tool_list(result)

    async def call_tool(
        self, name: str, arguments: object
    ) -> CodingToolsToolCallResult:
        if self._gate is None or name != "read_file":
            raise AssertionError("fake tool call identity is invalid")
        self._gate.validate_tool_call_preflight(self.catalog_session_binding)
        self.tool_calls += 1
        self.called_arguments = arguments
        if self.call_error is not None:
            raise self.call_error
        assert self.call_result is not None
        return self._gate.validate_tool_call(
            self.call_result,
            session_binding=self.catalog_session_binding,
        )


class _FakeCodingClientFactory:
    def __init__(
        self,
        page_json: str,
        *,
        call_result: CodingToolsToolCallResult | None = None,
        call_error: CodingToolsClientError | None = None,
    ) -> None:
        self.page_json = page_json
        self.call_result = call_result
        self.call_error = call_error
        self.clients: list[_FakeCodingClient] = []

    def __call__(self, mode: str) -> _FakeCodingClient:
        if mode != LEGACY_MODE:
            raise AssertionError("fake factory received an unexpected profile")
        client = _FakeCodingClient(
            self.page_json,
            self.call_result,
            self.call_error,
        )
        self.clients.append(client)
        return client


def _coding_call_result(value: object) -> CodingToolsToolCallResult:
    canonical = _canonical_json_bytes(value).decode("utf-8")
    input_required = (
        isinstance(value, dict) and value.get("resultType") == "input_required"
    )
    return CodingToolsToolCallResult(
        kind="input_required" if input_required else "tool_result",
        is_error=(
            None
            if input_required
            else value.get("isError", False)
            if isinstance(value, dict)
            else None
        ),
        canonical_json=canonical,
        sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        byte_count=len(canonical.encode("utf-8")),
        http_status_class=2,
        upstream_session_id_sha256=None,
        json_rpc_id_sha256="e" * 64,
    )


class _SQLiteBrokerFixture:
    """Real OfflineProvider -> AuthorityService -> SQLite -> Broker fixture."""

    def __init__(
        self,
        temporary_root: str,
        *,
        clock_values: tuple[str, ...],
        execution_target_id: str = "offline-local",
        fail_first_result_before_commit: bool = False,
        fail_first_result_after_commit: bool = False,
    ) -> None:
        self.database_path = Path(temporary_root) / "harness.db"
        self.workspace_root = str((Path(temporary_root) / "workspace").resolve())
        Path(self.workspace_root).mkdir()
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        connection = self.storage._require_connection()
        connection.execute(
            """
            INSERT INTO tasks (
                task_id, workspace_root, title, objective, parent_task_id,
                status, version, created_at, updated_at
            ) VALUES (?, ?, 'broker integration', 'real vertical path', NULL,
                      'active', 3, ?, ?)
            """,
            (TASK_ID, self.workspace_root, PREPARED_AT, PREPARED_AT),
        )
        connection.commit()
        self.hasher = OfflinePrincipalBindingHasher()
        self.principal_provider = OfflinePrincipalBindingProvider(
            execution_target_id=execution_target_id,
            workspace_root_sha256=workspace_root_resource_sha256(
                self.workspace_root
            ),
            principal_hasher=self.hasher,
        )
        self.clock = _Clock(*clock_values)
        self.trusted_provider = OfflineTrustedAuthorityProvider(
            "offline-provider",
            {"offline-key-1": OFFLINE_VERIFY_KEY},
        )
        self.authority = RuntimeAuthorityService(
            self.storage,
            clock=self.clock,
            authority_provider=self.trusted_provider,
            project_id=self.principal_provider.project_id,
            principal_binding_resolver=self.principal_provider.binding_for,
        )
        self.repository = _SQLiteRepositoryProbe(
            self.storage,
            fail_first_result_before_commit=fail_first_result_before_commit,
            fail_first_result_after_commit=fail_first_result_after_commit,
        )

    def issue_grants(
        self,
        grants: tuple[TaskCapabilityGrant, ...] | None = None,
    ) -> None:
        self.authority.apply_authority_change(
            _issue_presentation(
                self.principal_provider.binding_for(TASK_ID),
                issued_at=PREPARED_AT,
                evidence_expires_at="2026-08-14T00:05:00.000000Z",
                grants=grants,
            ),
            requested_lease_expires_at="2026-08-14T00:30:00.000000Z",
            actor="test-authority",
            trace_id="broker-integration-authority",
        )

    def issue_task_read(self) -> None:
        self.issue_grants()

    def request(
        self,
        invocation_id: str = INVOCATION_ID,
        *,
        tool_name: str = "offline.echo",
        arguments_json: str = '{"value":"vertical"}',
    ) -> ToolInvocationRequest:
        return ToolInvocationRequest(
            invocation_id=invocation_id,
            operation_task_id=TASK_ID,
            tool_name=tool_name,
            arguments_json=arguments_json,
            actor="tester",
            trace_id="broker-integration",
            deadline_at="2026-08-14T00:20:00.000000Z",
            expected_operation_task_version=3,
        )

    def broker(
        self,
        adapter: object,
        *,
        binding_provider: object | None = None,
        enable_e4_apply_patch: bool = False,
    ) -> ToolBroker:
        return ToolBroker(
            self.repository,
            adapter=adapter,
            binding_provider=(
                OfflineFakeBindingProvider()
                if binding_provider is None
                else binding_provider
            ),
            authority_service=self.authority,
            principal_binding_provider=self.principal_provider,
            principal_hasher=self.hasher,
            worker_instance_hmac_sha256="a" * 64,
            clock=self.clock,
            nonce_factory=lambda: b"n" * 32,
            enable_e4_apply_patch=enable_e4_apply_patch,
        )

    def close(self) -> None:
        self.storage.close()


class ReplacementToolBrokerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.hasher = OfflinePrincipalBindingHasher()
        self.principal_provider = OfflinePrincipalBindingProvider(
            principal_hasher=self.hasher
        )

    def _request(
        self,
        *,
        invocation_id: str = INVOCATION_ID,
        tool_name: str = "offline.echo",
    ) -> ToolInvocationRequest:
        return ToolInvocationRequest(
            invocation_id=invocation_id,
            operation_task_id=TASK_ID,
            tool_name=tool_name,
            arguments_json='{"value":"raw-sentinel"}',
            actor="tester",
            trace_id="trace",
            deadline_at="2026-08-14T00:20:00.000000Z",
            expected_operation_task_version=3,
        )

    def _broker(
        self,
        repository: _Repository,
        authority: object,
        *,
        adapter: object | None = None,
        clock: _Clock | None = None,
        binding_provider: object | None = None,
    ) -> ToolBroker:
        return ToolBroker(
            repository,
            adapter=(
                _RecordingAdapter(repository) if adapter is None else adapter
            ),
            binding_provider=(
                OfflineFakeBindingProvider()
                if binding_provider is None
                else binding_provider
            ),
            authority_service=authority,
            principal_binding_provider=self.principal_provider,
            principal_hasher=self.hasher,
            clock=(clock if clock is not None else _Clock()),
            nonce_factory=lambda: b"n" * 32,
            worker_instance_hmac_sha256="a" * 64,
        )

    def test_positive_authority_and_principal_projection_are_mandatory(self) -> None:
        self.assertFalse(hasattr(tool_package, "AuthorityService"))
        self.assertIsNot(RuntimeAuthorityService, AuthorityServiceProtocol)
        common = {
            "repository": _Repository(),
            "adapter": OfflineFakeAdapter(),
            "binding_provider": OfflineFakeBindingProvider(),
            "worker_instance_hmac_sha256": "a" * 64,
        }
        with self.assertRaises(ValidationError):
            ToolBroker(**common, authority_service=None)
        with self.assertRaises(ValidationError):
            ToolBroker(**common, authority_service=object())
        with self.assertRaises(ValidationError):
            ToolBroker(**common, authority_service=_AllowAuthority())

    def test_prepare_denial_is_repository_owned_and_never_calls_adapter(self) -> None:
        repository = _Repository()
        authority = _DenyAuthority()
        adapter = _RecordingAdapter(repository)
        clock = _Clock("2026-08-14T00:00:00.000000Z")
        result = self._broker(
            repository,
            authority,
            adapter=adapter,
            clock=clock,
        ).prepare(self._request())
        self.assertIsInstance(result, ToolAuthorizationBlock)
        self.assertEqual(ToolAuthorizationPublicReason.CAPABILITY_REQUIRED, result.decision)
        self.assertEqual(1, repository.prepare_calls)
        self.assertEqual(1, authority.prepare_calls)
        self.assertIs(clock, repository.last_prepare_kwargs["trusted_clock"])
        self.assertEqual(0, clock.calls)
        self.assertIsNone(repository.current)
        self.assertEqual(0, adapter.call_count)

    def test_unknown_wrapper_fails_before_authority_repository_and_adapter(self) -> None:
        repository = _Repository()
        authority = _DenyAuthority()
        adapter = _RecordingAdapter(repository)
        with self.assertRaises(ToolBrokerError) as raised:
            self._broker(repository, authority, adapter=adapter).prepare(
                self._request(tool_name="coding.exec")
            )
        self.assertEqual(ToolFailureCode.INVALID_TOOL, raised.exception.code)
        self.assertEqual(0, repository.prepare_calls)
        self.assertEqual(0, authority.prepare_calls)
        self.assertEqual(0, adapter.call_count)

    def test_untyped_binding_is_rejected_before_authority_or_repository(self) -> None:
        repository = _Repository()
        authority = _AllowAuthority()
        adapter = _RecordingAdapter(repository)
        with self.assertRaises(ToolBrokerError) as raised:
            self._broker(
                repository,
                authority,
                adapter=adapter,
                binding_provider=_UntypedBindingProvider(),
            ).prepare(self._request())
        self.assertEqual(ToolFailureCode.INVALID_TOOL, raised.exception.code)
        self.assertEqual(0, authority.prepare_calls)
        self.assertEqual(0, repository.prepare_calls)
        self.assertEqual(0, adapter.call_count)

    def test_authority_exception_is_finite_and_redacted(self) -> None:
        with self.assertRaises(ToolBrokerError) as raised:
            self._broker(_Repository(), _RaisingAuthority()).prepare(self._request())
        self.assertEqual(
            ToolFailureCode.INTERNAL_BOUNDED_ERROR,
            raised.exception.code,
        )
        self.assertNotIn("untrusted authority detail", str(raised.exception))

    def test_recovery_passes_clock_callback_without_prereading_it(self) -> None:
        repository = _Repository()
        adapter = _RecordingAdapter(repository)
        clock = _Clock("2026-08-14T00:11:00.000000Z")
        recovered = self._broker(
            repository,
            _AllowAuthority(),
            adapter=adapter,
            clock=clock,
        ).recover_expired(limit=7)
        self.assertEqual((), recovered)
        self.assertEqual(1, repository.recovery_calls)
        self.assertIs(clock, repository.last_recovery_kwargs["trusted_clock"])
        self.assertNotIn("source_now", repository.last_recovery_kwargs)
        self.assertNotIn("now", repository.last_recovery_kwargs)
        self.assertEqual(0, clock.calls)
        self.assertEqual(0, adapter.call_count)

    def test_success_duplicate_and_commit_order_are_at_most_once(self) -> None:
        repository = _Repository()
        authority = _AllowAuthority()
        adapter = _RecordingAdapter(repository)
        broker = self._broker(repository, authority, adapter=adapter)
        first = broker.dispatch(self._request())
        self.assertEqual(ToolInvocationState.SUCCEEDED, first.invocation.state)
        self.assertTrue(first.result_available)
        self.assertEqual(1, adapter.call_count)
        self.assertLess(
            repository.sequence.index("claim_commit"),
            repository.sequence.index("adapter"),
        )
        self.assertLess(
            repository.sequence.index("adapter"),
            repository.sequence.index("result_begin"),
        )
        duplicate = broker.dispatch(self._request())
        self.assertEqual(ToolInvocationState.SUCCEEDED, duplicate.invocation.state)
        self.assertFalse(duplicate.result_available)
        self.assertEqual(1, repository.prepare_calls)
        self.assertEqual(1, repository.claim_calls)
        self.assertEqual(1, adapter.call_count)

    def test_dispatch_authority_shortage_keeps_prepared_and_never_calls_adapter(self) -> None:
        repository = _Repository()
        authority = _DenyAuthority(deny_dispatch=True)
        adapter = _RecordingAdapter(repository)
        result = self._broker(repository, authority, adapter=adapter).dispatch(
            self._request()
        )
        self.assertIsInstance(result, ToolAuthorizationBlock)
        self.assertEqual(ToolInvocationState.PREPARED, repository.current.invocation.state)
        self.assertEqual(0, adapter.call_count)

    def test_binding_drift_is_terminal_before_adapter_entry(self) -> None:
        repository = _Repository()
        adapter = _RecordingAdapter(repository)
        result = self._broker(
            repository,
            _AllowAuthority(),
            adapter=adapter,
            binding_provider=_DriftingBindingProvider(),
        ).dispatch(self._request())
        self.assertEqual(ToolInvocationState.REJECTED, result.invocation.state)
        self.assertEqual(ToolFailureCode.CATALOG_DRIFT, result.outcome.failure_code)
        self.assertEqual(0, adapter.call_count)

    def test_repository_identity_drift_is_bounded_before_adapter_entry(self) -> None:
        repository = _IdentityDriftRepository()
        adapter = _RecordingAdapter(repository)
        with self.assertRaises(ToolBrokerError) as raised:
            self._broker(
                repository,
                _AllowAuthority(),
                adapter=adapter,
            ).dispatch(self._request())
        self.assertEqual(
            ToolFailureCode.STORAGE_UNAVAILABLE,
            raised.exception.code,
        )
        self.assertEqual(0, adapter.call_count)

    def test_uncertain_result_after_commit_reopens_reads_and_reattaches(self) -> None:
        repository = _Repository()
        repository.result_mode = "after_commit_error"
        adapter = _RecordingAdapter(repository)
        result = self._broker(
            repository,
            _AllowAuthority(),
            adapter=adapter,
        ).dispatch(self._request())
        self.assertEqual(ToolInvocationState.SUCCEEDED, result.invocation.state)
        self.assertTrue(result.result_available)
        self.assertEqual(1, adapter.call_count)
        self.assertEqual(1, repository.result_calls)
        self.assertEqual(1, repository.reopen_calls)
        self.assertLess(repository.sequence.index("reopen"), len(repository.sequence) - 1)
        self.assertEqual("read", repository.sequence[-1])

    def test_uncertain_result_before_commit_retries_facts_without_adapter_replay(self) -> None:
        repository = _Repository()
        repository.result_mode = "before_commit_error"
        adapter = _RecordingAdapter(repository)
        result = self._broker(
            repository,
            _AllowAuthority(),
            adapter=adapter,
        ).dispatch(self._request())
        self.assertEqual(ToolInvocationState.SUCCEEDED, result.invocation.state)
        self.assertTrue(result.result_available)
        self.assertEqual(1, adapter.call_count)
        self.assertEqual(1, repository.reopen_calls)
        self.assertEqual(2, repository.result_calls)
        reopen_index = repository.sequence.index("reopen")
        self.assertEqual("read", repository.sequence[reopen_index + 1])
        self.assertEqual("result_begin", repository.sequence[reopen_index + 2])

    def test_losing_result_cas_reopens_before_same_facts_retry(self) -> None:
        repository = _Repository()
        repository.result_mode = "losing_cas"
        adapter = _RecordingAdapter(repository)
        result = self._broker(
            repository,
            _AllowAuthority(),
            adapter=adapter,
        ).dispatch(self._request())
        self.assertEqual(ToolInvocationState.SUCCEEDED, result.invocation.state)
        self.assertTrue(result.result_available)
        self.assertEqual(1, adapter.call_count)
        self.assertEqual(2, repository.result_calls)
        self.assertEqual(1, repository.reopen_calls)
        reopen_index = repository.sequence.index("reopen")
        self.assertEqual("read", repository.sequence[reopen_index + 1])
        self.assertEqual("result_begin", repository.sequence[reopen_index + 2])

    def test_uncertain_unknown_after_commit_reopens_and_reads_first(self) -> None:
        repository = _Repository()
        repository.unknown_mode = "after_commit_error"
        unknown = ToolAdapterOutcomeUnknown(
            ToolUnknownReason.RESPONSE_TIMEOUT,
            ToolFailureCode.PROTOCOL_ERROR,
        )
        adapter = _RecordingAdapter(repository, (unknown,))
        result = self._broker(
            repository,
            _AllowAuthority(),
            adapter=adapter,
        ).dispatch(self._request())
        self.assertEqual(ToolInvocationState.OUTCOME_UNKNOWN, result.invocation.state)
        self.assertEqual(ToolUnknownReason.RESPONSE_TIMEOUT, result.outcome.unknown_reason)
        self.assertEqual(1, adapter.call_count)
        self.assertEqual(1, repository.unknown_calls)
        self.assertEqual(1, repository.reopen_calls)
        self.assertEqual("read", repository.sequence[-1])

    def test_uncertain_unknown_before_commit_retries_only_after_reopen_read(self) -> None:
        repository = _Repository()
        repository.unknown_mode = "before_commit_error"
        unknown = ToolAdapterOutcomeUnknown(
            ToolUnknownReason.RESPONSE_TIMEOUT,
            ToolFailureCode.PROTOCOL_ERROR,
        )
        adapter = _RecordingAdapter(repository, (unknown,))
        result = self._broker(
            repository,
            _AllowAuthority(),
            adapter=adapter,
        ).dispatch(self._request())
        self.assertEqual(ToolInvocationState.OUTCOME_UNKNOWN, result.invocation.state)
        self.assertEqual(1, adapter.call_count)
        self.assertEqual(2, repository.unknown_calls)
        self.assertEqual(1, repository.reopen_calls)
        reopen_index = repository.sequence.index("reopen")
        self.assertEqual("read", repository.sequence[reopen_index + 1])
        self.assertEqual("unknown_begin", repository.sequence[reopen_index + 2])

    def test_losing_unknown_cas_also_reopens_and_reads_first(self) -> None:
        repository = _Repository()
        repository.unknown_mode = "losing_cas"
        malformed = _MalformedAdapter()
        result = self._broker(
            repository,
            _AllowAuthority(),
            adapter=malformed,
        ).dispatch(self._request())
        self.assertEqual(ToolInvocationState.OUTCOME_UNKNOWN, result.invocation.state)
        self.assertEqual(
            ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH,
            result.outcome.unknown_reason,
        )
        self.assertEqual(1, malformed.call_count)
        self.assertEqual(2, repository.unknown_calls)
        self.assertEqual(1, repository.reopen_calls)

    def test_offline_fake_and_principal_hmac_are_deterministic(self) -> None:
        binding = self.principal_provider.binding_for(TASK_ID)
        self.assertEqual(
            binding.principal_binding_hmac_sha256,
            self.hasher.digest(
                binding,
                key_id=binding.principal_binding_hmac_key_id,
            ),
        )
        with self.assertRaises(ToolBrokerError) as unavailable:
            self.hasher.digest(binding, key_id="retired-key")
        self.assertEqual(
            ToolFailureCode.INGRESS_AUTH_UNAVAILABLE,
            unavailable.exception.code,
        )
        default = OfflineFakeAdapter()
        result = default.dispatch(
            tool_name="offline.echo",
            arguments_json='{"secret":"discarded"}',
            timeout_seconds=1,
        )
        self.assertIsInstance(result, ToolResult)
        self.assertFalse(result.is_error)
        self.assertEqual(1, default.call_count)

    def test_adapter_unknown_pair_is_closed(self) -> None:
        with self.assertRaises(ValueError):
            ToolAdapterOutcomeUnknown(
                ToolUnknownReason.RESPONSE_TIMEOUT,
                ToolFailureCode.INTERNAL_BOUNDED_ERROR,
            )
        session_lost = ToolAdapterOutcomeUnknown(
            ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH,
            ToolFailureCode.SESSION_INVALID,
        )
        self.assertEqual(
            ToolFailureCode.SESSION_INVALID,
            session_lost.failure_code,
        )
        self.assertEqual("session_killed", ToolFailureCode.SESSION_KILLED.value)

    def test_real_sqlite_missing_grant_has_no_invocation_or_adapter_entry(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                ),
            )
            try:
                fixture.issue_grants(
                    tuple(sorted((
                        TaskCapabilityGrant(
                            capability=TaskCapability.TASK_WRITE,
                            resource_kind=AuthorityResourceKind.OPERATION_TASK,
                            resource_identity_digest=(
                                operation_task_resource_sha256(TASK_ID)
                            ),
                        ),
                    )))
                )
                adapter = _SQLiteRecordingAdapter(
                    fixture.repository,
                    INVOCATION_ID,
                )
                result = fixture.broker(adapter).dispatch(fixture.request())
                self.assertIsInstance(result, ToolAuthorizationBlock)
                self.assertEqual(
                    ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
                    result.decision,
                )
                counts = fixture.storage._require_connection().execute(
                    """
                    SELECT
                      (SELECT count(*) FROM tool_invocations),
                      (SELECT count(*) FROM tool_dispatch_claims)
                    """
                ).fetchone()
                self.assertEqual((0, 0), tuple(counts))
                self.assertEqual(0, adapter.call_count)
                self.assertEqual(2, fixture.clock.calls)
            finally:
                fixture.close()

    def test_real_sqlite_claim_commits_before_single_offline_adapter_entry(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                ),
            )
            try:
                fixture.issue_task_read()
                adapter = _SQLiteRecordingAdapter(
                    fixture.repository,
                    INVOCATION_ID,
                )
                broker = fixture.broker(adapter)
                result = broker.dispatch(fixture.request())
                self.assertEqual(
                    ToolInvocationState.SUCCEEDED,
                    result.invocation.state,
                )
                self.assertTrue(result.result_available)
                self.assertEqual(1, adapter.call_count)
                self.assertTrue(fixture.repository.claim_returned)
                self.assertEqual(1, fixture.repository.result_calls)
                duplicate = broker.dispatch(fixture.request())
                self.assertEqual(result.invocation, duplicate.invocation)
                self.assertFalse(duplicate.result_available)
                self.assertEqual(1, adapter.call_count)
                self.assertEqual(4, fixture.clock.calls)
            finally:
                fixture.close()

    def test_real_sqlite_coding_nonexecution_is_durable_protocol_error(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                ),
            )
            try:
                fixture.issue_task_read()
                adapter = _CodingNonExecutionAdapter()
                binding_provider = _CodingReadBindingProvider()
                broker = fixture.broker(
                    adapter,
                    binding_provider=binding_provider,
                )
                request = fixture.request(tool_name="read_file")
                result = broker.dispatch(request)
                self.assertIs(
                    ToolInvocationState.PROTOCOL_ERROR,
                    result.invocation.state,
                )
                assert result.outcome is not None
                self.assertIs(
                    ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR,
                    result.outcome.digest_kind,
                )
                self.assertEqual(-32601, result.outcome.protocol_code)
                self.assertEqual(4, result.outcome.http_status_class)
                self.assertEqual("d" * 64, result.outcome.upstream_session_id_sha256)
                self.assertEqual("e" * 64, result.outcome.json_rpc_id_sha256)
                self.assertEqual(1, adapter.call_count)

                duplicate = broker.dispatch(request)
                self.assertEqual(result.invocation, duplicate.invocation)
                self.assertEqual(1, adapter.call_count)
                fixture.storage.reopen_after_uncertain_tool_commit()
                reopened = fixture.storage.read_tool_invocation(INVOCATION_ID)
                assert reopened is not None
                self.assertEqual(result.outcome, reopened.outcome)
            finally:
                fixture.close()

    def test_real_sqlite_fixed_coding_adapter_returns_one_complete_result(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                execution_target_id="coding-tools-vps",
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                ),
            )
            try:
                page_json, catalog_lock = _coding_catalog_fixture()
                factory = _FakeCodingClientFactory(
                    page_json,
                    call_result=_coding_call_result(
                        {
                            "content": [{"type": "text", "text": "ok"}],
                            "isError": False,
                            "structuredContent": {"path": "README.md"},
                        }
                    ),
                )
                adapter = CodingToolsAdapter(
                    workspace_root_sha256=workspace_root_resource_sha256(
                        fixture.workspace_root
                    ),
                    policy=load_catalog_policy(),
                    catalog_lock=catalog_lock,
                    client_factory=factory,
                )
                fixture.issue_grants(
                    tuple(sorted((
                        TaskCapabilityGrant(
                            TaskCapability.TASK_READ,
                            AuthorityResourceKind.OPERATION_TASK,
                            operation_task_resource_sha256(TASK_ID),
                        ),
                        TaskCapabilityGrant(
                            TaskCapability.WORKSPACE_READ,
                            AuthorityResourceKind.WORKSPACE_ROOT,
                            workspace_root_resource_sha256(fixture.workspace_root),
                        ),
                    )))
                )
                request = fixture.request(
                    tool_name="coding_read_file",
                    arguments_json='{"max_bytes":32,"path":"README.md"}',
                )
                broker = fixture.broker(
                    adapter,
                    binding_provider=adapter.binding_provider,
                )
                result = broker.dispatch(request)
                self.assertIs(ToolInvocationState.SUCCEEDED, result.invocation.state)
                self.assertTrue(result.result_available)
                assert result.result is not None
                self.assertEqual('{"path":"README.md"}', result.result.structured_content_json)
                self.assertEqual("ok", result.result.content[0].text)
                self.assertEqual(3, len(factory.clients))
                self.assertEqual(3, sum(client.list_calls for client in factory.clients))
                self.assertEqual(1, sum(client.tool_calls for client in factory.clients))
                self.assertEqual(
                    {"max_bytes": 32, "path": "README.md"},
                    factory.clients[-1].called_arguments,
                )
                duplicate = broker.dispatch(request)
                self.assertEqual(result.invocation, duplicate.invocation)
                self.assertFalse(duplicate.result_available)
                self.assertEqual(3, len(factory.clients))
            finally:
                fixture.close()

    def test_real_sqlite_fixed_coding_adapter_input_required_is_unknown(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                execution_target_id="coding-tools-vps",
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                ),
            )
            try:
                page_json, catalog_lock = _coding_catalog_fixture()
                factory = _FakeCodingClientFactory(
                    page_json,
                    call_result=_coding_call_result(
                        {
                            "inputRequests": {
                                "request-1": {"method": "roots/list", "params": {}}
                            },
                            "requestState": "state-1",
                            "resultType": "input_required",
                        }
                    ),
                )
                adapter = CodingToolsAdapter(
                    workspace_root_sha256=workspace_root_resource_sha256(
                        fixture.workspace_root
                    ),
                    policy=load_catalog_policy(),
                    catalog_lock=catalog_lock,
                    client_factory=factory,
                )
                fixture.issue_grants(
                    tuple(sorted((
                        TaskCapabilityGrant(
                            TaskCapability.TASK_READ,
                            AuthorityResourceKind.OPERATION_TASK,
                            operation_task_resource_sha256(TASK_ID),
                        ),
                        TaskCapabilityGrant(
                            TaskCapability.WORKSPACE_READ,
                            AuthorityResourceKind.WORKSPACE_ROOT,
                            workspace_root_resource_sha256(fixture.workspace_root),
                        ),
                    )))
                )
                result = fixture.broker(
                    adapter,
                    binding_provider=adapter.binding_provider,
                ).dispatch(
                    fixture.request(
                        tool_name="coding_read_file",
                        arguments_json='{"path":"README.md"}',
                    )
                )
                self.assertIs(
                    ToolInvocationState.OUTCOME_UNKNOWN,
                    result.invocation.state,
                )
                assert result.outcome is not None
                self.assertIs(
                    ToolUnknownReason.INPUT_REQUIRED_UNSUPPORTED,
                    result.outcome.unknown_reason,
                )
                self.assertIs(
                    ToolOutcomeDigestKind.UNSUPPORTED_COMPLETE_RESULT,
                    result.outcome.digest_kind,
                )
                self.assertEqual(1, result.outcome.complete_response_item_count)
                self.assertEqual(1, sum(client.tool_calls for client in factory.clients))
            finally:
                fixture.close()

    def test_real_sqlite_fixed_coding_adapter_correlated_error_is_nonexecution(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                execution_target_id="coding-tools-vps",
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                ),
            )
            try:
                page_json, catalog_lock = _coding_catalog_fixture()
                body = b'{"error":"method unavailable"}'
                observation = CodingToolsWireObservation(
                    method="tools/call",
                    http_status=200,
                    http_status_class=2,
                    response_sha256=hashlib.sha256(body).hexdigest(),
                    response_byte_count=len(body),
                    protocol_code=-32601,
                    upstream_session_id_sha256="d" * 64,
                    json_rpc_id_sha256="e" * 64,
                    transport_failed=False,
                )
                factory = _FakeCodingClientFactory(
                    page_json,
                    call_error=CodingToolsClientError(
                        CodingToolsClientFailure.TRANSPORT_REJECTED,
                        observation=observation,
                    ),
                )
                adapter = CodingToolsAdapter(
                    workspace_root_sha256=workspace_root_resource_sha256(
                        fixture.workspace_root
                    ),
                    policy=load_catalog_policy(),
                    catalog_lock=catalog_lock,
                    client_factory=factory,
                )
                fixture.issue_grants(
                    tuple(sorted((
                        TaskCapabilityGrant(
                            TaskCapability.TASK_READ,
                            AuthorityResourceKind.OPERATION_TASK,
                            operation_task_resource_sha256(TASK_ID),
                        ),
                        TaskCapabilityGrant(
                            TaskCapability.WORKSPACE_READ,
                            AuthorityResourceKind.WORKSPACE_ROOT,
                            workspace_root_resource_sha256(fixture.workspace_root),
                        ),
                    )))
                )
                result = fixture.broker(
                    adapter,
                    binding_provider=adapter.binding_provider,
                ).dispatch(
                    fixture.request(
                        tool_name="coding_read_file",
                        arguments_json='{"path":"README.md"}',
                    )
                )
                self.assertIs(
                    ToolInvocationState.PROTOCOL_ERROR,
                    result.invocation.state,
                )
                assert result.outcome is not None
                self.assertEqual(-32601, result.outcome.protocol_code)
                self.assertIs(ToolFailureCode.INVALID_TOOL, result.outcome.failure_code)
                self.assertEqual(1, sum(client.tool_calls for client in factory.clients))
            finally:
                fixture.close()

    def test_real_sqlite_uncertain_result_retries_facts_not_adapter(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                ),
                fail_first_result_before_commit=True,
            )
            try:
                fixture.issue_task_read()
                adapter = _SQLiteRecordingAdapter(
                    fixture.repository,
                    INVOCATION_ID,
                )
                result = fixture.broker(adapter).dispatch(fixture.request())
                self.assertEqual(
                    ToolInvocationState.SUCCEEDED,
                    result.invocation.state,
                )
                self.assertTrue(result.result_available)
                self.assertEqual(1, adapter.call_count)
                self.assertEqual(2, fixture.repository.result_calls)
                self.assertEqual(1, fixture.repository.reopen_calls)
                self.assertEqual(4, fixture.clock.calls)
            finally:
                fixture.close()

    def test_real_sqlite_lost_commit_ack_reopens_without_adapter_replay(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            fixture = _SQLiteBrokerFixture(
                temporary_root,
                clock_values=(
                    PREPARED_AT,
                    "2026-08-14T00:00:01.000000Z",
                    "2026-08-14T00:00:02.000000Z",
                    "2026-08-14T00:00:03.000000Z",
                ),
                fail_first_result_after_commit=True,
            )
            try:
                fixture.issue_task_read()
                adapter = _SQLiteRecordingAdapter(
                    fixture.repository,
                    INVOCATION_ID,
                )
                result = fixture.broker(adapter).dispatch(fixture.request())
                self.assertEqual(
                    ToolInvocationState.SUCCEEDED,
                    result.invocation.state,
                )
                self.assertTrue(result.result_available)
                self.assertEqual(1, adapter.call_count)
                self.assertEqual(1, fixture.repository.result_calls)
                self.assertEqual(1, fixture.repository.reopen_calls)
                self.assertEqual(4, fixture.clock.calls)
                durable = fixture.storage.read_tool_invocation(INVOCATION_ID)
                assert durable is not None
                self.assertIs(
                    ToolInvocationState.SUCCEEDED,
                    durable.invocation.state,
                )
                duplicate = fixture.broker(adapter).dispatch(fixture.request())
                self.assertEqual(result.invocation, duplicate.invocation)
                self.assertFalse(duplicate.result_available)
                self.assertEqual(1, adapter.call_count)
            finally:
                fixture.close()


if __name__ == "__main__":
    unittest.main()
