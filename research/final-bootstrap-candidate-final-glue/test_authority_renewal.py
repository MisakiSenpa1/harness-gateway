"""Deterministic Candidate-Final sealed-authority renewal regression coverage.

The Candidate-Final serving process must never infer authority from OAuth,
catalogue, caller, or mutable runtime arguments.  These tests load the
deployment-only glue behind a deliberately tiny preserved-runtime stub, then
exercise its renewal seam with a controllable in-memory authority repository.
No credential material or network service is used.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import threading
import types
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from uuid import NAMESPACE_URL, uuid4, uuid5


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "research" / "final-bootstrap-candidate-final-glue" / "gateway_runtime.py"
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from harness_gateway.authority import (
    AuthorityEvaluation,
    AuthorityService,
    OfflineTrustedAuthorityProvider,
)
from harness_gateway.core.contracts import (
    EXPECTED_EMPTY_HEAD_SHA256,
    AuthorityAction,
    AuthorityBinding,
    AuthorityHeadKind,
    AuthorityHeadSnapshot,
    AuthorityTime,
    AuthorityResourceKind,
    AuthorityReceipt,
    ProjectAuthorityBinding,
    TaskCapability,
    TaskCapabilityGrant,
    TaskCapabilityLease,
    TaskRecord,
    TaskStatus,
    ToolAuthorizationBlock,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    compute_task_capability_lease_sha256,
    execution_target_resource_sha256,
    operation_task_resource_sha256,
    task_capability_grant_facts,
)
from harness_gateway.storage import SQLiteStorage


_STUB_RUNTIME = r'''
import threading
import time

SUPPORTED_SCOPES = ()
DOWNSTREAM_CLIENT_ID = "candidate-final-test-client"
EXPECTED_CATALOG_LOCK_SHA256 = ""

class OAuthError(Exception):
    def __init__(self, code, status):
        self.code = code
        self.status = status
        super().__init__(code)

class DownstreamTokenStore:
    def __init__(self, config):
        self._config = config
        self._lock = threading.RLock()
        self._refresh = {}
    def _prune(self, now):
        return None

class OAuthBroker:
    def __init__(self, config, outbound_bearer, downstream_tokens):
        self._config = config
        self._downstream_tokens = downstream_tokens
        self._lock = threading.RLock()
        self._registered_redirects = set()

class CodingToolsAdapter:
    def __init__(self, *args, **kwargs):
        pass

class RuntimeConfig:
    @classmethod
    def from_env(cls):
        return cls()

class Runtime:
    def _initialize_task(self):
        return None
    def _ensure_authority(self):
        return None
    def _authority_renewal_loop(self):
        return None
    @property
    def health(self):
        return {
            "status": "ok" if getattr(self, "_authority_ready", False) else "degraded",
            "authority_ready": bool(getattr(self, "_authority_ready", False)),
            "authority_last_result": getattr(self, "_authority_last_result", ""),
        }

class _Snapshot:
    def __init__(self, *, ssl_context, generation, certificate_sha256, expires_at_monotonic):
        self.ssl_context = ssl_context
        self.generation = generation
        self.certificate_sha256 = certificate_sha256
        self.expires_at_monotonic = expires_at_monotonic

class _Provider:
    def __init__(self):
        self._snapshot = _Snapshot(
            ssl_context=object(),
            generation=1,
            certificate_sha256="a" * 64,
            expires_at_monotonic=time.monotonic() + 31536000,
        )
    def get_snapshot(self):
        return self._snapshot
    def replace(self, snapshot):
        if snapshot.generation <= self._snapshot.generation:
            raise ValueError("generation did not advance")
        self._snapshot = snapshot

class _Introspector:
    def __init__(self):
        self._credential_provider = _Provider()

class _Server:
    def __init__(self):
        self.shutdown_calls = 0
        self.close_calls = 0
    def shutdown(self):
        self.shutdown_calls += 1
    def server_close(self):
        self.close_calls += 1

LAST_SERVER = None
LAST_INTROSPECTOR = None
def _start_introspection_sidecar(config, tokens):
    global LAST_SERVER, LAST_INTROSPECTOR
    LAST_SERVER = _Server()
    LAST_INTROSPECTOR = _Introspector()
    return LAST_SERVER, LAST_INTROSPECTOR

def _desired_grants(*args, **kwargs):
    return ()
def _token_digest(value):
    return value
def _single(values, name, required=True):
    value = values.get(name)
    if value is None and required:
        raise OAuthError("invalid_request", 400)
    return "" if value is None else value[0]
def _scope_tuple(value):
    return tuple(value.split())
def _secret_bytes(name):
    return b"candidate-final-test-key-32-bytes!"[:32]
def utc_timestamp():
    return "2026-08-23T12:00:00.000000Z"
def create_gateway_app(**kwargs):
    return kwargs
app = object()
def get_runtime():
    return None
def main():
    return 0
'''


def _load_candidate() -> object:
    """Load only the isolated deployment glue with a non-serving stub."""

    source_paths = (
        ROOT / "src",
        ROOT / "research" / "final-bootstrap-candidate-route",
        ROOT / "research" / "final-bootstrap-handoff-provisioner",
    )
    loopback_name = "candidate_loopback_backend"
    handoff_name = "handoff_binding"
    ingress_name = "harness_gateway.ingress"
    mcp_sdk_name = "harness_gateway.ingress.mcp_sdk"
    prior_loopback = sys.modules.get(loopback_name)
    prior_handoff = sys.modules.get(handoff_name)
    prior_ingress = sys.modules.get(ingress_name)
    prior_mcp_sdk = sys.modules.get(mcp_sdk_name)
    loopback_stub = types.ModuleType(loopback_name)
    loopback_stub.candidate_manifest_client_factory = lambda *args, **kwargs: object()
    loopback_stub.install_candidate_loopback_route = lambda: (lambda: None)
    handoff_stub = types.ModuleType(handoff_name)
    handoff_stub.HandoffBinding = object
    handoff_stub.HandoffBindingError = RuntimeError
    handoff_stub.load_handoff_binding = lambda _path: (_ for _ in ()).throw(RuntimeError())
    handoff_stub.verify_deployed_workspace = lambda _binding: None
    ingress_stub = types.ModuleType(ingress_name)
    ingress_stub.DownstreamOAuthClientRegistration = object
    ingress_stub.DownstreamOAuthRegistry = object
    ingress_stub.DownstreamOAuthRegistryStorageError = RuntimeError
    ingress_stub.DownstreamOAuthRegistryValidationError = ValueError
    mcp_sdk_stub = types.ModuleType(mcp_sdk_name)
    mcp_sdk_stub._PUBLIC_INGRESS_SCOPES = frozenset()
    ingress_stub.mcp_sdk = mcp_sdk_stub
    sys.modules[loopback_name] = loopback_stub
    sys.modules[handoff_name] = handoff_stub
    sys.modules[ingress_name] = ingress_stub
    sys.modules[mcp_sdk_name] = mcp_sdk_stub
    with tempfile.TemporaryDirectory() as temporary:
        e5_root = Path(temporary) / "e5"
        candidate_root = e5_root / "candidate-final-test"
        candidate_root.mkdir(parents=True)
        (candidate_root / "gateway_runtime.py").write_text(
            SOURCE.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (e5_root / "gateway_runtime.py").write_text(_STUB_RUNTIME, encoding="utf-8")
        for path in reversed(source_paths):
            sys.path.insert(0, str(path))
        try:
            spec = importlib.util.spec_from_file_location(
                "candidate_final_authority_renewal", candidate_root / "gateway_runtime.py"
            )
            if spec is None or spec.loader is None:
                raise RuntimeError("candidate authority module is unavailable")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        finally:
            for _path in source_paths:
                sys.path.pop(0)
            if prior_loopback is None:
                sys.modules.pop(loopback_name, None)
            else:
                sys.modules[loopback_name] = prior_loopback
            if prior_handoff is None:
                sys.modules.pop(handoff_name, None)
            else:
                sys.modules[handoff_name] = prior_handoff
            if prior_ingress is None:
                sys.modules.pop(ingress_name, None)
            else:
                sys.modules[ingress_name] = prior_ingress
            if prior_mcp_sdk is None:
                sys.modules.pop(mcp_sdk_name, None)
            else:
                sys.modules[mcp_sdk_name] = prior_mcp_sdk


def _timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def _new_lease(
    *,
    binding: AuthorityBinding,
    grants: tuple[TaskCapabilityGrant, ...],
    family_id: str,
    version: int,
    issued_at: str,
    expires_at: str,
    previous_lease_sha256: str | None,
) -> TaskCapabilityLease:
    lease_id = str(uuid4())
    receipt_id = str(uuid4())
    digest = compute_task_capability_lease_sha256(
        lease_version_id=lease_id,
        lease_family_id=family_id,
        lease_version=version,
        binding=binding,
        grants=grants,
        issued_at=issued_at,
        not_before=issued_at,
        expires_at=expires_at,
        receipt_id=receipt_id,
        previous_lease_sha256=previous_lease_sha256,
    )
    return TaskCapabilityLease(
        lease_version_id=lease_id,
        lease_family_id=family_id,
        lease_version=version,
        binding=binding,
        grants=grants,
        issued_at=issued_at,
        not_before=issued_at,
        expires_at=expires_at,
        receipt_id=receipt_id,
        previous_lease_sha256=previous_lease_sha256,
        lease_sha256=digest,
    )


class _Receipt:
    """Small typed receipt stand-in used only at the glue/service seam."""

    def __init__(
        self,
        *,
        action: AuthorityAction,
        binding: AuthorityBinding,
        grants: tuple[TaskCapabilityGrant, ...],
        family_id: str,
        expected_head_transition_sha256: str,
        old_lease_sha256: str | None,
        new_lease_sha256: str,
        prior_effective_grants: tuple[TaskCapabilityGrant, ...],
    ) -> None:
        self.action = action
        self.binding = binding
        self.proposed_grants = grants
        self.result_selected_grants = grants
        self.result_effective_grants = grants
        self.lease_family_id = family_id
        self.expected_head_transition_sha256 = expected_head_transition_sha256
        self.prior_selected_grants = grants
        self.prior_effective_grants = prior_effective_grants
        self.old_lease_sha256 = old_lease_sha256
        self.new_lease_sha256 = new_lease_sha256
        self.result_selected_lease_sha256 = new_lease_sha256
        self.consumption_outcome = "accepted_once"


class _ExpiryObservation:
    """Minimal observation marker for the candidate's expiry observation seam."""

    def __init__(
        self,
        *,
        lease_family_id: str,
        expected_head: AuthorityHeadSnapshot,
        expired_lease_sha256: str,
    ) -> None:
        self.lease_family_id = lease_family_id
        self.expected_head = expected_head
        self.expired_lease_sha256 = expired_lease_sha256


class _RenewalState:
    def __init__(self) -> None:
        self.now_value = datetime(2026, 8, 23, 12, 0, tzinfo=timezone.utc)
        self.task_id = str(uuid4())
        self.project_id = "candidate-final-project"
        self.target_id = "candidate-final-target"
        self.root_sha256 = _sha("candidate-final-root")
        self.binding = AuthorityBinding(
            project_id=self.project_id,
            operation_task_id=self.task_id,
            stable_principal_binding_id="candidate-final-principal",
            principal_binding_hmac_key_id="candidate-final-key-1",
            principal_binding_hmac_sha256=_sha("candidate-final-principal-hmac"),
            execution_target_id=self.target_id,
            workspace_root_sha256=self.root_sha256,
        )
        task_digest = operation_task_resource_sha256(self.task_id)
        target_digest = execution_target_resource_sha256(self.target_id)
        grants = (
            TaskCapabilityGrant(TaskCapability.TASK_READ, AuthorityResourceKind.OPERATION_TASK, task_digest),
            TaskCapabilityGrant(TaskCapability.WORKSPACE_READ, AuthorityResourceKind.WORKSPACE_ROOT, self.root_sha256),
            TaskCapabilityGrant(TaskCapability.WORKSPACE_WRITE, AuthorityResourceKind.WORKSPACE_ROOT, self.root_sha256),
            TaskCapabilityGrant(TaskCapability.GIT_READ, AuthorityResourceKind.WORKSPACE_ROOT, self.root_sha256),
            TaskCapabilityGrant(TaskCapability.PROCESS_EXEC, AuthorityResourceKind.EXECUTION_TARGET, target_digest),
            TaskCapabilityGrant(TaskCapability.PROCESS_EXEC, AuthorityResourceKind.WORKSPACE_ROOT, self.root_sha256),
            TaskCapabilityGrant(TaskCapability.PROCESS_SESSION, AuthorityResourceKind.EXECUTION_TARGET, target_digest),
            TaskCapabilityGrant(TaskCapability.PROCESS_SESSION, AuthorityResourceKind.WORKSPACE_ROOT, self.root_sha256),
        )
        ordered_grants = tuple(
            sorted(
                grants,
                key=lambda grant: (
                    grant.capability.value,
                    grant.resource_kind.value,
                    grant.resource_identity_digest,
                ),
            )
        )
        self.grants, _json, self.grants_sha256, self.grants_count = task_capability_grant_facts(
            ordered_grants, require_nonempty=True
        )
        self.project = SimpleNamespace(
            project_id=self.project_id,
            execution_target_id=self.target_id,
            workspace_root_id="candidate-final-workspace",
            workspace_root="/sealed/workspace",
            workspace_root_sha256=self.root_sha256,
        )
        self.project_binding = ProjectAuthorityBinding(
            project_id=self.project_id,
            stable_principal_binding_id=self.binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=self.binding.principal_binding_hmac_key_id,
            # Project- and task-binding HMACs use distinct domain-separated
            # preimages; their stable identity/key/target/root must agree,
            # but their digest values are intentionally not interchangeable.
            principal_binding_hmac_sha256=_sha("candidate-final-project-principal-hmac"),
            execution_target_id=self.target_id,
            workspace_root_sha256=self.root_sha256,
        )
        self.handoff = SimpleNamespace(
            candidate_id="candidate-final-test",
            gateway_source_commit="a" * 40,
            backend_source_commit="b" * 40,
            backend_endpoint="https://sealed-backend.example/mcp",
            backend_mode="harness-backend-mode",
            backend_workspace_path=".",
            backend_workspace_root=".",
            catalog_lock_sha256=_sha("catalog-lock"),
            catalog_sha256=_sha("catalog"),
            policy_sha256=_sha("policy"),
            workspace_root_id="candidate-final-workspace",
            workspace_root="/sealed/workspace",
            worktree_branch="task/candidate-final",
            worktree_commit="a" * 40,
            server_name="coding-tools",
            server_version="test",
            protocol_version="2025-06-18",
            public_tool_count=21,
            task_id=self.task_id,
            gateway_project_id=self.project_id,
            execution_target_id=self.target_id,
            workspace_root_sha256=self.root_sha256,
            runtime_required_grants_sha256=self.grants_sha256,
            runtime_required_grants_count=self.grants_count,
        )
        self.plan = SimpleNamespace(
            candidate_id="candidate-final-test",
            plan_sha256=_sha("candidate-final-renewal-plan"),
            backend_source_commit=self.handoff.backend_source_commit,
            backend_endpoint=self.handoff.backend_endpoint,
            backend_mode=self.handoff.backend_mode,
            backend_workspace_path=self.handoff.backend_workspace_path,
            backend_workspace_root=self.handoff.backend_workspace_root,
            catalog_lock_sha256=self.handoff.catalog_lock_sha256,
            catalog_sha256=self.handoff.catalog_sha256,
            policy_sha256=self.handoff.policy_sha256,
            gateway_project_id=self.project_id,
            execution_target_id=self.target_id,
            workspace_root=self.handoff.workspace_root,
            workspace_root_id=self.handoff.workspace_root_id,
            gateway_source_commit="a" * 40,
            worktree_branch=self.handoff.worktree_branch,
            worktree_commit=self.handoff.worktree_commit,
            server_name=self.handoff.server_name,
            server_version=self.handoff.server_version,
            protocol_version=self.handoff.protocol_version,
            public_tool_count=self.handoff.public_tool_count,
        )
        self.family_id = str(
            uuid5(
                NAMESPACE_URL,
                "harness.gateway.final-handoff.bootstrap-family.v1:"
                + self.plan.plan_sha256
                + ":"
                + self.task_id,
            )
        )
        self.mode = "valid"
        self.provider_available = True
        self.apply_block_reason: ToolAuthorizationInternalReason | None = None
        self.actions: list[AuthorityAction] = []
        self.intents: list[object] = []
        self.requested_expiries: list[str | None] = []
        self.evaluations = 0
        self.expiry_observations = 0
        self.storage_initializes = 0
        self.presentation_inits: list[dict[str, object]] = []
        self.reset_lease(expires_in_seconds=3000)

    @property
    def now(self) -> str:
        return _timestamp(self.now_value)

    def reset_lease(self, *, expires_in_seconds: int) -> None:
        expiry = _timestamp(self.now_value + timedelta(seconds=expires_in_seconds))
        self.lease = _new_lease(
            binding=self.binding,
            grants=self.grants,
            family_id=self.family_id,
            version=2,
            issued_at=_timestamp(self.now_value - timedelta(seconds=60)),
            expires_at=expiry,
            previous_lease_sha256=_sha("old-lease"),
        )
        self.head = AuthorityHeadSnapshot(
            head_kind=AuthorityHeadKind.ACTIVE,
            selected_lease_version_id=self.lease.lease_version_id,
            selected_lease_sha256=self.lease.lease_sha256,
            selected_lease_version=self.lease.lease_version,
            head_ordinal=1,
            head_transition_id=str(uuid4()),
            head_transition_sha256=_sha("head-v2"),
        )

    def evaluation(self) -> AuthorityEvaluation | ToolAuthorizationBlock:
        self.evaluations += 1
        if self.mode == "expired":
            return ToolAuthorizationBlock(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                # The real evaluator normalizes elapsed active heads through
                # its non-effective/head path before the candidate records the
                # expiry observation.  The candidate must use the exact
                # sealed head, not infer authority from this public block.
                ToolAuthorizationInternalReason.MISSING_FAMILY_OR_HEAD,
            )
        return AuthorityEvaluation(
            binding=self.binding,
            lease=self.lease,
            head=self.head,
            authority_time=AuthorityTime(
                source_now=self.now,
                authority_time_high_water_before=self.now,
                effective_authority_at=self.now,
                authority_time_high_water_after=self.now,
                authority_time_version=1,
            ),
            required_grants=self.grants,
            effective_grants=self.grants,
        )

    def apply(self, action: AuthorityAction, requested_expiry: str | None) -> _Receipt:
        if not self.provider_available:
            raise RuntimeError("test provider unavailable")
        if action not in (AuthorityAction.RENEW, AuthorityAction.REISSUE):
            raise AssertionError("candidate attempted non-renewal authority action")
        if not isinstance(requested_expiry, str):
            raise AssertionError("candidate omitted sealed requested expiry")
        prior = self.lease
        prior_head = self.head
        self.actions.append(action)
        self.requested_expiries.append(requested_expiry)
        self.lease = _new_lease(
            binding=self.binding,
            grants=self.grants,
            family_id=self.family_id,
            version=prior.lease_version + 1,
            issued_at=self.now,
            expires_at=requested_expiry,
            previous_lease_sha256=prior.lease_sha256,
        )
        self.head = AuthorityHeadSnapshot(
            head_kind=AuthorityHeadKind.ACTIVE,
            selected_lease_version_id=self.lease.lease_version_id,
            selected_lease_sha256=self.lease.lease_sha256,
            selected_lease_version=self.lease.lease_version,
            head_ordinal=prior.lease_version,
            head_transition_id=str(uuid4()),
            head_transition_sha256=_sha("head-v" + str(self.lease.lease_version)),
        )
        self.mode = "valid"
        return _Receipt(
            action=action,
            binding=self.binding,
            grants=self.grants,
            family_id=self.family_id,
            expected_head_transition_sha256=prior_head.head_transition_sha256,
            old_lease_sha256=prior.lease_sha256,
            new_lease_sha256=self.lease.lease_sha256,
            prior_effective_grants=(self.grants if action is AuthorityAction.RENEW else ()),
        )

    def observe_expiry(self) -> _ExpiryObservation:
        prior_head = self.head
        expired_lease_sha256 = self.lease.lease_sha256
        self.expiry_observations += 1
        self.head = AuthorityHeadSnapshot(
            head_kind=AuthorityHeadKind.EXPIRED_OBSERVED,
            selected_lease_version_id=self.lease.lease_version_id,
            selected_lease_sha256=self.lease.lease_sha256,
            selected_lease_version=self.lease.lease_version,
            head_ordinal=self.head.head_ordinal + 1,
            head_transition_id=str(uuid4()),
            head_transition_sha256=_sha("expired-head-v" + str(self.lease.lease_version)),
        )
        return _ExpiryObservation(
            lease_family_id=self.family_id,
            expected_head=prior_head,
            expired_lease_sha256=expired_lease_sha256,
        )


class _FakeStorage:
    def __init__(self, state: _RenewalState) -> None:
        self._state = state

    def __enter__(self) -> "_FakeStorage":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def initialize(self) -> None:
        self._state.storage_initializes += 1

    def read_current_task_authority(
        self, binding: AuthorityBinding
    ) -> tuple[TaskCapabilityLease, AuthorityHeadSnapshot] | None:
        if binding != self._state.binding:
            raise AssertionError("candidate read authority with an unsealed binding")
        return self._state.lease, self._state.head


class _FakeAuthorityService:
    def __init__(self, state: _RenewalState, *args: object, **kwargs: object) -> None:
        self._state = state
        self.init_args = args
        self.init_kwargs = kwargs

    def evaluate_current_grants(self, **kwargs: object) -> AuthorityEvaluation | ToolAuthorizationBlock:
        if kwargs.get("operation_task_id") != self._state.task_id:
            raise AssertionError("candidate evaluated an unsealed task")
        if kwargs.get("required_grants") != self._state.grants:
            raise AssertionError("candidate evaluated mutable runtime grants")
        return self._state.evaluation()

    def apply_authority_change(self, presented_bytes: bytes, **kwargs: object) -> _Receipt:
        envelope = json.loads(presented_bytes.decode("utf-8"))
        action = AuthorityAction(envelope["action"])
        if self._state.apply_block_reason is not None:
            return ToolAuthorizationBlock(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                self._state.apply_block_reason,
            )  # type: ignore[return-value]
        return self._state.apply(action, kwargs.get("requested_lease_expires_at"))

    def observe_authority_expiry(self, binding: AuthorityBinding, **kwargs: object) -> _ExpiryObservation:
        if binding != self._state.binding:
            raise AssertionError("candidate observed expiry for an unsealed binding")
        return self._state.observe_expiry()


class _FakePresenter:
    def __init__(self, state: _RenewalState, **kwargs: object) -> None:
        self._state = state
        state.presentation_inits.append(dict(kwargs))

    def present_authority_change(self, intent: object) -> bytes:
        self._state.intents.append(intent)
        if not self._state.provider_available:
            raise RuntimeError("test presenter unavailable")
        grants = getattr(intent, "proposed_grants", None)
        canonical, _json, digest, count = task_capability_grant_facts(
            grants, require_nonempty=True
        )
        if canonical != self._state.grants:
            raise AssertionError("candidate attempted to change sealed grants")
        if digest != self._state.grants_sha256 or count != self._state.grants_count:
            raise AssertionError("candidate changed sealed grant facts")
        if getattr(intent, "binding", None) != self._state.binding:
            raise AssertionError("candidate attempted an unsealed binding")
        if getattr(intent, "lease_family_id", None) != self._state.family_id:
            raise AssertionError("candidate attempted an unsealed family")
        if getattr(intent, "expected_head_transition_sha256", None) != self._state.head.head_transition_sha256:
            raise AssertionError("candidate omitted exact current head")
        return json.dumps({"action": getattr(intent, "action").value}).encode("utf-8")


class _StopRenewalLoop(BaseException):
    """Stop a daemon-style loop without making its exception handler pass."""


class CandidateFinalAuthorityRenewalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = _load_candidate()

    def setUp(self) -> None:
        self.state = _RenewalState()
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database = Path(self.temporary_directory.name) / "candidate-final.sqlite3"
        self.runtime = SimpleNamespace(
            config=SimpleNamespace(
                database_path=self.database,
                project_id=self.state.project_id,
                task_id=self.state.task_id,
                workspace_root_id=self.state.handoff.workspace_root_id,
                workspace_root=Path(self.state.handoff.workspace_root),
            ),
            project=self.state.project,
            binding=self.state.binding,
            grants=self.state.grants,
            _authority_lock=threading.RLock(),
            _authority_provider_id="offline-provider",
            _authority_provider_key_id="offline-key-1",
            _authority_key=b"candidate-final-test-authority-key".ljust(32, b"!"),
            _principal_provider=SimpleNamespace(binding_for=lambda task_id: self._binding_for(task_id)),
            _authority_ready=False,
            _authority_last_result="",
            _authority_renewal_state="unknown",
        )
        self.patches = mock.patch.multiple(
            self.module,
            create=True,
            _binding=lambda: self.state.handoff,
            _handoff_plan=lambda: self.state.plan,
            _handoff_identity=lambda plan: (
                self.state.project,
                self.state.project_binding,
                self._binding_for,
            ),
            _runtime_grants=self._runtime_grants,
            SQLiteStorage=lambda _path: _FakeStorage(self.state),
            OfflineTrustedAuthorityProvider=lambda *args, **kwargs: object(),
            AuthorityService=lambda *args, **kwargs: _FakeAuthorityService(
                self.state, *args, **kwargs
            ),
            AuthorityReceipt=_Receipt,
            AuthorityExpiryObservation=_ExpiryObservation,
            _CandidateHandoffPresentationProducer=lambda **kwargs: _FakePresenter(
                self.state, **kwargs
            ),
        )
        self.patches.start()

    def tearDown(self) -> None:
        self.patches.stop()
        self.temporary_directory.cleanup()

    def _binding_for(self, task_id: str) -> AuthorityBinding:
        if task_id != self.state.task_id:
            raise AssertionError("candidate requested a non-handoff principal binding")
        return self.state.binding

    def _runtime_grants(
        self, *, task_id: str, project: object
    ) -> tuple[TaskCapabilityGrant, ...]:
        if task_id != self.state.task_id:
            raise RuntimeError("runtime task differs from handoff binding")
        if (
            getattr(project, "execution_target_id", None) != self.state.target_id
            or getattr(project, "workspace_root_sha256", None) != self.state.root_sha256
        ):
            raise RuntimeError("runtime project binding differs from handoff binding")
        return self.state.grants

    def _ensure(self) -> None:
        self.module._candidate_ensure_authority(self.runtime)

    def _assert_same_grant_facts(self, old: TaskCapabilityLease, new: TaskCapabilityLease) -> None:
        _old, _json, old_digest, old_count = task_capability_grant_facts(
            old.grants, require_nonempty=True
        )
        _new, _json, new_digest, new_count = task_capability_grant_facts(
            new.grants, require_nonempty=True
        )
        self.assertEqual(self.state.grants_sha256, old_digest)
        self.assertEqual(old_digest, new_digest)
        self.assertEqual(8, old_count)
        self.assertEqual(old_count, new_count)

    def test_valid_exact_lease_is_verified_without_a_lifecycle_write(self) -> None:
        self.state.reset_lease(expires_in_seconds=3000)

        self._ensure()

        self.assertTrue(self.runtime._authority_ready)
        self.assertEqual("sealed_verified", self.runtime._authority_last_result)
        self.assertEqual([], self.state.actions)
        self.assertGreaterEqual(self.state.storage_initializes, 1)

    def test_near_expiry_renews_only_the_exact_eight_grants(self) -> None:
        self.state.reset_lease(expires_in_seconds=1)
        old = self.state.lease

        self._ensure()

        self.assertEqual([AuthorityAction.RENEW], self.state.actions)
        self.assertTrue(self.runtime._authority_ready)
        self.assertEqual("sealed_renewed", self.runtime._authority_last_result)
        self.assertGreater(self.state.lease.lease_version, old.lease_version)
        self.assertNotEqual(old.expires_at, self.state.lease.expires_at)
        self._assert_same_grant_facts(old, self.state.lease)
        self.assertEqual(self.state.lease.expires_at, self.state.requested_expiries[-1])

    def test_expired_exact_lease_is_reissued_and_has_the_same_grant_facts(self) -> None:
        self.state.reset_lease(expires_in_seconds=-1)
        self.state.mode = "expired"
        old = self.state.lease

        self._ensure()

        self.assertEqual([AuthorityAction.REISSUE], self.state.actions)
        self.assertEqual(1, self.state.expiry_observations)
        self.assertTrue(self.runtime._authority_ready)
        self.assertEqual("sealed_reissued", self.runtime._authority_last_result)
        self.assertGreater(self.state.lease.lease_version, old.lease_version)
        self._assert_same_grant_facts(old, self.state.lease)
        requested = datetime.fromisoformat(self.state.requested_expiries[-1][:-1] + "+00:00")
        self.assertGreater(requested, self.state.now_value)

    def test_grant_and_all_binding_component_mismatches_never_write_authority(self) -> None:
        changed_grants = list(self.state.grants)
        changed_grants[0] = TaskCapabilityGrant(
            TaskCapability.TASK_WRITE,
            AuthorityResourceKind.OPERATION_TASK,
            operation_task_resource_sha256(self.state.task_id),
        )
        changed_grants = tuple(
            sorted(
                changed_grants,
                key=lambda grant: (
                    grant.capability.value,
                    grant.resource_kind.value,
                    grant.resource_identity_digest,
                ),
            )
        )
        changed_grants, _json, _digest, _count = task_capability_grant_facts(
            changed_grants, require_nonempty=True
        )
        variants: dict[str, object] = {
            "grant": lambda: setattr(self.runtime, "grants", changed_grants),
            "task": lambda: setattr(
                self.runtime,
                "binding",
                replace(self.state.binding, operation_task_id=str(uuid4())),
            ),
            "project": lambda: setattr(
                self.runtime, "binding", replace(self.state.binding, project_id="other-project")
            ),
            "principal": lambda: setattr(
                self.runtime,
                "binding",
                replace(self.state.binding, stable_principal_binding_id="other-principal"),
            ),
            "target": lambda: setattr(
                self.runtime,
                "project",
                SimpleNamespace(
                    project_id=self.state.project_id,
                    execution_target_id="other-target",
                    workspace_root_sha256=self.state.root_sha256,
                ),
            ),
            "root": lambda: setattr(
                self.runtime,
                "project",
                SimpleNamespace(
                    project_id=self.state.project_id,
                    execution_target_id=self.state.target_id,
                    workspace_root_sha256=_sha("other-root"),
                ),
            ),
        }
        for name, mutate in variants.items():
            with self.subTest(component=name):
                self.runtime.binding = self.state.binding
                self.runtime.project = self.state.project
                self.runtime.grants = self.state.grants
                self.state.actions.clear()
                mutate()
                with self.assertRaises(Exception):
                    self._ensure()
                self.assertEqual([], self.state.actions)

    def test_wrong_family_or_current_head_never_reissues(self) -> None:
        self.state.reset_lease(expires_in_seconds=-1)
        self.state.mode = "expired"
        original = self.state.lease
        wrong_family = str(uuid4())
        self.state.lease = _new_lease(
            binding=original.binding,
            grants=original.grants,
            family_id=wrong_family,
            version=original.lease_version,
            issued_at=original.issued_at,
            expires_at=original.expires_at,
            previous_lease_sha256=original.previous_lease_sha256,
        )
        self.state.head = replace(
            self.state.head,
            selected_lease_version_id=self.state.lease.lease_version_id,
            selected_lease_sha256=self.state.lease.lease_sha256,
        )
        with self.assertRaises(Exception):
            self._ensure()
        self.assertEqual([], self.state.actions)

        self.state.reset_lease(expires_in_seconds=-1)
        self.state.mode = "expired"
        self.state.head = replace(self.state.head, selected_lease_sha256=_sha("wrong-head"))
        with self.assertRaises(Exception):
            self._ensure()
        self.assertEqual([], self.state.actions)

    def test_persisted_lease_grant_drift_is_rejected_before_signer_or_write(self) -> None:
        changed_grants = list(self.state.grants)
        changed_grants[0] = TaskCapabilityGrant(
            TaskCapability.TASK_WRITE,
            AuthorityResourceKind.OPERATION_TASK,
            operation_task_resource_sha256(self.state.task_id),
        )
        changed_grants = tuple(
            sorted(
                changed_grants,
                key=lambda grant: (
                    grant.capability.value,
                    grant.resource_kind.value,
                    grant.resource_identity_digest,
                ),
            )
        )
        changed_grants, _json, _digest, changed_count = task_capability_grant_facts(
            changed_grants, require_nonempty=True
        )
        self.assertEqual(8, changed_count)
        old = self.state.lease
        self.state.lease = _new_lease(
            binding=self.state.binding,
            grants=changed_grants,
            family_id=self.state.family_id,
            version=old.lease_version,
            issued_at=old.issued_at,
            expires_at=old.expires_at,
            previous_lease_sha256=old.previous_lease_sha256,
        )
        self.state.head = replace(
            self.state.head,
            selected_lease_version_id=self.state.lease.lease_version_id,
            selected_lease_sha256=self.state.lease.lease_sha256,
        )

        with self.assertRaises(RuntimeError):
            self._ensure()

        self.assertEqual([], self.state.intents)
        self.assertEqual([], self.state.actions)

    def test_nonexpiry_lifecycle_block_never_observes_or_reissues(self) -> None:
        """Only an explicit elapsed-lease block permits the bounded retry."""

        self.state.reset_lease(expires_in_seconds=1)
        self.state.apply_block_reason = ToolAuthorizationInternalReason.AMBIGUOUS_HEAD

        with self.assertRaises(RuntimeError):
            self._ensure()

        self.assertEqual(1, len(self.state.intents))
        self.assertEqual([], self.state.actions)
        self.assertEqual(0, self.state.expiry_observations)
        self.assertFalse(self.runtime._authority_ready)

    def test_restart_reads_the_renewed_head_without_second_lifecycle_write(self) -> None:
        self.state.reset_lease(expires_in_seconds=1)
        self._ensure()
        self.assertEqual([AuthorityAction.RENEW], self.state.actions)

        restarted = SimpleNamespace(**vars(self.runtime))
        restarted._authority_lock = threading.RLock()
        restarted._authority_ready = False
        restarted._authority_last_result = ""
        restarted._authority_renewal_state = "unknown"
        self.module._candidate_ensure_authority(restarted)

        self.assertTrue(restarted._authority_ready)
        self.assertEqual("sealed_verified", restarted._authority_last_result)
        self.assertEqual([AuthorityAction.RENEW], self.state.actions)

    def test_provider_failure_marks_loop_failed_and_health_does_not_reverify_it_open(self) -> None:
        self.state.reset_lease(expires_in_seconds=1)
        self.state.provider_available = False
        sleeps = 0

        def stop_after_one_tick(_seconds: object) -> None:
            nonlocal sleeps
            sleeps += 1
            if sleeps > 1:
                raise _StopRenewalLoop()

        with mock.patch.object(self.module._RUNTIME.time, "sleep", stop_after_one_tick):
            with self.assertRaises(_StopRenewalLoop):
                self.module._candidate_authority_renewal_loop(self.runtime)

        self.assertFalse(self.runtime._authority_ready)
        self.assertEqual("sealed_renewal_failed", self.runtime._authority_last_result)
        self.assertEqual("failed", self.runtime._authority_renewal_state)
        before = self.state.evaluations
        health = self.module._candidate_health(self.runtime)
        self.assertFalse(health["authority_ready"])
        self.assertEqual("sealed_renewal_failed", health["authority_last_result"])
        self.assertEqual(before, self.state.evaluations)


class CandidateFinalAuthorityRenewalRealSQLiteTests(unittest.TestCase):
    """Real durable RENEW and expired-head REISSUE paths, without credentials."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.module = _load_candidate()

    def _runtime(self, state: _RenewalState, database: Path) -> object:
        return SimpleNamespace(
            config=SimpleNamespace(
                database_path=database,
                project_id=state.project_id,
                task_id=state.task_id,
                workspace_root_id=state.handoff.workspace_root_id,
                workspace_root=Path(state.handoff.workspace_root),
            ),
            project=state.project,
            binding=state.binding,
            grants=state.grants,
            _authority_lock=threading.RLock(),
            _authority_provider_id="offline-provider",
            _authority_provider_key_id="offline-key-1",
            _authority_key=b"candidate-final-test-authority-key".ljust(32, b"!"),
            _principal_provider=SimpleNamespace(
                binding_for=lambda task_id: self._binding_for(state, task_id)
            ),
            _authority_ready=False,
            _authority_last_result="",
            _authority_renewal_state="uninitialized",
        )

    @staticmethod
    def _binding_for(state: _RenewalState, task_id: str) -> AuthorityBinding:
        if task_id != state.task_id:
            raise RuntimeError("unexpected test task")
        return state.binding

    @staticmethod
    def _runtime_grants(
        state: _RenewalState, *, task_id: str, project: object
    ) -> tuple[TaskCapabilityGrant, ...]:
        if (
            task_id != state.task_id
            or getattr(project, "execution_target_id", None) != state.target_id
            or getattr(project, "workspace_root_sha256", None) != state.root_sha256
        ):
            raise RuntimeError("unexpected test sealed inputs")
        return state.grants

    def _issue_near_expiry_real_lease(
        self, state: _RenewalState, database: Path, key: bytes
    ) -> TaskCapabilityLease:
        """Create one real active eight-grant head that is safely near expiry."""

        storage = SQLiteStorage(database)
        try:
            storage.initialize()
            storage.create_task(
                TaskRecord(
                    task_id=state.task_id,
                    workspace_root=state.handoff.workspace_root,
                    title="Candidate Final renewal test",
                    objective="exercise sealed renewal",
                    parent_task_id=None,
                    status=TaskStatus.ACTIVE,
                    version=1,
                    created_at=state.now,
                    updated_at=state.now,
                ),
                event_id=str(uuid4()),
                event_type="test_task_created",
                actor="test",
                trace_id="test",
                payload_json="{}",
            )
            provider = OfflineTrustedAuthorityProvider(
                "offline-provider", {"offline-key-1": key}
            )
            authority = AuthorityService(
                storage,
                clock=lambda: state.now,
                authority_provider=provider,
                project_id=state.project_id,
                principal_binding_resolver=lambda task_id: self._binding_for(state, task_id),
            )
            presenter = self.module._CandidateHandoffPresentationProducer(
                candidate_id=state.plan.candidate_id,
                plan_sha256=state.plan.plan_sha256,
                provider_id="offline-provider",
                provider_key_id="offline-key-1",
                signing_key=key,
                project_binding=state.project_binding,
                trusted_clock=lambda: state.now,
            )
            presentation = presenter.present_authority_change(
                SimpleNamespace(
                    candidate_id=state.plan.candidate_id,
                    plan_sha256=state.plan.plan_sha256,
                    task_id=state.task_id,
                    binding=state.binding,
                    action=AuthorityAction.ISSUE,
                    lease_family_id=state.family_id,
                    expected_head_transition_sha256=EXPECTED_EMPTY_HEAD_SHA256,
                    proposed_grants=state.grants,
                    proposed_grants_sha256=state.grants_sha256,
                    proposed_grants_count=state.grants_count,
                )
            )
            result = authority.apply_authority_change(
                presentation,
                requested_lease_expires_at=_timestamp(
                    state.now_value + timedelta(seconds=1)
                ),
                actor="test",
                trace_id="test",
            )
            self.assertIsInstance(result, AuthorityReceipt)
            current = storage.read_current_task_authority(state.binding)
            self.assertIsNotNone(current)
            assert current is not None
            return current[0]
        finally:
            storage.close()

    def test_real_sqlite_offline_provider_and_presenter_renew_exact_eight_grants(self) -> None:
        state = _RenewalState()
        key = b"candidate-final-test-authority-key".ljust(32, b"!")
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "gateway.sqlite3"
            runtime = self._runtime(state, database)
            old = self._issue_near_expiry_real_lease(state, database, key)
            expected_renewed_expiry = _timestamp(
                state.now_value
                + timedelta(seconds=self.module.CANDIDATE_AUTHORITY_RENEWAL_LEASE_SECONDS)
            )
            with (
                mock.patch.object(self.module, "_binding", lambda: state.handoff),
                mock.patch.object(self.module, "_handoff_plan", lambda: state.plan),
                mock.patch.object(
                    self.module,
                    "_handoff_identity",
                    lambda _plan: (
                        state.project,
                        state.project_binding,
                        lambda task_id: self._binding_for(state, task_id),
                    ),
                ),
                mock.patch.object(
                    self.module,
                    "_runtime_grants",
                    lambda *, task_id, project: self._runtime_grants(
                        state, task_id=task_id, project=project
                    ),
                ),
                mock.patch.object(self.module._RUNTIME, "utc_timestamp", lambda: state.now),
            ):
                self.module._candidate_ensure_authority(runtime)
                self.assertTrue(runtime._authority_ready)
                self.assertEqual("sealed_renewed", runtime._authority_last_result)
                self.assertEqual("renewed", runtime._authority_renewal_state)
                # The original one-second lease has elapsed, but the renewed
                # durable head still verifies through the real health path.
                state.now_value += timedelta(seconds=2)
                health_after_original_expiry = self.module._candidate_health(runtime)

            self.assertTrue(runtime._authority_ready)
            self.assertTrue(health_after_original_expiry["authority_ready"])
            self.assertEqual("sealed_verified", health_after_original_expiry["authority_last_result"])
            storage = SQLiteStorage(database)
            try:
                storage.initialize()
                current = storage.read_current_task_authority(state.binding)
                self.assertIsNotNone(current)
                assert current is not None
                renewed, head = current
                self.assertEqual(AuthorityHeadKind.ACTIVE, head.head_kind)
                self.assertGreater(renewed.lease_version, old.lease_version)
                _old, _json, old_digest, old_count = task_capability_grant_facts(
                    old.grants, require_nonempty=True
                )
                _new, _json, new_digest, new_count = task_capability_grant_facts(
                    renewed.grants, require_nonempty=True
                )
                self.assertEqual(old_digest, new_digest)
                self.assertEqual(8, old_count)
                self.assertEqual(old_count, new_count)
                self.assertEqual(expected_renewed_expiry, renewed.expires_at)
            finally:
                storage.close()

    def test_real_sqlite_expired_active_head_is_observed_then_reissued_exactly(self) -> None:
        """Exercise the production-normalized expired-head recovery route."""

        state = _RenewalState()
        key = b"candidate-final-test-authority-key".ljust(32, b"!")
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "gateway.sqlite3"
            runtime = self._runtime(state, database)
            old = self._issue_near_expiry_real_lease(state, database, key)
            # The first lease was issued for one second; now it is an elapsed
            # *active* head, so the candidate must persist expiry observation
            # before using REISSUE against its new exact transition head.
            state.now_value += timedelta(seconds=2)
            expected_expiry = _timestamp(
                state.now_value
                + timedelta(seconds=self.module.CANDIDATE_AUTHORITY_RENEWAL_LEASE_SECONDS)
            )
            with (
                mock.patch.object(self.module, "_binding", lambda: state.handoff),
                mock.patch.object(self.module, "_handoff_plan", lambda: state.plan),
                mock.patch.object(
                    self.module,
                    "_handoff_identity",
                    lambda _plan: (
                        state.project,
                        state.project_binding,
                        lambda task_id: self._binding_for(state, task_id),
                    ),
                ),
                mock.patch.object(
                    self.module,
                    "_runtime_grants",
                    lambda *, task_id, project: self._runtime_grants(
                        state, task_id=task_id, project=project
                    ),
                ),
                mock.patch.object(self.module._RUNTIME, "utc_timestamp", lambda: state.now),
            ):
                self.module._candidate_ensure_authority(runtime)

            self.assertTrue(runtime._authority_ready)
            self.assertEqual("sealed_reissued", runtime._authority_last_result)
            self.assertEqual("reissued", runtime._authority_renewal_state)
            storage = SQLiteStorage(database)
            try:
                storage.initialize()
                current = storage.read_current_task_authority(state.binding)
                self.assertIsNotNone(current)
                assert current is not None
                recovered, head = current
                self.assertEqual(AuthorityHeadKind.ACTIVE, head.head_kind)
                self.assertGreater(recovered.lease_version, old.lease_version)
                # ISSUE (ordinal 0), OBSERVE_EXPIRY, then REISSUE gives the
                # recovered active head a strictly later durable transition.
                self.assertGreaterEqual(head.head_ordinal, 2)
                self.assertEqual(expected_expiry, recovered.expires_at)
                _old, _json, old_digest, old_count = task_capability_grant_facts(
                    old.grants, require_nonempty=True
                )
                _new, _json, new_digest, new_count = task_capability_grant_facts(
                    recovered.grants, require_nonempty=True
                )
                self.assertEqual(old_digest, new_digest)
                self.assertEqual(8, old_count)
                self.assertEqual(old_count, new_count)
            finally:
                storage.close()


class CandidateFinalMTLSRuntimeTests(unittest.TestCase):
    """Exercise the Candidate-Final expiry projection over a stub sidecar."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.module = _load_candidate()

    def _runtime(self) -> object:
        return SimpleNamespace(
            _authority_lock=threading.RLock(),
            _authority_ready=True,
            _authority_last_result="sealed_verified",
            _authority_renewal_state="verified",
        )

    def test_sidecar_snapshot_is_capped_at_the_sealed_real_expiry(self) -> None:
        with (
            mock.patch.dict(
                os.environ, {"INTROSPECTION_MTLS_NOT_AFTER_EPOCH": "1600"}, clear=False
            ),
            mock.patch.object(self.module.time, "time", return_value=1000.0),
            mock.patch.object(self.module.time, "monotonic", return_value=25.0),
        ):
            server, introspector = self.module._candidate_start_introspection_sidecar(
                object(), object()
            )
        snapshot = introspector._credential_provider.get_snapshot()
        self.assertIs(server, self.module._RUNTIME.LAST_SERVER)
        self.assertEqual(2, snapshot.generation)
        self.assertEqual(625.0, snapshot.expires_at_monotonic)

    def test_expired_or_invalid_expiry_fails_sidecar_start_and_closes_listener(self) -> None:
        for raw in ("1000", "not-an-epoch"):
            with self.subTest(raw=raw):
                with (
                    mock.patch.dict(
                        os.environ, {"INTROSPECTION_MTLS_NOT_AFTER_EPOCH": raw}, clear=False
                    ),
                    mock.patch.object(self.module.time, "time", return_value=1000.0),
                ):
                    with self.assertRaisesRegex(RuntimeError, "sidecar initialization failed"):
                        self.module._candidate_start_introspection_sidecar(object(), object())
                    server = self.module._RUNTIME.LAST_SERVER
                    self.assertEqual(1, server.shutdown_calls)
                    self.assertEqual(1, server.close_calls)

    def test_health_projects_valid_expiring_expired_and_invalid_without_paths(self) -> None:
        cases = (
            (
                str(1000 + self.module.INTROSPECTION_MTLS_EXPIRING_SOON_SECONDS + 1),
                "valid",
                "ok",
            ),
            ("1100", "expiring_soon", "degraded"),
            ("1000", "expired", "degraded"),
            ("invalid", "invalid", "degraded"),
        )
        for raw, expected_state, expected_status in cases:
            with self.subTest(raw=raw):
                with (
                    mock.patch.dict(
                        os.environ, {"INTROSPECTION_MTLS_NOT_AFTER_EPOCH": raw}, clear=False
                    ),
                    mock.patch.object(self.module.time, "time", return_value=1000.0),
                    mock.patch.object(self.module, "_candidate_verify_authority"),
                ):
                    health = self.module._candidate_health(self._runtime())
            self.assertEqual(expected_state, health["introspection_mtls_state"])
            self.assertEqual(expected_status, health["status"])
            self.assertIsInstance(health["introspection_mtls_expires_in_seconds"], int)
            self.assertNotIn("key", " ".join(health).lower())


class CandidateFinalAuthorityRenewalStorageTests(unittest.TestCase):
    def test_sqlite_initialization_has_quick_check_foreign_keys_and_wal(self) -> None:
        """Exercise the same SQLite durable prerequisites without any gateway key."""

        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "gateway.sqlite3"
            storage = SQLiteStorage(database)
            try:
                storage.initialize()
            finally:
                storage.close()
            connection = sqlite3.connect(database)
            try:
                self.assertEqual([("ok",)], connection.execute("PRAGMA quick_check").fetchall())
                self.assertEqual([], connection.execute("PRAGMA foreign_key_check").fetchall())
                self.assertEqual(
                    "wal", connection.execute("PRAGMA journal_mode").fetchone()[0].lower()
                )
            finally:
                connection.close()


if __name__ == "__main__":
    unittest.main()
