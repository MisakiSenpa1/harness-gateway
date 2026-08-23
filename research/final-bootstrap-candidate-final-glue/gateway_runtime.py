"""Sealed Candidate-Final composition for the E4 bootstrap handoff.

This deployment-only module is deliberately separate from the ordinary
``harness_gateway`` import surface.  It imports the retained E3 transport shell
only after the launcher has placed the exact final source archive first on
``PYTHONPATH``.  The candidate has four fixed properties:

* its observed catalog lock is the regenerated ``3cae...`` lock, with no
  predecessor-policy rebinding;
* its Coding Tools client is the Candidate-only literal loopback client;
* its one task and eight runtime grants already exist in SQLite; and
* startup and its bounded loop verify, renew, or reissue only that exact
  sealed lease family and exact eight-grant tuple.  They never create a task,
  transition a task, issue a new family, or expand a grant.

The handoff binding is a non-secret canonical deployment artifact emitted by
the finite provisioner.  It is not a public Gateway input.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable
from uuid import NAMESPACE_URL, uuid4, uuid5

from handoff_binding import (
    HandoffBinding,
    HandoffBindingError,
    load_handoff_binding,
    verify_deployed_workspace,
)

from candidate_loopback_backend import (
    candidate_manifest_client_factory,
    install_candidate_loopback_route,
)

from harness_gateway.authority import AuthorityEvaluation, AuthorityService, OfflineTrustedAuthorityProvider
from harness_gateway.core.contracts import (
    AuthorityAction,
    AuthorityHeadKind,
    AuthorityReceipt,
    AuthorityResourceKind,
    ProjectAuthorityBinding,
    TaskCapability,
    TaskCapabilityGrant,
    TaskNotFoundError,
    TaskStatus,
    ToolAuthorizationBlock,
    ToolAuthorizationInternalReason,
    authority_evidence_id_sha256,
    compute_project_task_create_grant_evidence_id_sha256,
    execution_target_resource_sha256,
    operation_task_resource_sha256,
    task_capability_grant_facts,
)
from harness_gateway.ingress import (
    DownstreamOAuthClientRegistration,
    DownstreamOAuthRegistry,
    DownstreamOAuthRegistryStorageError,
    DownstreamOAuthRegistryValidationError,
)
from harness_gateway.ingress import mcp_sdk as _MCP_SDK
from harness_gateway.storage import SQLiteStorage


ROOT = Path(__file__).resolve().parent
SOURCE_ROOT = ROOT / "source"
BINDING_PATH = ROOT / "handoff-binding.json"
SOURCE_COMMIT_PATH = SOURCE_ROOT / "SOURCE_COMMIT"
CATALOG_LOCK_PATH = ROOT / "catalog" / "coding-tools-vps.catalog.observed.json"
PRESERVED_RUNTIME_PATH = ROOT.parent / "gateway_runtime.py"

EXPECTED_POLICY_SHA256 = "e90990495c17e7a460b42b03285baef6e1e5651181b5d44477df30a5d0cbf717"
EXPECTED_CATALOG_LOCK_SHA256 = "3cae38c561667c194f1be4575636e0463562b899277ecd1d286721c2dc15cab3"
EXPECTED_CATALOG_SHA256 = "82613e68636da2669b2fd4398440ce1a5c211282aec5696d80ae865661c285c8"
EXPECTED_PUBLIC_TOOL_COUNT = 21
EXPECTED_RUNTIME_GRANTS_COUNT = 8
PUBLIC_ORIGIN = "https://harness.oceanode.space"
HANDOFF_PLAN_PATH = ROOT / "handoff-plan.json"

# These values are candidate constants, rather than inherited runtime
# configuration.  The loop is deliberately more frequent than the threshold,
# and a renewed lease remains strictly below the authority contract's maximum
# lifetime.  No OAuth scope, catalog result, caller input, or runtime argument
# participates in either value.
CANDIDATE_AUTHORITY_RENEWAL_INTERVAL_SECONDS = 300
CANDIDATE_AUTHORITY_RENEWAL_THRESHOLD_SECONDS = 900
CANDIDATE_AUTHORITY_RENEWAL_LEASE_SECONDS = 3300
INTROSPECTION_MTLS_EXPIRING_SOON_SECONDS = 7 * 24 * 60 * 60
INTROSPECTION_MTLS_MAX_VALIDITY_SECONDS = 367 * 24 * 60 * 60

if not (
    0
    < CANDIDATE_AUTHORITY_RENEWAL_INTERVAL_SECONDS
    < CANDIDATE_AUTHORITY_RENEWAL_THRESHOLD_SECONDS
    < CANDIDATE_AUTHORITY_RENEWAL_LEASE_SECONDS
    < 3600
):
    raise RuntimeError("candidate authority renewal bounds are invalid")


def _candidate_mtls_remaining_seconds() -> int:
    """Read only the validated non-secret expiry sealed by the launcher."""

    raw = os.environ.get("INTROSPECTION_MTLS_NOT_AFTER_EPOCH")
    if raw is None or not raw.isascii() or not raw.isdecimal():
        raise RuntimeError("Candidate-Final mTLS expiry is unavailable")
    expires_at = int(raw)
    remaining = expires_at - int(time.time())
    if expires_at <= 0 or remaining > INTROSPECTION_MTLS_MAX_VALIDITY_SECONDS:
        raise RuntimeError("Candidate-Final mTLS expiry is invalid")
    return max(0, remaining)


def _candidate_mtls_health() -> dict[str, int | str]:
    """Project mTLS validity without exposing a certificate or a path."""

    try:
        remaining = _candidate_mtls_remaining_seconds()
    except RuntimeError:
        return {
            "introspection_mtls_state": "invalid",
            "introspection_mtls_expires_in_seconds": 0,
        }
    if remaining == 0:
        state = "expired"
    elif remaining <= INTROSPECTION_MTLS_EXPIRING_SOON_SECONDS:
        state = "expiring_soon"
    else:
        state = "valid"
    return {
        "introspection_mtls_state": state,
        "introspection_mtls_expires_in_seconds": remaining,
    }

_CANDIDATE_SUPPORTED_SCOPES = (
    "coding.mutate",
    "coding.read",
    "coding.session",
    "harness.read",
    "harness.task.create",
    "harness.write",
)


def _candidate_scope_tuple(value: str) -> tuple[str, ...]:
    """Parse one explicit Candidate-Final OAuth scope set fail-closed.

    These six names are the exact union already published by the frozen E4
    descriptors: the Coding Tools scopes plus the two Gateway-local write
    scopes.  OAuth scopes remain ingress claims only; they neither create nor
    expand task capability authority.
    """

    scopes = tuple(sorted(value.split(" ")))
    if (
        not scopes
        or len(set(scopes)) != len(scopes)
        or not set(scopes).issubset(_CANDIDATE_SUPPORTED_SCOPES)
    ):
        raise _RUNTIME.OAuthError("invalid_scope", 400)
    return scopes


def _load_preserved_runtime() -> Any:
    if not PRESERVED_RUNTIME_PATH.is_file():
        raise RuntimeError("preserved Gateway runtime is unavailable")
    spec = importlib.util.spec_from_file_location(
        "_harness_gateway_candidate_final_preserved_runtime", PRESERVED_RUNTIME_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("preserved Gateway runtime cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_RUNTIME = _load_preserved_runtime()
_BINDING_LOCK = threading.Lock()
_BINDING: HandoffBinding | None = None
_LOOPBACK_RESTORER: Callable[[], None] | None = None


class _CandidateDownstreamTokenStore(_RUNTIME.DownstreamTokenStore):
    """Read the original scope tuple of one still-valid refresh grant."""

    def refresh_scopes(self, refresh: str) -> tuple[str, ...]:
        digest = _RUNTIME._token_digest(refresh)
        now = int(_RUNTIME.time.time())
        with self._lock:
            self._prune(now)
            record = self._refresh.get(digest)
            if record is None:
                raise _RUNTIME.OAuthError("invalid_grant", 400)
            return record.scopes


def _source_commit() -> str:
    try:
        value = SOURCE_COMMIT_PATH.read_text(encoding="ascii").strip()
    except OSError as exc:
        raise RuntimeError("final source archive commit marker is unavailable") from exc
    if re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise RuntimeError("final source archive commit marker is invalid")
    return value


def _binding() -> HandoffBinding:
    """Load one fixed binding and re-check its materialized source/worktree."""

    global _BINDING
    with _BINDING_LOCK:
        if _BINDING is None:
            if not (SOURCE_ROOT / "src" / "harness_gateway" / "__init__.py").is_file():
                raise RuntimeError("final source archive layout is unavailable")
            try:
                loaded = load_handoff_binding(BINDING_PATH)
                verify_deployed_workspace(loaded)
            except HandoffBindingError as exc:
                raise RuntimeError("sealed handoff binding verification failed") from exc
            if (
                loaded.candidate_id != ROOT.name
                or ROOT.name != "candidate-final-" + loaded.gateway_source_commit[:7]
                or loaded.gateway_source_commit != _source_commit()
                or loaded.policy_sha256 != EXPECTED_POLICY_SHA256
                or loaded.catalog_lock_sha256 != EXPECTED_CATALOG_LOCK_SHA256
                or loaded.catalog_sha256 != EXPECTED_CATALOG_SHA256
                or loaded.public_tool_count != EXPECTED_PUBLIC_TOOL_COUNT
                or loaded.runtime_required_grants_count != EXPECTED_RUNTIME_GRANTS_COUNT
            ):
                raise RuntimeError("sealed handoff binding differs from final candidate")
            _BINDING = loaded
        return _BINDING


def _verify_catalog_lock(binding: HandoffBinding) -> None:
    try:
        raw = CATALOG_LOCK_PATH.read_bytes()
    except OSError as exc:
        raise RuntimeError("regenerated observed catalog lock is unavailable") from exc
    if hashlib.sha256(raw).hexdigest() != EXPECTED_CATALOG_LOCK_SHA256:
        raise RuntimeError("regenerated observed catalog lock digest differs")
    if binding.catalog_lock_sha256 != EXPECTED_CATALOG_LOCK_SHA256:
        raise RuntimeError("handoff binding catalog lock differs")


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _canonical_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _parse_timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise RuntimeError(field + " is not a canonical UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise RuntimeError(field + " is not a canonical UTC timestamp") from exc
    if _canonical_timestamp(parsed) != value:
        raise RuntimeError(field + " is not a canonical UTC timestamp")
    return parsed


def _runtime_grants(
    *, task_id: str, project: object
) -> tuple[TaskCapabilityGrant, ...]:
    """Return only the sealed final eight-grant runtime set.

    The ninth ``harness.task.write`` bootstrap grant is intentionally absent.
    This function does not read mutable active-wrapper state and therefore
    cannot turn a catalog change into an authority expansion.
    """

    binding = _binding()
    if task_id != binding.task_id:
        raise RuntimeError("runtime task differs from handoff binding")
    target = getattr(project, "execution_target_id", None)
    root_digest = getattr(project, "workspace_root_sha256", None)
    if target != binding.execution_target_id or root_digest != binding.workspace_root_sha256:
        raise RuntimeError("runtime project binding differs from handoff binding")
    task_digest = operation_task_resource_sha256(task_id)
    target_digest = execution_target_resource_sha256(binding.execution_target_id)
    grants = {
        TaskCapabilityGrant(
            TaskCapability.TASK_READ,
            AuthorityResourceKind.OPERATION_TASK,
            task_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.WORKSPACE_READ,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.WORKSPACE_WRITE,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.GIT_READ,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.PROCESS_EXEC,
            AuthorityResourceKind.EXECUTION_TARGET,
            target_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.PROCESS_EXEC,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.PROCESS_SESSION,
            AuthorityResourceKind.EXECUTION_TARGET,
            target_digest,
        ),
        TaskCapabilityGrant(
            TaskCapability.PROCESS_SESSION,
            AuthorityResourceKind.WORKSPACE_ROOT,
            root_digest,
        ),
    }
    canonical, _json, digest, count = task_capability_grant_facts(
        tuple(
            sorted(
                grants,
                key=lambda grant: (
                    grant.capability.value,
                    grant.resource_kind.value,
                    grant.resource_identity_digest,
                ),
            )
        ),
        require_nonempty=True,
    )
    if (
        count != EXPECTED_RUNTIME_GRANTS_COUNT
        or digest != binding.runtime_required_grants_sha256
        or count != binding.runtime_required_grants_count
    ):
        raise RuntimeError("sealed runtime grant set differs")
    return canonical


class _CandidateOAuthBroker(_RUNTIME.OAuthBroker):
    """Persist only durable downstream DCR metadata in the copied SQLite DB."""

    def __init__(self, config: object, outbound_bearer: object, downstream_tokens: object) -> None:
        super().__init__(config, outbound_bearer, downstream_tokens)
        self._registrations = DownstreamOAuthRegistry(config.database_path)

    def register(self, value: dict[str, object]) -> dict[str, object]:
        with self._lock:
            prior_redirects = self._registered_redirects
            self._registered_redirects = set()
            try:
                validated = super().register(value)
            finally:
                self._registered_redirects = prior_redirects
        try:
            redirects = validated["redirect_uris"]
            grant_types = validated["grant_types"]
            response_types = validated["response_types"]
            client_id = validated["client_id"]
            client_name = validated["client_name"]
            issued_at = validated["client_id_issued_at"]
            if (
                not isinstance(redirects, list)
                or not isinstance(grant_types, list)
                or not isinstance(response_types, list)
                or not isinstance(client_id, str)
                or not isinstance(client_name, str)
                or type(issued_at) is not int
            ):
                raise DownstreamOAuthRegistryValidationError(
                    "retained DCR parser result is invalid"
                )
            stored = self._registrations.register(
                DownstreamOAuthClientRegistration(
                    client_id=client_id,
                    redirect_uris=tuple(redirects),
                    grant_types=tuple(grant_types),
                    response_types=tuple(response_types),
                    token_endpoint_auth_method="none",
                    client_name=client_name,
                    created_at=issued_at,
                )
            )
        except DownstreamOAuthRegistryValidationError as exc:
            raise _RUNTIME.OAuthError("invalid_client_metadata", 400) from exc
        except DownstreamOAuthRegistryStorageError as exc:
            raise _RUNTIME.OAuthError("temporarily_unavailable", 503) from exc
        return {
            "client_id": stored.client_id,
            "client_id_issued_at": stored.created_at,
            "client_name": stored.client_name,
            "grant_types": list(stored.grant_types),
            "redirect_uris": list(stored.redirect_uris),
            "response_types": list(stored.response_types),
            "token_endpoint_auth_method": stored.token_endpoint_auth_method,
        }

    def begin_authorization(self, values: dict[str, list[str]]) -> str:
        redirect_uri = self._valid_redirect_uri(_RUNTIME._single(values, "redirect_uri"))
        try:
            registered = self._registrations.is_registered_redirect(
                _RUNTIME.DOWNSTREAM_CLIENT_ID, redirect_uri
            )
        except DownstreamOAuthRegistryStorageError as exc:
            raise _RUNTIME.OAuthError("temporarily_unavailable", 503) from exc
        if not registered:
            raise _RUNTIME.OAuthError("invalid_request", 400)
        with self._lock:
            prior_redirects = self._registered_redirects
            self._registered_redirects = {redirect_uri}
            try:
                if "scope" in values:
                    scopes = _candidate_scope_tuple(
                        _RUNTIME._single(values, "scope", required=False)
                    )
                    values = {**values, "scope": [" ".join(scopes)]}
                return super().begin_authorization(values)
            finally:
                self._registered_redirects = prior_redirects

    def token(self, values: dict[str, list[str]]) -> dict[str, object]:
        if _RUNTIME._single(values, "client_id") != _RUNTIME.DOWNSTREAM_CLIENT_ID:
            raise _RUNTIME.OAuthError("invalid_client", 401)
        resource = _RUNTIME._single(values, "resource", required=False)
        if resource and resource != self._config.audience:
            raise _RUNTIME.OAuthError("invalid_target", 400)
        if _RUNTIME._single(values, "grant_type") != "refresh_token":
            return super().token(values)
        refresh = _RUNTIME._single(values, "refresh_token")
        if "scope" in values:
            scopes = _candidate_scope_tuple(
                _RUNTIME._single(values, "scope", required=False)
            )
        else:
            if not isinstance(self._downstream_tokens, _CandidateDownstreamTokenStore):
                raise RuntimeError("Candidate-Final refresh token store differs")
            scopes = self._downstream_tokens.refresh_scopes(refresh)
        self._ensure_upstream_fresh()
        return self._downstream_tokens.rotate(refresh, scopes)


class _CandidateCodingToolsAdapter(_RUNTIME.CodingToolsAdapter):
    """Force the sealed loopback factory at the one candidate composition seam."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        kwargs["client_factory"] = candidate_manifest_client_factory
        kwargs["enable_e4_apply_patch"] = True
        kwargs["enable_e4_session_tools"] = True
        super().__init__(*args, **kwargs)


_original_runtime_config_from_env = _RUNTIME.RuntimeConfig.from_env.__func__


def _candidate_runtime_config_from_env(cls: type[object]) -> object:
    global _LOOPBACK_RESTORER
    binding = _binding()
    _verify_catalog_lock(binding)
    if _LOOPBACK_RESTORER is None:
        _LOOPBACK_RESTORER = install_candidate_loopback_route()
    configuration = _original_runtime_config_from_env(cls)
    expected_environment = binding.runtime_environment()
    expected_database = (ROOT / "data" / "gateway.sqlite3").resolve()
    if (
        configuration.public_origin != PUBLIC_ORIGIN
        or configuration.mcp_path != "/mcp"
        or configuration.database_path != expected_database
        or configuration.catalog_lock_path != CATALOG_LOCK_PATH.resolve()
        or configuration.project_id != expected_environment["GATEWAY_PROJECT_ID"]
        or configuration.task_id != expected_environment["GATEWAY_TASK_ID"]
        or configuration.workspace_root_id
        != expected_environment["GATEWAY_WORKSPACE_ROOT_ID"]
        or configuration.workspace_root != Path(expected_environment["WORKSPACE_ROOT"])
        or configuration.oauth_subject != "chatgpt-developer-mode"
    ):
        raise RuntimeError("runtime environment differs from sealed handoff binding")
    if not configuration.workspace_root.is_dir() or not configuration.database_path.is_file():
        raise RuntimeError("preprovisioned candidate state is unavailable")
    return configuration


def _candidate_initialize_task(self: object) -> None:
    """Verify the one already-created active task; never create or transition it."""

    binding = _binding()
    with SQLiteStorage(self.config.database_path) as storage:
        storage.initialize()
        try:
            task = storage.get_task(binding.task_id)
        except TaskNotFoundError as exc:
            raise RuntimeError("preprovisioned handoff task is unavailable") from exc
    if (
        task.workspace_root != binding.workspace_root
        or task.status is not TaskStatus.ACTIVE
        or task.version != binding.task_version
    ):
        raise RuntimeError("preprovisioned handoff task differs")


def _candidate_assert_plan_matches_binding(plan: object, binding: HandoffBinding) -> None:
    """Reject a serving plan that differs from its sealed handoff binding."""

    pairs = (
        ("candidate", getattr(plan, "candidate_id", None), binding.candidate_id),
        ("source", getattr(plan, "gateway_source_commit", None), binding.gateway_source_commit),
        ("backend source", getattr(plan, "backend_source_commit", None), binding.backend_source_commit),
        ("backend endpoint", getattr(plan, "backend_endpoint", None), binding.backend_endpoint),
        ("backend mode", getattr(plan, "backend_mode", None), binding.backend_mode),
        ("backend workspace path", getattr(plan, "backend_workspace_path", None), binding.backend_workspace_path),
        ("backend workspace", getattr(plan, "backend_workspace_root", None), binding.backend_workspace_root),
        ("catalog lock", getattr(plan, "catalog_lock_sha256", None), binding.catalog_lock_sha256),
        ("catalog", getattr(plan, "catalog_sha256", None), binding.catalog_sha256),
        ("policy", getattr(plan, "policy_sha256", None), binding.policy_sha256),
        ("target", getattr(plan, "execution_target_id", None), binding.execution_target_id),
        ("project", getattr(plan, "gateway_project_id", None), binding.gateway_project_id),
        ("workspace id", getattr(plan, "workspace_root_id", None), binding.workspace_root_id),
        ("workspace", getattr(plan, "workspace_root", None), binding.workspace_root),
        ("worktree branch", getattr(plan, "worktree_branch", None), binding.worktree_branch),
        ("worktree commit", getattr(plan, "worktree_commit", None), binding.worktree_commit),
        ("server name", getattr(plan, "server_name", None), binding.server_name),
        ("server version", getattr(plan, "server_version", None), binding.server_version),
        ("protocol", getattr(plan, "protocol_version", None), binding.protocol_version),
        ("public tool count", getattr(plan, "public_tool_count", None), binding.public_tool_count),
    )
    if any(observed != expected for _name, observed, expected in pairs):
        raise RuntimeError("sealed handoff plan differs from runtime binding")


def _candidate_sealed_family_id(plan: object, binding: HandoffBinding) -> str:
    """Derive the one preprovisioned handoff family without consulting state."""

    plan_sha256 = getattr(plan, "plan_sha256", None)
    if not isinstance(plan_sha256, str) or len(plan_sha256) != 64:
        raise RuntimeError("sealed handoff plan digest is unavailable")
    return str(
        uuid5(
            NAMESPACE_URL,
            "harness.gateway.final-handoff.bootstrap-family.v1:"
            + plan_sha256
            + ":"
            + binding.task_id,
        )
    )


def _candidate_sealed_runtime_context(self: object) -> SimpleNamespace:
    """Reconstruct only the candidate's immutable renewal inputs.

    The family, binding, and grant tuple come from the sealed handoff plan and
    binding.  In particular, this function never consults OAuth, the catalog,
    caller arguments, or active wrapper/tool state when deciding authority.
    """

    handoff_binding = _binding()
    plan = _handoff_plan()
    _candidate_assert_plan_matches_binding(plan, handoff_binding)
    project, project_binding, binding_for_task = _handoff_identity(plan)
    sealed_binding = binding_for_task(handoff_binding.task_id)
    if (
        sealed_binding.project_id != handoff_binding.gateway_project_id
        or sealed_binding.operation_task_id != handoff_binding.task_id
        or sealed_binding.execution_target_id != handoff_binding.execution_target_id
        or sealed_binding.workspace_root_sha256 != handoff_binding.workspace_root_sha256
        or project_binding.project_id != sealed_binding.project_id
        or project_binding.stable_principal_binding_id
        != sealed_binding.stable_principal_binding_id
        or project_binding.principal_binding_hmac_key_id
        != sealed_binding.principal_binding_hmac_key_id
        or project_binding.execution_target_id != sealed_binding.execution_target_id
        or project_binding.workspace_root_sha256 != sealed_binding.workspace_root_sha256
    ):
        raise RuntimeError("sealed authority binding differs")

    configuration = getattr(self, "config", None)
    runtime_project = getattr(self, "project", None)
    resolver = getattr(getattr(self, "_principal_provider", None), "binding_for", None)
    if (
        getattr(configuration, "project_id", None) != handoff_binding.gateway_project_id
        or getattr(configuration, "task_id", None) != handoff_binding.task_id
        or getattr(configuration, "workspace_root_id", None)
        != handoff_binding.workspace_root_id
        or getattr(configuration, "workspace_root", None) != Path(handoff_binding.workspace_root)
        or getattr(runtime_project, "project_id", None) != handoff_binding.gateway_project_id
        or getattr(runtime_project, "execution_target_id", None)
        != handoff_binding.execution_target_id
        or getattr(runtime_project, "workspace_root_id", None)
        != handoff_binding.workspace_root_id
        or getattr(runtime_project, "workspace_root", None)
        != handoff_binding.workspace_root
        or getattr(runtime_project, "workspace_root_sha256", None)
        != handoff_binding.workspace_root_sha256
        or not callable(resolver)
        or resolver(handoff_binding.task_id) != sealed_binding
        or getattr(self, "binding", None) != sealed_binding
    ):
        raise RuntimeError("runtime authority binding differs from sealed handoff")

    sealed_grants = _runtime_grants(task_id=handoff_binding.task_id, project=project)
    _canonical, _json, grants_sha256, grants_count = task_capability_grant_facts(
        sealed_grants, require_nonempty=True
    )
    if (
        getattr(self, "grants", None) != sealed_grants
        or grants_sha256 != handoff_binding.runtime_required_grants_sha256
        or grants_count != EXPECTED_RUNTIME_GRANTS_COUNT
        or grants_count != handoff_binding.runtime_required_grants_count
    ):
        raise RuntimeError("runtime grant tuple differs from sealed handoff")
    return SimpleNamespace(
        handoff_binding=handoff_binding,
        plan=plan,
        project_binding=project_binding,
        binding=sealed_binding,
        grants=sealed_grants,
        grants_sha256=grants_sha256,
        grants_count=grants_count,
        family_id=_candidate_sealed_family_id(plan, handoff_binding),
    )


def _candidate_validate_current_authority(
    context: SimpleNamespace, lease: object, head: object
) -> None:
    """Require the exact selected lease/head before a renewal can be proposed."""

    _canonical, _json, grants_sha256, grants_count = task_capability_grant_facts(
        getattr(lease, "grants", ()), require_nonempty=True
    )
    if (
        getattr(lease, "binding", None) != context.binding
        or getattr(lease, "lease_family_id", None) != context.family_id
        or getattr(lease, "grants", None) != context.grants
        or grants_sha256 != context.grants_sha256
        or grants_count != context.grants_count
        or getattr(head, "head_kind", None)
        not in {AuthorityHeadKind.ACTIVE, AuthorityHeadKind.EXPIRED_OBSERVED}
        or getattr(head, "selected_lease_version_id", None)
        != getattr(lease, "lease_version_id", None)
        or getattr(head, "selected_lease_sha256", None)
        != getattr(lease, "lease_sha256", None)
        or getattr(head, "selected_lease_version", None)
        != getattr(lease, "lease_version", None)
    ):
        raise RuntimeError("current authority differs from sealed renewal inputs")


def _candidate_authority_service(self: object, context: SimpleNamespace, storage: object) -> object:
    provider = OfflineTrustedAuthorityProvider(
        self._authority_provider_id,
        {self._authority_provider_key_id: self._authority_key},
    )
    return AuthorityService(
        storage,
        clock=_RUNTIME.utc_timestamp,
        authority_provider=provider,
        project_id=context.handoff_binding.gateway_project_id,
        principal_binding_resolver=self._principal_provider.binding_for,
    )


def _candidate_read_authority(
    authority: object, storage: object, context: SimpleNamespace
) -> tuple[object, object, AuthorityEvaluation | ToolAuthorizationBlock]:
    current = storage.read_current_task_authority(context.binding)
    if current is None:
        raise RuntimeError("sealed runtime authority head is unavailable")
    lease, head = current
    _candidate_validate_current_authority(context, lease, head)
    evaluation = authority.evaluate_current_grants(
        operation_task_id=context.handoff_binding.task_id,
        required_grants=context.grants,
    )
    if isinstance(evaluation, AuthorityEvaluation):
        _candidate_validate_current_authority(context, evaluation.lease, evaluation.head)
        if (
            evaluation.binding != context.binding
            or evaluation.required_grants != context.grants
            or evaluation.effective_grants != context.grants
        ):
            raise RuntimeError("effective authority differs from sealed runtime grants")
    elif not isinstance(evaluation, ToolAuthorizationBlock):
        raise RuntimeError("sealed runtime authority evaluation is invalid")
    return lease, head, evaluation


def _candidate_requested_lease_expiry() -> str:
    """Choose one fixed bounded expiry from the trusted clock only."""

    now = _parse_timestamp(_RUNTIME.utc_timestamp(), "trusted renewal clock")
    return _canonical_timestamp(
        now + timedelta(seconds=CANDIDATE_AUTHORITY_RENEWAL_LEASE_SECONDS)
    )


def _candidate_renewal_trace_id(
    context: SimpleNamespace, action: AuthorityAction, head: object
) -> str:
    return str(
        uuid5(
            NAMESPACE_URL,
            "harness.gateway.final-handoff.renewal.v1:"
            + context.plan.plan_sha256
            + ":"
            + context.handoff_binding.task_id
            + ":"
            + action.value
            + ":"
            + str(getattr(head, "head_transition_sha256", "")),
        )
    )


def _candidate_sealed_presentation(
    self: object,
    context: SimpleNamespace,
    action: AuthorityAction,
    lease: object,
    head: object,
) -> tuple[bytes, str]:
    """Present exactly one sealed RENEW or REISSUE intent in process memory."""

    if action not in {AuthorityAction.RENEW, AuthorityAction.REISSUE}:
        raise RuntimeError("candidate renewal action is invalid")
    _candidate_validate_current_authority(context, lease, head)
    requested_expiry = _candidate_requested_lease_expiry()
    presenter = _CandidateHandoffPresentationProducer(
        candidate_id=context.plan.candidate_id,
        plan_sha256=context.plan.plan_sha256,
        provider_id=self._authority_provider_id,
        provider_key_id=self._authority_provider_key_id,
        signing_key=self._authority_key,
        project_binding=context.project_binding,
        trusted_clock=_RUNTIME.utc_timestamp,
    )
    intent = SimpleNamespace(
        candidate_id=context.plan.candidate_id,
        plan_sha256=context.plan.plan_sha256,
        task_id=context.handoff_binding.task_id,
        binding=context.binding,
        action=action,
        lease_family_id=context.family_id,
        expected_head_transition_sha256=getattr(head, "head_transition_sha256", None),
        proposed_grants=context.grants,
        proposed_grants_sha256=context.grants_sha256,
        proposed_grants_count=context.grants_count,
        requested_lease_expires_at=requested_expiry,
    )
    presentation = presenter.present_authority_change(intent)
    if not isinstance(presentation, bytes) or not 1 <= len(presentation) <= 32 * 1024:
        raise RuntimeError("sealed renewal presentation is invalid")
    return presentation, requested_expiry


def _candidate_validate_renewal_receipt(
    context: SimpleNamespace,
    action: AuthorityAction,
    lease: object,
    head: object,
    receipt: AuthorityReceipt,
) -> None:
    """Reject any accepted lifecycle result that is not an exact same-grant renewal."""

    expected_prior_effective = context.grants if action is AuthorityAction.RENEW else ()
    if (
        receipt.action is not action
        or receipt.lease_family_id != context.family_id
        or receipt.expected_head_transition_sha256
        != getattr(head, "head_transition_sha256", None)
        or receipt.binding != context.binding
        or receipt.prior_selected_grants != context.grants
        or receipt.prior_effective_grants != expected_prior_effective
        or receipt.result_selected_grants != context.grants
        or receipt.result_effective_grants != context.grants
        or receipt.proposed_grants != context.grants
        or receipt.old_lease_sha256 != getattr(lease, "lease_sha256", None)
        or not isinstance(receipt.new_lease_sha256, str)
        or receipt.result_selected_lease_sha256 != receipt.new_lease_sha256
    ):
        raise RuntimeError("sealed renewal receipt differs from exact runtime grants")


def _candidate_observe_expired_head(
    context: SimpleNamespace,
    authority: object,
    storage: object,
    lease: object,
    head: object,
) -> tuple[object, object]:
    """Commit an exact-head expiry observation before a sealed reissue.

    A direct reissue from an elapsed ``active`` head is accepted by storage,
    but recording the observed terminal state first makes the recovered head
    explicit and gives the ensuing presentation the newest exact CAS value.
    """

    _candidate_validate_current_authority(context, lease, head)
    if head.head_kind is AuthorityHeadKind.ACTIVE:
        observed = authority.observe_authority_expiry(
            context.binding,
            actor="deployment:" + context.plan.candidate_id,
            trace_id=_candidate_renewal_trace_id(
                context, AuthorityAction.OBSERVE_EXPIRY, head
            ),
        )
        if (
            getattr(observed, "lease_family_id", None) != context.family_id
            or getattr(observed, "expected_head", None) != head
            or getattr(observed, "expired_lease_sha256", None)
            != getattr(lease, "lease_sha256", None)
        ):
            raise RuntimeError("sealed expiry observation differs from current authority")
    elif head.head_kind is not AuthorityHeadKind.EXPIRED_OBSERVED:
        raise RuntimeError("sealed runtime authority is not recoverable")
    renewed_lease, renewed_head, _renewed_evaluation = _candidate_read_authority(
        authority, storage, context
    )
    if (
        renewed_head.head_kind is not AuthorityHeadKind.EXPIRED_OBSERVED
        or renewed_head.selected_lease_version_id != getattr(lease, "lease_version_id", None)
        or renewed_head.selected_lease_sha256 != getattr(lease, "lease_sha256", None)
        or renewed_head.selected_lease_version != getattr(lease, "lease_version", None)
    ):
        raise RuntimeError("sealed expiry observation did not produce an expired head")
    return renewed_lease, renewed_head


def _candidate_apply_sealed_transition(
    self: object,
    context: SimpleNamespace,
    authority: object,
    storage: object,
    lease: object,
    head: object,
    action: AuthorityAction,
    *,
    allow_expiry_retry: bool = True,
) -> AuthorityReceipt:
    """Apply one exact-head RENEW/REISSUE, with only a bounded expiry retry."""

    presentation, requested_expiry = _candidate_sealed_presentation(
        self, context, action, lease, head
    )
    result = authority.apply_authority_change(
        presentation,
        requested_lease_expires_at=requested_expiry,
        actor="deployment:" + context.plan.candidate_id,
        trace_id=_candidate_renewal_trace_id(context, action, head),
    )
    if isinstance(result, ToolAuthorizationBlock):
        if (
            allow_expiry_retry
            and action is AuthorityAction.RENEW
            and result.internal_reason is ToolAuthorizationInternalReason.EXPIRED
        ):
            retry_lease, retry_head, _evaluation = _candidate_read_authority(
                authority, storage, context
            )
            retry_lease, retry_head = _candidate_observe_expired_head(
                context, authority, storage, retry_lease, retry_head
            )
            return _candidate_apply_sealed_transition(
                self,
                context,
                authority,
                storage,
                retry_lease,
                retry_head,
                AuthorityAction.REISSUE,
                allow_expiry_retry=False,
            )
        raise RuntimeError("sealed renewal lifecycle transition was rejected")
    if not isinstance(result, AuthorityReceipt):
        raise RuntimeError("sealed renewal lifecycle result is invalid")
    _candidate_validate_renewal_receipt(context, action, lease, head, result)
    return result


def _candidate_mark_authority_state(
    self: object, *, ready: bool, result: str, renewal_state: str
) -> None:
    self._authority_ready = ready
    self._authority_last_result = result
    self._authority_renewal_state = renewal_state


def _candidate_verify_authority(self: object) -> None:
    """Read and verify the current sealed runtime lease without mutating it."""

    with self._authority_lock:
        context = _candidate_sealed_runtime_context(self)
        with SQLiteStorage(self.config.database_path) as storage:
            storage.initialize()
            authority = _candidate_authority_service(self, context, storage)
            _lease, _head, evaluation = _candidate_read_authority(authority, storage, context)
        if not isinstance(evaluation, AuthorityEvaluation):
            raise RuntimeError("sealed runtime authority is not effective")
        _candidate_mark_authority_state(
            self,
            ready=True,
            result="sealed_verified",
            renewal_state="verified",
        )


def _candidate_ensure_authority(self: object) -> None:
    """Verify, renew, or reissue only the one sealed eight-grant lease family."""

    with self._authority_lock:
        context = _candidate_sealed_runtime_context(self)
        with SQLiteStorage(self.config.database_path) as storage:
            storage.initialize()
            authority = _candidate_authority_service(self, context, storage)
            lease, head, evaluation = _candidate_read_authority(authority, storage, context)
            if isinstance(evaluation, AuthorityEvaluation):
                expires_at = _parse_timestamp(lease.expires_at, "sealed lease expiry")
                effective_at = _parse_timestamp(
                    evaluation.authority_time.effective_authority_at,
                    "effective authority time",
                )
                if (expires_at - effective_at).total_seconds() > (
                    CANDIDATE_AUTHORITY_RENEWAL_THRESHOLD_SECONDS
                ):
                    _candidate_mark_authority_state(
                        self,
                        ready=True,
                        result="sealed_verified",
                        renewal_state="verified",
                    )
                    return
                action = AuthorityAction.RENEW
            else:
                # ``AuthorityService`` deliberately redacts terminal reasons
                # at this public evaluation surface.  The expiry transaction
                # below is the sole trusted-time proof that an active exact
                # head may move to the recoverable expired state.
                lease, head = _candidate_observe_expired_head(
                    context, authority, storage, lease, head
                )
                action = AuthorityAction.REISSUE

            receipt = _candidate_apply_sealed_transition(
                self, context, authority, storage, lease, head, action
            )
            current = storage.read_current_task_authority(context.binding)
            if current is None:
                raise RuntimeError("renewed sealed runtime authority is unavailable")
            renewed_lease, renewed_head = current
            _candidate_validate_current_authority(context, renewed_lease, renewed_head)
            if renewed_lease.lease_sha256 != receipt.new_lease_sha256:
                raise RuntimeError("renewed sealed runtime lease differs from receipt")
            renewed = authority.evaluate_current_grants(
                operation_task_id=context.handoff_binding.task_id,
                required_grants=context.grants,
            )
            if not isinstance(renewed, AuthorityEvaluation):
                raise RuntimeError("renewed sealed runtime authority is not effective")
            _candidate_validate_current_authority(context, renewed.lease, renewed.head)
        _candidate_mark_authority_state(
            self,
            ready=True,
            result=("sealed_renewed" if action is AuthorityAction.RENEW else "sealed_reissued"),
            renewal_state=("renewed" if action is AuthorityAction.RENEW else "reissued"),
        )


def _candidate_authority_renewal_loop(self: object) -> None:
    """Keep the sealed family alive; a failure remains visible and fail-closed."""

    while True:
        _RUNTIME.time.sleep(CANDIDATE_AUTHORITY_RENEWAL_INTERVAL_SECONDS)
        try:
            _candidate_ensure_authority(self)
        except Exception:
            with self._authority_lock:
                _candidate_mark_authority_state(
                    self,
                    ready=False,
                    result="sealed_renewal_failed",
                    renewal_state="failed",
                )


_original_start_introspection_sidecar = getattr(
    _RUNTIME, "_start_introspection_sidecar", None
)


def _candidate_start_introspection_sidecar(
    config: object, tokens: object
) -> tuple[object, object]:
    """Cap the mTLS client's in-memory credential snapshot at real expiry.

    The preserved E3 shell initializes its snapshot with a fixed one-year
    monotonic lifetime.  Candidate-Final's launcher has already validated the
    exact selected generation and seals its earliest certificate expiry into a
    non-secret environment value.  Replace only that in-memory snapshot so
    the RFC7662 transport fails closed before DNS/network once the real
    certificate generation expires.
    """

    if not callable(_original_start_introspection_sidecar):
        raise RuntimeError("preserved introspection sidecar is unavailable")
    server, introspector = _original_start_introspection_sidecar(config, tokens)
    try:
        remaining = _candidate_mtls_remaining_seconds()
        if remaining <= 0:
            raise RuntimeError("Candidate-Final mTLS credentials are expired")
        provider = getattr(introspector, "_credential_provider", None)
        getter = getattr(provider, "get_snapshot", None)
        replacer = getattr(provider, "replace", None)
        if not callable(getter) or not callable(replacer):
            raise RuntimeError("preserved introspection credential provider differs")
        snapshot = getter()
        replacement = type(snapshot)(
            ssl_context=snapshot.ssl_context,
            generation=snapshot.generation + 1,
            certificate_sha256=snapshot.certificate_sha256,
            expires_at_monotonic=time.monotonic() + remaining,
        )
        replacer(replacement)
        return server, introspector
    except Exception:
        try:
            shutdown = getattr(server, "shutdown", None)
            if callable(shutdown):
                shutdown()
            close = getattr(server, "server_close", None)
            if callable(close):
                close()
        except Exception:
            pass
        raise RuntimeError("Candidate-Final mTLS sidecar initialization failed") from None


_original_health = _RUNTIME.Runtime.health.fget


def _candidate_health(self: object) -> dict[str, object]:
    with self._authority_lock:
        ready = bool(getattr(self, "_authority_ready", False))
    if ready:
        try:
            _candidate_verify_authority(self)
        except Exception:
            with self._authority_lock:
                _candidate_mark_authority_state(
                    self,
                    ready=False,
                    result="sealed_verification_failed",
                    renewal_state="failed",
                )
    assert _original_health is not None
    health = _original_health(self)
    health["enable_e4"] = True
    mtls_health = _candidate_mtls_health()
    health.update(mtls_health)
    if mtls_health["introspection_mtls_state"] != "valid":
        health["status"] = "degraded"
    with self._authority_lock:
        health["authority_renewal_state"] = getattr(
            self, "_authority_renewal_state", "uninitialized"
        )
    health["authority_renewal_interval_seconds"] = (
        CANDIDATE_AUTHORITY_RENEWAL_INTERVAL_SECONDS
    )
    health["authority_renewal_threshold_seconds"] = (
        CANDIDATE_AUTHORITY_RENEWAL_THRESHOLD_SECONDS
    )
    return health


def _handoff_plan() -> object:
    """Load the finite deployment plan only while one-shot provisioning runs."""

    try:
        import handoff_provision as provision
    except ImportError as exc:
        raise RuntimeError("handoff provisioner source is unavailable") from exc
    try:
        plan = provision.HandoffPlan.load(HANDOFF_PLAN_PATH)
        plan.assert_final_deployment_target()
    except Exception as exc:
        raise RuntimeError("sealed handoff plan verification failed") from exc
    if (
        ROOT.name != plan.candidate_id
        or ROOT.name != "candidate-final-" + plan.gateway_source_commit[:7]
        or plan.worktree_commit != plan.gateway_source_commit
        or plan.policy_sha256 != EXPECTED_POLICY_SHA256
        or plan.catalog_lock_sha256 != EXPECTED_CATALOG_LOCK_SHA256
        or plan.catalog_sha256 != EXPECTED_CATALOG_SHA256
        or plan.public_tool_count != EXPECTED_PUBLIC_TOOL_COUNT
        or _source_commit() != plan.gateway_source_commit
    ):
        raise RuntimeError("sealed handoff plan differs from final candidate")
    return plan


def _required_runtime_secret(name: str) -> bytes:
    """Use only already-injected in-memory deployment material.

    The candidate launcher supplies the existing secret environment to this
    short-lived process.  This helper never opens a key file and never emits
    the received value.
    """

    if not os.environ.get(name):
        raise RuntimeError("required deployment material is unavailable")
    return _RUNTIME._secret_bytes(name)


def _handoff_identity(plan: object) -> tuple[object, ProjectAuthorityBinding, Callable[[str], object]]:
    principal_key = _required_runtime_secret("GATEWAY_PRINCIPAL_HMAC_KEY_B64")
    project = _RUNTIME.GatewayProjectBinding(
        project_id=plan.gateway_project_id,
        workspace_root_id=plan.workspace_root_id,
        workspace_root=plan.workspace_root,
        execution_target_id=plan.execution_target_id,
    )
    identity = _RUNTIME.IngressIdentity(
        issuer=PUBLIC_ORIGIN,
        audience=PUBLIC_ORIGIN + "/mcp",
        client_id=_RUNTIME.DOWNSTREAM_CLIENT_ID,
        project_id=plan.gateway_project_id,
        subject="chatgpt-developer-mode",
    )
    hasher = _RUNTIME.IngressPrincipalBindingHasher(
        identity,
        active_key_id="ingress-key-1",
        keys={"ingress-key-1": principal_key},
    )
    bindings = _RUNTIME.IngressPrincipalBindingProvider(identity, project, hasher)
    return project, bindings.project_binding(), bindings.binding_for


class _CandidateHandoffPresentationProducer:
    """Generate the runner's two opaque presentation forms in memory only."""

    def __init__(
        self,
        *,
        candidate_id: str,
        plan_sha256: str,
        provider_id: str,
        provider_key_id: str,
        signing_key: bytes,
        project_binding: ProjectAuthorityBinding,
        trusted_clock: Callable[[], str],
    ) -> None:
        self._candidate_id = candidate_id
        self._plan_sha256 = plan_sha256
        self._provider_id = provider_id
        self._provider_key_id = provider_key_id
        self._signing_key = signing_key
        self._project_binding = project_binding
        self._trusted_clock = trusted_clock

    def _now(self) -> tuple[str, datetime]:
        now = self._trusted_clock()
        return now, _parse_timestamp(now, "trusted clock")

    def _check_common(self, intent: object) -> None:
        if (
            getattr(intent, "candidate_id", None) != self._candidate_id
            or getattr(intent, "plan_sha256", None) != self._plan_sha256
        ):
            raise RuntimeError("handoff presentation intent differs")

    @staticmethod
    def _project_binding_value(binding: ProjectAuthorityBinding) -> dict[str, str]:
        return {
            "project_id": binding.project_id,
            "stable_principal_binding_id": binding.stable_principal_binding_id,
            "principal_binding_hmac_key_id": binding.principal_binding_hmac_key_id,
            "principal_binding_hmac_sha256": binding.principal_binding_hmac_sha256,
            "execution_target_id": binding.execution_target_id,
            "workspace_root_sha256": binding.workspace_root_sha256,
        }

    @staticmethod
    def _task_binding_value(binding: object) -> dict[str, str]:
        fields = (
            "project_id",
            "operation_task_id",
            "stable_principal_binding_id",
            "principal_binding_hmac_key_id",
            "principal_binding_hmac_sha256",
            "execution_target_id",
            "workspace_root_sha256",
        )
        values = {field: getattr(binding, field, None) for field in fields}
        if any(not isinstance(value, str) for value in values.values()):
            raise RuntimeError("handoff task binding is invalid")
        return values

    def _signature(self, preimage: dict[str, object]) -> str:
        return hmac.new(
            self._signing_key, _canonical_json_bytes(preimage), hashlib.sha256
        ).hexdigest()

    def present_project_task_create_grant(self, intent: object) -> bytes:
        self._check_common(intent)
        binding = getattr(intent, "binding", None)
        if binding != self._project_binding:
            raise RuntimeError("handoff project binding differs")
        invocation_id = getattr(intent, "create_invocation_id", None)
        request_sha256 = getattr(intent, "create_request_sha256", None)
        grant_expires_at = getattr(intent, "grant_expires_at", None)
        now, now_value = self._now()
        grant_expiry = _parse_timestamp(grant_expires_at, "create grant expiry")
        if grant_expiry <= now_value:
            raise RuntimeError("create grant expiry is not future")
        evidence_expires_at = _canonical_timestamp(now_value + timedelta(seconds=120))
        nonce = secrets.token_bytes(32)
        evidence_id = compute_project_task_create_grant_evidence_id_sha256(
            provider_id=self._provider_id,
            provider_key_id=self._provider_key_id,
            binding=binding,
            create_invocation_id=invocation_id,
            create_request_sha256=request_sha256,
            grant_expires_at=grant_expires_at,
            evidence_issued_at=now,
            evidence_expires_at=evidence_expires_at,
            nonce_sha256=hashlib.sha256(nonce).hexdigest(),
        )
        evidence = {
            "binding": self._project_binding_value(binding),
            "create_invocation_id": invocation_id,
            "create_request_sha256": request_sha256,
            "grant_expires_at": grant_expires_at,
            "evidence_issued_at": now,
            "evidence_expires_at": evidence_expires_at,
            "evidence_id_sha256": evidence_id,
            "nonce_hex": nonce.hex(),
        }
        preimage = {
            "schema_version": 1,
            "digest_domain": "harness.gateway.authority.offline-project-task-create-grant-signature.v1",
            "provider_id": self._provider_id,
            "provider_key_id": self._provider_key_id,
            "signature_algorithm": "hmac-sha256",
            "evidence": evidence,
        }
        return _canonical_json_bytes(
            {
                "schema_version": 1,
                "digest_domain": "harness.gateway.authority.offline-project-task-create-grant.v1",
                "provider_id": self._provider_id,
                "provider_key_id": self._provider_key_id,
                "signature_algorithm": "hmac-sha256",
                "evidence": evidence,
                "signature_sha256": self._signature(preimage),
            }
        )

    def present_authority_change(self, intent: object) -> bytes:
        self._check_common(intent)
        binding = getattr(intent, "binding", None)
        action = getattr(intent, "action", None)
        grants = getattr(intent, "proposed_grants", None)
        family_id = getattr(intent, "lease_family_id", None)
        expected_head = getattr(intent, "expected_head_transition_sha256", None)
        task_id = getattr(intent, "task_id", None)
        if (
            task_id != getattr(binding, "operation_task_id", None)
            or not isinstance(action, AuthorityAction)
            or not isinstance(grants, tuple)
        ):
            raise RuntimeError("authority-change intent is invalid")
        canonical_grants, _json, grants_sha256, grants_count = task_capability_grant_facts(
            grants, require_nonempty=True
        )
        if (
            grants_sha256 != getattr(intent, "proposed_grants_sha256", None)
            or grants_count != getattr(intent, "proposed_grants_count", None)
        ):
            raise RuntimeError("authority-change grant facts differ")
        now, now_value = self._now()
        evidence_expires_at = _canonical_timestamp(now_value + timedelta(seconds=120))
        nonce = secrets.token_bytes(32)
        evidence_id = authority_evidence_id_sha256(
            provider_id=self._provider_id,
            provider_key_id=self._provider_key_id,
            action=action,
            lease_family_id=family_id,
            expected_head_transition_sha256=expected_head,
            project_id=getattr(binding, "project_id", None),
            operation_task_id=task_id,
            stable_principal_binding_id=getattr(binding, "stable_principal_binding_id", None),
            principal_binding_hmac_key_id=getattr(binding, "principal_binding_hmac_key_id", None),
            principal_binding_hmac_sha256=getattr(binding, "principal_binding_hmac_sha256", None),
            execution_target_id=getattr(binding, "execution_target_id", None),
            workspace_root_sha256=getattr(binding, "workspace_root_sha256", None),
            proposed_grants_sha256=grants_sha256,
            proposed_grants_count=grants_count,
            evidence_issued_at=now,
            evidence_expires_at=evidence_expires_at,
            nonce_sha256=hashlib.sha256(nonce).hexdigest(),
        )
        receipt = {
            "receipt_id": str(uuid4()),
            "action": action.value,
            "lease_family_id": family_id,
            "expected_head_transition_sha256": expected_head,
            "binding": self._task_binding_value(binding),
            "proposed_grants": [grant.canonical_value for grant in canonical_grants],
            "evidence_issued_at": now,
            "evidence_expires_at": evidence_expires_at,
            "evidence_id_sha256": evidence_id,
            "nonce_hex": nonce.hex(),
            "external_reference": None,
        }
        preimage = {
            "schema_version": 1,
            "digest_domain": "harness.gateway.authority.offline-presentation-signature.v1",
            "provider_id": self._provider_id,
            "provider_key_id": self._provider_key_id,
            "signature_algorithm": "hmac-sha256",
            "receipt": receipt,
        }
        return _canonical_json_bytes(
            {
                "schema_version": 1,
                "digest_domain": "harness.gateway.authority.offline-presentation.v1",
                "provider_id": self._provider_id,
                "provider_key_id": self._provider_key_id,
                "signature_algorithm": "hmac-sha256",
                "receipt": receipt,
                "signature_sha256": self._signature(preimage),
            }
        )


def build_candidate_handoff_runtime() -> object:
    """Return the runner's in-memory deployment context for one finite handoff.

    This factory is blocked unless the deployment command explicitly selects
    ``CANDIDATE_HANDOFF_MODE=provision``.  The serving Runtime never calls it,
    and none of its presentation bytes or key material leave process memory.
    """

    if os.environ.get("CANDIDATE_HANDOFF_MODE") != "provision":
        raise RuntimeError("candidate handoff factory is unavailable to serving runtime")
    plan = _handoff_plan()
    authority_key = _required_runtime_secret("AUTHORITY_HMAC_KEY_B64")
    _project, project_binding, binding_for_task = _handoff_identity(plan)
    provider_id = "offline-provider"
    provider_key_id = "offline-key-1"
    provider = OfflineTrustedAuthorityProvider(provider_id, {provider_key_id: authority_key})
    presenter = _CandidateHandoffPresentationProducer(
        candidate_id=plan.candidate_id,
        plan_sha256=plan.plan_sha256,
        provider_id=provider_id,
        provider_key_id=provider_key_id,
        signing_key=authority_key,
        project_binding=project_binding,
        trusted_clock=_RUNTIME.utc_timestamp,
    )
    return SimpleNamespace(
        authority_provider=provider,
        trusted_clock=_RUNTIME.utc_timestamp,
        project_binding=project_binding,
        binding_for_task=binding_for_task,
        presentation_producer=presenter,
    )


_original_create_gateway_app = _RUNTIME.create_gateway_app


def _candidate_create_gateway_app(**kwargs: object) -> object:
    _MCP_SDK._PUBLIC_INGRESS_SCOPES = frozenset(_CANDIDATE_SUPPORTED_SCOPES)
    kwargs["enable_e4"] = True
    return _original_create_gateway_app(**kwargs)


# Patch only the isolated module object.  No ordinary Gateway import receives
# any of these composition changes.
_RUNTIME.SUPPORTED_SCOPES = _CANDIDATE_SUPPORTED_SCOPES
_RUNTIME.EXPECTED_CATALOG_LOCK_SHA256 = EXPECTED_CATALOG_LOCK_SHA256
_RUNTIME._scope_tuple = _candidate_scope_tuple
_RUNTIME.DownstreamTokenStore = _CandidateDownstreamTokenStore
_RUNTIME.OAuthBroker = _CandidateOAuthBroker
_RUNTIME.CodingToolsAdapter = _CandidateCodingToolsAdapter
_RUNTIME._desired_grants = _runtime_grants
_RUNTIME.RuntimeConfig.from_env = classmethod(_candidate_runtime_config_from_env)
_RUNTIME.Runtime._initialize_task = _candidate_initialize_task
_RUNTIME.Runtime._ensure_authority = _candidate_ensure_authority
_RUNTIME.Runtime._authority_renewal_loop = _candidate_authority_renewal_loop
if callable(_original_start_introspection_sidecar):
    _RUNTIME._start_introspection_sidecar = _candidate_start_introspection_sidecar
_RUNTIME.Runtime.health = property(_candidate_health)
_RUNTIME.create_gateway_app = _candidate_create_gateway_app

app = _RUNTIME.app
get_runtime = _RUNTIME.get_runtime
main = _RUNTIME.main


if __name__ == "__main__":
    raise SystemExit(main())
