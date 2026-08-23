"""Sealed Candidate-Final composition for the E4 bootstrap handoff.

This deployment-only module is deliberately separate from the ordinary
``harness_gateway`` import surface.  It imports the retained E3 transport shell
only after the launcher has placed the exact final source archive first on
``PYTHONPATH``.  The candidate has four fixed properties:

* its observed catalog lock is the regenerated ``3cae...`` lock, with no
  predecessor-policy rebinding;
* its Coding Tools client is the Candidate-only literal loopback client;
* its one task and eight runtime grants already exist in SQLite; and
* startup only verifies that task/authority state.  It never creates a task,
  transitions a task, or presents authority evidence.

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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable
from uuid import uuid4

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
    AuthorityResourceKind,
    ProjectAuthorityBinding,
    TaskCapability,
    TaskCapabilityGrant,
    TaskNotFoundError,
    TaskStatus,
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


def _candidate_verify_authority(self: object) -> None:
    """Read-only verification of the restricted eight-grant authority head."""

    binding = _binding()
    with self._authority_lock:
        with SQLiteStorage(self.config.database_path) as storage:
            storage.initialize()
            provider = OfflineTrustedAuthorityProvider(
                self._authority_provider_id,
                {self._authority_provider_key_id: self._authority_key},
            )
            authority = AuthorityService(
                storage,
                clock=_RUNTIME.utc_timestamp,
                authority_provider=provider,
                project_id=binding.gateway_project_id,
                principal_binding_resolver=self._principal_provider.binding_for,
            )
            evaluation = authority.evaluate_current_grants(
                operation_task_id=binding.task_id,
                required_grants=self.grants,
            )
    if not isinstance(evaluation, AuthorityEvaluation):
        raise RuntimeError("preprovisioned runtime authority is not effective")
    _canonical, _json, digest, count = task_capability_grant_facts(
        evaluation.lease.grants, require_nonempty=True
    )
    if (
        evaluation.binding != self.binding
        or evaluation.lease.binding != self.binding
        or evaluation.lease.grants != self.grants
        or digest != binding.runtime_required_grants_sha256
        or count != binding.runtime_required_grants_count
    ):
        raise RuntimeError("preprovisioned runtime authority differs")
    self._authority_ready = True
    self._authority_last_result = "preprovisioned_verified"


def _candidate_no_authority_renewal(self: object) -> None:
    """The candidate has no lifecycle writer or background authority renewal."""

    return None


_original_health = _RUNTIME.Runtime.health.fget


def _candidate_health(self: object) -> dict[str, object]:
    try:
        _candidate_verify_authority(self)
    except Exception:
        with self._authority_lock:
            self._authority_ready = False
            self._authority_last_result = "preprovisioned_verification_failed"
    assert _original_health is not None
    health = _original_health(self)
    health["enable_e4"] = True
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
_RUNTIME.Runtime._ensure_authority = _candidate_verify_authority
_RUNTIME.Runtime._authority_renewal_loop = _candidate_no_authority_renewal
_RUNTIME.Runtime.health = property(_candidate_health)
_RUNTIME.create_gateway_app = _candidate_create_gateway_app

app = _RUNTIME.app
get_runtime = _RUNTIME.get_runtime
main = _RUNTIME.main


if __name__ == "__main__":
    raise SystemExit(main())
