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

import asyncio
import base64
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
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, urlencode, urlsplit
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
from ctm_http_session_lifecycle import (
    CandidateSessionOwningAdapterMixin,
    CandidateSessionRuntimeRegistry,
    cleanup_guarded_client_factory,
    install_cleanup_atexit,
    install_transport_cleanup,
)
from candidate_oauth_reauth import (
    CandidateOAuthTokenGrantInvalid,
    CandidateOAuthTokenStoreUnavailable,
    CandidateOAuthTransportError,
    CandidateOAuthUpstreamTransport,
    CandidatePersistentDownstreamTokenStore,
    OAUTH_WHOLE_OPERATION_TIMEOUT_SECONDS,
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
import harness_gateway.ingress as _INGRESS
import harness_gateway.ingress.service as _INGRESS_SERVICE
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
PREDECESSOR_PATH = ROOT / "predecessor.json"

CANDIDATE_AUTHORITY_RENEWAL_INTERVAL_SECONDS = 300
CANDIDATE_AUTHORITY_RENEWAL_THRESHOLD_SECONDS = 900
CANDIDATE_AUTHORITY_RENEWAL_LEASE_SECONDS = 3300
CANDIDATE_UPSTREAM_DCR_MAX_ATTEMPTS = 2
CANDIDATE_UPSTREAM_AMBIGUOUS_REAUTH_MAX_ATTEMPTS = 1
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
    raw = os.environ.get("INTROSPECTION_MTLS_NOT_AFTER_EPOCH")
    if raw is None or not raw.isascii() or not raw.isdecimal():
        raise RuntimeError("Candidate-Final mTLS expiry is unavailable")
    expires_at = int(raw)
    remaining = expires_at - int(time.time())
    if expires_at <= 0 or remaining > INTROSPECTION_MTLS_MAX_VALIDITY_SECONDS:
        raise RuntimeError("Candidate-Final mTLS expiry is invalid")
    return max(0, remaining)


def _candidate_mtls_health() -> dict[str, int | str]:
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
_CANDIDATE_OAUTH_SCOPES = _CANDIDATE_SUPPORTED_SCOPES + ("offline_access",)


def _candidate_oauth_audit(event: str, **fields: object) -> None:
    """Emit one non-secret connector lifecycle fact for incident correlation."""

    value = {
        "event": event,
        "fields": fields,
        "timestamp": int(time.time()),
    }
    print(
        "CANDIDATE_OAUTH_AUDIT "
        + json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")),
        flush=True,
    )


def _candidate_legacy_oauth_task_ids() -> tuple[str, ...]:
    """Return a bounded sealed predecessor lineage for refresh migration only."""

    result: list[str] = []
    descriptor = PREDECESSOR_PATH
    seen_candidates: set[str] = set()
    for _depth in range(6):
        if not descriptor.is_file():
            break
        try:
            raw = descriptor.read_bytes()
            value = json.loads(raw.decode("ascii", errors="strict"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise RuntimeError("Candidate-Final predecessor lineage is invalid") from exc
        canonical = (
            json.dumps(
                value,
                ensure_ascii=True,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")
            + b"\n"
        )
        if (
            not isinstance(value, dict)
            or raw != canonical
            or set(value)
            != {
                "binding_sha256",
                "candidate_id",
                "schema_version",
                "source_commit",
                "task_id",
            }
            or value.get("schema_version") != 1
        ):
            raise RuntimeError("Candidate-Final predecessor lineage differs")
        candidate_id = value.get("candidate_id")
        source_commit = value.get("source_commit")
        binding_sha256 = value.get("binding_sha256")
        task_id = value.get("task_id")
        if (
            not isinstance(candidate_id, str)
            or not isinstance(source_commit, str)
            or candidate_id != "candidate-final-" + source_commit[:7]
            or candidate_id in seen_candidates
            or not isinstance(binding_sha256, str)
            or len(binding_sha256) != 64
            or not isinstance(task_id, str)
        ):
            raise RuntimeError("Candidate-Final predecessor lineage is invalid")
        predecessor_root = (ROOT.parent / candidate_id).resolve()
        if predecessor_root.parent != ROOT.parent.resolve() or not predecessor_root.is_dir():
            raise RuntimeError("Candidate-Final predecessor lineage root differs")
        try:
            binding = load_handoff_binding(predecessor_root / "handoff-binding.json")
            verify_deployed_workspace(binding)
        except HandoffBindingError as exc:
            raise RuntimeError("Candidate-Final predecessor lineage binding failed") from exc
        if (
            binding.candidate_id != candidate_id
            or binding.gateway_source_commit != source_commit
            or binding.binding_sha256 != binding_sha256
            or binding.task_id != task_id
        ):
            raise RuntimeError("Candidate-Final predecessor lineage binding differs")
        seen_candidates.add(candidate_id)
        result.append(task_id)
        descriptor = predecessor_root / "predecessor.json"
    return tuple(result)


def _candidate_scope_request(value: str) -> tuple[tuple[str, ...], bool]:
    """Parse one explicit Candidate-Final OAuth scope set fail-closed.

    The six business names remain the exact E4 union. offline_access is only
    an OAuth refreshability marker and is never passed to MCP ingress, tool
    descriptors, or task capability authority.
    """

    scopes = tuple(sorted(value.split(" ")))
    if (
        not scopes
        or len(set(scopes)) != len(scopes)
        or not set(scopes).issubset(_CANDIDATE_OAUTH_SCOPES)
    ):
        raise _RUNTIME.OAuthError("invalid_scope", 400)
    business = tuple(scope for scope in scopes if scope != "offline_access")
    if not business:
        raise _RUNTIME.OAuthError("invalid_scope", 400)
    return business, "offline_access" in scopes


def _candidate_scope_tuple(value: str) -> tuple[str, ...]:
    return _candidate_scope_request(value)[0]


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
    """Candidate-only durable tokens; the sealed source's memory store is unused."""

    def __init__(self, config: object) -> None:
        self._config = config
        try:
            self._persistent = CandidatePersistentDownstreamTokenStore(
                config.database_path,
                client_id=_RUNTIME.DOWNSTREAM_CLIENT_ID,
                issuer=config.public_origin,
                audience=config.audience,
                project_id=config.project_id,
                task_id=config.task_id,
                subject=config.oauth_subject,
                opaque=_RUNTIME._opaque,
                token_digest=_RUNTIME._token_digest,
                legacy_task_ids=_candidate_legacy_oauth_task_ids(),
            )
        except CandidateOAuthTokenStoreUnavailable as exc:
            raise RuntimeError("Candidate-Final OAuth persistence is unavailable") from exc

    def issue(
        self, scopes: tuple[str, ...], *, refreshable: bool = True
    ) -> dict[str, object]:
        try:
            return self._persistent.issue(scopes, refreshable=refreshable)
        except CandidateOAuthTokenStoreUnavailable as exc:
            raise _RUNTIME.OAuthError("temporarily_unavailable", 503) from exc
        except CandidateOAuthTokenGrantInvalid as exc:
            raise _RUNTIME.OAuthError("invalid_grant", 400) from exc

    def refresh_scopes(self, refresh: str) -> tuple[str, ...]:
        try:
            return self._persistent.refresh_scopes(refresh)
        except CandidateOAuthTokenStoreUnavailable as exc:
            raise _RUNTIME.OAuthError("temporarily_unavailable", 503) from exc
        except CandidateOAuthTokenGrantInvalid as exc:
            _candidate_oauth_audit(
                "token_failure",
                grant_type="refresh_token",
                reason=str(exc),
                stage="refresh_scopes",
            )
            raise _RUNTIME.OAuthError("downstream_refresh_invalid", 400) from exc

    def rotate(self, refresh: str, scopes: tuple[str, ...]) -> dict[str, object]:
        try:
            return self._persistent.rotate(refresh, scopes)
        except CandidateOAuthTokenStoreUnavailable as exc:
            raise _RUNTIME.OAuthError("temporarily_unavailable", 503) from exc
        except CandidateOAuthTokenGrantInvalid as exc:
            _candidate_oauth_audit(
                "token_failure",
                grant_type="refresh_token",
                reason=str(exc),
                stage="rotate",
            )
            raise _RUNTIME.OAuthError("downstream_refresh_invalid", 400) from exc

    def introspect(self, token: str) -> dict[str, object]:
        return self._persistent.introspect(token)


@dataclass(slots=True)
class _CandidatePendingFederation:
    redirect_uri: str
    downstream_state: str
    downstream_code_challenge: str
    scopes: tuple[str, ...]
    upstream_code_verifier: str | None
    expires_at: float
    refreshable: bool
    phase: str = "pending"
    outcome: str | None = None
    reservation: bool = False
    upstream_restart_count: int = 0


@dataclass(frozen=True, slots=True)
class _CandidateAuthorizationCode:
    redirect_uri: str
    code_challenge: str
    scopes: tuple[str, ...]
    expires_at: float
    refreshable: bool


_CANDIDATE_UPSTREAM_TRANSPORT = CandidateOAuthUpstreamTransport()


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
    """Candidate-only DCR, federation retry, and downstream refresh closure."""

    def __init__(self, config: object, outbound_bearer: object, downstream_tokens: object) -> None:
        super().__init__(config, outbound_bearer, downstream_tokens)
        self._registrations = DownstreamOAuthRegistry(config.database_path)
        self._candidate_completion_key = secrets.token_bytes(32)
        self._candidate_code_reservations = 0

    @property
    def metadata(self) -> dict[str, object]:
        result = dict(super().metadata)
        result["scopes_supported"] = list(_CANDIDATE_OAUTH_SCOPES)
        return result

    @staticmethod
    def _safe_upstream_error(error: CandidateOAuthTransportError) -> BaseException:
        if error.safe_reason == "upstream_oauth_token_rejected":
            return _RUNTIME.OAuthError(error.safe_reason, 400)
        return _RUNTIME.OAuthError(error.safe_reason, 503)

    def _upstream_client(self) -> str:
        with self._lock:
            cached = self._upstream_client_id
        if cached is not None:
            return cached
        if not self._upstream_network_lock.acquire(
            timeout=OAUTH_WHOLE_OPERATION_TIMEOUT_SECONDS
        ):
            raise _RUNTIME.OAuthError("upstream_oauth_connect_timeout", 503)
        try:
            with self._lock:
                cached = self._upstream_client_id
            if cached is not None:
                return cached
            registration: Mapping[str, object] | None = None
            for attempt in range(CANDIDATE_UPSTREAM_DCR_MAX_ATTEMPTS):
                try:
                    registration = _CANDIDATE_UPSTREAM_TRANSPORT.post_json(
                        _RUNTIME.UPSTREAM_REGISTER_ENDPOINT,
                        {
                            "client_name": "Harness Gateway Candidate-Final isolated broker",
                            "grant_types": ["authorization_code"],
                            "redirect_uris": [self._config.upstream_callback_uri],
                            "response_types": ["code"],
                            "token_endpoint_auth_method": "none",
                        },
                    )
                    break
                except CandidateOAuthTransportError as exc:
                    safe_retry = exc.retryable or (
                        exc.safe_reason == "upstream_oauth_result_unknown"
                        and exc.request_sent
                    )
                    if (
                        safe_retry
                        and attempt + 1 < CANDIDATE_UPSTREAM_DCR_MAX_ATTEMPTS
                    ):
                        _candidate_oauth_audit(
                            "upstream_dcr_retry",
                            attempt=attempt + 1,
                            reason=exc.safe_reason,
                            request_sent=exc.request_sent,
                        )
                        continue
                    raise self._safe_upstream_error(exc) from None
                except Exception:
                    raise _RUNTIME.OAuthError(
                        "upstream_oauth_result_unknown", 503
                    ) from None
            if registration is None:
                raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503)
            client_id = registration.get("client_id")
            if not isinstance(client_id, str) or not client_id:
                raise _RUNTIME.OAuthError("upstream_oauth_registration_rejected", 503)
            with self._lock:
                self._upstream_client_id = client_id
            return client_id
        finally:
            self._upstream_network_lock.release()

    def _install_upstream_token(self, token: Mapping[str, object]) -> None:
        access_token = token.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise RuntimeError("upstream token response omitted access_token")
        with self._lock:
            self._upstream_refresh_token = None
            self._upstream_scopes = ()
            self._upstream_expires_at = 0.0

    def _ensure_upstream_fresh(self) -> None:
        return None

    def _completion_code(self, state: str) -> str:
        if not state.isascii() or not state:
            raise RuntimeError("Candidate-Final OAuth state is invalid")
        mac = hmac.new(
            self._candidate_completion_key,
            b"harness.gateway.candidate.oauth.continuation.v1:" + state.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return "hg_code_" + base64.urlsafe_b64encode(mac).decode("ascii").rstrip("=")

    def _completion_location(
        self, state: str, pending: _CandidatePendingFederation
    ) -> str:
        if pending.outcome == "access_denied":
            return self._oauth_redirect(
                pending.redirect_uri,
                state=pending.downstream_state,
                error="access_denied",
            )
        if pending.outcome != "success":
            raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503)
        return self._oauth_redirect(
            pending.redirect_uri,
            state=pending.downstream_state,
            code=self._completion_code(state),
        )

    def _restart_ambiguous_upstream_authorization(
        self,
        state: str,
        pending: _CandidatePendingFederation,
        client_id: str,
    ) -> str:
        if (
            pending.upstream_restart_count
            >= CANDIDATE_UPSTREAM_AMBIGUOUS_REAUTH_MAX_ATTEMPTS
        ):
            self._terminal_claim(state, "unknown")
            raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503)
        upstream_state = _RUNTIME._opaque("hg_us_")
        upstream_verifier = secrets.token_urlsafe(64)
        replacement = _CandidatePendingFederation(
            redirect_uri=pending.redirect_uri,
            downstream_state=pending.downstream_state,
            downstream_code_challenge=pending.downstream_code_challenge,
            scopes=pending.scopes,
            upstream_code_verifier=upstream_verifier,
            expires_at=pending.expires_at,
            refreshable=pending.refreshable,
            upstream_restart_count=pending.upstream_restart_count + 1,
        )
        with self._lock:
            current = self._pending.get(state)
            if current is not pending or not pending.reservation:
                raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503)
            self._candidate_code_reservations -= 1
            pending.reservation = False
            pending.upstream_code_verifier = None
            self._pending.pop(state, None)
            self._pending[upstream_state] = replacement
        _candidate_oauth_audit(
            "upstream_reauthorization",
            attempt=replacement.upstream_restart_count,
            reason="ambiguous_token_result",
        )
        return _RUNTIME.UPSTREAM_AUTHORIZE_ENDPOINT + "?" + urlencode(
            {
                "client_id": client_id,
                "code_challenge": _RUNTIME._pkce_challenge(upstream_verifier),
                "code_challenge_method": "S256",
                "redirect_uri": self._config.upstream_callback_uri,
                "resource": _RUNTIME.UPSTREAM_ISSUER,
                "response_type": "code",
                "state": upstream_state,
            }
        )

    def _release_claim(self, state: str) -> None:
        with self._lock:
            pending = self._pending.get(state)
            if isinstance(pending, _CandidatePendingFederation) and pending.phase == "claimed":
                if pending.reservation:
                    self._candidate_code_reservations -= 1
                    pending.reservation = False
                pending.phase = "pending"

    def _terminal_claim(self, state: str, phase: str, outcome: str | None = None) -> None:
        with self._lock:
            pending = self._pending.get(state)
            if not isinstance(pending, _CandidatePendingFederation):
                return
            if pending.reservation:
                self._candidate_code_reservations -= 1
                pending.reservation = False
            pending.upstream_code_verifier = None
            pending.phase = phase
            pending.outcome = outcome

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
        _candidate_oauth_audit(
            "authorization_attempt",
            scope_supplied="scope" in values,
        )
        with self._lock:
            prior_redirects = self._registered_redirects
            self._registered_redirects = {redirect_uri}
            try:
                raw_scope = (
                    _RUNTIME._single(values, "scope", required=False)
                    if "scope" in values
                    else " ".join(_CANDIDATE_OAUTH_SCOPES)
                )
                scopes, refreshable = _candidate_scope_request(raw_scope)
                location = super().begin_authorization(
                    {**values, "scope": [" ".join(scopes)]}
                )
                parsed = parse_qs(
                    urlsplit(location).query,
                    keep_blank_values=True,
                    strict_parsing=True,
                    max_num_fields=16,
                )
                state_values = parsed.get("state")
                if not isinstance(state_values, list) or len(state_values) != 1:
                    raise RuntimeError("upstream authorization state is unavailable")
                state = state_values[0]
                pending = self._pending.get(state)
                if pending is None:
                    raise RuntimeError("upstream authorization pending state is unavailable")
                self._pending[state] = _CandidatePendingFederation(
                    redirect_uri=pending.redirect_uri,
                    downstream_state=pending.downstream_state,
                    downstream_code_challenge=pending.downstream_code_challenge,
                    scopes=pending.scopes,
                    upstream_code_verifier=pending.upstream_code_verifier,
                    expires_at=pending.expires_at,
                    refreshable=refreshable,
                )
                return location
            finally:
                self._registered_redirects = prior_redirects

    def token(self, values: dict[str, list[str]]) -> dict[str, object]:
        if _RUNTIME._single(values, "client_id") != _RUNTIME.DOWNSTREAM_CLIENT_ID:
            raise _RUNTIME.OAuthError("invalid_client", 401)
        resource = _RUNTIME._single(values, "resource", required=False)
        if resource and resource != self._config.audience:
            raise _RUNTIME.OAuthError("invalid_target", 400)
        grant_type = _RUNTIME._single(values, "grant_type")
        _candidate_oauth_audit("token_attempt", grant_type=grant_type)
        if grant_type == "authorization_code":
            code = _RUNTIME._single(values, "code")
            verifier = _RUNTIME._single(values, "code_verifier")
            redirect_uri = _RUNTIME._single(values, "redirect_uri")
            with self._lock:
                self._prune_locked()
                record = self._codes.pop(_RUNTIME._token_digest(code), None)
            if (
                not isinstance(record, _CandidateAuthorizationCode)
                or redirect_uri != record.redirect_uri
                or _RUNTIME._PKCE_VERIFIER.fullmatch(verifier) is None
                or not hmac.compare_digest(
                    _RUNTIME._pkce_challenge(verifier), record.code_challenge
                )
            ):
                raise _RUNTIME.OAuthError("invalid_grant", 400)
            if not isinstance(self._downstream_tokens, _CandidateDownstreamTokenStore):
                raise RuntimeError("Candidate-Final token store differs")
            result = self._downstream_tokens.issue(
                record.scopes, refreshable=record.refreshable
            )
            _candidate_oauth_audit("token_success", grant_type=grant_type)
            return result
        if grant_type != "refresh_token":
            raise _RUNTIME.OAuthError("unsupported_grant_type", 400)
        refresh = _RUNTIME._single(values, "refresh_token")
        if not isinstance(self._downstream_tokens, _CandidateDownstreamTokenStore):
            raise RuntimeError("Candidate-Final token store differs")
        if "scope" in values:
            raw_scope = _RUNTIME._single(values, "scope", required=False)
            if raw_scope == "":
                scopes = self._downstream_tokens.refresh_scopes(refresh)
                _candidate_oauth_audit(
                    "refresh_scope",
                    grant_type=grant_type,
                    mode="empty_as_omitted",
                )
            else:
                scope_parts = raw_scope.split(" ")
                try:
                    scopes, _refresh_marker = _candidate_scope_request(raw_scope)
                except _RUNTIME.OAuthError as exc:
                    _candidate_oauth_audit(
                        "token_failure",
                        duplicate_count=len(scope_parts) - len(set(scope_parts)),
                        empty_part=any(part == "" for part in scope_parts),
                        grant_type=grant_type,
                        offline_access_present="offline_access" in scope_parts,
                        reason=exc.code,
                        recognized_count=sum(
                            part in _CANDIDATE_OAUTH_SCOPES for part in scope_parts
                        ),
                        stage="scope_parse",
                        token_count=len(scope_parts),
                    )
                    raise
                _candidate_oauth_audit(
                    "refresh_scope",
                    grant_type=grant_type,
                    mode="explicit",
                    offline_access_present="offline_access" in scope_parts,
                    token_count=len(scope_parts),
                )
        else:
            scopes = self._downstream_tokens.refresh_scopes(refresh)
            _candidate_oauth_audit(
                "refresh_scope",
                grant_type=grant_type,
                mode="omitted",
            )
        result = self._downstream_tokens.rotate(refresh, scopes)
        _candidate_oauth_audit(
            "token_success",
            grant_type=grant_type,
            refresh_mode=(
                "stable_project"
                if result.get("refresh_token") == refresh
                else "legacy_migration"
            ),
        )
        return result

    def finish_upstream(self, values: dict[str, list[str]]) -> str:
        state = _RUNTIME._single(values, "state")
        with self._lock:
            self._prune_locked()
            pending = self._pending.get(state)
            if not isinstance(pending, _CandidatePendingFederation):
                raise _RUNTIME.OAuthError("oauth_state_expired", 400)
            if pending.phase == "completed":
                return self._completion_location(state, pending)
            if pending.phase == "unknown":
                raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503)
            if pending.phase == "rejected":
                raise _RUNTIME.OAuthError("upstream_oauth_token_rejected", 400)
            if pending.phase != "pending":
                raise _RUNTIME.OAuthError("temporarily_unavailable", 503)
            if (
                len(self._codes) + self._candidate_code_reservations
                >= _RUNTIME.MAX_OAUTH_STATE_ENTRIES
            ):
                raise _RUNTIME.OAuthError("temporarily_unavailable", 503)
            pending.phase = "claimed"
            pending.reservation = True
            self._candidate_code_reservations += 1

        try:
            upstream_error = _RUNTIME._single(values, "error", required=False)
        except _RUNTIME.OAuthError:
            self._release_claim(state)
            raise
        if upstream_error:
            self._terminal_claim(state, "completed", "access_denied")
            with self._lock:
                completed = self._pending.get(state)
                if not isinstance(completed, _CandidatePendingFederation):
                    raise _RUNTIME.OAuthError("oauth_state_expired", 400)
                return self._completion_location(state, completed)
        try:
            code = _RUNTIME._single(values, "code")
            client_id = self._upstream_client()
        except _RUNTIME.OAuthError:
            self._release_claim(state)
            raise
        if not self._upstream_network_lock.acquire(
            timeout=OAUTH_WHOLE_OPERATION_TIMEOUT_SECONDS
        ):
            self._release_claim(state)
            raise _RUNTIME.OAuthError("upstream_oauth_connect_timeout", 503)
        try:
            try:
                verifier = pending.upstream_code_verifier
                if not isinstance(verifier, str) or not verifier:
                    self._terminal_claim(state, "unknown")
                    raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503)
                token = _CANDIDATE_UPSTREAM_TRANSPORT.post_form(
                    _RUNTIME.UPSTREAM_TOKEN_ENDPOINT,
                    {
                        "client_id": client_id,
                        "code": code,
                        "code_verifier": verifier,
                        "grant_type": "authorization_code",
                        "redirect_uri": self._config.upstream_callback_uri,
                        "resource": _RUNTIME.UPSTREAM_ISSUER,
                    },
                )
            except CandidateOAuthTransportError as exc:
                if (
                    exc.safe_reason == "upstream_oauth_result_unknown"
                    and exc.request_sent
                    and pending.upstream_restart_count
                    < CANDIDATE_UPSTREAM_AMBIGUOUS_REAUTH_MAX_ATTEMPTS
                ):
                    return self._restart_ambiguous_upstream_authorization(
                        state, pending, client_id
                    )
                if not exc.request_sent and exc.retryable:
                    self._release_claim(state)
                elif exc.safe_reason == "upstream_oauth_token_rejected":
                    self._terminal_claim(state, "rejected")
                else:
                    self._terminal_claim(state, "unknown")
                raise self._safe_upstream_error(exc) from None
            except BaseException as exc:
                self._terminal_claim(state, "unknown")
                if isinstance(exc, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
                    raise
                raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503) from None
        finally:
            self._upstream_network_lock.release()
        try:
            self._install_upstream_token(token)
        except Exception:
            self._terminal_claim(state, "unknown")
            raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503) from None

        try:
            downstream_code = self._completion_code(state)
        except Exception:
            self._terminal_claim(state, "unknown")
            raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503) from None
        with self._lock:
            current = self._pending.get(state)
            if current is not pending or not pending.reservation:
                raise _RUNTIME.OAuthError("upstream_oauth_result_unknown", 503)
            self._candidate_code_reservations -= 1
            pending.reservation = False
            pending.upstream_code_verifier = None
            self._codes[_RUNTIME._token_digest(downstream_code)] = (
                _CandidateAuthorizationCode(
                    redirect_uri=pending.redirect_uri,
                    code_challenge=pending.downstream_code_challenge,
                    scopes=pending.scopes,
                    expires_at=time.monotonic() + _RUNTIME.AUTHORIZATION_CODE_SECONDS,
                    refreshable=pending.refreshable,
                )
            )
            pending.phase = "completed"
            pending.outcome = "success"
            return self._completion_location(state, pending)


_CANDIDATE_SESSION_RUNTIME_LOCK = threading.RLock()
_CANDIDATE_SESSION_RUNTIME: CandidateSessionRuntimeRegistry | None = None


def _candidate_session_runtime() -> CandidateSessionRuntimeRegistry | None:
    with _CANDIDATE_SESSION_RUNTIME_LOCK:
        return _CANDIDATE_SESSION_RUNTIME


class _CandidateGatewayBrokerFactory(_INGRESS.DefaultGatewayBrokerFactory):
    """Install Candidate-only private CTM ownership for this worker only."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        runtime = CandidateSessionRuntimeRegistry()
        self._session_runtime = runtime
        global _CANDIDATE_SESSION_RUNTIME
        with _CANDIDATE_SESSION_RUNTIME_LOCK:
            _CANDIDATE_SESSION_RUNTIME = runtime


class _CandidateCodingToolsAdapter(
    CandidateSessionOwningAdapterMixin, _RUNTIME.CodingToolsAdapter
):
    """Use the sealed loopback route and retain only owned E4 runtimes."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        kwargs["client_factory"] = cleanup_guarded_client_factory(
            candidate_manifest_client_factory
        )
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
    pairs = (
        (getattr(plan, "candidate_id", None), binding.candidate_id),
        (getattr(plan, "gateway_source_commit", None), binding.gateway_source_commit),
        (getattr(plan, "backend_source_commit", None), binding.backend_source_commit),
        (getattr(plan, "backend_endpoint", None), binding.backend_endpoint),
        (getattr(plan, "backend_mode", None), binding.backend_mode),
        (getattr(plan, "backend_workspace_path", None), binding.backend_workspace_path),
        (getattr(plan, "backend_workspace_root", None), binding.backend_workspace_root),
        (getattr(plan, "catalog_lock_sha256", None), binding.catalog_lock_sha256),
        (getattr(plan, "catalog_sha256", None), binding.catalog_sha256),
        (getattr(plan, "policy_sha256", None), binding.policy_sha256),
        (getattr(plan, "execution_target_id", None), binding.execution_target_id),
        (getattr(plan, "gateway_project_id", None), binding.gateway_project_id),
        (getattr(plan, "workspace_root_id", None), binding.workspace_root_id),
        (getattr(plan, "workspace_root", None), binding.workspace_root),
        (getattr(plan, "worktree_branch", None), binding.worktree_branch),
        (getattr(plan, "worktree_commit", None), binding.worktree_commit),
        (getattr(plan, "server_name", None), binding.server_name),
        (getattr(plan, "server_version", None), binding.server_version),
        (getattr(plan, "protocol_version", None), binding.protocol_version),
        (getattr(plan, "public_tool_count", None), binding.public_tool_count),
    )
    if any(observed != expected for observed, expected in pairs):
        raise RuntimeError("sealed handoff plan differs from runtime binding")


def _candidate_sealed_family_id(plan: object, binding: HandoffBinding) -> str:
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
        or getattr(configuration, "workspace_root_id", None) != handoff_binding.workspace_root_id
        or getattr(configuration, "workspace_root", None) != Path(handoff_binding.workspace_root)
        or getattr(runtime_project, "project_id", None) != handoff_binding.gateway_project_id
        or getattr(runtime_project, "execution_target_id", None) != handoff_binding.execution_target_id
        or getattr(runtime_project, "workspace_root_id", None) != handoff_binding.workspace_root_id
        or getattr(runtime_project, "workspace_root", None) != handoff_binding.workspace_root
        or getattr(runtime_project, "workspace_root_sha256", None) != handoff_binding.workspace_root_sha256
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
        or getattr(head, "selected_lease_version_id", None) != getattr(lease, "lease_version_id", None)
        or getattr(head, "selected_lease_sha256", None) != getattr(lease, "lease_sha256", None)
        or getattr(head, "selected_lease_version", None) != getattr(lease, "lease_version", None)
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
    now = _parse_timestamp(_RUNTIME.utc_timestamp(), "trusted renewal clock")
    return _canonical_timestamp(now + timedelta(seconds=CANDIDATE_AUTHORITY_RENEWAL_LEASE_SECONDS))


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
    expected_prior_effective = context.grants if action is AuthorityAction.RENEW else ()
    if (
        receipt.action is not action
        or receipt.lease_family_id != context.family_id
        or receipt.expected_head_transition_sha256 != getattr(head, "head_transition_sha256", None)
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
    _candidate_validate_current_authority(context, lease, head)
    if head.head_kind is AuthorityHeadKind.ACTIVE:
        observed = authority.observe_authority_expiry(
            context.binding,
            actor="deployment:" + context.plan.candidate_id,
            trace_id=_candidate_renewal_trace_id(context, AuthorityAction.OBSERVE_EXPIRY, head),
        )
        if (
            getattr(observed, "lease_family_id", None) != context.family_id
            or getattr(observed, "expected_head", None) != head
            or getattr(observed, "expired_lease_sha256", None) != getattr(lease, "lease_sha256", None)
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
                if (expires_at - effective_at).total_seconds() > CANDIDATE_AUTHORITY_RENEWAL_THRESHOLD_SECONDS:
                    _candidate_mark_authority_state(
                        self,
                        ready=True,
                        result="sealed_verified",
                        renewal_state="verified",
                    )
                    return
                action = AuthorityAction.RENEW
            else:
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


_original_start_introspection_sidecar = getattr(_RUNTIME, "_start_introspection_sidecar", None)


def _candidate_start_introspection_sidecar(
    config: object, tokens: object
) -> tuple[object, object]:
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
    health["authority_renewal_interval_seconds"] = CANDIDATE_AUTHORITY_RENEWAL_INTERVAL_SECONDS
    health["authority_renewal_threshold_seconds"] = CANDIDATE_AUTHORITY_RENEWAL_THRESHOLD_SECONDS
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


def _candidate_close_ctm_owners() -> None:
    registry = _candidate_session_runtime()
    if registry is not None:
        registry.abandon_all()


_original_root_asgi_call = _RUNTIME.RootASGI.__call__
_original_gateway_transition_task = _INGRESS_SERVICE.GatewayService._transition_task


def _candidate_transition_task(
    self: object,
    repository: object,
    authentication: object,
    task: object,
    call: object,
) -> object:
    result = _original_gateway_transition_task(
        self, repository, authentication, task, call
    )
    if getattr(result, "is_error", True):
        return result
    encoded = getattr(result, "structured_content_json", None)
    task_id = getattr(task, "task_id", None)
    try:
        decoded = json.loads(encoded) if isinstance(encoded, str) else None
        data = decoded.get("data") if isinstance(decoded, dict) else None
        terminal = (
            isinstance(data, dict)
            and data.get("task_status") in {"completed", "cancelled", "failed"}
        )
    except (TypeError, ValueError, json.JSONDecodeError):
        terminal = False
    if terminal and isinstance(task_id, str):
        registry = _candidate_session_runtime()
        if registry is not None:
            registry.release_task(task_id)
    return result


async def _candidate_root_asgi_call(
    self: object,
    scope: object,
    receive: Callable[[], object],
    send: Callable[[object], object],
) -> None:
    if not isinstance(scope, Mapping) or scope.get("type") != "lifespan":
        await _original_root_asgi_call(self, scope, receive, send)
        return

    async def observed_receive() -> object:
        message = await receive()
        if isinstance(message, dict) and message.get("type") == "lifespan.shutdown":
            await asyncio.to_thread(_candidate_close_ctm_owners)
        return message

    await _original_root_asgi_call(self, scope, observed_receive, send)


# Patch only the isolated module object.  No ordinary Gateway import receives
# any of these composition changes.
_RUNTIME.SUPPORTED_SCOPES = _CANDIDATE_SUPPORTED_SCOPES
_RUNTIME.EXPECTED_CATALOG_LOCK_SHA256 = EXPECTED_CATALOG_LOCK_SHA256
_RUNTIME._scope_tuple = _candidate_scope_tuple
_RUNTIME.DownstreamTokenStore = _CandidateDownstreamTokenStore
_RUNTIME.OAuthBroker = _CandidateOAuthBroker
_RUNTIME.CodingToolsAdapter = _CandidateCodingToolsAdapter
_INGRESS.DefaultGatewayBrokerFactory = _CandidateGatewayBrokerFactory
_RUNTIME._desired_grants = _runtime_grants
_RUNTIME.RuntimeConfig.from_env = classmethod(_candidate_runtime_config_from_env)
_RUNTIME.Runtime._initialize_task = _candidate_initialize_task
_RUNTIME.Runtime._ensure_authority = _candidate_ensure_authority
_RUNTIME.Runtime._authority_renewal_loop = _candidate_authority_renewal_loop
if callable(_original_start_introspection_sidecar):
    _RUNTIME._start_introspection_sidecar = _candidate_start_introspection_sidecar
_RUNTIME.Runtime.health = property(_candidate_health)
_RUNTIME.create_gateway_app = _candidate_create_gateway_app
_RUNTIME.RootASGI.__call__ = _candidate_root_asgi_call
_INGRESS_SERVICE.GatewayService._transition_task = _candidate_transition_task

install_transport_cleanup()
install_cleanup_atexit(_candidate_session_runtime)

app = _RUNTIME.app
get_runtime = _RUNTIME.get_runtime
main = _RUNTIME.main


if __name__ == "__main__":
    raise SystemExit(main())
