"""Deterministic, transport-free replacement-E1 authority service.

Only a trusted, typed :class:`AuthorityBinding` can enter positive authority.
Caller strings, adapter metadata, and convenient defaults never manufacture a
project, principal, target, or workspace identity.  Durable lifecycle and
denial mutations remain behind the injected repository.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Mapping, Protocol
from uuid import uuid4

from harness_gateway.core.contracts import (
    MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES,
    MAX_AUTHORITY_PROVIDER_ID_BYTES,
    MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
    AuthorityAction,
    AuthorityBinding,
    AuthorityEvidence,
    AuthorityExpiryObservation,
    AuthorityResourceKind,
    AuthorityHeadKind,
    AuthorityHeadSnapshot,
    AuthorityReceipt,
    AuthorityTime,
    AuthorizationPhase,
    GatewayLocalAuthorizationDecision,
    GatewayLocalAuthorizationFact,
    GatewayLocalOperationKind,
    MutationReconciliation,
    MutationReconciliationEvidence,
    PrincipalBindingObservation,
    PrincipalBindingRotationEvidence,
    ProjectAuthorityBinding,
    ProjectTaskCreateGrant,
    ProjectTaskCreateGrantEvidence,
    ProjectTaskCreateGrantRevocation,
    ProjectTaskCreateGrantRevocationEvidence,
    TaskCapabilityGrant,
    TaskCapability,
    TaskCapabilityLease,
    TaskAuthorizationDecision,
    ToolAuthorizationBlock,
    ToolAuthorizationInternalReason,
    ToolAuthorizationPublicReason,
    ToolBinding,
    ToolInvocation,
    ToolInvocationRequest,
    ToolInvocationState,
    ValidationError,
    authority_evidence_comparison_sha256,
    authority_evidence_id_sha256,
    capture_authority_time,
    compute_task_authorization_sha256,
    compute_gateway_local_authorization_fact_sha256,
    compute_mutation_reconciliation_evidence_id_sha256,
    compute_project_task_create_grant_evidence_id_sha256,
    compute_project_task_create_grant_revocation_evidence_id_sha256,
    compute_trusted_principal_binding_equality_sha256,
    missing_task_capability_grants,
    task_capability_grant_facts,
    presented_authority_evidence_sha256,
    tool_argument_facts,
    tool_request_sha256,
    tool_transition_intent_sha256,
)


class TrustedClock(Protocol):
    """Return one canonical UTC timestamp for one authority operation."""

    def __call__(self) -> str: ...


class TrustedAuthorityProvider(Protocol):
    """Produce validated evidence without exposing provider bytes."""

    def present(self, presented_bytes: bytes) -> AuthorityEvidence: ...

    def present_binding_rotation(
        self, presented_bytes: bytes
    ) -> PrincipalBindingRotationEvidence: ...

    def present_project_task_create_grant(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantEvidence: ...

    def present_project_task_create_grant_revocation(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantRevocationEvidence: ...

    def present_mutation_reconciliation(
        self, presented_bytes: bytes
    ) -> MutationReconciliationEvidence: ...


class _AuthorityRepository(Protocol):
    """Private persistence boundary used by :class:`AuthorityService`."""

    def read_authority_time_high_water(self) -> tuple[str | None, int]: ...

    def read_current_task_authority(
        self, binding: AuthorityBinding
    ) -> tuple[TaskCapabilityLease, AuthorityHeadSnapshot] | None: ...

    def record_authorization_block(self, **kwargs: object) -> ToolAuthorizationBlock: ...

    def commit_authorization_bundle(self, **kwargs: object) -> object: ...

    def _apply_authority_change(
        self,
        evidence: AuthorityEvidence,
        *,
        requested_lease_expires_at: str | None,
        actor: str,
        trace_id: str,
        trusted_clock: Callable[[], str],
    ) -> AuthorityReceipt | ToolAuthorizationBlock: ...

    def _observe_authority_expiry(
        self,
        binding: AuthorityBinding,
        *,
        actor: str,
        trace_id: str,
        trusted_clock: Callable[[], str],
    ) -> AuthorityExpiryObservation: ...

    def _commit_principal_binding_rotation(
        self,
        evidence: PrincipalBindingRotationEvidence,
        *,
        actor: str,
        trace_id: str,
        trusted_clock: Callable[[], str],
    ) -> PrincipalBindingObservation: ...

    def _issue_project_task_create_grant(
        self,
        evidence: ProjectTaskCreateGrantEvidence,
        *,
        trusted_clock: Callable[[], str],
    ) -> ProjectTaskCreateGrant: ...

    def _revoke_project_task_create_grant(
        self,
        evidence: ProjectTaskCreateGrantRevocationEvidence,
        *,
        trusted_clock: Callable[[], str],
    ) -> ProjectTaskCreateGrantRevocation: ...

    def _reconcile_mutation_fence(
        self,
        evidence: MutationReconciliationEvidence,
        *,
        trusted_clock: Callable[[], str],
    ) -> MutationReconciliation: ...


@dataclass(frozen=True, slots=True)
class AuthorityEvaluation:
    binding: AuthorityBinding
    lease: TaskCapabilityLease
    head: AuthorityHeadSnapshot
    authority_time: AuthorityTime
    required_grants: tuple[TaskCapabilityGrant, ...]
    effective_grants: tuple[TaskCapabilityGrant, ...]


@dataclass(frozen=True, slots=True)
class _RequestFacts:
    request: ToolInvocationRequest
    tool_binding: ToolBinding
    authority_binding: AuthorityBinding
    operation_task_version: int
    arguments_sha256: str
    arguments_byte_count: int
    arguments_item_count: int
    request_sha256: str


@dataclass(frozen=True, slots=True)
class _EvaluationOutcome:
    evaluation: AuthorityEvaluation | None
    block: ToolAuthorizationBlock | None
    authority_time: AuthorityTime | None
    lease: TaskCapabilityLease | None = None
    head: AuthorityHeadSnapshot | None = None
    effective_grants: tuple[TaskCapabilityGrant, ...] = ()


def _block(
    public: ToolAuthorizationPublicReason,
    internal: ToolAuthorizationInternalReason,
    missing: tuple[TaskCapabilityGrant, ...] = (),
) -> ToolAuthorizationBlock:
    # Tool authorization has a smaller closed reason matrix than lifecycle
    # denials.  Lifecycle-specific details never escape through this surface.
    if internal in {
        ToolAuthorizationInternalReason.EXPIRED,
        ToolAuthorizationInternalReason.REVOKED,
    }:
        public = ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE
        internal = ToolAuthorizationInternalReason.MISSING_FAMILY_OR_HEAD
    elif internal in {
        ToolAuthorizationInternalReason.BINDING_MISMATCH,
        ToolAuthorizationInternalReason.EVIDENCE_REPLAY,
        ToolAuthorizationInternalReason.AMBIGUOUS_HEAD,
    }:
        public = ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE
        internal = ToolAuthorizationInternalReason.AUDIT_FAILURE

    admissible = {
        (
            ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
            ToolAuthorizationInternalReason.GRANT_MISSING,
        ),
        (
            ToolAuthorizationPublicReason.OPERATION_UNAVAILABLE,
            ToolAuthorizationInternalReason.FUTURE_ACTIVATION,
        ),
        *(
            (
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                reason,
            )
            for reason in (
                ToolAuthorizationInternalReason.MISSING_FAMILY_OR_HEAD,
                ToolAuthorizationInternalReason.UNTRUSTED_CLOCK,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
                ToolAuthorizationInternalReason.QUOTA,
            )
        ),
    }
    if (public, internal) not in admissible:
        public = ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE
        internal = ToolAuthorizationInternalReason.AUDIT_FAILURE
    if not (
        public is ToolAuthorizationPublicReason.CAPABILITY_REQUIRED
        and internal is ToolAuthorizationInternalReason.GRANT_MISSING
    ):
        missing = ()
    return ToolAuthorizationBlock(public, internal, missing)


def _canonical_clock_value(value: object) -> str:
    if not isinstance(value, str):
        raise ValidationError("source_now", "must be a canonical timestamp")
    try:
        if not value.endswith("Z"):
            raise ValueError
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
        canonical = (
            parsed.astimezone(timezone.utc)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValidationError("source_now", "must be a canonical timestamp") from exc
    if value != canonical:
        raise ValidationError("source_now", "must be a canonical timestamp")
    return value


def _contract_time(value: str, field_name: str) -> datetime:
    """Parse a timestamp already validated by an immutable contract."""

    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
            tzinfo=timezone.utc
        )
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValidationError(field_name, "must be a canonical timestamp") from exc


_OFFLINE_PRESENTATION_DOMAIN = (
    "harness.gateway.authority.offline-presentation.v1"
)
_OFFLINE_SIGNATURE_DOMAIN = (
    "harness.gateway.authority.offline-presentation-signature.v1"
)
_OFFLINE_SIGNATURE_ALGORITHM = "hmac-sha256"
_OFFLINE_ENVELOPE_KEYS = frozenset(
    {
        "schema_version",
        "digest_domain",
        "provider_id",
        "provider_key_id",
        "signature_algorithm",
        "receipt",
        "signature_sha256",
    }
)
_OFFLINE_RECEIPT_KEYS = frozenset(
    {
        "receipt_id",
        "action",
        "lease_family_id",
        "expected_head_transition_sha256",
        "binding",
        "proposed_grants",
        "evidence_issued_at",
        "evidence_expires_at",
        "evidence_id_sha256",
        "nonce_hex",
        "external_reference",
    }
)
_OFFLINE_BINDING_KEYS = frozenset(
    {
        "project_id",
        "operation_task_id",
        "stable_principal_binding_id",
        "principal_binding_hmac_key_id",
        "principal_binding_hmac_sha256",
        "execution_target_id",
        "workspace_root_sha256",
    }
)
_OFFLINE_GRANT_KEYS = frozenset(
    {"capability", "resource_kind", "resource_identity_digest"}
)
_OFFLINE_ROTATION_PRESENTATION_DOMAIN = (
    "harness.gateway.authority.offline-principal-binding-rotation.v1"
)
_OFFLINE_ROTATION_SIGNATURE_DOMAIN = (
    "harness.gateway.authority.offline-principal-binding-rotation-signature.v1"
)
_OFFLINE_PROJECT_CREATE_PRESENTATION_DOMAIN = (
    "harness.gateway.authority.offline-project-task-create-grant.v1"
)
_OFFLINE_PROJECT_CREATE_SIGNATURE_DOMAIN = (
    "harness.gateway.authority.offline-project-task-create-grant-signature.v1"
)
_OFFLINE_PROJECT_REVOKE_PRESENTATION_DOMAIN = (
    "harness.gateway.authority.offline-project-task-create-revocation.v1"
)
_OFFLINE_PROJECT_REVOKE_SIGNATURE_DOMAIN = (
    "harness.gateway.authority.offline-project-task-create-revocation-signature.v1"
)
_OFFLINE_MUTATION_RECONCILIATION_PRESENTATION_DOMAIN = (
    "harness.gateway.authority.offline-mutation-reconciliation.v1"
)
_OFFLINE_MUTATION_RECONCILIATION_SIGNATURE_DOMAIN = (
    "harness.gateway.authority.offline-mutation-reconciliation-signature.v1"
)
_OFFLINE_ROTATION_ENVELOPE_KEYS = frozenset(
    {
        "schema_version",
        "digest_domain",
        "provider_id",
        "provider_key_id",
        "signature_algorithm",
        "rotation",
        "signature_sha256",
    }
)
_OFFLINE_ROTATION_KEYS = frozenset(
    {
        "observation_id",
        "lease_family_id",
        "binding",
        "old_provider_id",
        "old_provider_key_id",
        "old_principal_binding_hmac_key_id",
        "old_principal_binding_hmac_sha256",
        "new_provider_id",
        "new_provider_key_id",
        "new_principal_binding_hmac_key_id",
        "new_principal_binding_hmac_sha256",
        "expected_current_head",
        "trusted_equality_claim_sha256",
        "evidence_issued_at",
        "evidence_expires_at",
        "nonce_hex",
    }
)
_OFFLINE_HEAD_KEYS = frozenset(
    {
        "head_kind",
        "selected_lease_version_id",
        "selected_lease_sha256",
        "selected_lease_version",
        "head_ordinal",
        "head_transition_id",
        "head_transition_sha256",
    }
)
_OFFLINE_PROJECT_EVIDENCE_ENVELOPE_KEYS = frozenset(
    {
        "schema_version",
        "digest_domain",
        "provider_id",
        "provider_key_id",
        "signature_algorithm",
        "evidence",
        "signature_sha256",
    }
)
_OFFLINE_PROJECT_BINDING_KEYS = frozenset(
    {
        "project_id",
        "stable_principal_binding_id",
        "principal_binding_hmac_key_id",
        "principal_binding_hmac_sha256",
        "execution_target_id",
        "workspace_root_sha256",
    }
)
_OFFLINE_PROJECT_CREATE_EVIDENCE_KEYS = frozenset(
    {
        "binding",
        "create_invocation_id",
        "create_request_sha256",
        "grant_expires_at",
        "evidence_issued_at",
        "evidence_expires_at",
        "evidence_id_sha256",
        "nonce_hex",
    }
)
_OFFLINE_PROJECT_REVOKE_EVIDENCE_KEYS = frozenset(
    {
        "grant_id",
        "grant_sha256",
        "binding",
        "evidence_issued_at",
        "evidence_expires_at",
        "evidence_id_sha256",
        "nonce_hex",
    }
)
_OFFLINE_MUTATION_RECONCILIATION_EVIDENCE_KEYS = frozenset(
    {
        "fence_id",
        "fence_sha256",
        "invocation_id",
        "original_outcome_sha256",
        "evidence_issued_at",
        "evidence_expires_at",
        "evidence_id_sha256",
        "nonce_hex",
    }
)
_VERSION_CREATING_ACTIONS = frozenset(
    {
        AuthorityAction.ISSUE,
        AuthorityAction.REPLACE,
        AuthorityAction.GRANT,
        AuthorityAction.RESTRICT,
        AuthorityAction.RENEW,
        AuthorityAction.REISSUE,
    }
)


def _canonical_json_bytes(value: object, field_name: str) -> bytes:
    try:
        text = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return text.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValidationError(field_name, "must be canonical UTF-8 JSON") from exc


def _reject_json_constant(value: str) -> object:
    del value
    raise ValueError("non-finite JSON number")


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _exact_object(
    value: object, expected_keys: frozenset[str], field_name: str
) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != expected_keys:
        raise ValidationError(field_name, "has an invalid member set")
    if any(not isinstance(key, str) for key in value):
        raise ValidationError(field_name, "has a non-text member name")
    return value


def _bounded_token(value: object, field_name: str, maximum: int) -> str:
    try:
        encoded = value.encode("utf-8") if isinstance(value, str) else b""
    except UnicodeEncodeError as exc:
        raise ValidationError(field_name, "must be a bounded lowercase token") from exc
    if (
        not isinstance(value, str)
        or not value
        or len(encoded) > maximum
        or any(ord(character) > 0x7F for character in value)
        or not value[0].isalnum()
        or any(
            not (character.islower() or character.isdigit() or character in "._:-")
            for character in value
        )
    ):
        raise ValidationError(field_name, "must be a bounded lowercase token")
    return value


def _lower_hex(value: object, field_name: str, byte_count: int) -> str:
    if not isinstance(value, str) or len(value) != byte_count * 2:
        raise ValidationError(field_name, "must have the exact hexadecimal length")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValidationError(field_name, "must be lowercase hexadecimal") from exc
    if len(raw) != byte_count or raw.hex() != value:
        raise ValidationError(field_name, "must be lowercase hexadecimal")
    return value


class OfflineTrustedAuthorityProvider:
    """Verify the deterministic E1 offline authority presentation.

    The object retains only a private copy of configured verification keys.
    Multiple key IDs may be active concurrently so a presentation made before
    a deterministic key rotation remains independently verifiable.  It never
    signs, manufactures, or repairs evidence.
    """

    __slots__ = ("_active_provider_id", "_verify_keys")

    def __init__(
        self,
        provider_id: str,
        verify_keys: Mapping[str, bytes],
        *,
        retained_provider_keys: Mapping[str, Mapping[str, bytes]] | None = None,
    ) -> None:
        self._active_provider_id = _bounded_token(
            provider_id, "provider_id", MAX_AUTHORITY_PROVIDER_ID_BYTES
        )
        provider_sets: dict[str, Mapping[str, bytes]] = {
            self._active_provider_id: verify_keys
        }
        if retained_provider_keys is not None:
            if not isinstance(retained_provider_keys, Mapping):
                raise ValidationError(
                    "retained_provider_keys", "must be a provider-key mapping"
                )
            for retained_id, retained_keys in retained_provider_keys.items():
                canonical_provider = _bounded_token(
                    retained_id,
                    "provider_id",
                    MAX_AUTHORITY_PROVIDER_ID_BYTES,
                )
                if canonical_provider in provider_sets:
                    raise ValidationError(
                        "retained_provider_keys", "contains a duplicate provider ID"
                    )
                provider_sets[canonical_provider] = retained_keys

        copied: dict[tuple[str, str], bytes] = {}
        for canonical_provider, provider_keys in provider_sets.items():
            if not isinstance(provider_keys, Mapping) or not provider_keys:
                raise ValidationError(
                    "verify_keys", "must be a nonempty key mapping"
                )
            for key_id, key in provider_keys.items():
                canonical_id = _bounded_token(
                    key_id, "provider_key_id", MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES
                )
                identity = (canonical_provider, canonical_id)
                if identity in copied:
                    raise ValidationError(
                        "verify_keys", "contains a duplicate provider/key pair"
                    )
                if not isinstance(key, bytes) or not 32 <= len(key) <= 128:
                    raise ValidationError(
                        "verify_key", "must contain 32 through 128 opaque bytes"
                    )
                copied[identity] = bytes(key)
        self._verify_keys = copied

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(provider_id={self._active_provider_id!r}, "
            f"key_count={len(self._verify_keys)})"
        )

    def _verified_auxiliary_evidence(
        self,
        presented_bytes: bytes,
        *,
        presentation_domain: str,
        signature_domain: str,
        evidence_keys: frozenset[str],
    ) -> tuple[str, str, dict[str, object]]:
        if (
            not isinstance(presented_bytes, bytes)
            or not presented_bytes
            or len(presented_bytes) > MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES
        ):
            raise ValidationError(
                "presented_bytes", "must be bounded nonempty evidence bytes"
            )
        try:
            parsed = json.loads(
                presented_bytes.decode("utf-8", errors="strict"),
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeDecodeError, ValueError, TypeError) as exc:
            raise ValidationError(
                "presented_bytes", "must be canonical UTF-8 JSON"
            ) from exc
        if _canonical_json_bytes(parsed, "presented_bytes") != presented_bytes:
            raise ValidationError(
                "presented_bytes", "must use the exact canonical bytes"
            )
        envelope = _exact_object(
            parsed,
            _OFFLINE_PROJECT_EVIDENCE_ENVELOPE_KEYS,
            "presented_auxiliary_evidence",
        )
        if (
            type(envelope["schema_version"]) is not int
            or envelope["schema_version"] != 1
            or envelope["digest_domain"] != presentation_domain
            or envelope["signature_algorithm"]
            != _OFFLINE_SIGNATURE_ALGORITHM
        ):
            raise ValidationError(
                "presented_auxiliary_evidence",
                "has an unsupported schema or algorithm",
            )
        provider_id = _bounded_token(
            envelope["provider_id"],
            "provider_id",
            MAX_AUTHORITY_PROVIDER_ID_BYTES,
        )
        provider_key_id = _bounded_token(
            envelope["provider_key_id"],
            "provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        )
        verify_key = self._verify_keys.get((provider_id, provider_key_id))
        if verify_key is None:
            raise ValidationError(
                "provider_key_id", "is not a retained provider/key identity"
            )
        signature = _lower_hex(
            envelope["signature_sha256"], "signature_sha256", 32
        )
        signature_preimage = {
            "schema_version": 1,
            "digest_domain": signature_domain,
            "provider_id": provider_id,
            "provider_key_id": provider_key_id,
            "signature_algorithm": _OFFLINE_SIGNATURE_ALGORITHM,
            "evidence": envelope["evidence"],
        }
        expected_signature = hmac.new(
            verify_key,
            _canonical_json_bytes(signature_preimage, "signature_preimage"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            raise ValidationError("signature_sha256", "verification failed")
        evidence = _exact_object(
            envelope["evidence"], evidence_keys, "evidence"
        )
        return provider_id, provider_key_id, evidence

    def present_project_task_create_grant(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantEvidence:
        provider_id, provider_key_id, evidence = (
            self._verified_auxiliary_evidence(
                presented_bytes,
                presentation_domain=(
                    _OFFLINE_PROJECT_CREATE_PRESENTATION_DOMAIN
                ),
                signature_domain=_OFFLINE_PROJECT_CREATE_SIGNATURE_DOMAIN,
                evidence_keys=_OFFLINE_PROJECT_CREATE_EVIDENCE_KEYS,
            )
        )
        binding_value = _exact_object(
            evidence["binding"], _OFFLINE_PROJECT_BINDING_KEYS, "binding"
        )
        try:
            binding = ProjectAuthorityBinding(**binding_value)
        except (TypeError, ValidationError) as exc:
            raise ValidationError(
                "binding", "has an invalid canonical projection"
            ) from exc
        nonce_hex = _lower_hex(evidence["nonce_hex"], "nonce_hex", 32)
        values = {
            "provider_id": provider_id,
            "provider_key_id": provider_key_id,
            "binding": binding,
            "create_invocation_id": evidence["create_invocation_id"],
            "create_request_sha256": evidence["create_request_sha256"],
            "grant_expires_at": evidence["grant_expires_at"],
            "evidence_issued_at": evidence["evidence_issued_at"],
            "evidence_expires_at": evidence["evidence_expires_at"],
            "nonce_sha256": hashlib.sha256(
                bytes.fromhex(nonce_hex)
            ).hexdigest(),
        }
        expected_id = compute_project_task_create_grant_evidence_id_sha256(
            **values
        )
        if evidence["evidence_id_sha256"] != expected_id:
            raise ValidationError(
                "evidence_id_sha256", "does not match create-grant evidence"
            )
        try:
            return ProjectTaskCreateGrantEvidence(
                **values, evidence_id_sha256=expected_id
            )
        except (TypeError, ValidationError) as exc:
            raise ValidationError(
                "evidence", "has an invalid create-grant projection"
            ) from exc

    def present_project_task_create_grant_revocation(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantRevocationEvidence:
        provider_id, provider_key_id, evidence = (
            self._verified_auxiliary_evidence(
                presented_bytes,
                presentation_domain=(
                    _OFFLINE_PROJECT_REVOKE_PRESENTATION_DOMAIN
                ),
                signature_domain=_OFFLINE_PROJECT_REVOKE_SIGNATURE_DOMAIN,
                evidence_keys=_OFFLINE_PROJECT_REVOKE_EVIDENCE_KEYS,
            )
        )
        binding_value = _exact_object(
            evidence["binding"], _OFFLINE_PROJECT_BINDING_KEYS, "binding"
        )
        try:
            binding = ProjectAuthorityBinding(**binding_value)
        except (TypeError, ValidationError) as exc:
            raise ValidationError(
                "binding", "has an invalid canonical projection"
            ) from exc
        nonce_hex = _lower_hex(evidence["nonce_hex"], "nonce_hex", 32)
        values = {
            "provider_id": provider_id,
            "provider_key_id": provider_key_id,
            "grant_id": evidence["grant_id"],
            "grant_sha256": evidence["grant_sha256"],
            "binding": binding,
            "evidence_issued_at": evidence["evidence_issued_at"],
            "evidence_expires_at": evidence["evidence_expires_at"],
            "nonce_sha256": hashlib.sha256(
                bytes.fromhex(nonce_hex)
            ).hexdigest(),
        }
        expected_id = (
            compute_project_task_create_grant_revocation_evidence_id_sha256(
                **values
            )
        )
        if evidence["evidence_id_sha256"] != expected_id:
            raise ValidationError(
                "evidence_id_sha256",
                "does not match create-grant revocation evidence",
            )
        try:
            return ProjectTaskCreateGrantRevocationEvidence(
                **values, evidence_id_sha256=expected_id
            )
        except (TypeError, ValidationError) as exc:
            raise ValidationError(
                "evidence", "has an invalid create-grant revocation projection"
            ) from exc

    def present_mutation_reconciliation(
        self, presented_bytes: bytes
    ) -> MutationReconciliationEvidence:
        provider_id, provider_key_id, evidence = (
            self._verified_auxiliary_evidence(
                presented_bytes,
                presentation_domain=(
                    _OFFLINE_MUTATION_RECONCILIATION_PRESENTATION_DOMAIN
                ),
                signature_domain=(
                    _OFFLINE_MUTATION_RECONCILIATION_SIGNATURE_DOMAIN
                ),
                evidence_keys=(
                    _OFFLINE_MUTATION_RECONCILIATION_EVIDENCE_KEYS
                ),
            )
        )
        nonce_hex = _lower_hex(evidence["nonce_hex"], "nonce_hex", 32)
        values = {
            "provider_id": provider_id,
            "provider_key_id": provider_key_id,
            "fence_id": evidence["fence_id"],
            "fence_sha256": evidence["fence_sha256"],
            "invocation_id": evidence["invocation_id"],
            "original_outcome_sha256": evidence[
                "original_outcome_sha256"
            ],
            "evidence_issued_at": evidence["evidence_issued_at"],
            "evidence_expires_at": evidence["evidence_expires_at"],
            "nonce_sha256": hashlib.sha256(
                bytes.fromhex(nonce_hex)
            ).hexdigest(),
        }
        expected_id = compute_mutation_reconciliation_evidence_id_sha256(
            **values
        )
        if evidence["evidence_id_sha256"] != expected_id:
            raise ValidationError(
                "evidence_id_sha256",
                "does not match mutation reconciliation evidence",
            )
        try:
            return MutationReconciliationEvidence(
                **values, evidence_id_sha256=expected_id
            )
        except (TypeError, ValidationError) as exc:
            raise ValidationError(
                "evidence", "has an invalid mutation reconciliation projection"
            ) from exc

    def present(self, presented_bytes: bytes) -> AuthorityEvidence:
        if (
            not isinstance(presented_bytes, bytes)
            or not presented_bytes
            or len(presented_bytes) > MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES
        ):
            raise ValidationError(
                "presented_bytes", "must be bounded nonempty evidence bytes"
            )
        try:
            text = presented_bytes.decode("utf-8", errors="strict")
            parsed = json.loads(
                text,
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeDecodeError, ValueError, TypeError) as exc:
            raise ValidationError(
                "presented_bytes", "must be canonical UTF-8 JSON"
            ) from exc
        if _canonical_json_bytes(parsed, "presented_bytes") != presented_bytes:
            raise ValidationError("presented_bytes", "must use the exact canonical bytes")

        envelope = _exact_object(
            parsed, _OFFLINE_ENVELOPE_KEYS, "presented_evidence"
        )
        if (
            type(envelope["schema_version"]) is not int
            or envelope["schema_version"] != 1
            or envelope["digest_domain"] != _OFFLINE_PRESENTATION_DOMAIN
            or envelope["signature_algorithm"] != _OFFLINE_SIGNATURE_ALGORITHM
        ):
            raise ValidationError(
                "presented_evidence", "has an unsupported schema or algorithm"
            )
        provider_id = _bounded_token(
            envelope["provider_id"],
            "provider_id",
            MAX_AUTHORITY_PROVIDER_ID_BYTES,
        )
        provider_key_id = _bounded_token(
            envelope["provider_key_id"],
            "provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        )
        verify_key = self._verify_keys.get((provider_id, provider_key_id))
        if verify_key is None:
            raise ValidationError(
                "provider_key_id", "is not a retained provider/key identity"
            )
        signature = _lower_hex(
            envelope["signature_sha256"], "signature_sha256", 32
        )
        signature_preimage = {
            "schema_version": 1,
            "digest_domain": _OFFLINE_SIGNATURE_DOMAIN,
            "provider_id": provider_id,
            "provider_key_id": provider_key_id,
            "signature_algorithm": _OFFLINE_SIGNATURE_ALGORITHM,
            "receipt": envelope["receipt"],
        }
        expected_signature = hmac.new(
            verify_key,
            _canonical_json_bytes(signature_preimage, "signature_preimage"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            raise ValidationError("signature_sha256", "verification failed")

        receipt = _exact_object(
            envelope["receipt"], _OFFLINE_RECEIPT_KEYS, "receipt"
        )
        binding_value = _exact_object(
            receipt["binding"], _OFFLINE_BINDING_KEYS, "binding"
        )
        try:
            binding = AuthorityBinding(**binding_value)
        except (TypeError, ValidationError) as exc:
            raise ValidationError("binding", "has an invalid canonical projection") from exc

        raw_grants = receipt["proposed_grants"]
        if not isinstance(raw_grants, list):
            raise ValidationError("proposed_grants", "must be a canonical list")
        grants: list[TaskCapabilityGrant] = []
        for raw_grant in raw_grants:
            grant_value = _exact_object(
                raw_grant, _OFFLINE_GRANT_KEYS, "proposed_grant"
            )
            try:
                grant = TaskCapabilityGrant(
                    TaskCapability(grant_value["capability"]),
                    AuthorityResourceKind(grant_value["resource_kind"]),
                    grant_value["resource_identity_digest"],
                )
            except (TypeError, ValueError, ValidationError) as exc:
                raise ValidationError(
                    "proposed_grants", "has an invalid canonical projection"
                ) from exc
            grants.append(grant)
        canonical_grants, _, grants_sha256, grants_count = (
            task_capability_grant_facts(tuple(grants))
        )
        if [grant.canonical_value for grant in canonical_grants] != raw_grants:
            raise ValidationError(
                "proposed_grants", "must be sorted, unique, and canonical"
            )
        try:
            action = AuthorityAction(receipt["action"])
        except (TypeError, ValueError) as exc:
            raise ValidationError("action", "must be a user authority action") from exc
        if action is AuthorityAction.OBSERVE_EXPIRY:
            raise ValidationError("action", "must be a user authority action")
        if (action in _VERSION_CREATING_ACTIONS) != bool(canonical_grants):
            raise ValidationError(
                "proposed_grants", "violates the authority action matrix"
            )

        nonce_hex = _lower_hex(receipt["nonce_hex"], "nonce_hex", 32)
        nonce_sha256 = hashlib.sha256(bytes.fromhex(nonce_hex)).hexdigest()
        evidence_id = authority_evidence_id_sha256(
            provider_id=provider_id,
            provider_key_id=provider_key_id,
            action=action,
            lease_family_id=receipt["lease_family_id"],
            expected_head_transition_sha256=receipt[
                "expected_head_transition_sha256"
            ],
            project_id=binding.project_id,
            operation_task_id=binding.operation_task_id,
            stable_principal_binding_id=binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
            execution_target_id=binding.execution_target_id,
            workspace_root_sha256=binding.workspace_root_sha256,
            proposed_grants_sha256=grants_sha256,
            proposed_grants_count=grants_count,
            evidence_issued_at=receipt["evidence_issued_at"],
            evidence_expires_at=receipt["evidence_expires_at"],
            nonce_sha256=nonce_sha256,
        )
        if receipt["evidence_id_sha256"] != evidence_id:
            raise ValidationError("evidence_id_sha256", "does not match evidence")

        presented_bytes_sha256 = presented_authority_evidence_sha256(
            presented_bytes
        )
        presented_receipt_sha256 = hashlib.sha256(
            _canonical_json_bytes(receipt, "receipt")
        ).hexdigest()
        comparison_sha256 = authority_evidence_comparison_sha256(
            provider_id=provider_id,
            provider_key_id=provider_key_id,
            evidence_id_sha256=evidence_id,
            nonce_sha256=nonce_sha256,
            presented_bytes_sha256=presented_bytes_sha256,
            action=action,
            lease_family_id=receipt["lease_family_id"],
            expected_head_transition_sha256=receipt[
                "expected_head_transition_sha256"
            ],
            project_id=binding.project_id,
            operation_task_id=binding.operation_task_id,
            stable_principal_binding_id=binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=binding.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=binding.principal_binding_hmac_sha256,
            execution_target_id=binding.execution_target_id,
            workspace_root_sha256=binding.workspace_root_sha256,
            proposed_grants_sha256=grants_sha256,
            proposed_grants_count=grants_count,
            evidence_issued_at=receipt["evidence_issued_at"],
            evidence_expires_at=receipt["evidence_expires_at"],
        )
        try:
            return AuthorityEvidence(
                provider_id=provider_id,
                provider_key_id=provider_key_id,
                receipt_id=receipt["receipt_id"],
                action=action,
                lease_family_id=receipt["lease_family_id"],
                expected_head_transition_sha256=receipt[
                    "expected_head_transition_sha256"
                ],
                binding=binding,
                proposed_grants=canonical_grants,
                evidence_issued_at=receipt["evidence_issued_at"],
                evidence_expires_at=receipt["evidence_expires_at"],
                evidence_id_sha256=evidence_id,
                nonce_sha256=nonce_sha256,
                presented_bytes_sha256=presented_bytes_sha256,
                presented_receipt_sha256=presented_receipt_sha256,
                presented_comparison_sha256=comparison_sha256,
                external_reference=receipt["external_reference"],
            )
        except (TypeError, ValidationError) as exc:
            raise ValidationError(
                "presented_evidence", "has an invalid canonical receipt"
            ) from exc

    def present_binding_rotation(
        self, presented_bytes: bytes
    ) -> PrincipalBindingRotationEvidence:
        """Verify one signed old-provider to new-provider/HMAC equality claim."""

        if (
            not isinstance(presented_bytes, bytes)
            or not presented_bytes
            or len(presented_bytes) > MAX_AUTHORITY_AUDIT_PAYLOAD_BYTES
        ):
            raise ValidationError(
                "presented_bytes", "must be bounded nonempty evidence bytes"
            )
        try:
            parsed = json.loads(
                presented_bytes.decode("utf-8", errors="strict"),
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeDecodeError, ValueError, TypeError) as exc:
            raise ValidationError(
                "presented_bytes", "must be canonical UTF-8 JSON"
            ) from exc
        if _canonical_json_bytes(parsed, "presented_bytes") != presented_bytes:
            raise ValidationError("presented_bytes", "must use the exact canonical bytes")
        envelope = _exact_object(
            parsed,
            _OFFLINE_ROTATION_ENVELOPE_KEYS,
            "presented_binding_rotation",
        )
        if (
            type(envelope["schema_version"]) is not int
            or envelope["schema_version"] != 1
            or envelope["digest_domain"]
            != _OFFLINE_ROTATION_PRESENTATION_DOMAIN
            or envelope["signature_algorithm"] != _OFFLINE_SIGNATURE_ALGORITHM
        ):
            raise ValidationError(
                "presented_binding_rotation",
                "has an unsupported schema or algorithm",
            )
        provider_id = _bounded_token(
            envelope["provider_id"],
            "provider_id",
            MAX_AUTHORITY_PROVIDER_ID_BYTES,
        )
        provider_key_id = _bounded_token(
            envelope["provider_key_id"],
            "provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        )
        verify_key = self._verify_keys.get((provider_id, provider_key_id))
        if verify_key is None:
            raise ValidationError(
                "provider_key_id", "is not a retained provider/key identity"
            )
        signature = _lower_hex(
            envelope["signature_sha256"], "signature_sha256", 32
        )
        signature_preimage = {
            "schema_version": 1,
            "digest_domain": _OFFLINE_ROTATION_SIGNATURE_DOMAIN,
            "provider_id": provider_id,
            "provider_key_id": provider_key_id,
            "signature_algorithm": _OFFLINE_SIGNATURE_ALGORITHM,
            "rotation": envelope["rotation"],
        }
        expected_signature = hmac.new(
            verify_key,
            _canonical_json_bytes(signature_preimage, "signature_preimage"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            raise ValidationError("signature_sha256", "verification failed")

        rotation = _exact_object(
            envelope["rotation"], _OFFLINE_ROTATION_KEYS, "binding_rotation"
        )
        old_provider_id = _bounded_token(
            rotation["old_provider_id"],
            "old_provider_id",
            MAX_AUTHORITY_PROVIDER_ID_BYTES,
        )
        old_provider_key_id = _bounded_token(
            rotation["old_provider_key_id"],
            "old_provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        )
        new_provider_id = _bounded_token(
            rotation["new_provider_id"],
            "new_provider_id",
            MAX_AUTHORITY_PROVIDER_ID_BYTES,
        )
        new_provider_key_id = _bounded_token(
            rotation["new_provider_key_id"],
            "new_provider_key_id",
            MAX_AUTHORITY_PROVIDER_KEY_ID_BYTES,
        )
        if (provider_id, provider_key_id) != (
            old_provider_id,
            old_provider_key_id,
        ):
            raise ValidationError(
                "provider_id", "the current provider/key must sign the rotation"
            )
        if (new_provider_id, new_provider_key_id) not in self._verify_keys:
            raise ValidationError(
                "new_provider_key_id", "must be a retained provider/key identity"
            )
        binding_value = _exact_object(
            rotation["binding"], _OFFLINE_BINDING_KEYS, "binding"
        )
        head_value = _exact_object(
            rotation["expected_current_head"],
            _OFFLINE_HEAD_KEYS,
            "expected_current_head",
        )
        try:
            binding = AuthorityBinding(**binding_value)
            expected_head = AuthorityHeadSnapshot(
                head_kind=AuthorityHeadKind(head_value["head_kind"]),
                selected_lease_version_id=head_value[
                    "selected_lease_version_id"
                ],
                selected_lease_sha256=head_value["selected_lease_sha256"],
                selected_lease_version=head_value["selected_lease_version"],
                head_ordinal=head_value["head_ordinal"],
                head_transition_id=head_value["head_transition_id"],
                head_transition_sha256=head_value["head_transition_sha256"],
            )
        except (TypeError, ValueError, ValidationError) as exc:
            raise ValidationError(
                "binding_rotation", "has an invalid binding or head projection"
            ) from exc
        equality_claim = compute_trusted_principal_binding_equality_sha256(
            lease_family_id=rotation["lease_family_id"],
            binding=binding,
            old_provider_id=old_provider_id,
            old_provider_key_id=old_provider_key_id,
            old_principal_binding_hmac_key_id=rotation[
                "old_principal_binding_hmac_key_id"
            ],
            old_principal_binding_hmac_sha256=rotation[
                "old_principal_binding_hmac_sha256"
            ],
            new_provider_id=new_provider_id,
            new_provider_key_id=new_provider_key_id,
            new_principal_binding_hmac_key_id=rotation[
                "new_principal_binding_hmac_key_id"
            ],
            new_principal_binding_hmac_sha256=rotation[
                "new_principal_binding_hmac_sha256"
            ],
            current_head=expected_head,
        )
        if rotation["trusted_equality_claim_sha256"] != equality_claim:
            raise ValidationError(
                "trusted_equality_claim_sha256",
                "does not match the signed equality projection",
            )
        nonce_hex = _lower_hex(rotation["nonce_hex"], "nonce_hex", 32)
        try:
            return PrincipalBindingRotationEvidence(
                observation_id=rotation["observation_id"],
                lease_family_id=rotation["lease_family_id"],
                binding=binding,
                old_provider_id=old_provider_id,
                old_provider_key_id=old_provider_key_id,
                old_principal_binding_hmac_key_id=rotation[
                    "old_principal_binding_hmac_key_id"
                ],
                old_principal_binding_hmac_sha256=rotation[
                    "old_principal_binding_hmac_sha256"
                ],
                new_provider_id=new_provider_id,
                new_provider_key_id=new_provider_key_id,
                new_principal_binding_hmac_key_id=rotation[
                    "new_principal_binding_hmac_key_id"
                ],
                new_principal_binding_hmac_sha256=rotation[
                    "new_principal_binding_hmac_sha256"
                ],
                expected_current_head=expected_head,
                trusted_equality_claim_sha256=equality_claim,
                evidence_issued_at=rotation["evidence_issued_at"],
                evidence_expires_at=rotation["evidence_expires_at"],
                nonce_sha256=hashlib.sha256(bytes.fromhex(nonce_hex)).hexdigest(),
                presented_bytes_sha256=presented_authority_evidence_sha256(
                    presented_bytes
                ),
            )
        except (TypeError, ValidationError) as exc:
            raise ValidationError(
                "presented_binding_rotation",
                "has an invalid canonical rotation intent",
            ) from exc


class AuthorityService:
    """Sole positive runtime authority with finite fail-closed results.

    ``project_id`` is only an optional negative-confinement check.  The trusted
    resolver is mandatory for positive Tool authorization and must itself
    return the exact ``AuthorityBinding``; lifecycle-only use does not invoke
    it.
    """

    def __init__(
        self,
        repository: _AuthorityRepository,
        *,
        clock: TrustedClock,
        authority_provider: TrustedAuthorityProvider | None = None,
        project_id: str | None = None,
        principal_binding_resolver: Callable[[str], AuthorityBinding] | None = None,
    ) -> None:
        if not callable(clock):
            raise ValidationError("clock", "must be callable")
        if project_id is not None and (
            not isinstance(project_id, str) or not project_id or "\x00" in project_id
        ):
            raise ValidationError("project_id", "must be a project identifier")
        if principal_binding_resolver is not None and not callable(
            principal_binding_resolver
        ):
            raise ValidationError("principal_binding_resolver", "must be callable")
        if authority_provider is not None and not callable(
            getattr(authority_provider, "present", None)
        ):
            raise ValidationError(
                "authority_provider", "must implement the trusted provider protocol"
            )
        self._repository = repository
        self._clock = clock
        self._authority_provider = authority_provider
        self._project_id = project_id
        self._principal_binding_resolver = principal_binding_resolver

    def _read_clock(self) -> str:
        try:
            return _canonical_clock_value(self._clock())
        except Exception as exc:
            # The original exception text may contain provider information.
            raise ValidationError("source_now", "trusted clock unavailable") from exc

    def _capture_time(self) -> _EvaluationOutcome:
        try:
            source_now = self._read_clock()
        except ValidationError:
            return _EvaluationOutcome(
                None,
                _block(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    ToolAuthorizationInternalReason.UNTRUSTED_CLOCK,
                ),
                None,
            )
        try:
            high_water, version = self._repository.read_authority_time_high_water()
        except Exception:
            return _EvaluationOutcome(
                None,
                _block(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    ToolAuthorizationInternalReason.AUDIT_FAILURE,
                ),
                None,
            )
        if type(version) is not int or version < 0:
            return _EvaluationOutcome(
                None,
                _block(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    ToolAuthorizationInternalReason.AUDIT_FAILURE,
                ),
                None,
            )
        if high_water is None:
            valid_pair = version == 0
        else:
            try:
                _canonical_clock_value(high_water)
                valid_pair = version > 0
            except ValidationError:
                valid_pair = False
        if not valid_pair:
            return _EvaluationOutcome(
                None,
                _block(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    ToolAuthorizationInternalReason.AUDIT_FAILURE,
                ),
                None,
            )
        try:
            authority_time = capture_authority_time(
                source_now,
                high_water_before=high_water,
                previous_version=version,
            )
        except ValidationError:
            return _EvaluationOutcome(
                None,
                _block(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    ToolAuthorizationInternalReason.UNTRUSTED_CLOCK,
                ),
                None,
            )
        return _EvaluationOutcome(None, None, authority_time)

    def _trusted_binding(
        self,
        request: ToolInvocationRequest,
        tool_binding: ToolBinding,
        principal_binding: object | None,
        hmac_key_id: object | None,
        hmac_sha256: object | None,
    ) -> AuthorityBinding:
        # A typed caller object is only a confinement assertion.  Positive
        # authority always starts with the independently injected resolver.
        if self._principal_binding_resolver is None:
            raise ValidationError(
                "principal_binding_resolver", "trusted binding resolver unavailable"
            )
        authority_binding: object = self._principal_binding_resolver(
            request.operation_task_id
        )
        if not isinstance(authority_binding, AuthorityBinding):
            raise ValidationError(
                "principal_binding", "must be a trusted AuthorityBinding"
            )
        checks = (
            isinstance(principal_binding, AuthorityBinding),
            principal_binding == authority_binding,
            authority_binding.operation_task_id == request.operation_task_id,
            authority_binding.execution_target_id == tool_binding.execution_target_id,
            request.tool_name == tool_binding.tool_name,
            self._project_id is None or authority_binding.project_id == self._project_id,
            hmac_key_id == authority_binding.principal_binding_hmac_key_id,
            hmac_sha256 == authority_binding.principal_binding_hmac_sha256,
        )
        if not all(checks):
            raise ValidationError("principal_binding", "binding mismatch")
        return authority_binding

    def _request_facts(
        self,
        *,
        request: ToolInvocationRequest,
        tool_binding: ToolBinding,
        authority_binding: AuthorityBinding,
        operation_task_version: object,
        arguments_sha256: object | None,
        arguments_byte_count: object | None,
        arguments_item_count: object | None,
    ) -> _RequestFacts:
        if type(operation_task_version) is not int or operation_task_version < 0:
            raise ValidationError(
                "operation_task_version", "must be a nonnegative integer"
            )
        if (
            request.expected_operation_task_version is not None
            and request.expected_operation_task_version != operation_task_version
        ):
            raise ValidationError("operation_task_version", "request mismatch")
        if (
            request.expected_tool_binding_sha256 is not None
            and request.expected_tool_binding_sha256
            != tool_binding.tool_binding_sha256
        ):
            raise ValidationError("tool_binding_sha256", "request mismatch")
        _, digest, byte_count, item_count = tool_argument_facts(
            request.arguments_json
        )
        supplied = (
            (arguments_sha256, digest),
            (arguments_byte_count, byte_count),
            (arguments_item_count, item_count),
        )
        if any(value is not None and value != expected for value, expected in supplied):
            raise ValidationError("arguments", "projection facts do not match")
        request_sha256 = tool_request_sha256(
            invocation_id=request.invocation_id,
            operation_task_id=request.operation_task_id,
            operation_task_version=operation_task_version,
            project_id=authority_binding.project_id,
            stable_principal_binding_id=authority_binding.stable_principal_binding_id,
            principal_binding_hmac_key_id=authority_binding.principal_binding_hmac_key_id,
            principal_binding_hmac_sha256=authority_binding.principal_binding_hmac_sha256,
            execution_target_id=authority_binding.execution_target_id,
            workspace_root_sha256=authority_binding.workspace_root_sha256,
            adapter_id=tool_binding.adapter_id,
            tool_name=tool_binding.tool_name,
            effect=tool_binding.effect,
            arguments_sha256=digest,
            arguments_byte_count=byte_count,
            arguments_item_count=item_count,
            tool_binding_sha256=tool_binding.tool_binding_sha256,
            required_grants_sha256=tool_binding.required_grants_sha256,
            required_grants_count=tool_binding.required_grants_count,
            deadline_at=request.deadline_at,
            retry_of_invocation_id=request.retry_of_invocation_id,
        )
        return _RequestFacts(
            request,
            tool_binding,
            authority_binding,
            operation_task_version,
            digest,
            byte_count,
            item_count,
            request_sha256,
        )

    @staticmethod
    def _validate_dispatch_invocation(
        facts: _RequestFacts, invocation: object
    ) -> ToolInvocation:
        if not isinstance(invocation, ToolInvocation):
            raise ValidationError("invocation", "must be a ToolInvocation")
        authority = facts.authority_binding
        binding = facts.tool_binding
        request = facts.request
        checks = (
            invocation.invocation_id == request.invocation_id,
            invocation.operation_task_id == request.operation_task_id,
            invocation.operation_task_version == facts.operation_task_version,
            invocation.project_id == authority.project_id,
            invocation.stable_principal_binding_id
            == authority.stable_principal_binding_id,
            invocation.principal_binding_hmac_key_id
            == authority.principal_binding_hmac_key_id,
            invocation.principal_binding_hmac_sha256
            == authority.principal_binding_hmac_sha256,
            invocation.execution_target_id == authority.execution_target_id,
            invocation.workspace_root_sha256 == authority.workspace_root_sha256,
            invocation.adapter_id.value == binding.adapter_id,
            invocation.tool_name == binding.tool_name,
            invocation.effect is binding.effect,
            invocation.arguments_sha256 == facts.arguments_sha256,
            invocation.arguments_byte_count == facts.arguments_byte_count,
            invocation.arguments_item_count == facts.arguments_item_count,
            invocation.request_sha256 == facts.request_sha256,
            invocation.tool_binding_sha256 == binding.tool_binding_sha256,
            invocation.required_grants_sha256 == binding.required_grants_sha256,
            invocation.required_grants_count == binding.required_grants_count,
            invocation.state is ToolInvocationState.PREPARED,
        )
        if not all(checks):
            raise ValidationError("invocation", "does not match request")
        return invocation

    def _evaluate_binding(
        self,
        authority_binding: AuthorityBinding,
        required_grants: tuple[TaskCapabilityGrant, ...],
    ) -> _EvaluationOutcome:
        timed = self._capture_time()
        if timed.block is not None:
            return timed
        authority_time = timed.authority_time
        assert authority_time is not None
        try:
            current = self._repository.read_current_task_authority(
                authority_binding
            )
        except Exception:
            return _EvaluationOutcome(
                None,
                _block(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    ToolAuthorizationInternalReason.AUDIT_FAILURE,
                ),
                authority_time,
            )
        if current is None:
            return _EvaluationOutcome(
                None,
                _block(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    ToolAuthorizationInternalReason.MISSING_FAMILY_OR_HEAD,
                ),
                authority_time,
            )
        if (
            type(current) is not tuple
            or len(current) != 2
            or not isinstance(current[0], TaskCapabilityLease)
            or not isinstance(current[1], AuthorityHeadSnapshot)
        ):
            return _EvaluationOutcome(
                None,
                _block(
                    ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                    ToolAuthorizationInternalReason.AUDIT_FAILURE,
                ),
                authority_time,
            )
        lease, head = current
        reason: tuple[ToolAuthorizationPublicReason, ToolAuthorizationInternalReason] | None = None
        # Principal HMAC rotation is proven by the repository's binding
        # observation chain and does not create a new lease version.  The
        # stable family key must still match exactly.
        if lease.binding.stable_family_key != authority_binding.stable_family_key:
            reason = (
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.BINDING_MISMATCH,
            )
        elif (
            head.selected_lease_version_id != lease.lease_version_id
            or head.selected_lease_sha256 != lease.lease_sha256
            or head.selected_lease_version != lease.lease_version
        ):
            reason = (
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AMBIGUOUS_HEAD,
            )
        elif head.head_kind is AuthorityHeadKind.REVOKED:
            reason = (
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.REVOKED,
            )
        elif head.head_kind is AuthorityHeadKind.EXPIRED_OBSERVED:
            reason = (
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.EXPIRED,
            )
        effective_at = _contract_time(
            authority_time.effective_authority_at, "effective_authority_at"
        )
        if reason is None and effective_at < _contract_time(
            lease.not_before, "not_before"
        ):
            reason = (
                ToolAuthorizationPublicReason.OPERATION_UNAVAILABLE,
                ToolAuthorizationInternalReason.FUTURE_ACTIVATION,
            )
        if reason is None and effective_at >= _contract_time(
            lease.expires_at, "expires_at"
        ):
            reason = (
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.EXPIRED,
            )
        if reason is not None:
            usable_pair = (
                lease.binding == authority_binding
                and head.selected_lease_version_id == lease.lease_version_id
                and head.selected_lease_sha256 == lease.lease_sha256
                and head.selected_lease_version == lease.lease_version
            )
            effective = (
                lease.effective_grants(
                    head, authority_time.effective_authority_at
                )
                if usable_pair
                else ()
            )
            return _EvaluationOutcome(
                None,
                _block(*reason),
                authority_time,
                lease if usable_pair else None,
                head if usable_pair else None,
                effective,
            )
        effective = lease.effective_grants(
            head, authority_time.effective_authority_at
        )
        required, _, _, _ = task_capability_grant_facts(
            required_grants, require_nonempty=True
        )
        missing = missing_task_capability_grants(effective, required)
        if missing:
            return _EvaluationOutcome(
                None,
                _block(
                    ToolAuthorizationPublicReason.CAPABILITY_REQUIRED,
                    ToolAuthorizationInternalReason.GRANT_MISSING,
                    missing,
                ),
                authority_time,
                lease,
                head,
                effective,
            )
        return _EvaluationOutcome(
            AuthorityEvaluation(
                authority_binding,
                lease,
                head,
                authority_time,
                required,
                effective,
            ),
            None,
            authority_time,
            lease,
            head,
            effective,
        )

    def _evaluate(self, facts: _RequestFacts) -> _EvaluationOutcome:
        return self._evaluate_binding(
            facts.authority_binding,
            facts.tool_binding.required_grants,
        )

    def evaluate_current_grants(
        self,
        *,
        operation_task_id: str,
        required_grants: tuple[TaskCapabilityGrant, ...],
    ) -> AuthorityEvaluation | ToolAuthorizationBlock:
        """Evaluate one non-Tool task operation through the sole authority.

        This E3 surface is deliberately read-only and creates no Tool
        invocation. The caller still supplies no authority object: the stable
        binding comes only from the injected resolver and the required grants
        come from the reviewed Gateway wrapper.
        """

        if self._principal_binding_resolver is None:
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
            )
        try:
            binding = self._principal_binding_resolver(operation_task_id)
            if not isinstance(binding, AuthorityBinding):
                raise ValidationError(
                    "principal_binding", "trusted resolver returned no binding"
                )
            if (
                binding.operation_task_id != operation_task_id
                or (
                    self._project_id is not None
                    and binding.project_id != self._project_id
                )
            ):
                raise ValidationError("principal_binding", "binding mismatch")
            required, _, _, _ = task_capability_grant_facts(
                required_grants, require_nonempty=True
            )
        except (TypeError, ValueError, ValidationError):
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
            )
        outcome = self._evaluate_binding(binding, required)
        if outcome.evaluation is not None:
            return outcome.evaluation
        assert outcome.block is not None
        return outcome.block

    def build_gateway_local_authorization_fact(
        self,
        *,
        operation_id: str,
        operation_kind: GatewayLocalOperationKind,
        wrapper_name: str,
        request_sha256: str,
        operation_task_id: str,
        operation_task_version: int,
        required_grants: tuple[TaskCapabilityGrant, ...],
    ) -> GatewayLocalAuthorizationFact | ToolAuthorizationBlock:
        """Build one transaction-owned local operation authority fact.

        The repository calls this while holding its write lock, then persists
        the returned fact and its authority-time high-water CAS before any
        protected data or local-write result can be returned.
        """

        if self._principal_binding_resolver is None:
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
            )
        try:
            binding = self._principal_binding_resolver(operation_task_id)
            if not isinstance(binding, AuthorityBinding):
                raise ValidationError(
                    "principal_binding", "trusted resolver returned no binding"
                )
            if (
                binding.operation_task_id != operation_task_id
                or (
                    self._project_id is not None
                    and binding.project_id != self._project_id
                )
            ):
                raise ValidationError("principal_binding", "binding mismatch")
            required, _, _, _ = task_capability_grant_facts(
                required_grants, require_nonempty=True
            )
        except (TypeError, ValueError, ValidationError):
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
            )

        outcome = self._evaluate_binding(binding, required)
        if outcome.authority_time is None:
            assert outcome.block is not None
            return outcome.block
        if outcome.evaluation is not None:
            evaluation = outcome.evaluation
            decision = GatewayLocalAuthorizationDecision.ALLOW
            block = None
            lease = evaluation.lease
            head = evaluation.head
            effective = evaluation.effective_grants
            missing: tuple[TaskCapabilityGrant, ...] = ()
        else:
            assert outcome.block is not None
            decision = GatewayLocalAuthorizationDecision.DENY
            block = outcome.block
            lease = outcome.lease
            head = outcome.head
            effective = outcome.effective_grants
            missing = missing_task_capability_grants(effective, required)
        fact_sha256 = compute_gateway_local_authorization_fact_sha256(
            operation_id=operation_id,
            operation_kind=operation_kind,
            wrapper_name=wrapper_name,
            request_sha256=request_sha256,
            binding=binding,
            operation_task_version=operation_task_version,
            lease=lease,
            head=head,
            required_grants=required,
            effective_grants=effective,
            missing_grants=missing,
            authority_time=outcome.authority_time,
            decision=decision,
            public_reason=None if block is None else block.decision,
            internal_reason=None if block is None else block.internal_reason,
        )
        return GatewayLocalAuthorizationFact(
            operation_id=operation_id,
            operation_kind=operation_kind,
            wrapper_name=wrapper_name,
            request_sha256=request_sha256,
            binding=binding,
            operation_task_version=operation_task_version,
            lease=lease,
            head=head,
            required_grants=required,
            effective_grants=effective,
            missing_grants=missing,
            authority_time=outcome.authority_time,
            decision=decision,
            public_reason=None if block is None else block.decision,
            internal_reason=None if block is None else block.internal_reason,
            fact_sha256=fact_sha256,
        )

    def _record_block(
        self,
        *,
        phase: AuthorizationPhase,
        facts: _RequestFacts,
        authority_time: AuthorityTime | None,
        block: ToolAuthorizationBlock,
    ) -> ToolAuthorizationBlock:
        # Untrusted-time and pre-binding failures intentionally perform no
        # task-bound audit mutation.
        if authority_time is None:
            return block
        recorder = getattr(self._repository, "record_authorization_block", None)
        if not callable(recorder):
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
            )
        try:
            result = recorder(
                block=block,
                authorization_phase=phase.value,
                authority_binding=facts.authority_binding,
                invocation_id=facts.request.invocation_id,
                request_sha256=facts.request_sha256,
                tool_binding_sha256=facts.tool_binding.tool_binding_sha256,
                required_grants=facts.tool_binding.required_grants,
                authority_time=authority_time,
                actor=facts.request.actor,
                trace_id=facts.request.trace_id,
            )
        except Exception:
            result = None
        if not isinstance(result, ToolAuthorizationBlock):
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
            )
        preserves_denial = (
            result.decision is block.decision
            and result.internal_reason is block.internal_reason
            and result.missing_grants == block.missing_grants
        )
        quota_saturation = (
            result.decision is ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE
            and result.internal_reason is ToolAuthorizationInternalReason.QUOTA
            and result.missing_grants == ()
        )
        if not (preserves_denial or quota_saturation):
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
            )
        return result

    @staticmethod
    def _decision(
        *,
        phase: AuthorizationPhase,
        facts: _RequestFacts,
        evaluation: AuthorityEvaluation,
        invocation: ToolInvocation | None,
    ) -> TaskAuthorizationDecision:
        if phase is AuthorizationPhase.PREPARE:
            expected_state = "absent"
            expected_version = -1
            authorized_state = ToolInvocationState.PREPARED.value
            authorized_version = 0
        else:
            if invocation is None:
                raise ValidationError("invocation", "dispatch requires invocation")
            expected_state = ToolInvocationState.PREPARED.value
            expected_version = invocation.state_version
            authorized_state = ToolInvocationState.DISPATCHING.value
            authorized_version = invocation.state_version + 1
        transition_id = str(uuid4())
        intent_sha256 = tool_transition_intent_sha256(
            invocation_id=facts.request.invocation_id,
            request_sha256=facts.request_sha256,
            phase=phase.value,
            invocation_expected_state=expected_state,
            invocation_expected_version=expected_version,
            invocation_authorized_state=authorized_state,
            invocation_authorized_version=authorized_version,
            invocation_transition_id=transition_id,
        )
        authorization_id = str(uuid4())
        required, _, _, _ = task_capability_grant_facts(
            evaluation.required_grants, require_nonempty=True
        )
        effective, _, _, _ = task_capability_grant_facts(
            evaluation.effective_grants, require_nonempty=True
        )
        authorization_sha256 = compute_task_authorization_sha256(
            authorization_id=authorization_id,
            authorization_phase=phase.value,
            invocation_id=facts.request.invocation_id,
            request_sha256=facts.request_sha256,
            operation_task_id=facts.request.operation_task_id,
            operation_task_version=facts.operation_task_version,
            invocation_expected_state=expected_state,
            invocation_expected_version=expected_version,
            invocation_authorized_state=authorized_state,
            invocation_authorized_version=authorized_version,
            invocation_transition_id=transition_id,
            authorized_transition_intent_sha256=intent_sha256,
            binding=evaluation.binding,
            lease=evaluation.lease,
            head=evaluation.head,
            tool_binding_sha256=facts.tool_binding.tool_binding_sha256,
            required_grants=required,
            effective_grants=effective,
            authority_time=evaluation.authority_time,
        )
        return TaskAuthorizationDecision(
            authorization_id=authorization_id,
            authorization_phase=phase,
            invocation_id=facts.request.invocation_id,
            request_sha256=facts.request_sha256,
            operation_task_id=facts.request.operation_task_id,
            operation_task_version=facts.operation_task_version,
            invocation_expected_state=expected_state,
            invocation_expected_version=expected_version,
            invocation_authorized_state=authorized_state,
            invocation_authorized_version=authorized_version,
            invocation_transition_id=transition_id,
            authorized_transition_intent_sha256=intent_sha256,
            binding=evaluation.binding,
            lease=evaluation.lease,
            head=evaluation.head,
            tool_binding_sha256=facts.tool_binding.tool_binding_sha256,
            required_grants=required,
            effective_grants=effective,
            authority_time=evaluation.authority_time,
            authorization_sha256=authorization_sha256,
        )

    def _authorize(
        self,
        *,
        phase: AuthorizationPhase,
        request: object,
        tool_binding: object,
        principal_binding: object | None,
        hmac_key_id: object | None,
        hmac_sha256: object | None,
        operation_task_version: object,
        arguments_sha256: object | None,
        arguments_byte_count: object | None,
        arguments_item_count: object | None,
        invocation: object | None,
    ) -> TaskAuthorizationDecision | ToolAuthorizationBlock:
        if not isinstance(request, ToolInvocationRequest) or not isinstance(
            tool_binding, ToolBinding
        ):
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.BINDING_MISMATCH,
            )
        try:
            authority_binding = self._trusted_binding(
                request,
                tool_binding,
                principal_binding,
                hmac_key_id,
                hmac_sha256,
            )
            facts = self._request_facts(
                request=request,
                tool_binding=tool_binding,
                authority_binding=authority_binding,
                operation_task_version=operation_task_version,
                arguments_sha256=arguments_sha256,
                arguments_byte_count=arguments_byte_count,
                arguments_item_count=arguments_item_count,
            )
            dispatch_invocation = None
            if phase is AuthorizationPhase.DISPATCH:
                dispatch_invocation = self._validate_dispatch_invocation(
                    facts, invocation
                )
        except Exception:
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.BINDING_MISMATCH,
            )
        outcome = self._evaluate(facts)
        if outcome.block is not None:
            return self._record_block(
                phase=phase,
                facts=facts,
                authority_time=outcome.authority_time,
                block=outcome.block,
            )
        assert outcome.evaluation is not None
        try:
            return self._decision(
                phase=phase,
                facts=facts,
                evaluation=outcome.evaluation,
                invocation=dispatch_invocation,
            )
        except Exception:
            return _block(
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                ToolAuthorizationInternalReason.AUDIT_FAILURE,
            )

    def authorize_prepare(
        self, **kwargs: object
    ) -> TaskAuthorizationDecision | ToolAuthorizationBlock:
        return self._authorize(
            phase=AuthorizationPhase.PREPARE,
            request=kwargs.get("request"),
            tool_binding=kwargs.get("binding"),
            principal_binding=kwargs.get("principal_binding"),
            hmac_key_id=kwargs.get("principal_binding_hmac_key_id"),
            hmac_sha256=kwargs.get("principal_binding_hmac_sha256"),
            operation_task_version=kwargs.get("operation_task_version"),
            arguments_sha256=kwargs.get("arguments_sha256"),
            arguments_byte_count=kwargs.get("arguments_byte_count"),
            arguments_item_count=kwargs.get("arguments_item_count"),
            invocation=None,
        )

    def authorize_dispatch(
        self, **kwargs: object
    ) -> TaskAuthorizationDecision | ToolAuthorizationBlock:
        invocation = kwargs.get("invocation")
        return self._authorize(
            phase=AuthorizationPhase.DISPATCH,
            request=kwargs.get("request"),
            tool_binding=kwargs.get("binding"),
            principal_binding=kwargs.get("principal_binding"),
            hmac_key_id=kwargs.get("principal_binding_hmac_key_id"),
            hmac_sha256=kwargs.get("principal_binding_hmac_sha256"),
            operation_task_version=(
                invocation.operation_task_version
                if isinstance(invocation, ToolInvocation)
                else None
            ),
            arguments_sha256=(
                invocation.arguments_sha256
                if isinstance(invocation, ToolInvocation)
                else None
            ),
            arguments_byte_count=(
                invocation.arguments_byte_count
                if isinstance(invocation, ToolInvocation)
                else None
            ),
            arguments_item_count=(
                invocation.arguments_item_count
                if isinstance(invocation, ToolInvocation)
                else None
            ),
            invocation=invocation,
        )

    def apply_authority_change(
        self,
        presented_bytes: bytes,
        *,
        requested_lease_expires_at: str | None,
        actor: str,
        trace_id: str,
    ) -> AuthorityReceipt | ToolAuthorizationBlock:
        """Verify one presentation and submit only an evidence-based intent.

        The public lifecycle boundary deliberately has no ``AuthorityTime``,
        current-head snapshot, current lease, action classification, or result
        digest inputs.  The repository derives all of those under its
        ``BEGIN IMMEDIATE`` lock and invokes ``trusted_clock`` exactly once.
        """

        provider = self._authority_provider
        presenter = None if provider is None else getattr(provider, "present", None)
        if not callable(presenter):
            raise ValidationError(
                "authority_provider", "trusted authority provider unavailable"
            )
        try:
            evidence = presenter(presented_bytes)
        except Exception as exc:
            raise ValidationError(
                "presented_evidence", "authority evidence verification failed"
            ) from exc
        if not isinstance(evidence, AuthorityEvidence):
            raise ValidationError(
                "presented_evidence", "authority provider returned invalid evidence"
            )
        method = getattr(self._repository, "_apply_authority_change", None)
        if not callable(method):
            raise ValidationError("repository", "lifecycle repository unavailable")
        try:
            result = method(
                evidence,
                requested_lease_expires_at=requested_lease_expires_at,
                actor=actor,
                trace_id=trace_id,
                trusted_clock=self._read_clock,
            )
        except Exception as exc:
            raise ValidationError(
                "authority_change", "lifecycle transaction failed"
            ) from exc
        if isinstance(result, AuthorityReceipt):
            return result
        lifecycle_reason_pairs = {
            (
                ToolAuthorizationPublicReason.AUTHORITY_UNAVAILABLE,
                reason,
            )
            for reason in (
                ToolAuthorizationInternalReason.EXPIRED,
                ToolAuthorizationInternalReason.REVOKED,
                ToolAuthorizationInternalReason.BINDING_MISMATCH,
                ToolAuthorizationInternalReason.AMBIGUOUS_HEAD,
                ToolAuthorizationInternalReason.EVIDENCE_REPLAY,
                ToolAuthorizationInternalReason.QUOTA,
            )
        }
        if (
            isinstance(result, ToolAuthorizationBlock)
            and (result.decision, result.internal_reason)
            in lifecycle_reason_pairs
            and result.missing_grants == ()
        ):
            return result
        else:
            raise ValidationError(
                "authority_change", "lifecycle transaction returned invalid receipt"
            )

    def observe_authority_expiry(
        self,
        binding: AuthorityBinding,
        *,
        actor: str,
        trace_id: str,
    ) -> AuthorityExpiryObservation:
        """Observe one expired active lease through the trusted clock boundary.

        Callers cannot provide a timestamp or a clock.  The repository receives
        only this service instance's bound ``_read_clock`` callable and must
        invoke it after acquiring its write lock.
        """

        if not isinstance(binding, AuthorityBinding):
            raise ValidationError("binding", "must be AuthorityBinding")
        method = getattr(self._repository, "_observe_authority_expiry", None)
        if not callable(method):
            raise ValidationError("repository", "expiry repository unavailable")
        try:
            result = method(
                binding,
                actor=actor,
                trace_id=trace_id,
                trusted_clock=self._read_clock,
            )
        except Exception as exc:
            raise ValidationError(
                "authority_expiry", "expiry transaction failed"
            ) from exc
        if not isinstance(result, AuthorityExpiryObservation):
            raise ValidationError(
                "authority_expiry",
                "expiry transaction returned an invalid observation",
            )
        return result

    def issue_project_task_create_grant(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrant:
        """Verify and persist one exact project task-create grant."""

        provider = self._authority_provider
        presenter = (
            None
            if provider is None
            else getattr(provider, "present_project_task_create_grant", None)
        )
        if not callable(presenter):
            raise ValidationError(
                "authority_provider",
                "trusted project task-create provider unavailable",
            )
        try:
            evidence = presenter(presented_bytes)
        except Exception as exc:
            raise ValidationError(
                "presented_evidence",
                "project task-create evidence verification failed",
            ) from exc
        if not isinstance(evidence, ProjectTaskCreateGrantEvidence):
            raise ValidationError(
                "presented_evidence",
                "project task-create provider returned invalid evidence",
            )
        method = getattr(
            self._repository, "_issue_project_task_create_grant", None
        )
        if not callable(method):
            raise ValidationError(
                "repository", "project task-create repository unavailable"
            )
        try:
            result = method(evidence, trusted_clock=self._read_clock)
        except Exception as exc:
            raise ValidationError(
                "project_task_create_grant", "grant transaction failed"
            ) from exc
        if not isinstance(result, ProjectTaskCreateGrant):
            raise ValidationError(
                "project_task_create_grant", "repository returned invalid grant"
            )
        return result

    def revoke_project_task_create_grant(
        self, presented_bytes: bytes
    ) -> ProjectTaskCreateGrantRevocation:
        """Verify and persist one exact project task-create revocation."""

        provider = self._authority_provider
        presenter = (
            None
            if provider is None
            else getattr(
                provider,
                "present_project_task_create_grant_revocation",
                None,
            )
        )
        if not callable(presenter):
            raise ValidationError(
                "authority_provider",
                "trusted project task-create revocation provider unavailable",
            )
        try:
            evidence = presenter(presented_bytes)
        except Exception as exc:
            raise ValidationError(
                "presented_evidence",
                "project task-create revocation verification failed",
            ) from exc
        if not isinstance(evidence, ProjectTaskCreateGrantRevocationEvidence):
            raise ValidationError(
                "presented_evidence",
                "project task-create provider returned invalid revocation",
            )
        method = getattr(
            self._repository, "_revoke_project_task_create_grant", None
        )
        if not callable(method):
            raise ValidationError(
                "repository", "project task-create revocation unavailable"
            )
        try:
            result = method(evidence, trusted_clock=self._read_clock)
        except Exception as exc:
            raise ValidationError(
                "project_task_create_grant_revocation",
                "revocation transaction failed",
            ) from exc
        if not isinstance(result, ProjectTaskCreateGrantRevocation):
            raise ValidationError(
                "project_task_create_grant_revocation",
                "repository returned invalid revocation",
            )
        return result

    def reconcile_mutation_fence(
        self, presented_bytes: bytes
    ) -> MutationReconciliation:
        """Verify and atomically persist one human mutation reconciliation."""

        provider = self._authority_provider
        presenter = (
            None
            if provider is None
            else getattr(provider, "present_mutation_reconciliation", None)
        )
        if not callable(presenter):
            raise ValidationError(
                "authority_provider",
                "trusted mutation reconciliation provider unavailable",
            )
        try:
            evidence = presenter(presented_bytes)
        except Exception as exc:
            raise ValidationError(
                "presented_evidence",
                "mutation reconciliation evidence verification failed",
            ) from exc
        if not isinstance(evidence, MutationReconciliationEvidence):
            raise ValidationError(
                "presented_evidence",
                "mutation reconciliation provider returned invalid evidence",
            )
        method = getattr(self._repository, "_reconcile_mutation_fence", None)
        if not callable(method):
            raise ValidationError(
                "repository", "mutation reconciliation repository unavailable"
            )
        try:
            result = method(evidence, trusted_clock=self._read_clock)
        except Exception as exc:
            raise ValidationError(
                "mutation_reconciliation",
                "mutation reconciliation transaction failed",
            ) from exc
        if not isinstance(result, MutationReconciliation):
            raise ValidationError(
                "mutation_reconciliation",
                "repository returned invalid reconciliation",
            )
        return result

    def rotate_principal_binding(
        self,
        presented_bytes: bytes,
        *,
        actor: str,
        trace_id: str,
    ) -> PrincipalBindingObservation:
        """Verify and commit one authority-neutral principal binding rotation."""

        provider = self._authority_provider
        presenter = (
            None
            if provider is None
            else getattr(provider, "present_binding_rotation", None)
        )
        if not callable(presenter):
            raise ValidationError(
                "authority_provider", "trusted binding-rotation provider unavailable"
            )
        try:
            evidence = presenter(presented_bytes)
        except Exception as exc:
            raise ValidationError(
                "presented_binding_rotation", "binding rotation verification failed"
            ) from exc
        if not isinstance(evidence, PrincipalBindingRotationEvidence):
            raise ValidationError(
                "presented_binding_rotation",
                "authority provider returned an invalid rotation intent",
            )
        method = getattr(
            self._repository, "_commit_principal_binding_rotation", None
        )
        if not callable(method):
            raise ValidationError(
                "repository", "binding-rotation repository unavailable"
            )
        try:
            result = method(
                evidence,
                actor=actor,
                trace_id=trace_id,
                trusted_clock=self._read_clock,
            )
        except Exception as exc:
            raise ValidationError(
                "principal_binding_rotation", "rotation transaction failed"
            ) from exc
        if not isinstance(result, PrincipalBindingObservation):
            raise ValidationError(
                "principal_binding_rotation",
                "rotation transaction returned an invalid observation",
            )
        return result


DeterministicAuthorityService = AuthorityService
