"""Transport-free replacement-E1 Tool Broker.

The broker is deliberately a very small orchestration layer.  It owns no
SQLite knowledge and it does not contain an MCP/HTTP client.  A trusted
authority service produces the prepare/dispatch evidence, a repository
persists the evidence and state transitions, and an adapter is called only
after the dispatch transaction has committed.

The repository and authority interfaces below are protocols on purpose.  They
are the narrow waist between this module and the implementation that owns the
schema-7 tables.  Keeping the calls keyword based also lets the storage layer
grow its typed evidence objects without making the broker depend on rows.
"""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Protocol, TypeVar

from harness_gateway.core.contracts import (
    AuthorityBinding,
    HARD_CALL_TIMEOUT_SECONDS,
    ToolAdapterId,
    ToolAdmissionBlock,
    ToolAuthorizationBlock,
    ToolBinding,
    ToolBrokerError,
    ToolDispatchResponse,
    ToolEffect,
    ToolFailureCode,
    ToolInvocation,
    ToolInvocationRequest,
    ToolInvocationState,
    ToolOutcomeDigestKind,
    ToolResult,
    ToolUnknownReason,
    ValidationError,
    tool_argument_facts,
)
from harness_gateway.core.events import utc_timestamp


_T = TypeVar("_T")
_SHA = frozenset("0123456789abcdef")
_INVOCATION_IDENTITY_FIELDS = (
    "invocation_schema_version",
    "invocation_id",
    "operation_task_id",
    "operation_task_version",
    "project_id",
    "stable_principal_binding_id",
    "principal_binding_hmac_key_id",
    "principal_binding_hmac_sha256",
    "execution_target_id",
    "workspace_root_sha256",
    "adapter_id",
    "tool_name",
    "effect",
    "arguments_sha256",
    "arguments_byte_count",
    "arguments_item_count",
    "request_sha256",
    "tool_binding_sha256",
    "required_grants_json",
    "required_grants_sha256",
    "required_grants_count",
    "deadline_at",
    "prepared_expires_at",
    "retry_of_invocation_id",
    "prepare_authorization_id",
    "prepare_authorization_sha256",
    "prepare_admission_id",
    "prepare_admission_sha256",
    "prepare_capability_lease_family_id",
    "prepare_capability_lease_version_id",
    "prepare_capability_lease_version",
    "prepare_capability_lease_sha256",
    "prepare_current_head_ordinal",
    "prepare_current_head_transition_id",
    "prepare_current_head_transition_sha256",
    "created_at",
    "actor",
    "trace_id",
)
_DISPATCH_IDENTITY_FIELDS = (
    "dispatch_authorization_id",
    "dispatch_authorization_sha256",
    "dispatch_admission_id",
    "dispatch_admission_sha256",
    "dispatch_capability_lease_family_id",
    "dispatch_capability_lease_version_id",
    "dispatch_capability_lease_version",
    "dispatch_capability_lease_sha256",
    "dispatch_current_head_ordinal",
    "dispatch_current_head_transition_id",
    "dispatch_current_head_transition_sha256",
)
_UNKNOWN_FAILURES = {
    ToolUnknownReason.CRASH_AFTER_DISPATCH: ToolFailureCode.INTERNAL_BOUNDED_ERROR,
    ToolUnknownReason.CONNECTION_LOST_AFTER_DISPATCH: ToolFailureCode.PROTOCOL_ERROR,
    ToolUnknownReason.RESPONSE_TIMEOUT: ToolFailureCode.PROTOCOL_ERROR,
    ToolUnknownReason.CANCEL_UNCONFIRMED: ToolFailureCode.PROTOCOL_ERROR,
    ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH: ToolFailureCode.RESPONSE_MALFORMED,
    ToolUnknownReason.RESPONSE_OVERSIZE_AFTER_DISPATCH: ToolFailureCode.RESULT_TOO_LARGE,
    ToolUnknownReason.UPSTREAM_AMBIGUOUS_ERROR: ToolFailureCode.PROTOCOL_ERROR,
    ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH: ToolFailureCode.SESSION_INVALID,
    ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH: ToolFailureCode.CATALOG_DRIFT,
    ToolUnknownReason.TERMINAL_PERSISTENCE_FAILED: ToolFailureCode.STORAGE_UNAVAILABLE,
    ToolUnknownReason.DISPATCH_CLAIM_EXPIRED: ToolFailureCode.INTERNAL_BOUNDED_ERROR,
    ToolUnknownReason.INPUT_REQUIRED_UNSUPPORTED: ToolFailureCode.INPUT_REQUIRED_UNSUPPORTED,
}


class ToolAdapterOutcomeUnknown(Exception):
    """An adapter could not prove a complete, non-ambiguous outcome."""

    def __init__(
        self,
        unknown_reason: ToolUnknownReason | str,
        failure_code: ToolFailureCode | str,
        *,
        digest_kind: ToolOutcomeDigestKind | str = ToolOutcomeDigestKind.NONE,
        complete_response_sha256: str | None = None,
        complete_response_byte_count: int | None = None,
        complete_response_item_count: int | None = None,
        untrusted_fragment_sha256: str | None = None,
        untrusted_fragment_byte_count: int | None = None,
        http_status_class: int | None = None,
        json_rpc_id_sha256: str | None = None,
    ) -> None:
        try:
            self.unknown_reason = ToolUnknownReason(unknown_reason)
            self.failure_code = ToolFailureCode(failure_code)
            self.digest_kind = ToolOutcomeDigestKind(digest_kind)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid finite adapter outcome") from exc
        if _UNKNOWN_FAILURES.get(self.unknown_reason) is not self.failure_code:
            raise ValueError("unknown reason and failure code do not match")
        if self.digest_kind not in {
            ToolOutcomeDigestKind.NONE,
            ToolOutcomeDigestKind.UNSUPPORTED_COMPLETE_RESULT,
            ToolOutcomeDigestKind.UNTRUSTED_RESPONSE_FRAGMENT,
        }:
            raise ValueError("invalid ambiguous adapter digest kind")
        self.complete_response_sha256 = complete_response_sha256
        self.complete_response_byte_count = complete_response_byte_count
        self.complete_response_item_count = complete_response_item_count
        self.untrusted_fragment_sha256 = untrusted_fragment_sha256
        self.untrusted_fragment_byte_count = untrusted_fragment_byte_count
        self.http_status_class = http_status_class
        self.json_rpc_id_sha256 = json_rpc_id_sha256
        super().__init__(self.unknown_reason.value)


class ToolAdapterNonExecution(Exception):
    """A complete correlated response proves the target handler did not run."""

    def __init__(
        self,
        failure_code: ToolFailureCode | str,
        *,
        digest_kind: ToolOutcomeDigestKind | str,
        complete_response_sha256: str,
        complete_response_byte_count: int,
        protocol_code: int | None = None,
        http_status_class: int,
        upstream_session_id_sha256: str | None = None,
        json_rpc_id_sha256: str | None = None,
    ) -> None:
        try:
            self.failure_code = ToolFailureCode(failure_code)
            self.digest_kind = ToolOutcomeDigestKind(digest_kind)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid nonexecution observation") from exc
        if self.digest_kind not in {
            ToolOutcomeDigestKind.NORMALIZED_PROTOCOL_ERROR,
            ToolOutcomeDigestKind.NORMALIZED_HTTP_NONEXECUTION,
        }:
            raise ValueError("invalid nonexecution digest kind")
        self.complete_response_sha256 = complete_response_sha256
        self.complete_response_byte_count = complete_response_byte_count
        self.protocol_code = protocol_code
        self.http_status_class = http_status_class
        self.upstream_session_id_sha256 = upstream_session_id_sha256
        self.json_rpc_id_sha256 = json_rpc_id_sha256
        super().__init__(self.failure_code.value)


@dataclass(frozen=True, slots=True)
class ToolAdapterResult:
    """Ephemeral normalized result plus durable transport correlation facts."""

    result: ToolResult
    http_status_class: int | None = None
    upstream_session_id_sha256: str | None = None
    json_rpc_id_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.result, ToolResult):
            raise ValueError("adapter result must contain ToolResult")


@dataclass(frozen=True, slots=True)
class _BindingView:
    """Validated, authority-neutral projection of a trusted ToolBinding."""

    adapter_id: str
    tool_name: str
    effect: ToolEffect
    binding_sha256: str
    required_grants: tuple[object, ...]
    required_grants_json: str
    required_grants_sha256: str
    required_grants_count: int
    execution_target_id: str


class ToolAdapter(Protocol):
    """The only operation the broker can perform outside the repository."""

    adapter_id: ToolAdapterId | str

    def dispatch(
        self,
        *,
        invocation: ToolInvocation,
        tool_name: str,
        arguments_json: str,
        timeout_seconds: float,
    ) -> ToolAdapterResult | ToolResult: ...


class ToolBindingProvider(Protocol):
    def resolve(
        self,
        tool_name: str,
        *,
        operation_task_id: str | None = None,
        request: ToolInvocationRequest | None = None,
    ) -> ToolBinding: ...


class PrincipalBindingProvider(Protocol):
    def binding_for(self, operation_task_id: str) -> AuthorityBinding: ...


class PrincipalBindingHasher(Protocol):
    @property
    def active_key_id(self) -> str: ...

    def digest(self, binding: AuthorityBinding, *, key_id: str) -> str: ...


class AuthorityServiceProtocol(Protocol):
    """Injected sole-positive-authority service.

    Implementations return either an allow evidence object or a typed
    ``ToolAuthorizationBlock``/``ToolAdmissionBlock``.  The broker never
    interprets a grant or manufactures an allow decision itself.
    """

    def authorize_prepare(self, **kwargs: object) -> object: ...

    def authorize_dispatch(self, **kwargs: object) -> object: ...


class ToolInvocationRepository(Protocol):
    def read_tool_invocation(
        self, invocation_id: str
    ) -> ToolDispatchResponse | None: ...

    def prepare_tool_invocation(self, **kwargs: object) -> object: ...

    def claim_tool_invocation_dispatch(self, **kwargs: object) -> object: ...

    def reject_prepared_tool_invocation(
        self, **kwargs: object
    ) -> ToolDispatchResponse: ...

    def commit_tool_invocation_result(
        self, **kwargs: object
    ) -> tuple[ToolDispatchResponse, bool]: ...

    def commit_tool_invocation_unknown(
        self, **kwargs: object
    ) -> tuple[ToolDispatchResponse, bool]: ...

    def commit_tool_invocation_nonexecution(
        self, **kwargs: object
    ) -> tuple[ToolDispatchResponse, bool]: ...

    def recover_expired_tool_invocations(
        self, **kwargs: object
    ) -> tuple[ToolDispatchResponse, ...]: ...

    def reopen_after_uncertain_tool_commit(self) -> None: ...


def _enum_value(value: object) -> str:
    raw = getattr(value, "value", value)
    if not isinstance(raw, str):
        raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
    return raw


def _sha(value: object) -> str:
    if not isinstance(value, str) or len(value) != 64 or not set(value) <= _SHA:
        raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR)
    return value


def _attr(obj: object, *names: str, default: _T | None = None) -> _T | None:
    for name in names:
        if hasattr(obj, name):
            return getattr(obj, name)
    return default


def _is_block(value: object) -> bool:
    return isinstance(value, (ToolAuthorizationBlock, ToolAdmissionBlock))


def _block_result(block: object) -> object:
    """Return the typed block as-is; callers can inspect its finite code."""

    return block


def _response(value: object) -> ToolDispatchResponse:
    if not isinstance(value, ToolDispatchResponse):
        raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
    return value


def _phase_response(value: object) -> tuple[object, bool]:
    """Normalize one repository-owned prepare/dispatch phase result.

    The repository may return an authorization/admission block directly.  An
    allow path must return the durable response plus the winning-CAS flag.  No
    positive decision assembled outside the owning SQLite transaction is
    accepted here.
    """

    if _is_block(value):
        return value, False
    if (
        type(value) is not tuple
        or len(value) != 2
        or not isinstance(value[0], ToolDispatchResponse)
        or type(value[1]) is not bool
    ):
        raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
    return value[0], value[1]


def _terminal_response(value: object) -> tuple[ToolDispatchResponse, bool]:
    """Validate one repository terminal-CAS result without trusting its shape."""

    if (
        type(value) is not tuple
        or len(value) != 2
        or not isinstance(value[0], ToolDispatchResponse)
        or type(value[1]) is not bool
    ):
        raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
    return value[0], value[1]


class ToolBroker:
    """At-most-once, transport-free Tool state machine.

    No adapter call is made while a repository transaction is open.  All
    durable writes are delegated to ``ToolInvocationRepository`` so the
    schema-7 transaction and event ordering stay in one place.
    """

    def __init__(
        self,
        repository: ToolInvocationRepository,
        *,
        adapter: ToolAdapter,
        binding_provider: ToolBindingProvider,
        authority_service: AuthorityServiceProtocol | None = None,
        principal_binding_provider: PrincipalBindingProvider | None = None,
        principal_hasher: PrincipalBindingHasher | None = None,
        worker_instance_hmac_sha256: str | None = None,
        clock: Callable[[], str] = utc_timestamp,
        nonce_factory: Callable[[], bytes] = lambda: secrets.token_bytes(32),
        admission_provider: object | None = None,
        enable_e4_apply_patch: bool = False,
        enable_e4_session_tools: bool = False,
    ) -> None:
        if not callable(clock) or not callable(nonce_factory):
            raise ValidationError("ToolBroker", "clock and nonce factory must be callable")
        if not hasattr(adapter, "dispatch") or not callable(getattr(adapter, "dispatch")):
            raise ValidationError("adapter", "must provide dispatch")
        if (
            authority_service is None
            or not callable(
                getattr(authority_service, "authorize_prepare", None)
            )
            or not callable(
                getattr(authority_service, "authorize_dispatch", None)
            )
        ):
            raise ValidationError("authority_service", "must provide the sole positive authority")
        if (
            principal_binding_provider is None
            or principal_hasher is None
            or not callable(getattr(principal_binding_provider, "binding_for", None))
            or not callable(getattr(principal_hasher, "digest", None))
        ):
            raise ValidationError(
                "principal_binding",
                "must provide the trusted binding and HMAC projection",
            )
        if worker_instance_hmac_sha256 is None:
            raise ValidationError("worker_instance_hmac_sha256", "must be supplied")
        if type(enable_e4_apply_patch) is not bool:
            raise ValidationError("enable_e4_apply_patch", "must be boolean")
        if type(enable_e4_session_tools) is not bool:
            raise ValidationError("enable_e4_session_tools", "must be boolean")
        _sha(worker_instance_hmac_sha256)
        self._repository = repository
        self._adapter = adapter
        self._binding_provider = binding_provider
        self._authority_service = authority_service
        self._admission_provider = admission_provider
        self._principal_provider: PrincipalBindingProvider = principal_binding_provider
        self._principal_hasher: PrincipalBindingHasher = principal_hasher
        self._clock = clock
        self._nonce_factory = nonce_factory
        self._worker_instance_hmac_sha256 = worker_instance_hmac_sha256
        self._enable_e4_apply_patch = enable_e4_apply_patch
        self._enable_e4_session_tools = enable_e4_session_tools

    @staticmethod
    def _facts(request: ToolInvocationRequest) -> tuple[str, int, int]:
        try:
            _, digest, byte_count, item_count = tool_argument_facts(request.arguments_json)
        except Exception as exc:
            if isinstance(exc, ToolBrokerError):
                raise
            raise ToolBrokerError(ToolFailureCode.INVALID_ARGUMENTS) from exc
        return digest, byte_count, item_count

    @staticmethod
    def _binding_view(binding: object) -> _BindingView:
        if not isinstance(binding, ToolBinding):
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        return _BindingView(
            adapter_id=binding.adapter_id,
            tool_name=binding.tool_name,
            effect=binding.effect,
            binding_sha256=_sha(binding.tool_binding_sha256),
            required_grants=tuple(binding.required_grants),
            required_grants_json=binding.required_grants_json,
            required_grants_sha256=_sha(binding.required_grants_sha256),
            required_grants_count=binding.required_grants_count,
            execution_target_id=binding.execution_target_id,
        )

    def _resolve_binding(self, request: ToolInvocationRequest) -> tuple[object, _BindingView]:
        resolver = getattr(self._binding_provider, "resolve", None)
        if not callable(resolver):
            raise ToolBrokerError(ToolFailureCode.CATALOG_UNAVAILABLE)
        try:
            binding = resolver(
                request.tool_name,
                operation_task_id=request.operation_task_id,
                request=request,
            )
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.CATALOG_UNAVAILABLE) from exc
        view = self._binding_view(binding)
        if view.tool_name != request.tool_name:
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        effect = _enum_value(view.effect)
        adapter_id = _enum_value(view.adapter_id)
        allowed_read = effect == _enum_value(ToolEffect.READ_ONLY)
        allowed_e4_mutation = (
            (self._enable_e4_apply_patch or self._enable_e4_session_tools)
            and effect == _enum_value(ToolEffect.MUTATING)
            and view.tool_name
            in (
                {"coding_apply_patch"}
                if not self._enable_e4_session_tools
                else {"coding_apply_patch", "coding_exec_command"}
            )
            and adapter_id == _enum_value(ToolAdapterId.CODING_TOOLS_VPS)
        )
        allowed_e4_session_control = (
            self._enable_e4_session_tools
            and effect == _enum_value(ToolEffect.SESSION_CONTROL)
            and view.tool_name == "coding_kill_session"
            and adapter_id == _enum_value(ToolAdapterId.CODING_TOOLS_VPS)
        )
        if not (allowed_read or allowed_e4_mutation or allowed_e4_session_control):
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        if adapter_id not in {
            _enum_value(ToolAdapterId.OFFLINE_FAKE),
            _enum_value(ToolAdapterId.CODING_TOOLS_VPS),
        }:
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        # Three-way identity check: binding, adapter object, and persisted row
        # are compared again at dispatch, never just at prepare.
        if _enum_value(view.adapter_id) != _enum_value(
            getattr(self._adapter, "adapter_id", None)
        ):
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        return binding, view

    def _principal_facts(
        self,
        request: ToolInvocationRequest,
        *,
        key_id: str | None = None,
    ) -> dict[str, object]:
        provider = getattr(self._principal_provider, "binding_for", None)
        if not callable(provider):
            raise ToolBrokerError(ToolFailureCode.INGRESS_AUTH_UNAVAILABLE)
        try:
            binding = provider(request.operation_task_id)
            if not isinstance(binding, AuthorityBinding):
                raise ToolBrokerError(ToolFailureCode.INGRESS_AUTH_UNAVAILABLE)
            if binding.operation_task_id != request.operation_task_id:
                raise ToolBrokerError(ToolFailureCode.INGRESS_FORBIDDEN)
            selected_key = key_id or self._principal_hasher.active_key_id
            digest = self._principal_hasher.digest(binding, key_id=selected_key)
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.INGRESS_AUTH_UNAVAILABLE) from exc
        digest = _sha(digest)
        if (
            binding.principal_binding_hmac_key_id != selected_key
            or not hmac.compare_digest(
                binding.principal_binding_hmac_sha256,
                digest,
            )
        ):
            raise ToolBrokerError(ToolFailureCode.INGRESS_FORBIDDEN)
        return {
            "principal_binding": binding,
            "principal_binding_hmac_key_id": selected_key,
            "principal_binding_hmac_sha256": digest,
            "project_id": binding.project_id,
            "stable_principal_binding_id": binding.stable_principal_binding_id,
            "execution_target_id": binding.execution_target_id,
            "workspace_root_sha256": binding.workspace_root_sha256,
        }

    def _assert_existing(
        self,
        request: ToolInvocationRequest,
        response: ToolDispatchResponse,
    ) -> None:
        invocation = response.invocation
        digest, byte_count, item_count = ToolBroker._facts(request)
        principal = self._principal_facts(
            request,
            key_id=invocation.principal_binding_hmac_key_id,
        )
        checks = (
            invocation.invocation_id == request.invocation_id,
            invocation.operation_task_id == request.operation_task_id,
            invocation.tool_name == request.tool_name,
            invocation.arguments_sha256 == digest,
            invocation.arguments_byte_count == byte_count,
            invocation.arguments_item_count == item_count,
            invocation.deadline_at == request.deadline_at,
            invocation.retry_of_invocation_id == request.retry_of_invocation_id,
            invocation.project_id == principal["project_id"],
            invocation.stable_principal_binding_id
            == principal["stable_principal_binding_id"],
            invocation.principal_binding_hmac_key_id
            == principal["principal_binding_hmac_key_id"],
            hmac.compare_digest(
                invocation.principal_binding_hmac_sha256,
                principal["principal_binding_hmac_sha256"],
            ),
            invocation.execution_target_id == principal["execution_target_id"],
            invocation.workspace_root_sha256 == principal["workspace_root_sha256"],
        )
        expected_version = getattr(request, "expected_operation_task_version", None)
        if expected_version is not None:
            checks += (invocation.operation_task_version == expected_version,)
        expected_binding = getattr(request, "expected_tool_binding_sha256", None)
        if expected_binding is not None:
            checks += (
                _attr(invocation, "tool_binding_sha256", "binding_sha256", default=None)
                == expected_binding,
            )
        if not all(checks):
            raise ToolBrokerError(ToolFailureCode.IDEMPOTENCY_CONFLICT)

    def _read_existing(self, request: ToolInvocationRequest) -> ToolDispatchResponse | None:
        try:
            result = self._repository.read_tool_invocation(request.invocation_id)
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from exc
        if result is not None:
            result = _response(result)
            self._assert_existing(request, result)
        return result

    @staticmethod
    def _assert_repository_identity(
        expected: ToolInvocation,
        response: ToolDispatchResponse,
    ) -> None:
        """Reject a repository response that changes immutable invocation facts."""

        actual = response.invocation
        try:
            fields = _INVOCATION_IDENTITY_FIELDS
            if expected.dispatch_authorization_id is not None:
                fields += _DISPATCH_IDENTITY_FIELDS
            matches = all(
                getattr(actual, field) == getattr(expected, field)
                for field in fields
            )
        except (AttributeError, TypeError):
            matches = False
        if not matches:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)

    def _authority(self, phase: str, **kwargs: object) -> object | None:
        service = self._authority_service
        if service is None:  # guarded in __init__, retained as a fail-closed invariant
            raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR)
        method = "authorize_prepare" if phase == "prepare" else "authorize_dispatch"
        try:
            function = getattr(service, method, None)
            if not callable(function):
                raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR)
            return function(**kwargs)
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR) from exc

    def _admit(self, phase: str, **kwargs: object) -> object | None:
        """Evaluate admission independently when the composition exposes it."""

        provider = (
            self._admission_provider
            if self._admission_provider is not None
            else self._authority_service
        )
        method = "admit_prepare" if phase == "prepare" else "admit_dispatch"
        function = getattr(provider, method, None)
        if function is None:
            # Some authority service implementations return a closed pair of
            # authorization/admission facts from authorize_*; repository
            # validation remains authoritative for that combined shape.
            return None
        if not callable(function):
            raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR)
        try:
            return function(**kwargs)
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR) from exc

    def _authorize_callback(self, phase: str) -> Callable[..., object]:
        """Return the finite authority callback for repository-owned use.

        The callback is intentionally not invoked by the broker.  The
        repository calls it only after acquiring its write lock so the
        authority service's single trusted-clock read and all current-head
        reads occur inside the transaction that will persist the decision.
        """

        def authorize(**kwargs: object) -> object:
            kwargs.pop("phase", None)
            return self._authority(phase, **kwargs)

        return authorize

    def _admission_callback(self, phase: str) -> Callable[..., object | None]:
        """Return the separate admission hook for repository-owned use."""

        def admit(**kwargs: object) -> object | None:
            kwargs.pop("phase", None)
            return self._admit(phase, **kwargs)

        return admit

    def prepare(self, request: ToolInvocationRequest) -> object:
        if not isinstance(request, ToolInvocationRequest):
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        # Existing-ID lookup occurs before current catalog/authority readiness;
        # caller authentication/confinement belongs to the injected composition
        # root and is never bypassed by this read-first path.
        existing = self._read_existing(request)
        if existing is not None:
            return existing
        binding, view = self._resolve_binding(request)
        if (
            binding.effect is ToolEffect.MUTATING
            and request.retry_of_invocation_id is not None
        ):
            raise ToolBrokerError(ToolFailureCode.REPLAY_FORBIDDEN)
        expected_binding = getattr(request, "expected_tool_binding_sha256", None)
        if expected_binding is not None and view.binding_sha256 != expected_binding:
            raise ToolBrokerError(ToolFailureCode.CATALOG_DRIFT)
        principal = self._principal_facts(request)
        argument_sha, argument_bytes, argument_items = self._facts(request)
        kwargs: dict[str, object] = {
            "request": request,
            "binding": binding,
            "arguments_sha256": argument_sha,
            "arguments_byte_count": argument_bytes,
            "arguments_item_count": argument_items,
            "authorize": self._authorize_callback("prepare"),
            "admit": self._admission_callback("prepare"),
            "trusted_clock": self._clock,
            **principal,
        }
        try:
            phase_result = self._repository.prepare_tool_invocation(**kwargs)
            response, created = _phase_response(phase_result)
            if not isinstance(response, ToolDispatchResponse):
                return _block_result(response)
            self._assert_existing(request, response)
            if created and response.invocation.state is not ToolInvocationState.PREPARED:
                raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
            return response
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from exc

    def _reject(
        self,
        response: ToolDispatchResponse,
        code: ToolFailureCode,
    ) -> ToolDispatchResponse:
        try:
            terminal = _response(
                self._repository.reject_prepared_tool_invocation(
                    invocation_id=response.invocation.invocation_id,
                    expected_state_version=response.invocation.state_version,
                    failure_code=code,
                    trusted_clock=self._clock,
                    actor=response.invocation.actor,
                    trace_id=response.invocation.trace_id,
                )
            )
            self._assert_repository_identity(response.invocation, terminal)
            return terminal
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from exc

    def dispatch(
        self,
        request: ToolInvocationRequest,
        *,
        cancel_requested: bool = False,
    ) -> object:
        if type(cancel_requested) is not bool:
            raise ToolBrokerError(ToolFailureCode.INVALID_CONTRACT)
        prepared = self.prepare(request)
        if not isinstance(prepared, ToolDispatchResponse):
            return prepared
        if prepared.invocation.state is not ToolInvocationState.PREPARED:
            return prepared
        binding, view = self._resolve_binding(request)
        persisted = prepared.invocation
        persisted_binding = _attr(
            persisted, "tool_binding_sha256", "binding_sha256", default=None
        )
        persisted_grants = _attr(
            persisted, "required_grants_sha256", "grants_sha256", default=None
        )
        persisted_grant_count = _attr(
            persisted, "required_grants_count", "grants_count", default=None
        )
        persisted_effect = _attr(
            persisted, "effect", "resolved_tool_effect", default=None
        )
        persisted_target = _attr(persisted, "execution_target_id", default=None)
        binding_matches = (
            _enum_value(view.adapter_id)
            == _enum_value(getattr(persisted, "adapter_id", None))
            and view.tool_name == getattr(persisted, "tool_name", None)
            and _enum_value(view.effect) == _enum_value(persisted_effect)
            and view.binding_sha256 == persisted_binding
            and view.required_grants_sha256 == persisted_grants
            and view.required_grants_count == persisted_grant_count
            and (
                persisted_target is None
                or view.execution_target_id == persisted_target
            )
        )
        if not binding_matches:
            return self._reject(prepared, ToolFailureCode.CATALOG_DRIFT)
        principal = self._principal_facts(
            request,
            key_id=_attr(
                prepared.invocation,
                "principal_binding_hmac_key_id",
                default=None,
            ),
        )
        try:
            nonce = self._nonce_factory()
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR) from exc
        if type(nonce) is not bytes or len(nonce) < 32:
            raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR)
        kwargs: dict[str, object] = {
            "invocation_id": prepared.invocation.invocation_id,
            "expected_state_version": prepared.invocation.state_version,
            "request": request,
            "binding": binding,
            "authorize": self._authorize_callback("dispatch"),
            "admit": self._admission_callback("dispatch"),
            "trusted_clock": self._clock,
            "worker_instance_hmac_sha256": self._worker_instance_hmac_sha256,
            "worker_nonce": nonce,
            "cancel_requested": cancel_requested,
            **principal,
        }
        # Do not read authority again after this call returns a winning claim.
        try:
            phase_result = self._repository.claim_tool_invocation_dispatch(**kwargs)
            claimed, won = _phase_response(phase_result)
            if not isinstance(claimed, ToolDispatchResponse):
                return _block_result(claimed)
            self._assert_repository_identity(prepared.invocation, claimed)
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from exc
        if not won:
            return claimed
        if claimed.invocation.state is not ToolInvocationState.DISPATCHING:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
        # Three-way identity is checked immediately before adapter entry.
        if (
            _enum_value(getattr(claimed.invocation, "adapter_id", None))
            != _enum_value(view.adapter_id)
            or _enum_value(getattr(self._adapter, "adapter_id", None))
            != _enum_value(view.adapter_id)
        ):
            return self._commit_unknown(
                claimed.invocation,
                nonce,
                ToolUnknownReason.CATALOG_DRIFT_AFTER_DISPATCH,
                ToolFailureCode.CATALOG_DRIFT,
            )
        timeout_seconds = self._budget(request, claimed)
        if timeout_seconds <= 0:
            return self._commit_unknown(
                claimed.invocation,
                nonce,
                ToolUnknownReason.CRASH_AFTER_DISPATCH,
                ToolFailureCode.INTERNAL_BOUNDED_ERROR,
            )
        try:
            adapter_result = self._adapter.dispatch(
                invocation=claimed.invocation,
                tool_name=request.tool_name,
                arguments_json=request.arguments_json,
                timeout_seconds=timeout_seconds,
            )
            if isinstance(adapter_result, ToolResult):
                observation = ToolAdapterResult(adapter_result)
            elif isinstance(adapter_result, ToolAdapterResult):
                observation = adapter_result
            else:
                raise ToolAdapterOutcomeUnknown(
                    ToolUnknownReason.RESPONSE_MALFORMED_AFTER_DISPATCH,
                    ToolFailureCode.RESPONSE_MALFORMED,
                )
            result = observation.result
        except ToolAdapterNonExecution as exc:
            return self._commit_nonexecution(
                claimed.invocation,
                nonce,
                exc,
            )
        except ToolAdapterOutcomeUnknown as exc:
            return self._commit_unknown(
                claimed.invocation,
                nonce,
                exc.unknown_reason,
                exc.failure_code,
                digest_kind=exc.digest_kind,
                complete_response_sha256=exc.complete_response_sha256,
                complete_response_byte_count=exc.complete_response_byte_count,
                complete_response_item_count=exc.complete_response_item_count,
                untrusted_fragment_sha256=exc.untrusted_fragment_sha256,
                untrusted_fragment_byte_count=exc.untrusted_fragment_byte_count,
                http_status_class=exc.http_status_class,
                json_rpc_id_sha256=exc.json_rpc_id_sha256,
            )
        except Exception:
            return self._commit_unknown(
                claimed.invocation,
                nonce,
                ToolUnknownReason.CRASH_AFTER_DISPATCH,
                ToolFailureCode.INTERNAL_BOUNDED_ERROR,
            )
        try:
            terminal, committed = _terminal_response(
                self._repository.commit_tool_invocation_result(
                    invocation_id=claimed.invocation.invocation_id,
                    expected_state_version=claimed.invocation.state_version,
                    worker_instance_hmac_sha256=self._worker_instance_hmac_sha256,
                    worker_nonce=nonce,
                    result_sha256=result.result_sha256,
                    result_byte_count=result.byte_count,
                    result_item_count=result.item_count,
                    tool_is_error=result.is_error,
                    http_status_class=observation.http_status_class,
                    upstream_session_id_sha256=(
                        observation.upstream_session_id_sha256
                    ),
                    json_rpc_id_sha256=observation.json_rpc_id_sha256,
                    trusted_clock=self._clock,
                )
            )
        except ToolBrokerError as exc:
            if exc.code in {
                ToolFailureCode.CONCURRENCY_CONFLICT,
                ToolFailureCode.STORAGE_UNAVAILABLE,
            }:
                return self._recover_uncertain(
                    claimed.invocation,
                    nonce,
                    observation,
                )
            raise
        except Exception:
            return self._recover_uncertain(claimed.invocation, nonce, observation)
        self._assert_repository_identity(claimed.invocation, terminal)
        if committed and terminal.invocation.state not in {
            ToolInvocationState.SUCCEEDED,
            ToolInvocationState.TOOL_ERROR,
        }:
            return self._recover_uncertain(claimed.invocation, nonce, observation)
        if not committed:
            if terminal.invocation.state is ToolInvocationState.DISPATCHING:
                return self._recover_uncertain(
                    claimed.invocation, nonce, observation
                )
            return self._attach_result_if_matching(terminal, result)
        attached = self._attach_result_if_matching(terminal, result)
        if not attached.result_available:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
        return attached

    @staticmethod
    def _budget(request: ToolInvocationRequest, response: ToolDispatchResponse) -> float:
        now = getattr(response.invocation, "dispatched_at", None) or response.invocation.updated_at
        try:
            start = datetime.fromisoformat(now[:-1] + "+00:00")
            deadline = datetime.fromisoformat(request.deadline_at[:-1] + "+00:00")
            return min((deadline - start).total_seconds(), float(HARD_CALL_TIMEOUT_SECONDS))
        except (AttributeError, TypeError, ValueError, IndexError):
            return 0.0

    @staticmethod
    def _attach_result_if_matching(
        response: ToolDispatchResponse,
        result: ToolResult,
    ) -> ToolDispatchResponse:
        """Reattach ephemeral result bytes only to their exact durable facts."""

        outcome = response.outcome
        if (
            response.invocation.state
            not in {ToolInvocationState.SUCCEEDED, ToolInvocationState.TOOL_ERROR}
            or outcome is None
            or outcome.complete_response_sha256 != result.result_sha256
            or outcome.complete_response_byte_count != result.byte_count
            or outcome.complete_response_item_count != result.item_count
            or outcome.tool_is_error != result.is_error
        ):
            return response
        return ToolDispatchResponse(
            invocation=response.invocation,
            outcome=outcome,
            result_available=True,
            result=result,
        )

    def _commit_unknown(
        self,
        invocation: ToolInvocation,
        nonce: bytes,
        reason: ToolUnknownReason,
        failure: ToolFailureCode,
        *,
        digest_kind: ToolOutcomeDigestKind = ToolOutcomeDigestKind.NONE,
        complete_response_sha256: str | None = None,
        complete_response_byte_count: int | None = None,
        complete_response_item_count: int | None = None,
        untrusted_fragment_sha256: str | None = None,
        untrusted_fragment_byte_count: int | None = None,
        http_status_class: int | None = None,
        json_rpc_id_sha256: str | None = None,
    ) -> object:
        observation_kwargs = {
            "digest_kind": digest_kind,
            "complete_response_sha256": complete_response_sha256,
            "complete_response_byte_count": complete_response_byte_count,
            "complete_response_item_count": complete_response_item_count,
            "untrusted_fragment_sha256": untrusted_fragment_sha256,
            "untrusted_fragment_byte_count": untrusted_fragment_byte_count,
            "http_status_class": http_status_class,
            "json_rpc_id_sha256": json_rpc_id_sha256,
        }
        must_reconcile = False
        try:
            response, committed = _terminal_response(
                self._repository.commit_tool_invocation_unknown(
                    invocation_id=invocation.invocation_id,
                    expected_state_version=invocation.state_version,
                    worker_instance_hmac_sha256=self._worker_instance_hmac_sha256,
                    worker_nonce=nonce,
                    unknown_reason=reason,
                    failure_code=failure,
                    trusted_clock=self._clock,
                    **observation_kwargs,
                )
            )
            self._assert_repository_identity(invocation, response)
            if (
                committed
                and response.invocation.state
                is not ToolInvocationState.OUTCOME_UNKNOWN
            ):
                raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
            if committed or response.invocation.state is not ToolInvocationState.DISPATCHING:
                return response
            must_reconcile = True
        except ToolBrokerError as exc:
            if exc.code not in {
                ToolFailureCode.CONCURRENCY_CONFLICT,
                ToolFailureCode.STORAGE_UNAVAILABLE,
            }:
                raise
            must_reconcile = True
        except Exception:
            must_reconcile = True
        if not must_reconcile:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
        # An exception or losing CAS after adapter entry is an ambiguous
        # terminal transaction result.  Reopen and read first; never enter the
        # adapter again.  A still-dispatching matching claim gets one bounded,
        # idempotent terminal retry.
        try:
            self._repository.reopen_after_uncertain_tool_commit()
            durable = self._repository.read_tool_invocation(invocation.invocation_id)
            if durable is None:
                raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
            durable = _response(durable)
            self._assert_repository_identity(invocation, durable)
            if durable.invocation.state is not ToolInvocationState.DISPATCHING:
                return durable
            response, committed = _terminal_response(
                self._repository.commit_tool_invocation_unknown(
                    invocation_id=durable.invocation.invocation_id,
                    expected_state_version=durable.invocation.state_version,
                    worker_instance_hmac_sha256=self._worker_instance_hmac_sha256,
                    worker_nonce=nonce,
                    unknown_reason=reason,
                    failure_code=failure,
                    trusted_clock=self._clock,
                    **observation_kwargs,
                )
            )
            self._assert_repository_identity(durable.invocation, response)
            if committed or response.invocation.state is not ToolInvocationState.DISPATCHING:
                return response
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from exc

    def _commit_nonexecution(
        self,
        invocation: ToolInvocation,
        nonce: bytes,
        observation: ToolAdapterNonExecution,
    ) -> object:
        kwargs = {
            "worker_instance_hmac_sha256": self._worker_instance_hmac_sha256,
            "worker_nonce": nonce,
            "failure_code": observation.failure_code,
            "digest_kind": observation.digest_kind,
            "complete_response_sha256": observation.complete_response_sha256,
            "complete_response_byte_count": observation.complete_response_byte_count,
            "protocol_code": observation.protocol_code,
            "http_status_class": observation.http_status_class,
            "upstream_session_id_sha256": (
                observation.upstream_session_id_sha256
            ),
            "json_rpc_id_sha256": observation.json_rpc_id_sha256,
            "trusted_clock": self._clock,
        }

        def commit(target: ToolInvocation) -> tuple[ToolDispatchResponse, bool]:
            return _terminal_response(
                self._repository.commit_tool_invocation_nonexecution(
                    invocation_id=target.invocation_id,
                    expected_state_version=target.state_version,
                    **kwargs,
                )
            )

        try:
            response, committed = commit(invocation)
            self._assert_repository_identity(invocation, response)
            if committed and response.invocation.state is not ToolInvocationState.PROTOCOL_ERROR:
                raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
            if committed or response.invocation.state is not ToolInvocationState.DISPATCHING:
                return response
        except ToolBrokerError as exc:
            if exc.code not in {
                ToolFailureCode.CONCURRENCY_CONFLICT,
                ToolFailureCode.STORAGE_UNAVAILABLE,
            }:
                raise
        except Exception:
            pass
        try:
            self._repository.reopen_after_uncertain_tool_commit()
            durable = self._repository.read_tool_invocation(invocation.invocation_id)
            if durable is None:
                raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
            durable = _response(durable)
            self._assert_repository_identity(invocation, durable)
            if durable.invocation.state is not ToolInvocationState.DISPATCHING:
                return durable
            response, committed = commit(durable.invocation)
            self._assert_repository_identity(durable.invocation, response)
            if committed or response.invocation.state is not ToolInvocationState.DISPATCHING:
                return response
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from exc

    def _recover_uncertain(
        self,
        invocation: ToolInvocation,
        nonce: bytes,
        observation: ToolAdapterResult,
    ) -> object:
        """Reconcile one ambiguous result commit without replaying the adapter.

        A cold reopen and read always precede the sole bounded retry.  If the
        first transaction actually committed, its terminal history wins.  If
        the exact dispatch claim is still live, retry the *same result facts*;
        the repository owns the clock/CAS decision and converts an expired
        claim to its frozen ``dispatch_claim_expired`` unknown outcome.
        """

        result = observation.result
        try:
            self._repository.reopen_after_uncertain_tool_commit()
            durable = self._repository.read_tool_invocation(invocation.invocation_id)
            if durable is None:
                raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
            durable = _response(durable)
            self._assert_repository_identity(invocation, durable)
            if durable.invocation.state in {
                ToolInvocationState.SUCCEEDED,
                ToolInvocationState.TOOL_ERROR,
            }:
                return self._attach_result_if_matching(durable, result)
            if durable.invocation.state is ToolInvocationState.DISPATCHING:
                terminal, committed = _terminal_response(
                    self._repository.commit_tool_invocation_result(
                        invocation_id=durable.invocation.invocation_id,
                        expected_state_version=durable.invocation.state_version,
                        worker_instance_hmac_sha256=(
                            self._worker_instance_hmac_sha256
                        ),
                        worker_nonce=nonce,
                        result_sha256=result.result_sha256,
                        result_byte_count=result.byte_count,
                        result_item_count=result.item_count,
                        tool_is_error=result.is_error,
                        http_status_class=observation.http_status_class,
                        upstream_session_id_sha256=(
                            observation.upstream_session_id_sha256
                        ),
                        json_rpc_id_sha256=observation.json_rpc_id_sha256,
                        trusted_clock=self._clock,
                    )
                )
                self._assert_repository_identity(durable.invocation, terminal)
                if (
                    not committed
                    and terminal.invocation.state
                    is ToolInvocationState.DISPATCHING
                ):
                    raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
                return self._attach_result_if_matching(terminal, result)
            return durable
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from exc

    def recover_expired(self, *, limit: int = 100) -> tuple[ToolDispatchResponse, ...]:
        try:
            return tuple(
                self._repository.recover_expired_tool_invocations(
                    trusted_clock=self._clock,
                    limit=limit,
                )
            )
        except ToolBrokerError:
            raise
        except Exception as exc:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from exc


__all__ = [
    "AuthorityServiceProtocol",
    "PrincipalBindingHasher",
    "PrincipalBindingProvider",
    "ToolAdapter",
    "ToolAdapterOutcomeUnknown",
    "ToolBindingProvider",
    "ToolBroker",
    "ToolInvocationRepository",
]
