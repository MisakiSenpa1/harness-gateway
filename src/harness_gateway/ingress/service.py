"""Transport-independent E3 Gateway orchestration."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol, cast
from uuid import uuid4

from harness_gateway import __version__
from harness_gateway.authority import AuthorityEvaluation, AuthorityService
from harness_gateway.core.contracts import (
    HARD_CALL_TIMEOUT_SECONDS,
    MAX_PRINCIPAL_HMAC_KEY_ID_BYTES,
    AuthorityResourceKind,
    AuthorityBinding,
    GatewayLocalAuthorizationFact,
    GatewayLocalOperationKind,
    GatewayLocalWriteDenial,
    GatewayLocalWriteKind,
    GatewayLocalWriteReceipt,
    GatewayLocalWriteRequest,
    InvalidParentTaskError,
    OptimisticConflictError,
    ProjectAuthorityBinding,
    StorageError,
    TaskRecord,
    TaskCapability,
    TaskCapabilityGrant,
    TaskStatus,
    ToolAdmissionBlock,
    ToolAuthorizationBlock,
    ToolAuthorizationPublicReason,
    ToolBrokerError,
    ToolDispatchResponse,
    ToolFailureCode,
    ToolInvocationRequest,
    ToolResult,
    ToolTextContent,
    ValidationError,
    canonicalize_tool_arguments,
    canonicalize_tool_json,
    compute_gateway_local_write_request_sha256,
    operation_task_resource_sha256,
    tool_argument_facts,
    workspace_root_resource_sha256,
)
from harness_gateway.core.events import EventLog, utc_timestamp
from harness_gateway.core.tasks import TaskStore, normalize_workspace_root
from harness_gateway.tools import ToolBroker

from .contracts import (
    IngressAuthentication,
    IngressError,
    IngressFailureCode,
    IngressIdentity,
)
from .projection import ProjectingToolAdapter
from .wrappers import (
    GatewayWrapperRegistry,
    ValidatedWrapperCall,
    build_gateway_wrapper_registry,
)


_INGRESS_PRINCIPAL_DOMAIN = b"harness-tool-principal-v1\x00"
_INGRESS_PROJECT_PRINCIPAL_DOMAIN = b"harness-local-write-principal-v1\x00"
_STABLE_PRINCIPAL_DOMAIN = b"harness-ingress-stable-principal-v1\x00"


class GatewayRepository(Protocol):
    def health_report(self, application_version: str): ...

    def get_task(self, task_id: str) -> TaskRecord: ...

    def query_events(self, **kwargs: object) -> list[object]: ...

    def read_tool_invocation(self, invocation_id: str) -> ToolDispatchResponse | None: ...

    def authorize_gateway_local_operation(self, **kwargs: object) -> object: ...

    def read_gateway_local_write_receipt(
        self, local_write_invocation_id: str
    ) -> GatewayLocalWriteReceipt | None: ...

    def create_task_with_gateway_receipt(
        self, request: GatewayLocalWriteRequest, **kwargs: object
    ) -> GatewayLocalWriteReceipt | GatewayLocalWriteDenial: ...

    def transition_task_with_gateway_receipt(
        self, request: GatewayLocalWriteRequest, **kwargs: object
    ) -> object: ...


class GatewayRepositoryFactory(Protocol):
    def __call__(self) -> AbstractContextManager[GatewayRepository]: ...


class GatewayBrokerFacade(Protocol):
    def dispatch(self, request: ToolInvocationRequest) -> object: ...


class GatewayBrokerFactory(Protocol):
    def authorize_task_read(
        self,
        repository: object,
        *,
        authentication: IngressAuthentication,
        task: TaskRecord,
        operation_id: str,
        operation_kind: GatewayLocalOperationKind,
        wrapper_name: str,
        request_sha256: str,
    ) -> GatewayLocalAuthorizationFact | ToolAuthorizationBlock: ...

    def build(
        self,
        repository: object,
        *,
        authentication: IngressAuthentication,
        task: TaskRecord,
    ) -> GatewayBrokerFacade: ...

    def project_authority_binding(
        self,
        *,
        authentication: IngressAuthentication,
        key_id: str | None = None,
    ) -> ProjectAuthorityBinding: ...

    def task_authority_binding(
        self,
        *,
        authentication: IngressAuthentication,
        task: TaskRecord,
        key_id: str | None = None,
    ) -> AuthorityBinding: ...

    def task_transition_authorizer(
        self,
        repository: object,
        *,
        authentication: IngressAuthentication,
        task: TaskRecord,
    ) -> Callable[..., object]: ...


@dataclass(frozen=True, slots=True)
class GatewayProjectBinding:
    """One reviewed project-to-root/target deployment mapping."""

    project_id: str
    workspace_root_id: str
    workspace_root: str
    execution_target_id: str

    def __post_init__(self) -> None:
        for name in ("project_id", "workspace_root_id", "execution_target_id"):
            value = getattr(self, name)
            if (
                not isinstance(value, str)
                or not value
                or "\x00" in value
                or len(value.encode("utf-8")) > 256
            ):
                raise ValidationError(name, "must be bounded nonempty text")
        object.__setattr__(
            self, "workspace_root", normalize_workspace_root(self.workspace_root)
        )

    @property
    def workspace_root_sha256(self) -> str:
        return workspace_root_resource_sha256(self.workspace_root)

    def confine(self, identity: IngressIdentity, task: TaskRecord) -> None:
        if (
            identity.project_id != self.project_id
            or task.workspace_root != self.workspace_root
        ):
            raise IngressError(IngressFailureCode.FORBIDDEN)

    def confine_project(self, identity: IngressIdentity) -> None:
        if identity.project_id != self.project_id:
            raise IngressError(IngressFailureCode.FORBIDDEN)


class IngressPrincipalBindingHasher:
    """Per-request external-key HMAC over one authenticated ingress identity."""

    def __init__(
        self,
        identity: IngressIdentity,
        *,
        active_key_id: str,
        keys: Mapping[str, bytes],
    ) -> None:
        if not isinstance(identity, IngressIdentity):
            raise ValidationError("identity", "must be IngressIdentity")
        copied: dict[str, bytes] = {}
        for key_id, key in keys.items():
            if (
                not isinstance(key_id, str)
                or not key_id
                or len(key_id.encode("ascii", errors="ignore")) != len(key_id)
                or len(key_id) > MAX_PRINCIPAL_HMAC_KEY_ID_BYTES
                or not isinstance(key, bytes)
                or not 32 <= len(key) <= 128
            ):
                raise ValidationError("principal_keys", "contains an invalid key")
            copied[key_id] = bytes(key)
        if active_key_id not in copied:
            raise ValidationError("active_key_id", "is not available")
        self._identity = identity
        self._active_key_id = active_key_id
        self._keys = copied
        stable_bytes = json.dumps(
            identity.canonical_value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self._stable_id = "ingress-v1:" + hashlib.sha256(
            _STABLE_PRINCIPAL_DOMAIN + stable_bytes
        ).hexdigest()

    @property
    def active_key_id(self) -> str:
        return self._active_key_id

    @property
    def stable_principal_binding_id(self) -> str:
        return self._stable_id

    def digest(self, binding: AuthorityBinding, *, key_id: str) -> str:
        if not isinstance(binding, AuthorityBinding):
            raise ToolBrokerError(ToolFailureCode.INGRESS_AUTH_UNAVAILABLE)
        key = self._keys.get(key_id)
        if key is None or binding.stable_principal_binding_id != self._stable_id:
            raise ToolBrokerError(ToolFailureCode.INGRESS_AUTH_UNAVAILABLE)
        value = {
            **self._identity.canonical_value,
            "execution_target_id": binding.execution_target_id,
            "operation_task_id": binding.operation_task_id,
            "principal_binding_hmac_key_id": key_id,
            "stable_principal_binding_id": self._stable_id,
            "workspace_root_sha256": binding.workspace_root_sha256,
        }
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(key, _INGRESS_PRINCIPAL_DOMAIN + encoded, hashlib.sha256).hexdigest()

    def project_digest(
        self, binding: ProjectAuthorityBinding, *, key_id: str
    ) -> str:
        if not isinstance(binding, ProjectAuthorityBinding):
            raise ToolBrokerError(ToolFailureCode.INGRESS_AUTH_UNAVAILABLE)
        key = self._keys.get(key_id)
        if key is None or binding.stable_principal_binding_id != self._stable_id:
            raise ToolBrokerError(ToolFailureCode.INGRESS_AUTH_UNAVAILABLE)
        value = {
            **self._identity.canonical_value,
            "execution_target_id": binding.execution_target_id,
            "principal_binding_hmac_key_id": key_id,
            "stable_principal_binding_id": self._stable_id,
            "workspace_root_sha256": binding.workspace_root_sha256,
        }
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(
            key,
            _INGRESS_PROJECT_PRINCIPAL_DOMAIN + encoded,
            hashlib.sha256,
        ).hexdigest()


class IngressPrincipalBindingProvider:
    """Mint only the binding fixed by identity, task, project, root, and target."""

    def __init__(
        self,
        identity: IngressIdentity,
        project: GatewayProjectBinding,
        hasher: IngressPrincipalBindingHasher,
    ) -> None:
        self._identity = identity
        self._project = project
        self._hasher = hasher

    def binding_for(
        self, operation_task_id: str, *, key_id: str | None = None
    ) -> AuthorityBinding:
        key_id = key_id or self._hasher.active_key_id
        provisional = AuthorityBinding(
            project_id=self._identity.project_id,
            operation_task_id=operation_task_id,
            stable_principal_binding_id=(
                self._hasher.stable_principal_binding_id
            ),
            principal_binding_hmac_key_id=key_id,
            principal_binding_hmac_sha256="0" * 64,
            execution_target_id=self._project.execution_target_id,
            workspace_root_sha256=self._project.workspace_root_sha256,
        )
        digest = self._hasher.digest(provisional, key_id=key_id)
        return AuthorityBinding(
            project_id=provisional.project_id,
            operation_task_id=provisional.operation_task_id,
            stable_principal_binding_id=provisional.stable_principal_binding_id,
            principal_binding_hmac_key_id=key_id,
            principal_binding_hmac_sha256=digest,
            execution_target_id=provisional.execution_target_id,
            workspace_root_sha256=provisional.workspace_root_sha256,
        )

    def project_binding_for(
        self, *, key_id: str | None = None
    ) -> ProjectAuthorityBinding:
        selected_key = key_id or self._hasher.active_key_id
        provisional = ProjectAuthorityBinding(
            project_id=self._identity.project_id,
            stable_principal_binding_id=(
                self._hasher.stable_principal_binding_id
            ),
            principal_binding_hmac_key_id=selected_key,
            principal_binding_hmac_sha256="0" * 64,
            execution_target_id=self._project.execution_target_id,
            workspace_root_sha256=self._project.workspace_root_sha256,
        )
        digest = self._hasher.project_digest(
            provisional, key_id=selected_key
        )
        return ProjectAuthorityBinding(
            project_id=provisional.project_id,
            stable_principal_binding_id=(
                provisional.stable_principal_binding_id
            ),
            principal_binding_hmac_key_id=selected_key,
            principal_binding_hmac_sha256=digest,
            execution_target_id=provisional.execution_target_id,
            workspace_root_sha256=provisional.workspace_root_sha256,
        )

    def project_binding(self) -> ProjectAuthorityBinding:
        self._project.confine_project(self._identity)
        return self.project_binding_for()


@dataclass(slots=True)
class _DefaultBrokerFacade:
    broker: ToolBroker

    def dispatch(self, request: ToolInvocationRequest) -> object:
        return self.broker.dispatch(request)


class DefaultGatewayBrokerFactory:
    """Build one request-bound Broker and outbound adapter in the worker thread."""

    def __init__(
        self,
        *,
        project: GatewayProjectBinding,
        adapter_factory: Callable[[TaskRecord], object],
        principal_active_key_id: str,
        principal_keys: Mapping[str, bytes],
        worker_instance_hmac_sha256: str,
        trusted_clock: Callable[[], str] = utc_timestamp,
        enable_e4_apply_patch: bool = False,
    ) -> None:
        if not callable(adapter_factory) or not callable(trusted_clock):
            raise ValidationError("factory", "adapter and clock must be callable")
        if type(enable_e4_apply_patch) is not bool:
            raise ValidationError("enable_e4_apply_patch", "must be boolean")
        self._project = project
        self._adapter_factory = adapter_factory
        self._principal_active_key_id = principal_active_key_id
        self._principal_keys = dict(principal_keys)
        self._worker_instance_hmac_sha256 = worker_instance_hmac_sha256
        self._trusted_clock = trusted_clock
        self._enable_e4_apply_patch = enable_e4_apply_patch

    def _principal_components(
        self, authentication: IngressAuthentication
    ) -> tuple[IngressPrincipalBindingProvider, IngressPrincipalBindingHasher]:
        self._project.confine_project(authentication.identity)
        hasher = IngressPrincipalBindingHasher(
            authentication.identity,
            active_key_id=self._principal_active_key_id,
            keys=self._principal_keys,
        )
        return (
            IngressPrincipalBindingProvider(
                authentication.identity, self._project, hasher
            ),
            hasher,
        )

    def _authority_components(
        self,
        repository: object,
        authentication: IngressAuthentication,
        task: TaskRecord,
    ) -> tuple[
        AuthorityService,
        IngressPrincipalBindingProvider,
        IngressPrincipalBindingHasher,
    ]:
        self._project.confine(authentication.identity, task)
        principal, hasher = self._principal_components(authentication)
        authority = AuthorityService(
            cast(object, repository),
            clock=self._trusted_clock,
            project_id=authentication.identity.project_id,
            principal_binding_resolver=principal.binding_for,
        )
        return authority, principal, hasher

    def project_authority_binding(
        self,
        *,
        authentication: IngressAuthentication,
        key_id: str | None = None,
    ) -> ProjectAuthorityBinding:
        principal, _hasher = self._principal_components(authentication)
        return principal.project_binding_for(key_id=key_id)

    def task_authority_binding(
        self,
        *,
        authentication: IngressAuthentication,
        task: TaskRecord,
        key_id: str | None = None,
    ) -> AuthorityBinding:
        self._project.confine(authentication.identity, task)
        principal, _hasher = self._principal_components(authentication)
        return principal.binding_for(task.task_id, key_id=key_id)

    def task_transition_authorizer(
        self,
        repository: object,
        *,
        authentication: IngressAuthentication,
        task: TaskRecord,
    ) -> Callable[..., object]:
        authority, _principal, _hasher = self._authority_components(
            repository, authentication, task
        )
        return authority.build_gateway_local_authorization_fact

    def authorize_task_read(
        self,
        repository: object,
        *,
        authentication: IngressAuthentication,
        task: TaskRecord,
        operation_id: str,
        operation_kind: GatewayLocalOperationKind,
        wrapper_name: str,
        request_sha256: str,
    ) -> GatewayLocalAuthorizationFact | ToolAuthorizationBlock:
        authority, _principal, _hasher = self._authority_components(
            repository, authentication, task
        )
        commit = getattr(repository, "authorize_gateway_local_operation", None)
        if not callable(commit):
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE)
        return commit(
            operation_id=operation_id,
            operation_kind=operation_kind,
            wrapper_name=wrapper_name,
            request_sha256=request_sha256,
            operation_task_id=task.task_id,
            expected_operation_task_version=task.version,
            required_grants=(
                TaskCapabilityGrant(
                    TaskCapability.TASK_READ,
                    AuthorityResourceKind.OPERATION_TASK,
                    operation_task_resource_sha256(task.task_id),
                ),
            ),
            authorize=authority.build_gateway_local_authorization_fact,
        )

    def build(
        self,
        repository: object,
        *,
        authentication: IngressAuthentication,
        task: TaskRecord,
    ) -> GatewayBrokerFacade:
        authority, principal, hasher = self._authority_components(
            repository, authentication, task
        )
        adapter = self._adapter_factory(task)
        binding_provider = getattr(adapter, "binding_provider", None)
        if binding_provider is None:
            raise ToolBrokerError(ToolFailureCode.CATALOG_UNAVAILABLE)
        projecting = ProjectingToolAdapter(
            adapter,
            workspace_root=task.workspace_root,
            operation_task_id=task.task_id,
        )
        broker = ToolBroker(
            cast(object, repository),
            adapter=projecting,
            binding_provider=binding_provider,
            authority_service=authority,
            principal_binding_provider=principal,
            principal_hasher=hasher,
            worker_instance_hmac_sha256=self._worker_instance_hmac_sha256,
            clock=self._trusted_clock,
            enable_e4_apply_patch=self._enable_e4_apply_patch,
        )
        return _DefaultBrokerFacade(broker)


def _result(data: object, *, is_error: bool = False) -> ToolResult:
    payload = {"data": data, "result_schema_version": 1}
    canonical = canonicalize_tool_json(payload, maximum_bytes=1_048_576)
    return ToolResult(
        content=(ToolTextContent(canonical),),
        is_error=is_error,
        structured_content_json=canonical,
    )


def _authorization_block_result(
    block: ToolAuthorizationBlock,
) -> ToolResult:
    capability_required = (
        block.decision is ToolAuthorizationPublicReason.CAPABILITY_REQUIRED
    )
    return _result(
        {
            "decision": block.decision.value,
            "kind": (
                "capability_required"
                if capability_required
                else "authority_unavailable"
            ),
            "missing_grants": (
                [grant.canonical_value for grant in block.missing_grants]
                if capability_required
                else []
            ),
        },
        is_error=True,
    )


def _authorization_fact_result(fact: GatewayLocalAuthorizationFact) -> ToolResult:
    capability_required = (
        fact.public_reason is ToolAuthorizationPublicReason.CAPABILITY_REQUIRED
    )
    return _result(
        {
            "decision": fact.decision.value,
            "kind": (
                "capability_required"
                if capability_required
                else "authority_unavailable"
            ),
            "missing_grants": (
                [grant.canonical_value for grant in fact.missing_grants]
                if capability_required
                else []
            ),
        },
        is_error=True,
    )


def _local_write_receipt_result(receipt: GatewayLocalWriteReceipt) -> ToolResult:
    result = receipt.result
    return _result(
        {
            "task_event_id": result.task_event_id,
            "task_event_sequence": result.task_event_sequence,
            "task_id": result.task_id,
            "task_status": result.task_status.value,
            "task_version": result.task_version,
        }
    )


def _local_write_denial_result(denial: GatewayLocalWriteDenial) -> ToolResult:
    return _result(
        {
            "decision": "deny",
            "kind": "local_write_denied",
            "reason": denial.reason.value,
        },
        is_error=True,
    )


def _local_write_failure_result(code: ToolFailureCode) -> ToolResult:
    return _result(
        {"failure_code": code.value, "kind": "local_write_failed"},
        is_error=True,
    )


def _operation_unavailable_result() -> ToolResult:
    return _result(
        {"decision": "operation_unavailable", "kind": "operation_unavailable"},
        is_error=True,
    )


def _local_write_argument_facts(
    call: ValidatedWrapperCall,
) -> tuple[str, int, int]:
    arguments = dict(call.local_arguments)
    arguments.pop("local_write_invocation_id", None)
    canonical = json.dumps(
        arguments,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    _canonical, digest, byte_count, item_count = tool_argument_facts(canonical)
    return digest, byte_count, item_count


def _ingress_actor(authentication: IngressAuthentication) -> str:
    return "ingress:" + hashlib.sha256(
        json.dumps(
            authentication.identity.canonical_value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _deadline(now: str) -> str:
    parsed = datetime.fromisoformat(now[:-1] + "+00:00")
    return (parsed + timedelta(seconds=HARD_CALL_TIMEOUT_SECONDS)).astimezone(
        timezone.utc
    ).isoformat(timespec="microseconds").replace("+00:00", "Z")


class GatewayService:
    """Authenticate elsewhere, then validate, confine, and execute one wrapper."""

    def __init__(
        self,
        *,
        repository_factory: GatewayRepositoryFactory,
        project: GatewayProjectBinding,
        broker_factory: GatewayBrokerFactory,
        registry: GatewayWrapperRegistry | None = None,
        clock: Callable[[], str] = utc_timestamp,
        enable_e4: bool = False,
    ) -> None:
        if not callable(repository_factory) or not callable(clock):
            raise ValidationError("factory", "repository and clock must be callable")
        if type(enable_e4) is not bool:
            raise ValidationError("enable_e4", "must be boolean")
        self._repository_factory = repository_factory
        self._project = project
        self._broker_factory = broker_factory
        self._registry = registry or build_gateway_wrapper_registry(
            enable_e4=enable_e4
        )
        self._clock = clock

    @property
    def registry(self) -> GatewayWrapperRegistry:
        return self._registry

    async def call(
        self,
        authentication: IngressAuthentication,
        wrapper_name: str,
        arguments: object,
    ) -> ToolResult:
        if not isinstance(authentication, IngressAuthentication):
            raise IngressError(IngressFailureCode.UNAUTHENTICATED)
        validated = self._registry.validate(wrapper_name, arguments)
        descriptor = self._registry.descriptor(wrapper_name)
        operation_task_id = validated.task_id
        if wrapper_name == "harness_task_create":
            self._project.confine_project(authentication.identity)
            if (
                validated.local_arguments.get("workspace_root_id")
                != self._project.workspace_root_id
            ):
                raise IngressError(IngressFailureCode.FORBIDDEN)
            parent_task_id = validated.local_arguments.get("parent_task_id")
            operation_task_id = (
                None if parent_task_id is None else cast(str, parent_task_id)
            )
        authentication.require_confinement(
            required_scopes=descriptor.required_scopes,
            operation_task_id=operation_task_id,
        )
        return await asyncio.to_thread(
            self._call_sync, authentication, validated
        )

    def _task(
        self,
        repository: GatewayRepository,
        authentication: IngressAuthentication,
        task_id: str,
    ) -> TaskRecord:
        try:
            task = TaskStore(repository).get_task(task_id)
        except Exception:
            raise IngressError(IngressFailureCode.FORBIDDEN) from None
        self._project.confine(authentication.identity, task)
        return task

    @staticmethod
    def _read_local_write_receipt(
        repository: GatewayRepository, local_write_invocation_id: str
    ) -> GatewayLocalWriteReceipt | None:
        try:
            return repository.read_gateway_local_write_receipt(
                local_write_invocation_id
            )
        except (StorageError, ValidationError):
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from None

    @staticmethod
    def _map_local_write_exception(exc: Exception) -> ToolResult:
        if isinstance(exc, ToolBrokerError):
            return _local_write_failure_result(exc.code)
        if isinstance(exc, OptimisticConflictError):
            return _local_write_failure_result(
                ToolFailureCode.CONCURRENCY_CONFLICT
            )
        if isinstance(exc, InvalidParentTaskError):
            return _local_write_failure_result(ToolFailureCode.INVALID_ARGUMENTS)
        if isinstance(exc, ValidationError):
            return _local_write_failure_result(
                ToolFailureCode.INTERNAL_BOUNDED_ERROR
            )
        if isinstance(exc, StorageError):
            return _local_write_failure_result(ToolFailureCode.STORAGE_UNAVAILABLE)
        raise exc

    def _create_task(
        self,
        repository: GatewayRepository,
        authentication: IngressAuthentication,
        call: ValidatedWrapperCall,
    ) -> ToolResult:
        invocation_id = call.local_write_invocation_id
        if invocation_id is None:
            raise IngressError(IngressFailureCode.INVALID_ARGUMENTS)
        existing = self._read_local_write_receipt(repository, invocation_id)
        persisted_binding = None
        if existing is not None:
            if (
                existing.request.kind is not GatewayLocalWriteKind.TASK_CREATE
                or existing.request.project_binding is None
            ):
                return _operation_unavailable_result()
            persisted_binding = existing.request.project_binding
        try:
            binding = self._broker_factory.project_authority_binding(
                authentication=authentication,
                key_id=(
                    None
                    if persisted_binding is None
                    else persisted_binding.principal_binding_hmac_key_id
                ),
            )
        except (IngressError, ToolBrokerError):
            if persisted_binding is not None:
                return _operation_unavailable_result()
            raise
        if persisted_binding is not None and binding != persisted_binding:
            return _operation_unavailable_result()

        arguments_sha256, arguments_byte_count, arguments_item_count = (
            _local_write_argument_facts(call)
        )
        parent_task_id = cast(
            str | None, call.local_arguments.get("parent_task_id")
        )
        parent_expected_version = cast(
            int | None, call.local_arguments.get("parent_expected_version")
        )
        values = {
            "local_write_invocation_id": invocation_id,
            "kind": GatewayLocalWriteKind.TASK_CREATE,
            "project_binding": binding,
            "task_binding": None,
            "arguments_sha256": arguments_sha256,
            "arguments_byte_count": arguments_byte_count,
            "arguments_item_count": arguments_item_count,
            "expected_task_version": None,
            "target_status": None,
            "parent_task_id": parent_task_id,
            "parent_expected_version": parent_expected_version,
        }
        request = GatewayLocalWriteRequest(
            **values,
            request_sha256=compute_gateway_local_write_request_sha256(**values),
        )
        try:
            outcome = repository.create_task_with_gateway_receipt(
                request,
                workspace_root_id=self._project.workspace_root_id,
                workspace_root=self._project.workspace_root,
                title=cast(str, call.local_arguments["title"]),
                objective=cast(str, call.local_arguments["objective"]),
                actor=_ingress_actor(authentication),
                trace_id=invocation_id,
                trusted_clock=self._clock,
            )
        except Exception as exc:
            return self._map_local_write_exception(exc)
        if isinstance(outcome, GatewayLocalWriteReceipt):
            return _local_write_receipt_result(outcome)
        if isinstance(outcome, GatewayLocalWriteDenial):
            return _local_write_denial_result(outcome)
        raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR)

    def _transition_task(
        self,
        repository: GatewayRepository,
        authentication: IngressAuthentication,
        task: TaskRecord,
        call: ValidatedWrapperCall,
    ) -> ToolResult:
        invocation_id = call.local_write_invocation_id
        if invocation_id is None or call.expected_operation_task_version is None:
            raise IngressError(IngressFailureCode.INVALID_ARGUMENTS)
        existing = self._read_local_write_receipt(repository, invocation_id)
        persisted_binding = None
        if existing is not None:
            if (
                existing.request.kind is not GatewayLocalWriteKind.TASK_TRANSITION
                or existing.request.task_binding is None
            ):
                return _operation_unavailable_result()
            persisted_binding = existing.request.task_binding
        try:
            binding = self._broker_factory.task_authority_binding(
                authentication=authentication,
                task=task,
                key_id=(
                    None
                    if persisted_binding is None
                    else persisted_binding.principal_binding_hmac_key_id
                ),
            )
        except (IngressError, ToolBrokerError):
            if persisted_binding is not None:
                return _operation_unavailable_result()
            raise
        if persisted_binding is not None and binding != persisted_binding:
            return _operation_unavailable_result()

        arguments_sha256, arguments_byte_count, arguments_item_count = (
            _local_write_argument_facts(call)
        )
        target_status = TaskStatus(cast(str, call.local_arguments["target_status"]))
        values = {
            "local_write_invocation_id": invocation_id,
            "kind": GatewayLocalWriteKind.TASK_TRANSITION,
            "project_binding": None,
            "task_binding": binding,
            "arguments_sha256": arguments_sha256,
            "arguments_byte_count": arguments_byte_count,
            "arguments_item_count": arguments_item_count,
            "expected_task_version": call.expected_operation_task_version,
            "target_status": target_status,
            "parent_task_id": None,
            "parent_expected_version": None,
        }
        request = GatewayLocalWriteRequest(
            **values,
            request_sha256=compute_gateway_local_write_request_sha256(**values),
        )
        try:
            outcome = repository.transition_task_with_gateway_receipt(
                request,
                actor=_ingress_actor(authentication),
                trace_id=invocation_id,
                authorize=self._broker_factory.task_transition_authorizer(
                    repository,
                    authentication=authentication,
                    task=task,
                ),
            )
        except Exception as exc:
            return self._map_local_write_exception(exc)
        if isinstance(outcome, GatewayLocalWriteReceipt):
            return _local_write_receipt_result(outcome)
        if isinstance(outcome, GatewayLocalAuthorizationFact):
            return _authorization_fact_result(outcome)
        if isinstance(outcome, ToolAuthorizationBlock):
            return _authorization_block_result(outcome)
        raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR)

    def _call_sync(
        self,
        authentication: IngressAuthentication,
        call: ValidatedWrapperCall,
    ) -> ToolResult:
        with self._repository_factory() as repository:
            if call.wrapper_name == "harness_health":
                return _result(repository.health_report(__version__).to_dict())
            if call.wrapper_name == "harness_task_create":
                return self._create_task(repository, authentication, call)
            if call.task_id is None:
                raise IngressError(IngressFailureCode.INVALID_ARGUMENTS)
            task = self._task(repository, authentication, call.task_id)
            if call.wrapper_name == "harness_task_transition":
                return self._transition_task(
                    repository, authentication, task, call
                )
            if call.wrapper_name in {"harness_task_get", "harness_event_list"}:
                operation_kind = (
                    GatewayLocalOperationKind.TASK_GET
                    if call.wrapper_name == "harness_task_get"
                    else GatewayLocalOperationKind.EVENT_LIST
                )
                request_value = {
                    "arguments": json.loads(call.arguments_json),
                    "operation_task_id": task.task_id,
                    "operation_task_version": task.version,
                    "request_schema_version": 1,
                    "wrapper_name": call.wrapper_name,
                }
                request_sha256 = hashlib.sha256(
                    b"harness-gateway-local-operation-request-v1\x00"
                    + json.dumps(
                        request_value,
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest()
                try:
                    authorization = self._broker_factory.authorize_task_read(
                        repository,
                        authentication=authentication,
                        task=task,
                        operation_id=str(uuid4()),
                        operation_kind=operation_kind,
                        wrapper_name=call.wrapper_name,
                        request_sha256=request_sha256,
                    )
                except ToolBrokerError as exc:
                    return _local_write_failure_result(exc.code)
                except (StorageError, ValidationError):
                    return _local_write_failure_result(
                        ToolFailureCode.STORAGE_UNAVAILABLE
                    )
                if isinstance(authorization, ToolAuthorizationBlock):
                    return _authorization_block_result(authorization)
                if not isinstance(
                    authorization, GatewayLocalAuthorizationFact
                ):
                    raise ToolBrokerError(
                        ToolFailureCode.INTERNAL_BOUNDED_ERROR
                    )
                if not authorization.allowed:
                    return _authorization_fact_result(authorization)
            if call.wrapper_name == "harness_task_get":
                return _result(
                    {
                        "created_at": task.created_at,
                        "objective": task.objective,
                        "parent_task_id": task.parent_task_id,
                        "status": task.status.value,
                        "task_id": task.task_id,
                        "title": task.title,
                        "updated_at": task.updated_at,
                        "version": task.version,
                        "workspace_root_id": self._project.workspace_root_id,
                    }
                )
            if call.wrapper_name == "harness_event_list":
                arguments = json.loads(call.arguments_json)
                events = EventLog(repository).query_events(
                    task_id=task.task_id,
                    after_sequence=arguments["after_sequence"],
                    limit=arguments["limit"],
                )
                return _result(
                    [
                        {
                            "actor": event.actor,
                            "event_id": event.event_id,
                            "event_type": event.event_type,
                            "occurred_at": event.occurred_at,
                            "parent_event_id": event.parent_event_id,
                            "payload": json.loads(event.payload_json),
                            "schema_version": event.schema_version,
                            "sequence": event.sequence,
                            "task_id": event.task_id,
                            "trace_id": event.trace_id,
                        }
                        for event in events
                    ]
                )
            return self._dispatch_coding(repository, authentication, task, call)

    def _dispatch_coding(
        self,
        repository: GatewayRepository,
        authentication: IngressAuthentication,
        task: TaskRecord,
        call: ValidatedWrapperCall,
    ) -> ToolResult:
        if call.invocation_id is None:
            raise IngressError(IngressFailureCode.INVALID_ARGUMENTS)
        facade = self._broker_factory.build(
            repository,
            authentication=authentication,
            task=task,
        )
        try:
            existing = repository.read_tool_invocation(call.invocation_id)
        except Exception:
            raise ToolBrokerError(ToolFailureCode.STORAGE_UNAVAILABLE) from None
        deadline_at = (
            existing.invocation.deadline_at
            if isinstance(existing, ToolDispatchResponse)
            else _deadline(self._clock())
        )
        request = ToolInvocationRequest(
            invocation_id=call.invocation_id,
            operation_task_id=task.task_id,
            tool_name=call.wrapper_name,
            arguments_json=canonicalize_tool_arguments(call.arguments_json),
            actor="ingress:" + hashlib.sha256(
                json.dumps(
                    authentication.identity.canonical_value,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest(),
            trace_id=call.invocation_id,
            deadline_at=deadline_at,
            retry_of_invocation_id=call.retry_of_invocation_id,
            expected_operation_task_version=(
                call.expected_operation_task_version
            ),
            expected_tool_binding_sha256=call.expected_tool_binding_sha256,
        )
        response = facade.dispatch(request)
        if isinstance(response, ToolResult):
            return response
        if isinstance(response, ToolDispatchResponse):
            if response.result_available and response.result is not None:
                return response.result
            outcome = response.outcome
            return _result(
                {
                    "failure_code": (
                        None if outcome is None or outcome.failure_code is None
                        else outcome.failure_code.value
                    ),
                    "invocation_id": response.invocation.invocation_id,
                    "result_available": False,
                    "state": response.invocation.state.value,
                    "unknown_reason": (
                        None if outcome is None or outcome.unknown_reason is None
                        else outcome.unknown_reason.value
                    ),
                },
                is_error=True,
            )
        if isinstance(response, ToolAuthorizationBlock):
            return _authorization_block_result(response)
        if isinstance(response, ToolAdmissionBlock):
            return _result(
                {
                    "decision": response.decision_code.value,
                    "kind": "admission_blocked",
                },
                is_error=True,
            )
        raise ToolBrokerError(ToolFailureCode.INTERNAL_BOUNDED_ERROR)


__all__ = [
    "DefaultGatewayBrokerFactory",
    "GatewayBrokerFacade",
    "GatewayBrokerFactory",
    "GatewayProjectBinding",
    "GatewayRepositoryFactory",
    "GatewayService",
    "IngressPrincipalBindingHasher",
    "IngressPrincipalBindingProvider",
]
