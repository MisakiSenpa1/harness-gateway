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
    ToolInvocationState,
    ToolResult,
    ToolTextContent,
    ToolExecutionSession,
    ToolExecutionSessionState,
    ToolUnknownReason,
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
from harness_gateway.tools.session_runtime import SessionRuntimeEntry, SessionRuntimeRegistry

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

    def read_tool_execution_session(
        self, session_handle: str
    ) -> ToolExecutionSession | None: ...

    def read_tool_execution_session_by_root(
        self, root_invocation_id: str
    ) -> ToolExecutionSession | None: ...

    def validate_tool_execution_session(self, **kwargs: object) -> ToolExecutionSession: ...

    def register_tool_execution_session(self, **kwargs: object) -> ToolExecutionSession: ...

    def complete_tool_execution_session_control(
        self, **kwargs: object
    ) -> ToolExecutionSession: ...

    def abandon_tool_execution_session(self, **kwargs: object) -> ToolExecutionSession: ...

    def record_tool_execution_session_access_denial(self, **kwargs: object) -> None: ...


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
        enable_e4_session_tools: bool = False,
    ) -> None:
        if not callable(adapter_factory) or not callable(trusted_clock):
            raise ValidationError("factory", "adapter and clock must be callable")
        if type(enable_e4_apply_patch) is not bool:
            raise ValidationError("enable_e4_apply_patch", "must be boolean")
        if type(enable_e4_session_tools) is not bool:
            raise ValidationError("enable_e4_session_tools", "must be boolean")
        self._project = project
        self._adapter_factory = adapter_factory
        self._principal_active_key_id = principal_active_key_id
        self._principal_keys = dict(principal_keys)
        self._worker_instance_hmac_sha256 = worker_instance_hmac_sha256
        self._trusted_clock = trusted_clock
        self._enable_e4_apply_patch = enable_e4_apply_patch
        self._enable_e4_session_tools = enable_e4_session_tools
        self._session_runtime = SessionRuntimeRegistry()

    @property
    def worker_instance_hmac_sha256(self) -> str:
        return self._worker_instance_hmac_sha256

    def session_entry(self, session_handle: str) -> SessionRuntimeEntry | None:
        return self._session_runtime.entry(session_handle)

    def release_session(self, session_handle: str, operation_task_id: str) -> None:
        self._session_runtime.release(session_handle, operation_task_id)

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
            session_runtime=self._session_runtime,
            enable_e4_session_tools=self._enable_e4_session_tools,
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
            enable_e4_session_tools=self._enable_e4_session_tools,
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


def _structured_result_data(result: ToolResult) -> object | None:
    if result.structured_content_json is None:
        return None
    try:
        value = json.loads(result.structured_content_json)
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    if isinstance(value, dict) and value.get("result_schema_version") == 1:
        return value.get("data")
    return value


def _find_string_field(value: object, field_name: str) -> str | None:
    found: list[str] = []

    def walk(item: object) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                if key == field_name and isinstance(child, str):
                    found.append(child)
                else:
                    walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)

    walk(value)
    return found[0] if found and len(set(found)) == 1 else None


def _find_int_field(value: object, field_name: str) -> int | None:
    found: list[int] = []

    def walk(item: object) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                if key == field_name and type(child) is int:
                    found.append(child)
                else:
                    walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)

    walk(value)
    return found[0] if found and len(set(found)) == 1 else None


def _read_output_observed_exit(value: object) -> bool:
    if _find_int_field(value, "exit_code") is not None:
        return True
    if isinstance(value, dict):
        for key in ("running", "is_running", "active"):
            if value.get(key) is False:
                return True
        return any(_read_output_observed_exit(child) for child in value.values())
    if isinstance(value, list):
        return any(_read_output_observed_exit(child) for child in value)
    return False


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
        if (
            call.wrapper_name == "coding_exec_command"
            and existing is not None
            and existing.invocation.state is ToolInvocationState.SUCCEEDED
        ):
            prior_session = repository.read_tool_execution_session_by_root(
                call.invocation_id
            )
            if prior_session is not None:
                return _result(
                    {
                        "session_handle": prior_session.session_handle,
                        "state": prior_session.state.value,
                    }
                )
        session_handle = cast(
            str | None, call.local_arguments.get("session_handle")
        )
        if (
            call.wrapper_name in {"coding_read_output", "coding_kill_session"}
            and existing is None
        ):
            if session_handle is None:
                raise IngressError(IngressFailureCode.INVALID_ARGUMENTS)
            try:
                session = repository.read_tool_execution_session(session_handle)
                if session is None:
                    raise ToolBrokerError(ToolFailureCode.SESSION_INVALID)
                binding = self._broker_factory.task_authority_binding(
                    authentication=authentication,
                    task=task,
                    key_id=session.principal_binding_hmac_key_id,
                )
                owner = getattr(
                    self._broker_factory,
                    "worker_instance_hmac_sha256",
                    None,
                )
                if not isinstance(owner, str):
                    raise ToolBrokerError(ToolFailureCode.SESSION_INVALID)
                repository.validate_tool_execution_session(
                    session_handle=session_handle,
                    binding=binding,
                    owner_instance_hmac_sha256=owner,
                    trusted_clock=self._clock,
                )
                runtime_entry_getter = getattr(
                    self._broker_factory, "session_entry", None
                )
                runtime_entry = (
                    runtime_entry_getter(session_handle)
                    if callable(runtime_entry_getter)
                    else None
                )
                if (
                    runtime_entry is None
                    or runtime_entry.operation_task_id != session.operation_task_id
                    or runtime_entry.root_invocation_id != session.root_invocation_id
                    or runtime_entry.upstream_session_id_sha256
                    != session.upstream_session_id_sha256
                ):
                    repository.abandon_tool_execution_session(
                        session_handle=session_handle,
                        reason=ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH,
                        detail_code="sticky_owner_runtime_missing",
                        trusted_clock=self._clock,
                    )
                    raise ToolBrokerError(ToolFailureCode.SESSION_INVALID)
            except ToolBrokerError as exc:
                try:
                    repository.record_tool_execution_session_access_denial(
                        session_handle=session_handle,
                        detail_code=exc.code.value,
                        trusted_clock=self._clock,
                    )
                    if exc.code is ToolFailureCode.SESSION_EXPIRED:
                        repository.abandon_tool_execution_session(
                            session_handle=session_handle,
                            reason=ToolUnknownReason.SESSION_LOST_AFTER_DISPATCH,
                            detail_code="session_expired",
                            trusted_clock=self._clock,
                        )
                        release = getattr(
                            self._broker_factory, "release_session", None
                        )
                        if callable(release):
                            release(session_handle, task.task_id)
                except (StorageError, ToolBrokerError, ValidationError):
                    pass
                return _local_write_failure_result(exc.code)
            except (StorageError, ValidationError):
                return _local_write_failure_result(
                    ToolFailureCode.STORAGE_UNAVAILABLE
                )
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
        try:
            self._record_execution_session_response(
                repository,
                call=call,
                response=response,
                session_handle=session_handle,
            )
        except ToolBrokerError as exc:
            return _local_write_failure_result(exc.code)
        except (StorageError, ValidationError):
            return _local_write_failure_result(ToolFailureCode.STORAGE_UNAVAILABLE)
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

    def _record_execution_session_response(
        self,
        repository: GatewayRepository,
        *,
        call: ValidatedWrapperCall,
        response: object,
        session_handle: str | None,
    ) -> None:
        durable = response if isinstance(response, ToolDispatchResponse) else None
        result = (
            response
            if isinstance(response, ToolResult)
            else durable.result
            if durable is not None and durable.result_available
            else None
        )
        if call.wrapper_name == "coding_exec_command":
            if result is None or call.invocation_id is None:
                return
            data = _structured_result_data(result)
            handle = _find_string_field(data, "session_handle")
            if handle is None:
                return
            entry_getter = getattr(self._broker_factory, "session_entry", None)
            entry = entry_getter(handle) if callable(entry_getter) else None
            owner = getattr(
                self._broker_factory, "worker_instance_hmac_sha256", None
            )
            if (
                entry is None
                or entry.root_invocation_id != call.invocation_id
                or not isinstance(owner, str)
            ):
                raise ToolBrokerError(ToolFailureCode.SESSION_INVALID)
            repository.register_tool_execution_session(
                session_handle=handle,
                root_invocation_id=call.invocation_id,
                upstream_session_id_sha256=entry.upstream_session_id_sha256,
                owner_instance_hmac_sha256=owner,
                trusted_clock=self._clock,
            )
            return
        if (
            call.wrapper_name not in {"coding_read_output", "coding_kill_session"}
            or session_handle is None
            or call.invocation_id is None
            or durable is None
        ):
            return
        data = None if result is None else _structured_result_data(result)
        result_sha256 = None if result is None else result.result_sha256
        exit_code = _find_int_field(data, "exit_code")
        if (
            durable.invocation.state
            in {ToolInvocationState.OUTCOME_UNKNOWN, ToolInvocationState.PROTOCOL_ERROR}
            or result is None
            or result.is_error
        ):
            target = ToolExecutionSessionState.OUTCOME_UNKNOWN
            unknown = (
                durable.outcome.unknown_reason
                if durable.outcome is not None
                and durable.outcome.unknown_reason is not None
                else ToolUnknownReason.UPSTREAM_AMBIGUOUS_ERROR
            )
            detail = (
                durable.outcome.failure_code.value
                if durable.outcome is not None
                and durable.outcome.failure_code is not None
                else "session_control_unconfirmed"
            )
        elif call.wrapper_name == "coding_kill_session":
            target = ToolExecutionSessionState.KILLED
            unknown = None
            detail = "kill_confirmed"
        elif _read_output_observed_exit(data):
            target = ToolExecutionSessionState.EXITED
            unknown = None
            detail = "exit_observed"
        else:
            target = ToolExecutionSessionState.ACTIVE
            unknown = None
            detail = "incremental_output"
        updated = repository.complete_tool_execution_session_control(
            session_handle=session_handle,
            child_invocation_id=call.invocation_id,
            target_state=target,
            result_sha256=result_sha256,
            exit_code=exit_code,
            unknown_reason=unknown,
            detail_code=detail,
            trusted_clock=self._clock,
        )
        if updated.state is not ToolExecutionSessionState.ACTIVE:
            release = getattr(self._broker_factory, "release_session", None)
            if callable(release):
                try:
                    release(session_handle, updated.operation_task_id)
                except ToolBrokerError:
                    pass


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
