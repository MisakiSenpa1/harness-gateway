"""Deterministic offline-only replacement-E1 adapter and binding fixture.

The fixture is deliberately transport free.  It activates exactly one wrapper,
``offline.echo``, and retains neither argument nor result bytes after dispatch.
"""

from __future__ import annotations

import math
import hashlib
import hmac
import json
import threading

from harness_gateway.core.contracts import (
    AuthorityResourceKind,
    AuthorityBinding,
    TaskCapability,
    TaskCapabilityGrant,
    ToolBinding,
    ToolAdapterId,
    ToolBrokerError,
    ToolEffect,
    ToolFailureCode,
    ToolInvocation,
    ToolResult,
    ToolTextContent,
    operation_task_resource_sha256,
)

from .broker import ToolAdapterOutcomeUnknown


OFFLINE_ECHO_TOOL_NAME = "offline.echo"
OFFLINE_EXECUTION_TARGET_ID = "offline-local"
_OFFLINE_PRINCIPAL_HMAC_DOMAIN = "harness.gateway.offline-principal-binding.v1"


class OfflineFakeBindingProvider:
    """Resolve only ``offline.echo`` and derive its task-bound grant."""

    def resolve(
        self,
        tool_name: str,
        *,
        operation_task_id: str | None = None,
        request: object | None = None,
    ) -> ToolBinding:
        if tool_name != OFFLINE_ECHO_TOOL_NAME:
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        if operation_task_id is None and request is not None:
            operation_task_id = getattr(request, "operation_task_id", None)
        if not isinstance(operation_task_id, str):
            raise ToolBrokerError(ToolFailureCode.INVALID_TOOL)
        required_grants = (
            TaskCapabilityGrant(
                capability=TaskCapability.TASK_READ,
                resource_kind=AuthorityResourceKind.OPERATION_TASK,
                resource_identity_digest=operation_task_resource_sha256(
                    operation_task_id
                ),
            ),
        )
        return ToolBinding.create(
            adapter_id=ToolAdapterId.OFFLINE_FAKE.value,
            tool_name=OFFLINE_ECHO_TOOL_NAME,
            effect=ToolEffect.READ_ONLY,
            execution_target_id=OFFLINE_EXECUTION_TARGET_ID,
            required_grants=required_grants,
        )


class OfflinePrincipalBindingHasher:
    """In-memory HMAC fixture; key material is never persisted."""

    def __init__(
        self,
        *,
        active_key_id: str = "offline-key-v1",
        keys: dict[str, bytes] | None = None,
    ) -> None:
        self._active_key_id = active_key_id
        self._keys = dict(keys or {active_key_id: b"offline-fixture-key"})
        if active_key_id not in self._keys or not self._keys[active_key_id]:
            raise ValueError("active offline principal key is unavailable")

    @property
    def active_key_id(self) -> str:
        return self._active_key_id

    def digest(self, binding: AuthorityBinding, *, key_id: str) -> str:
        if not isinstance(binding, AuthorityBinding):
            raise ToolBrokerError(ToolFailureCode.INGRESS_AUTH_UNAVAILABLE)
        key = self._keys.get(key_id)
        if key is None:
            raise ToolBrokerError(ToolFailureCode.INGRESS_AUTH_UNAVAILABLE)
        value = {
            "digest_domain": _OFFLINE_PRINCIPAL_HMAC_DOMAIN,
            "execution_target_id": binding.execution_target_id,
            "operation_task_id": binding.operation_task_id,
            "principal_binding_hmac_key_id": key_id,
            "project_id": binding.project_id,
            "schema_version": 1,
            "stable_principal_binding_id": binding.stable_principal_binding_id,
            "workspace_root_sha256": binding.workspace_root_sha256,
        }
        encoded = json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hmac.new(key, encoded, hashlib.sha256).hexdigest()


class OfflinePrincipalBindingProvider:
    """Deterministic HMAC-consistent principal fixture for the authority service."""

    def __init__(
        self,
        *,
        project_id: str = "offline-project",
        stable_principal_binding_id: str = "offline-principal",
        execution_target_id: str = OFFLINE_EXECUTION_TARGET_ID,
        workspace_root_sha256: str = "0" * 64,
        principal_hasher: OfflinePrincipalBindingHasher | None = None,
    ) -> None:
        self.project_id = project_id
        self.stable_principal_binding_id = stable_principal_binding_id
        self.execution_target_id = execution_target_id
        self.workspace_root_sha256 = workspace_root_sha256
        self._principal_hasher = principal_hasher or OfflinePrincipalBindingHasher()

    @property
    def principal_hasher(self) -> OfflinePrincipalBindingHasher:
        return self._principal_hasher

    def binding_for(self, operation_task_id: str) -> AuthorityBinding:
        key_id = self._principal_hasher.active_key_id
        provisional = AuthorityBinding(
            project_id=self.project_id,
            operation_task_id=operation_task_id,
            stable_principal_binding_id=self.stable_principal_binding_id,
            principal_binding_hmac_key_id=key_id,
            principal_binding_hmac_sha256="0" * 64,
            execution_target_id=self.execution_target_id,
            workspace_root_sha256=self.workspace_root_sha256,
        )
        digest = self._principal_hasher.digest(provisional, key_id=key_id)
        return AuthorityBinding(
            project_id=provisional.project_id,
            operation_task_id=provisional.operation_task_id,
            stable_principal_binding_id=provisional.stable_principal_binding_id,
            principal_binding_hmac_key_id=key_id,
            principal_binding_hmac_sha256=digest,
            execution_target_id=provisional.execution_target_id,
            workspace_root_sha256=provisional.workspace_root_sha256,
        )


class OfflineFakeAdapter:
    """Thread-safe scripted fake that retains no argument or result bytes."""

    adapter_id = ToolAdapterId.OFFLINE_FAKE

    def __init__(
        self,
        scripted: tuple[ToolResult | ToolAdapterOutcomeUnknown, ...] = (),
    ) -> None:
        if type(scripted) is not tuple or any(
            not isinstance(item, (ToolResult, ToolAdapterOutcomeUnknown))
            for item in scripted
        ):
            raise ValueError("scripted offline outcomes are invalid")
        self._scripted = scripted
        self._lock = threading.Lock()
        self._call_count = 0

    @property
    def call_count(self) -> int:
        with self._lock:
            return self._call_count

    def dispatch(
        self,
        *,
        invocation: ToolInvocation | None = None,
        tool_name: str,
        arguments_json: str,
        timeout_seconds: float,
    ) -> ToolResult:
        # Validate only the activated wrapper.  The canonical request contract
        # has already validated arguments; discard the raw value immediately.
        del arguments_json
        if (
            (
                invocation is not None
                and (
                    not isinstance(invocation, ToolInvocation)
                    or invocation.adapter_id is not ToolAdapterId.OFFLINE_FAKE
                    or invocation.tool_name != tool_name
                )
            )
            or tool_name != OFFLINE_ECHO_TOOL_NAME
            or type(timeout_seconds) not in {int, float}
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ToolAdapterOutcomeUnknown(
                "crash_after_dispatch",
                "internal_bounded_error",
            )
        with self._lock:
            index = self._call_count
            self._call_count += 1
            scripted = self._scripted[index] if index < len(self._scripted) else None
        if isinstance(scripted, ToolAdapterOutcomeUnknown):
            raise scripted
        if isinstance(scripted, ToolResult):
            return scripted
        return ToolResult(
            content=(ToolTextContent("offline-ok"),),
            is_error=False,
        )


__all__ = [
    "OFFLINE_ECHO_TOOL_NAME",
    "OFFLINE_EXECUTION_TARGET_ID",
    "OfflineFakeAdapter",
    "OfflineFakeBindingProvider",
    "OfflinePrincipalBindingHasher",
    "OfflinePrincipalBindingProvider",
    "operation_task_resource_sha256",
]
