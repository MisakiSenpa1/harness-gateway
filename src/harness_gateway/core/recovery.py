"""Deterministic V2.3 exact-reference recovery service."""

from __future__ import annotations

from collections.abc import Callable
from uuid import UUID, uuid4

from .contracts import (
    ContextPacket,
    ContextSourceKind,
    RecoveryCaptureRequest,
    RecoveryError,
    RecoveryFailureCode,
    RecoveryManifestListRequest,
    RecoveryManifestListResult,
    RecoverContextRequest,
    RecoverySnapshot,
    RecoverableTaskListRequest,
    RecoverableTaskListResult,
    ValidationError,
)
from .events import utc_timestamp


class _RecoveryRepository:
    def persist_recovery_manifest(
        self,
        operation,
        packet,
        manifest_id: str,
        created_event_id: str,
        created_at: str,
    ): ...

    def list_recoverable_tasks(self, request): ...

    def list_recovery_manifests(self, request): ...

    def read_recovery_snapshot(self, request) -> RecoverySnapshot: ...


class RecoveryService:
    """Expose exactly capture, two explicit lists, and UUID recovery."""

    def __init__(
        self,
        repository: _RecoveryRepository,
        *,
        uuid_factory: Callable[[], UUID] = uuid4,
        clock: Callable[[], str] = utc_timestamp,
    ) -> None:
        if not callable(uuid_factory) or not callable(clock):
            raise ValidationError("factory", "must be callable")
        self._repository = repository
        self._uuid_factory = uuid_factory
        self._clock = clock

    def capture_context(self, request: RecoveryCaptureRequest):
        """Capture one already validated packet; never builds a new packet."""

        if not isinstance(request, RecoveryCaptureRequest):
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "capture request is invalid")
        try:
            manifest_id = str(self._uuid_factory())
            created_event_id = str(self._uuid_factory())
            return self._repository.persist_recovery_manifest(
                request.operation,
                request.packet,
                manifest_id,
                created_event_id,
                self._clock(),
            )
        except RecoveryError:
            raise
        except (ValidationError, TypeError, ValueError) as exc:
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "capture request is invalid") from exc

    def list_recoverable_tasks(self, request: RecoverableTaskListRequest) -> RecoverableTaskListResult:
        if not isinstance(request, RecoverableTaskListRequest):
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "recoverable task list request is invalid")
        return self._repository.list_recoverable_tasks(request)

    def list_manifests(self, request: RecoveryManifestListRequest) -> RecoveryManifestListResult:
        if not isinstance(request, RecoveryManifestListRequest):
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "manifest list request is invalid")
        return self._repository.list_recovery_manifests(request)

    def recover_context(self, request: RecoverContextRequest) -> ContextPacket:
        if not isinstance(request, RecoverContextRequest):
            raise RecoveryError(RecoveryFailureCode.INVALID_CONTRACT, "recover context request is invalid")
        snapshot = self._repository.read_recovery_snapshot(request)
        manifest = snapshot.manifest
        factory = {
            1: ContextPacket.create,
            2: ContextPacket.create_memory_context,
            3: ContextPacket.create_skill_context,
        }.get(manifest.packet_schema_version)
        if factory is None:
            raise RecoveryError(RecoveryFailureCode.UNSUPPORTED_MANIFEST_VERSION, "unsupported packet schema")
        try:
            packet = factory(
                task_id=manifest.task_id,
                task_version=manifest.task_version,
                event_watermark=manifest.event_watermark,
                items=snapshot.items,
                omissions=manifest.omissions,
            )
        except (ValidationError, TypeError, ValueError) as exc:
            raise RecoveryError(RecoveryFailureCode.PACKET_DIGEST_MISMATCH, "recovered packet validation failed") from exc
        if packet.packet_sha256 != manifest.expected_packet_sha256:
            raise RecoveryError(RecoveryFailureCode.PACKET_DIGEST_MISMATCH, "recovered packet digest differs")
        return packet


__all__ = ["RecoveryService"]
