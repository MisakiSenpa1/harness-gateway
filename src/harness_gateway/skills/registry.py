"""Explicit deterministic V2.2 Skill Registry service."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Protocol
from uuid import UUID, uuid4

from harness_gateway.core.contracts import (
    MAX_SKILL_REGISTRY_ENTRIES,
    SkillDescriptor,
    SkillFailureCode,
    SkillListRequest,
    SkillListResult,
    SkillRegistryBuild,
    SkillRegistryError,
    SkillRegistryRefreshRequest,
    SkillScope,
    SkillSnapshotLookupRequest,
    TaskNotFoundError,
    TaskRecord,
    SkillVersionLookupRequest,
    ValidationError,
    skill_registry_entry_sort_key,
    skill_semver_sort_key,
)
from harness_gateway.core.events import utc_timestamp

from .config import SkillRegistryConfiguration
from .loader import LoadedSkillRegistry, PreparedSkillRegistry, SkillLoader


class _SkillRepository(Protocol):
    def get_task(self, task_id: str) -> TaskRecord: ...

    def persist_skill_registry_build(
        self,
        request: SkillRegistryRefreshRequest,
        prepared_registry: PreparedSkillRegistry,
        source_revalidator: Callable[[], None],
        *,
        event_id_factory: Callable[[], object] | None = None,
        timestamp_factory: Callable[[], str] | None = None,
    ) -> SkillRegistryBuild: ...

    def read_skill_registry_build(
        self,
        operation: object,
        build_id: str,
    ) -> SkillRegistryBuild: ...

    def read_skill_snapshot(
        self,
        request: SkillSnapshotLookupRequest,
    ) -> SkillDescriptor: ...

    def read_skill_version(
        self,
        request: SkillVersionLookupRequest,
    ) -> SkillDescriptor: ...


class _SkillLoader(Protocol):
    def load(self, project_root: object) -> LoadedSkillRegistry: ...


def _canonical_uuid(factory: Callable[[], UUID | str], field: str) -> str:
    value = str(factory())
    try:
        parsed = UUID(value)
    except (AttributeError, ValueError):
        raise ValidationError(field, "factory must return a UUID") from None
    canonical = str(parsed)
    if value != canonical:
        raise ValidationError(field, "factory must return canonical UUID text")
    return canonical


def _prepared_source_public_identity(source: object) -> tuple[object, ...]:
    descriptor = getattr(source, "descriptor", None)
    if not isinstance(descriptor, SkillDescriptor):
        raise SkillRegistryError(
            SkillFailureCode.INVALID_CONTRACT,
            "prepared skill source has no valid descriptor",
        )
    return (
        descriptor.scope,
        descriptor.source_relative_path,
        descriptor.name,
        descriptor.version,
    )


def _prepared_source_order(source: object) -> tuple[object, ...]:
    descriptor = getattr(source, "descriptor", None)
    if not isinstance(descriptor, SkillDescriptor):
        raise SkillRegistryError(
            SkillFailureCode.INVALID_CONTRACT,
            "prepared skill source has no valid descriptor",
        )
    precedence, exact_version = skill_semver_sort_key(descriptor.version)
    return (
        0 if descriptor.scope is SkillScope.REPOSITORY else 1,
        descriptor.source_relative_path.encode("utf-8"),
        descriptor.name.encode("utf-8"),
        precedence,
        exact_version,
        descriptor.snapshot_id.encode("ascii"),
    )


def _canonicalize_prepared_registry(
    prepared: PreparedSkillRegistry,
    configuration: SkillRegistryConfiguration,
) -> PreparedSkillRegistry:
    if not isinstance(prepared, PreparedSkillRegistry):
        raise SkillRegistryError(
            SkillFailureCode.INVALID_CONTRACT,
            "loader returned an invalid prepared skill registry",
        )
    if not isinstance(prepared.roots, tuple) or not isinstance(
        prepared.sources,
        tuple,
    ):
        raise SkillRegistryError(
            SkillFailureCode.INVALID_CONTRACT,
            "loader result must use immutable root and source tuples",
        )
    if len(prepared.sources) > MAX_SKILL_REGISTRY_ENTRIES:
        raise SkillRegistryError(
            SkillFailureCode.FILE_LIMIT_EXCEEDED,
            "loader result exceeds the bounded skill membership",
        )
    if len(prepared.roots) != len(configuration.roots):
        raise SkillRegistryError(
            SkillFailureCode.INVALID_CONTRACT,
            "loader result differs from the trusted root configuration",
        )
    expected_roots = tuple(
        (
            root.root_id,
            root.configured_root_sha256,
            root.scope,
        )
        for root in configuration.roots
    )
    actual_roots = tuple(
        (
            root.configured_root_id,
            root.configured_root_sha256,
            root.scope,
        )
        for root in prepared.roots
    )
    if (
        prepared.configuration_sha256 != configuration.configuration_sha256
        or actual_roots != expected_roots
    ):
        raise SkillRegistryError(
            SkillFailureCode.INVALID_CONTRACT,
            "loader result differs from the trusted root configuration",
        )
    sorted_sources = tuple(sorted(prepared.sources, key=_prepared_source_order))
    seen: dict[tuple[object, ...], SkillDescriptor] = {}
    for source in sorted_sources:
        descriptor = source.descriptor
        identity = _prepared_source_public_identity(source)
        previous = seen.get(identity)
        if previous is None:
            seen[identity] = descriptor
            continue
        code = (
            SkillFailureCode.DUPLICATE_IDENTITY
            if previous == descriptor
            else SkillFailureCode.SAME_VERSION_DIFFERENT_CONTENT
        )
        raise SkillRegistryError(
            code,
            "skill build contains a conflicting exact public identity",
        )
    if len({source.descriptor.snapshot_id for source in sorted_sources}) != len(
        sorted_sources
    ):
        raise SkillRegistryError(
            SkillFailureCode.DUPLICATE_IDENTITY,
            "skill build repeats a snapshot identity",
        )
    return replace(prepared, sources=sorted_sources)


class SkillRegistry:
    """Explicit refresh/list/exact lookup facade over loader and repository."""

    __slots__ = (
        "_clock",
        "_configuration",
        "_loader",
        "_repository",
        "_uuid_factory",
    )

    def __init__(
        self,
        repository: _SkillRepository,
        configuration: SkillRegistryConfiguration,
        *,
        loader: _SkillLoader | None = None,
        uuid_factory: Callable[[], UUID | str] | None = None,
        clock: Callable[[], str] | None = None,
    ) -> None:
        if not isinstance(configuration, SkillRegistryConfiguration):
            raise ValidationError(
                "configuration",
                "must be SkillRegistryConfiguration",
            )
        if loader is not None and not callable(getattr(loader, "load", None)):
            raise ValidationError("loader", "must provide a load operation")
        if uuid_factory is not None and not callable(uuid_factory):
            raise ValidationError("uuid_factory", "must be callable")
        if clock is not None and not callable(clock):
            raise ValidationError("clock", "must be callable")
        self._repository = repository
        self._configuration = configuration
        self._loader = loader
        self._uuid_factory = uuid_factory
        self._clock = clock

    def _event_id(self) -> str:
        factory = uuid4 if self._uuid_factory is None else self._uuid_factory
        return _canonical_uuid(factory, "event_id")

    def _timestamp(self) -> str:
        clock = utc_timestamp if self._clock is None else self._clock
        return clock()

    def refresh_registry(
        self,
        request: SkillRegistryRefreshRequest,
    ) -> SkillRegistryBuild:
        if not isinstance(request, SkillRegistryRefreshRequest):
            raise ValidationError(
                "request",
                "must be SkillRegistryRefreshRequest",
            )
        try:
            operation_task = self._repository.get_task(
                request.operation.operation_task_id
            )
        except TaskNotFoundError as exc:
            raise SkillRegistryError(
                SkillFailureCode.INVALID_CONTRACT,
                "skill operation task and project identity do not match",
            ) from exc
        if (
            not isinstance(operation_task, TaskRecord)
            or operation_task.task_id != request.operation.operation_task_id
            or operation_task.workspace_root != request.operation.project_root
        ):
            raise SkillRegistryError(
                SkillFailureCode.INVALID_CONTRACT,
                "skill operation task and project identity do not match",
            )
        loader = self._loader
        if loader is None:
            loader = SkillLoader(self._configuration)
        loaded = loader.load(request.operation.project_root)
        if not isinstance(loaded, LoadedSkillRegistry):
            raise SkillRegistryError(
                SkillFailureCode.INVALID_CONTRACT,
                "loader returned an invalid registry result",
            )
        try:
            prepared = _canonicalize_prepared_registry(
                loaded.prepared_registry,
                self._configuration,
            )
            return self._repository.persist_skill_registry_build(
                request,
                prepared,
                loaded.source_revalidator,
                event_id_factory=self._event_id,
                timestamp_factory=self._timestamp,
            )
        finally:
            loaded.close()

    def list_skills(self, request: SkillListRequest) -> SkillListResult:
        if not isinstance(request, SkillListRequest):
            raise ValidationError("request", "must be SkillListRequest")
        build = self._repository.read_skill_registry_build(
            request.operation,
            request.build_id,
        )
        if not isinstance(build, SkillRegistryBuild):
            raise SkillRegistryError(
                SkillFailureCode.BUILD_CORRUPTION,
                "repository returned an invalid skill build",
            )
        candidates = tuple(
            entry
            for entry in build.entries
            if entry.descriptor.scope in request.enabled_scopes
        )
        result = SkillListResult(
            build_id=build.build_id,
            enabled_scopes=request.enabled_scopes,
            candidate_count=len(candidates),
            entries=candidates[: request.result_limit],
        )
        # The build constructor already freezes this order; retain an explicit
        # narrow-waist check at the service/repository boundary.
        if tuple(
            skill_registry_entry_sort_key(entry) for entry in result.entries
        ) != tuple(
            sorted(
                skill_registry_entry_sort_key(entry)
                for entry in result.entries
            )
        ):
            raise SkillRegistryError(
                SkillFailureCode.BUILD_CORRUPTION,
                "repository returned noncanonical skill membership",
            )
        return result

    def get_skill_snapshot(
        self,
        request: SkillSnapshotLookupRequest,
    ) -> SkillDescriptor:
        if not isinstance(request, SkillSnapshotLookupRequest):
            raise ValidationError(
                "request",
                "must be SkillSnapshotLookupRequest",
            )
        return self._repository.read_skill_snapshot(request)

    def get_skill_version(
        self,
        request: SkillVersionLookupRequest,
    ) -> SkillDescriptor:
        if not isinstance(request, SkillVersionLookupRequest):
            raise ValidationError(
                "request",
                "must be SkillVersionLookupRequest",
            )
        return self._repository.read_skill_version(request)


__all__ = ["SkillRegistry"]
