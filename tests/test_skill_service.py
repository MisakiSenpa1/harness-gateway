from __future__ import annotations

import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    SkillDescriptor,
    SkillFailureCode,
    SkillListRequest,
    SkillOperationContext,
    SkillRegistryBuild,
    SkillRegistryEntry,
    SkillRegistryError,
    SkillRegistryRefreshRequest,
    SkillScope,
    SkillSnapshotLookupRequest,
    SkillVersionLookupRequest,
    TaskRecord,
    TaskStatus,
    skill_registry_build_id,
    skill_snapshot_id,
    skill_source_binding_id,
    skill_source_content_sha256,
    skill_source_observation_id,
)
from harness_gateway.skills import SkillRegistry
from harness_gateway.skills.config import (
    SkillRegistryConfiguration,
    SkillRootConfiguration,
)
from harness_gateway.skills.loader import (
    DiscoveryManifest,
    FilesystemIdentity,
    LoadedSkillRegistry,
    PreparedSkillRegistry,
    PreparedSkillRoot,
    PreparedSkillSource,
)


TASK_ID = "11111111-1111-4111-8111-111111111111"
EVENT_ID = "22222222-2222-4222-8222-222222222222"
TIMESTAMP = "2026-08-04T00:00:00.000000Z"
PLATFORM_FAMILY = "windows" if sys.platform == "win32" else "linux"
PROJECT_ROOT = "C:\\workspace" if PLATFORM_FAMILY == "windows" else "/workspace"
OTHER_PROJECT_ROOT = (
    "C:\\other-workspace"
    if PLATFORM_FAMILY == "windows"
    else "/other-workspace"
)


def make_descriptor(name: str, path: str) -> SkillDescriptor:
    values = {
        "name": name,
        "version": "1.0.0",
        "description": f"Description for {name}",
        "permissions": (),
        "markdown_content": f"# {name}",
    }
    return SkillDescriptor(
        snapshot_id=skill_snapshot_id(
            scope=SkillScope.REPOSITORY,
            source_relative_path=path,
            **values,
        ),
        metadata_schema_version=1,
        scope=SkillScope.REPOSITORY,
        source_relative_path=path,
        source_content_sha256=skill_source_content_sha256(**values),
        **values,
    )


class Revalidator:
    def __init__(self) -> None:
        self.calls = 0
        self.closed = 0

    def __call__(self) -> None:
        self.calls += 1

    def close(self) -> None:
        self.closed += 1


class FakeLoader:
    def __init__(self, loaded: LoadedSkillRegistry) -> None:
        self.loaded = loaded
        self.calls = 0

    def load(self, project_root: object) -> LoadedSkillRegistry:
        self.calls += 1
        if project_root != PROJECT_ROOT:
            raise AssertionError("unexpected project root")
        return self.loaded


class FakeRepository:
    def __init__(self) -> None:
        self.build: SkillRegistryBuild | None = None
        self.persisted_sources: tuple[PreparedSkillSource, ...] = ()
        self.snapshot_calls = 0
        self.version_calls = 0

    def get_task(self, task_id: str) -> TaskRecord:
        return TaskRecord(
            task_id=task_id,
            workspace_root=PROJECT_ROOT,
            title="Skill registry task",
            objective="Test deterministic skill operations.",
            parent_task_id=None,
            status=TaskStatus.CREATED,
            version=0,
            created_at=TIMESTAMP,
            updated_at=TIMESTAMP,
        )

    def persist_skill_registry_build(
        self,
        request: SkillRegistryRefreshRequest,
        prepared_registry: PreparedSkillRegistry,
        source_revalidator: object,
        *,
        event_id_factory: object,
        timestamp_factory: object,
    ) -> SkillRegistryBuild:
        self.persisted_sources = prepared_registry.sources
        source_revalidator()  # type: ignore[operator]
        entries = []
        for source in prepared_registry.sources:
            binding_id = skill_source_binding_id(
                configured_root_id=source.configured_root_id,
                scope=source.descriptor.scope,
                project_root=request.operation.project_root,
                source_relative_path=source.descriptor.source_relative_path,
                name=source.descriptor.name,
                version=source.descriptor.version,
            )
            observation_id = skill_source_observation_id(
                configuration_sha256=prepared_registry.configuration_sha256,
                source_binding_id=binding_id,
            )
            entries.append(
                SkillRegistryEntry(
                    source.descriptor,
                    source.configured_root_id,
                    observation_id,
                )
            )
        entry_tuple = tuple(entries)
        build_id = skill_registry_build_id(
            configuration_sha256=prepared_registry.configuration_sha256,
            project_root=request.operation.project_root,
            observation_ids=tuple(
                entry.source_observation_id for entry in entry_tuple
            ),
        )
        self.build = SkillRegistryBuild(
            build_id=build_id,
            configuration_sha256=prepared_registry.configuration_sha256,
            project_root=request.operation.project_root,
            created_at=timestamp_factory(),  # type: ignore[operator]
            origin_task_id=request.operation.operation_task_id,
            origin_event_id=event_id_factory(),  # type: ignore[operator]
            entries=entry_tuple,
        )
        return self.build

    def read_skill_registry_build(self, operation: object, build_id: str) -> SkillRegistryBuild:
        assert self.build is not None and self.build.build_id == build_id
        return self.build

    def read_skill_snapshot(self, request: SkillSnapshotLookupRequest) -> SkillDescriptor:
        self.snapshot_calls += 1
        assert self.build is not None
        return self.build.entries[0].descriptor

    def read_skill_version(self, request: SkillVersionLookupRequest) -> SkillDescriptor:
        self.version_calls += 1
        assert self.build is not None
        return self.build.entries[0].descriptor


class SkillRegistryServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.configuration = SkillRegistryConfiguration(
            (
                SkillRootConfiguration(
                    "repo-skills",
                    SkillScope.REPOSITORY,
                    "skills",
                    platform_family=PLATFORM_FAMILY,
                ),
            )
        )
        identity = FilesystemIdentity(
            PLATFORM_FAMILY, "volume", "project", "directory", 1, 0, 0, 0
        )
        root_identity = FilesystemIdentity(
            PLATFORM_FAMILY, "volume", "root", "directory", 1, 0, 0, 0
        )
        source_b = PreparedSkillSource(
            "repo-skills",
            self.configuration.roots[0].configured_root_sha256,
            make_descriptor("bravo", "z/bravo/SKILL.md"),
        )
        source_a = PreparedSkillSource(
            "repo-skills",
            self.configuration.roots[0].configured_root_sha256,
            make_descriptor("alpha", "a/alpha/SKILL.md"),
        )
        prepared = PreparedSkillRegistry(
            self.configuration.configuration_sha256,
            identity,
            (
                PreparedSkillRoot(
                    "repo-skills",
                    self.configuration.roots[0].configured_root_sha256,
                    SkillScope.REPOSITORY,
                    root_identity,
                ),
            ),
            (source_b, source_a),
            DiscoveryManifest((), ()),
        )
        self.revalidator = Revalidator()
        self.loader = FakeLoader(LoadedSkillRegistry(prepared, self.revalidator))  # type: ignore[arg-type]
        self.repository = FakeRepository()
        self.registry = SkillRegistry(
            self.repository,
            self.configuration,
            loader=self.loader,
            uuid_factory=lambda: EVENT_ID,
            clock=lambda: TIMESTAMP,
        )
        self.operation = SkillOperationContext(
            TASK_ID,
            PROJECT_ROOT,
            "tester",
            "trace",
        )

    def test_refresh_sorts_then_persists_and_closes_handles(self) -> None:
        build = self.registry.refresh_registry(
            SkillRegistryRefreshRequest(self.operation)
        )
        self.assertEqual(1, self.loader.calls)
        self.assertEqual(1, self.revalidator.calls)
        self.assertEqual(1, self.revalidator.closed)
        self.assertEqual(
            ("a/alpha/SKILL.md", "z/bravo/SKILL.md"),
            tuple(
                source.descriptor.source_relative_path
                for source in self.repository.persisted_sources
            ),
        )
        self.assertEqual(EVENT_ID, build.origin_event_id)

    def test_storage_only_operations_never_call_loader(self) -> None:
        build = self.registry.refresh_registry(
            SkillRegistryRefreshRequest(self.operation)
        )
        initial_calls = self.loader.calls
        result = self.registry.list_skills(
            SkillListRequest(
                self.operation,
                build.build_id,
                (SkillScope.REPOSITORY,),
                1,
            )
        )
        self.assertEqual(2, result.candidate_count)
        self.assertEqual(1, len(result.entries))
        entry = build.entries[0]
        self.registry.get_skill_snapshot(
            SkillSnapshotLookupRequest(
                self.operation,
                entry.source_observation_id,
                entry.configured_root_id,
                entry.descriptor.snapshot_id,
                entry.descriptor.source_content_sha256,
            )
        )
        self.registry.get_skill_version(
            SkillVersionLookupRequest(
                self.operation,
                build.build_id,
                entry.descriptor.scope,
                entry.configured_root_id,
                entry.descriptor.source_relative_path,
                entry.descriptor.name,
                entry.descriptor.version,
            )
        )
        self.assertEqual(initial_calls, self.loader.calls)
        self.assertEqual(1, self.repository.snapshot_calls)
        self.assertEqual(1, self.repository.version_calls)

    def test_refresh_rejects_task_project_mismatch_before_loading(self) -> None:
        mismatched = SkillOperationContext(
            TASK_ID,
            OTHER_PROJECT_ROOT,
            "tester",
            "trace",
        )
        with self.assertRaises(SkillRegistryError) as raised:
            self.registry.refresh_registry(SkillRegistryRefreshRequest(mismatched))
        self.assertEqual(SkillFailureCode.INVALID_CONTRACT, raised.exception.code)
        self.assertEqual(0, self.loader.calls)
        self.assertEqual(0, self.revalidator.calls)


if __name__ == "__main__":
    unittest.main()
