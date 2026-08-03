from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    ContextService,
    CreateMemoryRequest,
    ExactMemorySelection,
    MemoryOperationContext,
    MemoryRevisionReference,
    MemoryScope,
    SkillContextBuildRequest,
    SkillFailureCode,
    SkillOperationContext,
    SkillRegistryError,
    SkillRegistryRefreshRequest,
    SkillScope,
    SkillSnapshotReference,
)
from harness_gateway.core.tasks import TaskStore
from harness_gateway.memory import MemoryService
from harness_gateway.skills.config import (
    SkillRegistryConfiguration,
    SkillRootConfiguration,
)
from harness_gateway.skills.loader import (
    DiscoveryManifest,
    FilesystemIdentity,
    PreparedSkillRegistry,
    PreparedSkillRoot,
    PreparedSkillSource,
    parse_skill_source,
)
from harness_gateway.storage import SQLiteStorage


SKILL_EVENT_ID = "22222222-2222-4222-8222-222222222222"
MEMORY_ID = "33333333-3333-4333-8333-333333333333"
MEMORY_EVENT_ID = "44444444-4444-4444-8444-444444444444"
TIMESTAMP = "2026-08-04T00:00:00.000000Z"


class Sequence:
    def __init__(self, values: list[str]) -> None:
        self.values = iter(values)

    def __call__(self) -> str:
        return next(self.values)


class CountingStorage(SQLiteStorage):
    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.read_transaction_count = 0

    @contextmanager
    def _read_transaction(self) -> Iterator[object]:
        self.read_transaction_count += 1
        with super()._read_transaction() as transaction:
            yield transaction


class SkillContextStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir(parents=True)
        self.database = self.root / "state.sqlite3"
        self.storage = CountingStorage(self.database)
        self.storage.initialize()
        task = TaskStore(self.storage).create_task(
            self.workspace,
            "Skill context task",
            "Verify one combined SQLite snapshot.",
            actor="test-suite",
            trace_id="task-trace",
        )
        self.skill_operation = SkillOperationContext(
            task.task_id,
            task.workspace_root,
            "skill-actor",
            "skill-trace",
        )
        self.memory_operation = MemoryOperationContext(
            task.task_id,
            task.workspace_root,
            "skill-actor",
            "skill-trace",
        )
        identity = FilesystemIdentity(
            "windows",
            "test-volume",
            "test-project",
            "directory",
            1,
            0,
            0,
            0,
        )
        root = SkillRootConfiguration(
            "repo-skills",
            SkillScope.REPOSITORY,
            "skills",
            platform_family="windows",
        )
        configuration = SkillRegistryConfiguration((root,))
        descriptor = parse_skill_source(
            b"---\n"
            b"schema-version: 1\n"
            b"name: example\n"
            b"version: 1.0.0\n"
            b"description: Example inert skill\n"
            b"permissions: []\n"
            b"---\n"
            b"# Body\n",
            scope=SkillScope.REPOSITORY,
            source_relative_path="example/SKILL.md",
        )
        prepared = PreparedSkillRegistry(
            configuration.configuration_sha256,
            identity,
            (
                PreparedSkillRoot(
                    root.root_id,
                    root.configured_root_sha256,
                    root.scope,
                    identity,
                ),
            ),
            (
                PreparedSkillSource(
                    root.root_id,
                    root.configured_root_sha256,
                    descriptor,
                ),
            ),
            DiscoveryManifest((), ()),
        )
        self.build = self.storage.persist_skill_registry_build(
            SkillRegistryRefreshRequest(self.skill_operation),
            prepared,
            lambda: None,
            event_id_factory=lambda: SKILL_EVENT_ID,
            timestamp_factory=lambda: TIMESTAMP,
        )
        self.entry = self.build.entries[0]

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary.cleanup()

    def _reference(self, source_sha256: str | None = None) -> SkillSnapshotReference:
        return SkillSnapshotReference(
            self.entry.source_observation_id,
            self.entry.configured_root_id,
            self.entry.descriptor.snapshot_id,
            source_sha256 or self.entry.descriptor.source_content_sha256,
        )

    def _request(
        self,
        *,
        memory_selection: ExactMemorySelection | None = None,
        reference: SkillSnapshotReference | None = None,
    ) -> SkillContextBuildRequest:
        return SkillContextBuildRequest(
            operation=self.skill_operation,
            memory_selection=memory_selection,
            build_id=self.build.build_id,
            enabled_skill_scopes=(SkillScope.REPOSITORY,),
            skill_references=(reference or self._reference(),),
        )

    def test_combined_read_uses_one_transaction_and_context_service(self) -> None:
        memory = MemoryService(
            self.storage,
            uuid_factory=Sequence([MEMORY_ID, MEMORY_EVENT_ID]),
            clock=Sequence([TIMESTAMP]),
        ).create_memory(
            CreateMemoryRequest(
                operation=self.memory_operation,
                scope=MemoryScope.PROJECT,
                scope_task_id=None,
                origin_event_id=None,
                source_label="skill-context-test",
                title="Selected memory",
                body="Memory body",
                tags=("skill",),
            )
        )
        selection = ExactMemorySelection(
            (
                MemoryRevisionReference(
                    memory.memory_id,
                    memory.current_version,
                    memory.current_revision_sha256,
                ),
            )
        )
        request = self._request(memory_selection=selection)
        before = self.storage.read_transaction_count
        snapshot = self.storage.read_skill_context_snapshot(request)
        self.assertEqual(before + 1, self.storage.read_transaction_count)
        self.assertEqual((self.entry,), snapshot.selected_skill_entries)
        self.assertEqual(1, len(snapshot.selected_memory_revisions))

        packet = ContextService(self.storage).build_context_with_skills(request)
        kinds = tuple(item.provenance.source_kind.value for item in packet.items)
        self.assertEqual("task", kinds[0])
        self.assertIn("memory", kinds)
        self.assertEqual("skill", kinds[-1])

    def test_storage_only_read_survives_missing_project_directory(self) -> None:
        request = self._request()
        shutil.rmtree(self.workspace)
        snapshot = self.storage.read_skill_context_snapshot(request)
        self.assertEqual((self.entry,), snapshot.selected_skill_entries)
        packet = ContextService(self.storage).build_context_with_skills(request)
        self.assertEqual(3, packet.packet_schema_version)

    def test_exact_source_digest_mismatch_fails_closed(self) -> None:
        request = self._request(reference=self._reference("0" * 64))
        with self.assertRaises(SkillRegistryError) as caught:
            self.storage.read_skill_context_snapshot(request)
        self.assertEqual(
            SkillFailureCode.SNAPSHOT_DIGEST_MISMATCH,
            caught.exception.code,
        )


if __name__ == "__main__":
    unittest.main()
