from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    ContextService,
    ExactMemorySelection,
    HarnessEvent,
    MemoryContextRevision,
    MemoryProvenance,
    MemoryRevision,
    MemoryRevisionReference,
    MemoryScope,
    SkillContextBuildRequest,
    SkillContextSnapshot,
    SkillDescriptor,
    SkillOperationContext,
    SkillRegistryBuild,
    SkillRegistryEntry,
    SkillScope,
    SkillSnapshotReference,
    TaskRecord,
    TaskStatus,
    canonicalize_context_json,
    parse_context_packet,
    skill_registry_build_id,
    skill_snapshot_id,
    skill_source_content_sha256,
    memory_content_sha256,
    memory_revision_sha256,
)
from harness_gateway.core.contracts import (
    ContextPacket,
    ContextPacketTooLargeError,
    ContextSnapshot,
    ContextSourceKind,
    SKILL_CONTEXT_PACKET_SCHEMA_VERSION,
)
from harness_gateway.core.context import (
    _event_value,
    _item,
    _memory_item,
    _schema3_omissions,
    _skill_item,
    _task_value,
)


TASK_ID = "11111111-1111-4111-8111-111111111111"
EVENT_ID = "22222222-2222-4222-8222-222222222222"
TIMESTAMP = "2026-08-04T00:00:00.000000Z"
CONFIGURATION_SHA256 = "a" * 64
PROJECT_ROOT = "C:\\workspace" if sys.platform == "win32" else "/workspace"


def make_entry(index: int, body_size: int = 16) -> SkillRegistryEntry:
    name = f"skill-{index:03d}"
    path = f"skills/{name}/SKILL.md"
    body = "# " + ("x" * body_size)
    source_sha256 = skill_source_content_sha256(
        name=name,
        version="1.0.0",
        description=f"Skill {index}",
        permissions=(),
        markdown_content=body,
    )
    snapshot_id = skill_snapshot_id(
        name=name,
        version="1.0.0",
        description=f"Skill {index}",
        scope=SkillScope.REPOSITORY,
        source_relative_path=path,
        permissions=(),
        markdown_content=body,
    )
    descriptor = SkillDescriptor(
        snapshot_id=snapshot_id,
        metadata_schema_version=1,
        name=name,
        version="1.0.0",
        description=f"Skill {index}",
        scope=SkillScope.REPOSITORY,
        source_relative_path=path,
        permissions=(),
        source_content_sha256=source_sha256,
        markdown_content=body,
    )
    return SkillRegistryEntry(
        descriptor=descriptor,
        configured_root_id="repo-skills",
        source_observation_id=f"{index + 1:064x}",
    )


def make_snapshot(entries: tuple[SkillRegistryEntry, ...]) -> tuple[
    SkillContextBuildRequest,
    SkillContextSnapshot,
]:
    operation = SkillOperationContext(TASK_ID, PROJECT_ROOT, "tester", "trace")
    build_id = skill_registry_build_id(
        configuration_sha256=CONFIGURATION_SHA256,
        project_root=PROJECT_ROOT,
        observation_ids=tuple(entry.source_observation_id for entry in entries),
    )
    build = SkillRegistryBuild(
        build_id=build_id,
        configuration_sha256=CONFIGURATION_SHA256,
        project_root=PROJECT_ROOT,
        created_at=TIMESTAMP,
        origin_task_id=TASK_ID,
        origin_event_id=EVENT_ID,
        entries=entries,
    )
    references = tuple(
        SkillSnapshotReference(
            source_observation_id=entry.source_observation_id,
            configured_root_id=entry.configured_root_id,
            snapshot_id=entry.descriptor.snapshot_id,
            source_content_sha256=entry.descriptor.source_content_sha256,
        )
        for entry in entries
    )
    request = SkillContextBuildRequest(
        operation=operation,
        memory_selection=None,
        build_id=build_id,
        enabled_skill_scopes=(SkillScope.REPOSITORY,),
        skill_references=references,
    )
    context = ContextSnapshot(
        task=TaskRecord(
            task_id=TASK_ID,
            workspace_root=PROJECT_ROOT,
            title="Task",
            objective="Build context",
            parent_task_id=None,
            status=TaskStatus.CREATED,
            version=0,
            created_at=TIMESTAMP,
            updated_at=TIMESTAMP,
        ),
        event_watermark=0,
        total_event_count=0,
        events=(),
    )
    snapshot = SkillContextSnapshot(
        operation=operation,
        memory_selection=None,
        build_id=build_id,
        enabled_skill_scopes=(SkillScope.REPOSITORY,),
        skill_references=references,
        context=context,
        selected_memory_revisions=(),
        lexical_memory_candidate_count=None,
        registry_build=build,
        selected_skill_entries=entries,
    )
    return request, snapshot


def make_memory_revision(index: int, body_size: int = 500) -> MemoryContextRevision:
    memory_id = f"{index + 100:08x}-0000-4000-8000-{index + 100:012x}"
    title = f"Memory {index}"
    body = "m" * body_size
    tags = ("skill-context",)
    content_sha256 = memory_content_sha256(title, body, tags)
    revision_sha256 = memory_revision_sha256(memory_id, 1, content_sha256)
    return MemoryContextRevision(
        project_root=PROJECT_ROOT,
        scope=MemoryScope.PROJECT,
        scope_task_id=None,
        provenance=MemoryProvenance(
            origin_task_id=TASK_ID,
            origin_event_id=None,
            actor="tester",
            source_label="skill-context-test",
            created_at=TIMESTAMP,
        ),
        revision=MemoryRevision(
            memory_id=memory_id,
            version=1,
            title=title,
            body=body,
            tags=tags,
            content_sha256=content_sha256,
            revision_sha256=revision_sha256,
            revision_created_at=f"2026-08-04T00:00:0{3 - index}.000000Z",
        ),
    )


def make_event(index: int, payload_size: int = 500) -> HarnessEvent:
    return HarnessEvent(
        event_id=f"00000000-0000-4000-8000-{index + 1:012x}",
        sequence=index + 1,
        task_id=TASK_ID,
        event_type="skill.context.fixture",
        actor="tester",
        trace_id="skill-context-event",
        parent_event_id=None,
        payload_json=canonicalize_context_json(
            {"index": index, "payload": "e" * payload_size}
        ),
        occurred_at=TIMESTAMP,
        schema_version=1,
    )


class FakeRepository:
    def __init__(self, snapshot: SkillContextSnapshot) -> None:
        self.snapshot = snapshot
        self.calls = 0

    def read_skill_context_snapshot(
        self,
        request: SkillContextBuildRequest,
    ) -> SkillContextSnapshot:
        self.calls += 1
        return self.snapshot


class SkillContextTests(unittest.TestCase):
    def test_schema3_build_and_parser_round_trip(self) -> None:
        entries = (make_entry(0), make_entry(1))
        request, snapshot = make_snapshot(entries)
        repository = FakeRepository(snapshot)
        packet = ContextService(repository).build_context_with_skills(request)

        self.assertEqual(1, repository.calls)
        self.assertEqual(SKILL_CONTEXT_PACKET_SCHEMA_VERSION, packet.packet_schema_version)
        self.assertEqual(3, len(packet.items))
        self.assertEqual(ContextSourceKind.SKILL, packet.items[1].provenance.source_kind)
        self.assertEqual(entries[0].source_observation_id, packet.items[1].provenance.source_id)
        self.assertEqual(entries[0].descriptor.source_relative_path, packet.items[1].provenance.source_locator)
        self.assertEqual(packet, parse_context_packet(packet.canonical_json))

    def test_exact_size_oracle_returns_lexicographically_maximal_skill_prefix(self) -> None:
        entries = tuple(make_entry(index, body_size=40_000) for index in range(8))
        request, snapshot = make_snapshot(entries)
        packet = ContextService(FakeRepository(snapshot)).build_context_with_skills(request)
        included = tuple(
            item for item in packet.items
            if item.provenance.source_kind is ContextSourceKind.SKILL
        )
        self.assertGreater(len(included), 0)
        self.assertLess(len(included), len(entries))
        self.assertEqual(1, len(packet.omissions))
        self.assertEqual(ContextSourceKind.SKILL, packet.omissions[0].source_kind)
        self.assertEqual(len(included), packet.omissions[0].first_omitted_position)

        self.assertEqual(
            tuple(entry.source_observation_id for entry in entries[: len(included)]),
            tuple(item.provenance.source_id for item in included),
        )

    def test_snapshot_rejects_reference_reordering(self) -> None:
        entries = (make_entry(0), make_entry(1))
        request, snapshot = make_snapshot(entries)
        with self.assertRaises(Exception):
            SkillContextSnapshot(
                operation=snapshot.operation,
                memory_selection=None,
                build_id=snapshot.build_id,
                enabled_skill_scopes=snapshot.enabled_skill_scopes,
                skill_references=tuple(reversed(request.skill_references)),
                context=snapshot.context,
                selected_memory_revisions=(),
                lexical_memory_candidate_count=None,
                registry_build=snapshot.registry_build,
                selected_skill_entries=tuple(reversed(entries)),
            )

    def test_optimized_skill_tail_matches_bruteforce_at_exact_boundaries(self) -> None:
        entries = tuple(make_entry(index, body_size=700) for index in range(3))
        request, snapshot = make_snapshot(entries)
        task_item = _item(
            ContextSourceKind.TASK,
            TASK_ID,
            snapshot.context.task.version,
            _task_value(snapshot.context.task, TASK_ID),
        )
        skill_items = tuple(_skill_item(entry) for entry in entries)

        packets: dict[int, ContextPacket] = {}
        for included in range(len(entries) + 1):
            omissions = _schema3_omissions(
                snapshot=snapshot.context,
                examined_events=(),
                included_event_count=0,
                memory_revisions=(),
                included_memory_count=0,
                skill_entries=entries,
                included_skill_count=included,
            )
            packets[included] = ContextPacket.create_skill_context(
                task_id=TASK_ID,
                task_version=snapshot.context.task.version,
                event_watermark=0,
                items=(task_item, *skill_items[:included]),
                omissions=omissions,
            )
        sizes = {
            len(packet.canonical_json.encode("utf-8"))
            for packet in packets.values()
        }
        budgets = sorted(
            {
                max(1, size - 1) for size in sizes
            }
            | sizes
            | {size + 1 for size in sizes}
        )
        for budget in budgets:
            expected: int | None = None
            for included in range(len(entries), -1, -1):
                if len(packets[included].canonical_json.encode("utf-8")) <= budget:
                    expected = included
                    break
            with (
                self.subTest(budget=budget),
                patch(
                    "harness_gateway.core.context.MAX_CONTEXT_PACKET_BYTES",
                    budget,
                ),
                patch(
                    "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
                    budget,
                ),
            ):
                if expected is None:
                    with self.assertRaises(ContextPacketTooLargeError):
                        ContextService(FakeRepository(snapshot)).build_context_with_skills(
                            request
                        )
                    continue
                packet = ContextService(FakeRepository(snapshot)).build_context_with_skills(
                    request
                )
                actual = sum(
                    item.provenance.source_kind is ContextSourceKind.SKILL
                    for item in packet.items
                )
                self.assertEqual(expected, actual)

    def test_memory_skill_lexicographic_oracle_matches_bruteforce(self) -> None:
        entries = tuple(make_entry(index, body_size=650) for index in range(3))
        base_request, base_snapshot = make_snapshot(entries)
        memories = tuple(make_memory_revision(index, body_size=650) for index in range(3))
        selection = ExactMemorySelection(
            tuple(
                MemoryRevisionReference(
                    revision.memory_id,
                    revision.version,
                    revision.revision.revision_sha256,
                )
                for revision in memories
            )
        )
        request = SkillContextBuildRequest(
            operation=base_request.operation,
            memory_selection=selection,
            build_id=base_request.build_id,
            enabled_skill_scopes=base_request.enabled_skill_scopes,
            skill_references=base_request.skill_references,
        )
        snapshot = SkillContextSnapshot(
            operation=base_snapshot.operation,
            memory_selection=selection,
            build_id=base_snapshot.build_id,
            enabled_skill_scopes=base_snapshot.enabled_skill_scopes,
            skill_references=base_snapshot.skill_references,
            context=base_snapshot.context,
            selected_memory_revisions=memories,
            lexical_memory_candidate_count=None,
            registry_build=base_snapshot.registry_build,
            selected_skill_entries=base_snapshot.selected_skill_entries,
        )
        task_item = _item(
            ContextSourceKind.TASK,
            TASK_ID,
            snapshot.context.task.version,
            _task_value(snapshot.context.task, TASK_ID),
        )
        memory_items = tuple(_memory_item(revision) for revision in memories)
        skill_items = tuple(_skill_item(entry) for entry in entries)
        packets: dict[tuple[int, int], ContextPacket] = {}
        for memory_count in range(len(memories) + 1):
            for skill_count in range(len(entries) + 1):
                omissions = _schema3_omissions(
                    snapshot=snapshot.context,
                    examined_events=(),
                    included_event_count=0,
                    memory_revisions=memories,
                    included_memory_count=memory_count,
                    skill_entries=entries,
                    included_skill_count=skill_count,
                )
                packets[(memory_count, skill_count)] = ContextPacket.create_skill_context(
                    task_id=TASK_ID,
                    task_version=0,
                    event_watermark=0,
                    items=(
                        task_item,
                        *memory_items[:memory_count],
                        *skill_items[:skill_count],
                    ),
                    omissions=omissions,
                )
        sizes = {
            len(packet.canonical_json.encode("utf-8"))
            for packet in packets.values()
        }
        budgets = sorted(sizes | {max(1, size - 1) for size in sizes})
        for budget in budgets:
            expected: tuple[int, int] | None = None
            for memory_count in range(len(memories), -1, -1):
                for skill_count in range(len(entries), -1, -1):
                    size = len(
                        packets[(memory_count, skill_count)].canonical_json.encode(
                            "utf-8"
                        )
                    )
                    if size <= budget:
                        expected = (memory_count, skill_count)
                        break
                if expected is not None:
                    break
            with (
                self.subTest(budget=budget),
                patch(
                    "harness_gateway.core.context.MAX_CONTEXT_PACKET_BYTES",
                    budget,
                ),
                patch(
                    "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
                    budget,
                ),
            ):
                if expected is None:
                    with self.assertRaises(ContextPacketTooLargeError):
                        ContextService(FakeRepository(snapshot)).build_context_with_skills(
                            request
                        )
                    continue
                packet = ContextService(FakeRepository(snapshot)).build_context_with_skills(
                    request
                )
                actual = (
                    sum(
                        item.provenance.source_kind is ContextSourceKind.MEMORY
                        for item in packet.items
                    ),
                    sum(
                        item.provenance.source_kind is ContextSourceKind.SKILL
                        for item in packet.items
                    ),
                )
                self.assertEqual(expected, actual)

    def test_event_memory_skill_oracle_matches_bruteforce(self) -> None:
        entries = tuple(make_entry(index, body_size=420) for index in range(2))
        base_request, base_snapshot = make_snapshot(entries)
        memories = tuple(make_memory_revision(index, body_size=430) for index in range(2))
        events = tuple(make_event(index, payload_size=440) for index in range(2))
        selection = ExactMemorySelection(
            tuple(
                MemoryRevisionReference(
                    revision.memory_id,
                    revision.version,
                    revision.revision.revision_sha256,
                )
                for revision in memories
            )
        )
        request = SkillContextBuildRequest(
            operation=base_request.operation,
            memory_selection=selection,
            build_id=base_request.build_id,
            enabled_skill_scopes=base_request.enabled_skill_scopes,
            skill_references=base_request.skill_references,
        )
        context = ContextSnapshot(
            task=base_snapshot.context.task,
            event_watermark=events[-1].sequence,
            total_event_count=len(events),
            events=events,
        )
        snapshot = SkillContextSnapshot(
            operation=base_snapshot.operation,
            memory_selection=selection,
            build_id=base_snapshot.build_id,
            enabled_skill_scopes=base_snapshot.enabled_skill_scopes,
            skill_references=base_snapshot.skill_references,
            context=context,
            selected_memory_revisions=memories,
            lexical_memory_candidate_count=None,
            registry_build=base_snapshot.registry_build,
            selected_skill_entries=base_snapshot.selected_skill_entries,
        )
        task_item = _item(
            ContextSourceKind.TASK,
            TASK_ID,
            context.task.version,
            _task_value(context.task, TASK_ID),
        )
        event_items = tuple(
            _item(
                ContextSourceKind.EVENT,
                event.event_id,
                event.sequence,
                _event_value(event, TASK_ID),
            )
            for event in events
        )
        memory_items = tuple(_memory_item(revision) for revision in memories)
        skill_items = tuple(_skill_item(entry) for entry in entries)
        packets: dict[tuple[int, int, int], ContextPacket] = {}
        for event_count in range(len(events) + 1):
            for memory_count in range(len(memories) + 1):
                for skill_count in range(len(entries) + 1):
                    omissions = _schema3_omissions(
                        snapshot=context,
                        examined_events=events,
                        included_event_count=event_count,
                        memory_revisions=memories,
                        included_memory_count=memory_count,
                        skill_entries=entries,
                        included_skill_count=skill_count,
                    )
                    packets[(event_count, memory_count, skill_count)] = (
                        ContextPacket.create_skill_context(
                            task_id=TASK_ID,
                            task_version=context.task.version,
                            event_watermark=context.event_watermark,
                            items=(
                                task_item,
                                *event_items[:event_count],
                                *memory_items[:memory_count],
                                *skill_items[:skill_count],
                            ),
                            omissions=omissions,
                        )
                    )
        sizes = {
            len(packet.canonical_json.encode("utf-8"))
            for packet in packets.values()
        }
        budgets = sorted(sizes | {max(1, size - 1) for size in sizes})
        for budget in budgets:
            expected: tuple[int, int, int] | None = None
            for event_count in range(len(events), -1, -1):
                for memory_count in range(len(memories), -1, -1):
                    for skill_count in range(len(entries), -1, -1):
                        if len(
                            packets[
                                (event_count, memory_count, skill_count)
                            ].canonical_json.encode("utf-8")
                        ) <= budget:
                            expected = (event_count, memory_count, skill_count)
                            break
                    if expected is not None:
                        break
                if expected is not None:
                    break
            with (
                self.subTest(budget=budget),
                patch(
                    "harness_gateway.core.context.MAX_CONTEXT_ITEMS",
                    8,
                ),
                patch(
                    "harness_gateway.core.context.MAX_CONTEXT_PACKET_BYTES",
                    budget,
                ),
                patch(
                    "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
                    budget,
                ),
            ):
                if expected is None:
                    with self.assertRaises(ContextPacketTooLargeError):
                        ContextService(FakeRepository(snapshot)).build_context_with_skills(
                            request
                        )
                    continue
                packet = ContextService(FakeRepository(snapshot)).build_context_with_skills(
                    request
                )
                actual = tuple(
                    sum(
                        item.provenance.source_kind is kind
                        for item in packet.items
                    )
                    for kind in (
                        ContextSourceKind.EVENT,
                        ContextSourceKind.MEMORY,
                        ContextSourceKind.SKILL,
                    )
                )
                self.assertEqual(expected, actual)


if __name__ == "__main__":
    unittest.main()
