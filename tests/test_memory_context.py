from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import UUID


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.context import ContextService
from harness_gateway.core.contracts import (
    CONTEXT_PACKET_SCHEMA_VERSION,
    LATEST_CONTEXT_PACKET_SCHEMA_VERSION,
    MEMORY_CONTEXT_PACKET_SCHEMA_VERSION,
    SKILL_CONTEXT_PACKET_SCHEMA_VERSION,
    SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS,
    ContextContentType,
    ContextItem,
    ContextOmission,
    ContextOmissionReason,
    ContextPacket,
    ContextPacketTooLargeError,
    ContextProvenance,
    ContextSnapshot,
    ContextSourceKind,
    ExactMemorySelection,
    HarnessGatewayError,
    HarnessEvent,
    LexicalMemorySelection,
    MemoryContextBuildRequest,
    MemoryContextRevision,
    MemoryContextSnapshot,
    MemoryOperationContext,
    MemoryProvenance,
    MemoryRevision,
    MemoryRevisionReference,
    MemoryScope,
    TaskRecord,
    TaskStatus,
    ValidationError,
    canonicalize_context_json,
    memory_content_sha256,
    memory_revision_sha256,
    parse_context_packet,
)


TASK_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TASK_MEMORY_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
PROJECT_MEMORY_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
THIRD_MEMORY_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"


def _item(
    source_kind: ContextSourceKind,
    source_id: str,
    source_version: int,
    value: dict[str, object],
) -> ContextItem:
    content = canonicalize_context_json(value)
    return ContextItem(
        provenance=ContextProvenance(
            source_kind=source_kind,
            source_id=source_id,
            source_version=source_version,
            source_locator=None,
            content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        ),
        content_type=ContextContentType.CANONICAL_JSON,
        content=content,
    )


def _task(root: str) -> TaskRecord:
    return TaskRecord(
        task_id=TASK_ID,
        workspace_root=root,
        title="Memory context fixture",
        objective="Verify explicit schema-2 assembly.",
        parent_task_id=None,
        status=TaskStatus.CREATED,
        version=0,
        created_at="2026-08-03T00:00:00Z",
        updated_at="2026-08-03T00:00:00Z",
    )


def _task_item(root: str) -> ContextItem:
    task = _task(root)
    return _item(
        ContextSourceKind.TASK,
        task.task_id,
        task.version,
        {
            "created_at": task.created_at,
            "objective": task.objective,
            "parent_task_id": task.parent_task_id,
            "status": task.status.value,
            "task_id": task.task_id,
            "title": task.title,
            "updated_at": task.updated_at,
            "version": task.version,
            "workspace_root": task.workspace_root,
        },
    )


def _memory_revision(
    root: str,
    *,
    memory_id: str = TASK_MEMORY_ID,
    scope: MemoryScope = MemoryScope.TASK,
    revision_created_at: str = "2026-08-03T00:00:01.000000Z",
) -> MemoryContextRevision:
    tags = ("durable", "memory")
    content_digest = memory_content_sha256("Title", "Body", tags)
    revision = MemoryRevision(
        memory_id=memory_id,
        version=1,
        title="Title",
        body="Body",
        tags=tags,
        content_sha256=content_digest,
        revision_sha256=memory_revision_sha256(memory_id, 1, content_digest),
        revision_created_at=revision_created_at,
    )
    return MemoryContextRevision(
        project_root=root,
        scope=scope,
        scope_task_id=TASK_ID if scope is MemoryScope.TASK else None,
        provenance=MemoryProvenance(
            origin_task_id=TASK_ID,
            origin_event_id=None,
            actor="creator",
            source_label="fixture",
            created_at="2026-08-03T00:00:00.000000Z",
        ),
        revision=revision,
    )


def _memory_item(revision: MemoryContextRevision) -> ContextItem:
    return _item(
        ContextSourceKind.MEMORY,
        revision.memory_id,
        revision.version,
        json.loads(revision.canonical_json),
    )


def _resign_packet_wire(value: dict[str, object]) -> str:
    unsigned = dict(value)
    unsigned.pop("packet_sha256", None)
    unsigned_json = canonicalize_context_json(unsigned)
    value["packet_sha256"] = hashlib.sha256(
        unsigned_json.encode("utf-8")
    ).hexdigest()
    return canonicalize_context_json(value)


def _replace_memory_wire_content(
    value: dict[str, object],
    content: dict[str, object],
) -> None:
    items = value["items"]
    assert isinstance(items, list)
    memory_item = items[1]
    assert isinstance(memory_item, dict)
    canonical_content = canonicalize_context_json(content)
    memory_item["content"] = canonical_content
    provenance = memory_item["provenance"]
    assert isinstance(provenance, dict)
    provenance["content_sha256"] = hashlib.sha256(
        canonical_content.encode("utf-8")
    ).hexdigest()


def _direct_memory_packet_from_wire(value: dict[str, object]) -> ContextPacket:
    item_values = value["items"]
    omission_values = value["omissions"]
    assert isinstance(item_values, list)
    assert isinstance(omission_values, list)

    items: list[ContextItem] = []
    for item_value in item_values:
        assert isinstance(item_value, dict)
        provenance_value = item_value["provenance"]
        assert isinstance(provenance_value, dict)
        items.append(
            ContextItem(
                provenance=ContextProvenance(
                    source_kind=ContextSourceKind(
                        provenance_value["source_kind"]
                    ),
                    source_id=provenance_value["source_id"],
                    source_version=provenance_value["source_version"],
                    source_locator=provenance_value["source_locator"],
                    content_sha256=provenance_value["content_sha256"],
                ),
                content_type=ContextContentType(item_value["content_type"]),
                content=item_value["content"],
            )
        )

    omissions: list[ContextOmission] = []
    for omission_value in omission_values:
        assert isinstance(omission_value, dict)
        omissions.append(
            ContextOmission(
                source_kind=ContextSourceKind(omission_value["source_kind"]),
                reason=ContextOmissionReason(omission_value["reason"]),
                omitted_item_count=omission_value["omitted_item_count"],
                first_omitted_source_id=omission_value[
                    "first_omitted_source_id"
                ],
                first_omitted_source_version=omission_value[
                    "first_omitted_source_version"
                ],
                first_omitted_position=omission_value[
                    "first_omitted_position"
                ],
            )
        )

    return ContextPacket.create_memory_context(
        task_id=value["task_id"],
        task_version=value["task_version"],
        event_watermark=value["event_watermark"],
        items=tuple(items),
        omissions=tuple(omissions),
    )


def _event(sequence: int) -> HarnessEvent:
    return HarnessEvent(
        event_id=str(UUID(int=sequence)),
        sequence=sequence,
        task_id=TASK_ID,
        event_type="memory_context.fixture",
        actor="test-suite",
        trace_id="trace-memory-context",
        parent_event_id=None,
        payload_json=canonicalize_context_json({"sequence": sequence}),
        occurred_at="2026-08-03T00:00:00Z",
        schema_version=1,
    )


class _MemoryContextRepository:
    def __init__(self, snapshot: MemoryContextSnapshot) -> None:
        self.snapshot = snapshot
        self.memory_reads = 0
        self.context_reads = 0

    def read_memory_context_snapshot(
        self,
        request: MemoryContextBuildRequest,
    ) -> MemoryContextSnapshot:
        self.memory_reads += 1
        return self.snapshot

    def read_context_snapshot(self, task_id: str) -> ContextSnapshot:
        self.context_reads += 1
        raise AssertionError("schema-2 assembly must use one memory snapshot")


class MemoryContextContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = str(Path(tempfile.gettempdir()).resolve())
        self.operation = MemoryOperationContext(
            operation_task_id=TASK_ID,
            project_root=self.root,
            actor="test-suite",
            trace_id="trace-memory-context",
        )
        self.task_memory = _memory_revision(self.root)

    def test_constants_factories_and_version_routed_parser(self) -> None:
        schema1 = ContextPacket.create(
            task_id=TASK_ID,
            task_version=0,
            event_watermark=0,
            items=(_task_item(self.root),),
            omissions=(),
        )
        schema2 = ContextPacket.create_memory_context(
            task_id=TASK_ID,
            task_version=0,
            event_watermark=0,
            items=(_task_item(self.root), _memory_item(self.task_memory)),
            omissions=(),
        )

        self.assertEqual(1, CONTEXT_PACKET_SCHEMA_VERSION)
        self.assertEqual(2, MEMORY_CONTEXT_PACKET_SCHEMA_VERSION)
        self.assertEqual(3, SKILL_CONTEXT_PACKET_SCHEMA_VERSION)
        self.assertEqual((1, 2, 3), SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS)
        self.assertEqual(3, LATEST_CONTEXT_PACKET_SCHEMA_VERSION)
        self.assertEqual(1, schema1.packet_schema_version)
        self.assertEqual(2, schema2.packet_schema_version)
        self.assertEqual(schema1, parse_context_packet(schema1.canonical_json))
        self.assertEqual(schema2, parse_context_packet(schema2.canonical_json))

        value = json.loads(schema2.canonical_json)
        for invalid in (True, "2", 0, -1, 3):
            value["packet_schema_version"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValidationError):
                parse_context_packet(canonicalize_context_json(value))

    def test_parser_exception_chain_never_retains_memory_content(self) -> None:
        packet = ContextPacket.create_memory_context(
            task_id=TASK_ID,
            task_version=0,
            event_watermark=0,
            items=(_task_item(self.root), _memory_item(self.task_memory)),
            omissions=(),
        )
        secret = "TOP-SECRET-MEMORY"

        malformed_inner = json.loads(packet.canonical_json)
        malformed_inner["items"][1]["content"] = f'{{"body":"{secret}"'
        escaped_surrogate = json.loads(packet.canonical_json)
        escaped_surrogate["items"][1]["content"] = (
            f'{{"body":"{secret}\\ud800"}}'
        )
        cases = (
            ("malformed inner JSON", canonicalize_context_json(malformed_inner)),
            (
                "escaped inner surrogate",
                canonicalize_context_json(escaped_surrogate),
            ),
            ("malformed outer JSON", f'{{"body":"{secret}"'),
            ("raw outer surrogate", f'{secret}\ud800'),
        )

        for label, wire in cases:
            with self.subTest(case=label):
                with self.assertRaises(ValidationError) as raised:
                    parse_context_packet(wire)

                pending: list[BaseException] = [raised.exception]
                seen: set[int] = set()
                while pending:
                    current = pending.pop()
                    if id(current) in seen:
                        continue
                    seen.add(id(current))
                    self.assertNotIn(secret, str(current))
                    self.assertNotIn(secret, repr(current))
                    self.assertNotIn(secret, repr(vars(current)))
                    if current.__cause__ is not None:
                        pending.append(current.__cause__)
                    if current.__context__ is not None:
                        pending.append(current.__context__)

    def test_context_json_rejects_hostile_subclasses_without_retention(self) -> None:
        secret = "TOP-SECRET-MEMORY"

        class HostileKey(str):
            def __lt__(self, other: object) -> bool:
                raise RuntimeError(secret)

        class HostileText(str):
            def __contains__(self, item: object) -> bool:
                raise RuntimeError(secret)

            def encode(self, *args: object, **kwargs: object) -> bytes:
                raise RuntimeError(secret)

        item = _memory_item(self.task_memory)
        operations = (
            (
                "mapping keys",
                lambda: canonicalize_context_json(
                    {HostileKey("a"): 1, HostileKey("b"): 2}
                ),
            ),
            ("packet text", lambda: parse_context_packet(HostileText("{}"))),
            (
                "item text",
                lambda: ContextItem(
                    provenance=item.provenance,
                    content_type=item.content_type,
                    content=HostileText(item.content),
                ),
            ),
        )
        for label, operation in operations:
            with self.subTest(case=label):
                with self.assertRaises(ValidationError) as raised:
                    operation()
                pending: list[BaseException] = [raised.exception]
                seen: set[int] = set()
                while pending:
                    current = pending.pop()
                    if id(current) in seen:
                        continue
                    seen.add(id(current))
                    self.assertNotIn(secret, repr(current))
                    self.assertNotIn(secret, repr(vars(current)))
                    if current.__cause__ is not None:
                        pending.append(current.__cause__)
                    if current.__context__ is not None:
                        pending.append(current.__context__)

    def test_schema_specific_omission_wire_keys(self) -> None:
        event_id = str(UUID(int=1))
        schema1 = ContextPacket.create(
            task_id=TASK_ID,
            task_version=0,
            event_watermark=1,
            items=(_task_item(self.root),),
            omissions=(
                ContextOmission(
                    ContextSourceKind.EVENT,
                    ContextOmissionReason.BYTE_LIMIT,
                    1,
                    event_id,
                    1,
                ),
            ),
        )
        schema2 = ContextPacket.create_memory_context(
            task_id=TASK_ID,
            task_version=0,
            event_watermark=1,
            items=(_task_item(self.root),),
            omissions=(
                ContextOmission(
                    ContextSourceKind.EVENT,
                    ContextOmissionReason.BYTE_LIMIT,
                    1,
                    event_id,
                    1,
                    0,
                ),
            ),
        )

        schema1_omission = json.loads(schema1.canonical_json)["omissions"][0]
        schema2_omission = json.loads(schema2.canonical_json)["omissions"][0]
        self.assertNotIn("first_omitted_position", schema1_omission)
        self.assertEqual(0, schema2_omission["first_omitted_position"])

    def test_memory_wire_is_complete_and_keeps_three_digest_meanings(self) -> None:
        item = _memory_item(self.task_memory)
        inner = item.content_value
        self.assertEqual(
            {
                "body",
                "content_sha256",
                "memory_id",
                "project_root",
                "provenance",
                "revision_created_at",
                "revision_sha256",
                "scope",
                "scope_task_id",
                "tags",
                "title",
                "version",
            },
            set(inner),
        )
        self.assertEqual(
            self.task_memory.revision.content_sha256,
            inner["content_sha256"],
        )
        self.assertEqual(
            self.task_memory.revision.revision_sha256,
            inner["revision_sha256"],
        )
        self.assertEqual(
            hashlib.sha256(item.content.encode("utf-8")).hexdigest(),
            item.provenance.content_sha256,
        )
        self.assertNotEqual(
            inner["content_sha256"], item.provenance.content_sha256
        )

    def test_direct_constructor_and_parser_reject_memory_adversarial_matrix(
        self,
    ) -> None:
        packet = ContextPacket.create_memory_context(
            task_id=TASK_ID,
            task_version=0,
            event_watermark=0,
            items=(_task_item(self.root), _memory_item(self.task_memory)),
            omissions=(),
        )
        foreign_task_id = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"

        def reject_both(label: str, value: dict[str, object]) -> None:
            with self.subTest(case=label, route="direct"):
                with self.assertRaises(HarnessGatewayError):
                    _direct_memory_packet_from_wire(value)
            with self.subTest(case=label, route="parser"):
                with self.assertRaises(HarnessGatewayError):
                    parse_context_packet(_resign_packet_wire(value))

        def missing_content_key(content: dict[str, object]) -> None:
            content.pop("body")

        def extra_content_key(content: dict[str, object]) -> None:
            content["unexpected"] = True

        def missing_provenance_key(content: dict[str, object]) -> None:
            provenance = content["provenance"]
            assert isinstance(provenance, dict)
            provenance.pop("actor")

        def extra_provenance_key(content: dict[str, object]) -> None:
            provenance = content["provenance"]
            assert isinstance(provenance, dict)
            provenance["unexpected"] = True

        def project_with_task(content: dict[str, object]) -> None:
            content["scope"] = MemoryScope.PROJECT.value
            content["scope_task_id"] = TASK_ID

        def foreign_task_scope(content: dict[str, object]) -> None:
            content["scope_task_id"] = foreign_task_id
            provenance = content["provenance"]
            assert isinstance(provenance, dict)
            provenance["origin_task_id"] = foreign_task_id

        def mismatched_inner_id(content: dict[str, object]) -> None:
            content["memory_id"] = PROJECT_MEMORY_ID
            content["revision_sha256"] = memory_revision_sha256(
                PROJECT_MEMORY_ID,
                content["version"],
                content["content_sha256"],
            )

        def mismatched_inner_version(content: dict[str, object]) -> None:
            content["version"] = 2
            content["revision_sha256"] = memory_revision_sha256(
                content["memory_id"],
                2,
                content["content_sha256"],
            )

        def noncanonical_tags(content: dict[str, object]) -> None:
            content["tags"] = ["memory", "durable"]

        def mismatched_content_digest(content: dict[str, object]) -> None:
            content["content_sha256"] = "0" * 64
            content["revision_sha256"] = memory_revision_sha256(
                content["memory_id"],
                content["version"],
                content["content_sha256"],
            )

        def mismatched_revision_digest(content: dict[str, object]) -> None:
            content["revision_sha256"] = "0" * 64

        content_mutations = (
            ("missing-content-key", missing_content_key),
            ("extra-content-key", extra_content_key),
            ("missing-provenance-key", missing_provenance_key),
            ("extra-provenance-key", extra_provenance_key),
            ("project-scope-with-task", project_with_task),
            ("foreign-task-scope", foreign_task_scope),
            ("inner-memory-id", mismatched_inner_id),
            ("inner-memory-version", mismatched_inner_version),
            ("noncanonical-tags", noncanonical_tags),
            ("content-digest", mismatched_content_digest),
            ("revision-digest", mismatched_revision_digest),
        )
        for label, mutate in content_mutations:
            value = json.loads(packet.canonical_json)
            self.assertIsInstance(value, dict)
            items = value["items"]
            self.assertIsInstance(items, list)
            memory_item = items[1]
            self.assertIsInstance(memory_item, dict)
            content = json.loads(memory_item["content"])
            self.assertIsInstance(content, dict)
            mutate(content)
            _replace_memory_wire_content(value, content)
            reject_both(label, value)

        for label, field, invalid in (
            ("non-null-locator", "source_locator", "memory.json"),
            ("outer-item-digest", "content_sha256", "0" * 64),
        ):
            value = json.loads(packet.canonical_json)
            items = value["items"]
            assert isinstance(items, list)
            memory_item = items[1]
            assert isinstance(memory_item, dict)
            provenance = memory_item["provenance"]
            assert isinstance(provenance, dict)
            provenance[field] = invalid
            reject_both(label, value)

        omitted_memory = _memory_revision(
            self.root,
            memory_id=PROJECT_MEMORY_ID,
            scope=MemoryScope.PROJECT,
        )
        omission_packet = ContextPacket.create_memory_context(
            task_id=TASK_ID,
            task_version=0,
            event_watermark=0,
            items=(_task_item(self.root), _memory_item(self.task_memory)),
            omissions=(
                ContextOmission(
                    ContextSourceKind.MEMORY,
                    ContextOmissionReason.BYTE_LIMIT,
                    1,
                    omitted_memory.memory_id,
                    omitted_memory.version,
                    1,
                ),
            ),
        )
        for label, field, invalid in (
            ("memory-omission-position", "first_omitted_position", 0),
            ("memory-omission-count", "omitted_item_count", 100),
        ):
            value = json.loads(omission_packet.canonical_json)
            omissions = value["omissions"]
            assert isinstance(omissions, list)
            omission = omissions[0]
            assert isinstance(omission, dict)
            omission[field] = invalid
            reject_both(label, value)

    def test_snapshot_validates_exact_selection_independent_of_input_order(self) -> None:
        project_memory = _memory_revision(
            self.root,
            memory_id=PROJECT_MEMORY_ID,
            scope=MemoryScope.PROJECT,
            revision_created_at="2026-08-03T00:00:02.000000Z",
        )
        selection = ExactMemorySelection(
            (
                MemoryRevisionReference(
                    project_memory.memory_id,
                    project_memory.version,
                    project_memory.revision.revision_sha256,
                ),
                MemoryRevisionReference(
                    self.task_memory.memory_id,
                    self.task_memory.version,
                    self.task_memory.revision.revision_sha256,
                ),
            )
        )
        snapshot = MemoryContextSnapshot(
            operation=self.operation,
            selection=selection,
            context=ContextSnapshot(_task(self.root), 0, 0, ()),
            selected_revisions=(self.task_memory, project_memory),
            lexical_candidate_count=None,
        )
        self.assertEqual(
            (TASK_MEMORY_ID, PROJECT_MEMORY_ID),
            tuple(item.memory_id for item in snapshot.selected_revisions),
        )

    def test_service_uses_one_snapshot_and_builds_exact_memory(self) -> None:
        selection = ExactMemorySelection(
            (
                MemoryRevisionReference(
                    self.task_memory.memory_id,
                    self.task_memory.version,
                    self.task_memory.revision.revision_sha256,
                ),
            )
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 0, 0, ()),
            (self.task_memory,),
            None,
        )
        repository = _MemoryContextRepository(snapshot)

        packet = ContextService(repository).build_context_with_memory(request)

        self.assertEqual(1, repository.memory_reads)
        self.assertEqual(0, repository.context_reads)
        self.assertEqual(
            (ContextSourceKind.TASK, ContextSourceKind.MEMORY),
            tuple(item.provenance.source_kind for item in packet.items),
        )
        self.assertEqual(packet, parse_context_packet(packet.canonical_json))

    def test_lexical_zero_result_has_no_memory_omission(self) -> None:
        selection = LexicalMemorySelection(
            query="nothing",
            enabled_scopes=(MemoryScope.TASK, MemoryScope.PROJECT),
            task_scope_id=TASK_ID,
            required_tags=(),
            result_limit=10,
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 0, 0, ()),
            (),
            0,
        )
        packet = ContextService(
            _MemoryContextRepository(snapshot)
        ).build_context_with_memory(request)

        self.assertEqual(2, packet.packet_schema_version)
        self.assertEqual(1, len(packet.items))
        self.assertEqual((), packet.omissions)

    def test_lexical_one_memory_byte_omission_uses_selected_suffix(self) -> None:
        project_memory = _memory_revision(
            self.root,
            memory_id=PROJECT_MEMORY_ID,
            scope=MemoryScope.PROJECT,
            revision_created_at="2026-08-03T00:00:02.000000Z",
        )
        memories = (self.task_memory, project_memory)
        selection = LexicalMemorySelection(
            query="Body",
            enabled_scopes=(MemoryScope.TASK, MemoryScope.PROJECT),
            task_scope_id=TASK_ID,
            required_tags=(),
            result_limit=2,
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 0, 0, ()),
            memories,
            2,
        )
        repository = _MemoryContextRepository(snapshot)

        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            10_000_000,
        ):
            complete = ContextService(repository).build_context_with_memory(request)
            candidate = ContextPacket.create_memory_context(
                task_id=TASK_ID,
                task_version=0,
                event_watermark=0,
                items=(complete.items[0], _memory_item(memories[0])),
                omissions=(
                    ContextOmission(
                        ContextSourceKind.MEMORY,
                        ContextOmissionReason.BYTE_LIMIT,
                        1,
                        memories[1].memory_id,
                        memories[1].version,
                        1,
                    ),
                ),
            )
        boundary = len(candidate.canonical_json.encode("utf-8"))
        self.assertGreater(len(complete.canonical_json.encode("utf-8")), boundary)

        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            boundary,
        ):
            packet = ContextService(repository).build_context_with_memory(request)

        self.assertEqual(boundary, len(packet.canonical_json.encode("utf-8")))
        self.assertEqual(2, len(packet.items))
        self.assertEqual(1, len(packet.omissions))
        omission = packet.omissions[0]
        self.assertEqual(ContextSourceKind.MEMORY, omission.source_kind)
        self.assertEqual(ContextOmissionReason.BYTE_LIMIT, omission.reason)
        self.assertEqual(1, omission.omitted_item_count)
        self.assertEqual(1, omission.first_omitted_position)
        self.assertEqual(PROJECT_MEMORY_ID, omission.first_omitted_source_id)

    def test_lexical_zero_result_fits_exact_event_byte_boundary(self) -> None:
        selection = LexicalMemorySelection(
            query="nothing",
            enabled_scopes=(MemoryScope.TASK, MemoryScope.PROJECT),
            task_scope_id=TASK_ID,
            required_tags=(),
            result_limit=10,
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        events = [_event(1), _event(2)]
        final = events[1]
        events[1] = HarnessEvent(
            event_id=final.event_id,
            sequence=final.sequence,
            task_id=final.task_id,
            event_type=final.event_type,
            actor=final.actor,
            trace_id=final.trace_id,
            parent_event_id=final.parent_event_id,
            payload_json=canonicalize_context_json({"blob": "x" * 3_000}),
            occurred_at=final.occurred_at,
            schema_version=final.schema_version,
        )
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 2, 2, tuple(events)),
            (),
            0,
        )
        repository = _MemoryContextRepository(snapshot)

        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            10_000_000,
        ):
            complete = ContextService(repository).build_context_with_memory(request)
            candidate = ContextPacket.create_memory_context(
                task_id=TASK_ID,
                task_version=0,
                event_watermark=2,
                items=(complete.items[0], complete.items[1]),
                omissions=(
                    ContextOmission(
                        ContextSourceKind.EVENT,
                        ContextOmissionReason.BYTE_LIMIT,
                        1,
                        events[1].event_id,
                        events[1].sequence,
                        1,
                    ),
                ),
            )
        boundary = len(candidate.canonical_json.encode("utf-8"))
        self.assertGreater(len(complete.canonical_json.encode("utf-8")), boundary)

        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            boundary,
        ):
            packet = ContextService(repository).build_context_with_memory(request)

        self.assertEqual(boundary, len(packet.canonical_json.encode("utf-8")))
        self.assertEqual(2, len(packet.items))
        self.assertEqual(1, len(packet.omissions))
        omission = packet.omissions[0]
        self.assertEqual(ContextSourceKind.EVENT, omission.source_kind)
        self.assertEqual(ContextOmissionReason.BYTE_LIMIT, omission.reason)
        self.assertEqual(1, omission.first_omitted_position)
        self.assertFalse(
            any(
                item.source_kind is ContextSourceKind.MEMORY
                for item in packet.omissions
            )
        )

    def test_event_priority_emits_exact_memory_item_limit_position(self) -> None:
        selection = ExactMemorySelection(
            (
                MemoryRevisionReference(
                    self.task_memory.memory_id,
                    self.task_memory.version,
                    self.task_memory.revision.revision_sha256,
                ),
            )
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        events = tuple(_event(sequence) for sequence in range(1, 256))
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 255, 255, events),
            (self.task_memory,),
            None,
        )

        packet = ContextService(
            _MemoryContextRepository(snapshot)
        ).build_context_with_memory(request)

        self.assertEqual(256, len(packet.items))
        self.assertEqual(1, len(packet.omissions))
        omission = packet.omissions[0]
        self.assertEqual(ContextSourceKind.MEMORY, omission.source_kind)
        self.assertEqual(ContextOmissionReason.ITEM_LIMIT, omission.reason)
        self.assertEqual(0, omission.first_omitted_position)
        self.assertEqual(TASK_MEMORY_ID, omission.first_omitted_source_id)

    def test_required_event_backoff_restarts_memory_selection(self) -> None:
        selection = ExactMemorySelection(
            (
                MemoryRevisionReference(
                    self.task_memory.memory_id,
                    self.task_memory.version,
                    self.task_memory.revision.revision_sha256,
                ),
            )
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        events = list(_event(sequence) for sequence in range(1, 256))
        final = events[-1]
        events[-1] = HarnessEvent(
            event_id=final.event_id,
            sequence=final.sequence,
            task_id=final.task_id,
            event_type=final.event_type,
            actor=final.actor,
            trace_id=final.trace_id,
            parent_event_id=final.parent_event_id,
            payload_json=canonicalize_context_json({"blob": "x" * 3_000}),
            occurred_at=final.occurred_at,
            schema_version=final.schema_version,
        )
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 255, 255, tuple(events)),
            (self.task_memory,),
            None,
        )
        repository = _MemoryContextRepository(snapshot)

        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            10_000_000,
        ):
            complete = ContextService(repository).build_context_with_memory(request)
            event_items = complete.items[1:]
            candidate = ContextPacket.create_memory_context(
                task_id=TASK_ID,
                task_version=0,
                event_watermark=255,
                items=(
                    complete.items[0],
                    *event_items[:254],
                    _memory_item(self.task_memory),
                ),
                omissions=(
                    ContextOmission(
                        ContextSourceKind.EVENT,
                        ContextOmissionReason.BYTE_LIMIT,
                        1,
                        events[254].event_id,
                        events[254].sequence,
                        254,
                    ),
                ),
            )
        candidate_size = len(candidate.canonical_json.encode("utf-8"))
        self.assertGreater(
            len(complete.canonical_json.encode("utf-8")),
            candidate_size,
        )

        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            candidate_size,
        ):
            packet = ContextService(repository).build_context_with_memory(request)

        self.assertEqual(256, len(packet.items))
        self.assertEqual(ContextSourceKind.MEMORY, packet.items[-1].provenance.source_kind)
        self.assertEqual(1, len(packet.omissions))
        self.assertEqual(ContextSourceKind.EVENT, packet.omissions[0].source_kind)
        self.assertEqual(ContextOmissionReason.BYTE_LIMIT, packet.omissions[0].reason)
        self.assertEqual(254, packet.omissions[0].first_omitted_position)

    def test_memory_byte_limit_emits_one_exact_suffix_omission(self) -> None:
        memories = (
            _memory_revision(
                self.root,
                memory_id=TASK_MEMORY_ID,
                revision_created_at="2026-08-03T00:00:03.000000Z",
            ),
            _memory_revision(
                self.root,
                memory_id=PROJECT_MEMORY_ID,
                revision_created_at="2026-08-03T00:00:02.000000Z",
            ),
            _memory_revision(
                self.root,
                memory_id=THIRD_MEMORY_ID,
                revision_created_at="2026-08-03T00:00:01.000000Z",
            ),
        )
        selection = ExactMemorySelection(
            tuple(
                MemoryRevisionReference(
                    memory.memory_id,
                    memory.version,
                    memory.revision.revision_sha256,
                )
                for memory in reversed(memories)
            )
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 0, 0, ()),
            memories,
            None,
        )
        repository = _MemoryContextRepository(snapshot)

        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            10_000_000,
        ):
            complete = ContextService(repository).build_context_with_memory(request)
            candidate = ContextPacket.create_memory_context(
                task_id=TASK_ID,
                task_version=0,
                event_watermark=0,
                items=(
                    complete.items[0],
                    _memory_item(memories[0]),
                    _memory_item(memories[1]),
                ),
                omissions=(
                    ContextOmission(
                        ContextSourceKind.MEMORY,
                        ContextOmissionReason.BYTE_LIMIT,
                        1,
                        memories[2].memory_id,
                        memories[2].version,
                        2,
                    ),
                ),
            )
        candidate_size = len(candidate.canonical_json.encode("utf-8"))
        self.assertGreater(
            len(complete.canonical_json.encode("utf-8")),
            candidate_size,
        )

        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            candidate_size,
        ):
            packet = ContextService(repository).build_context_with_memory(request)

        self.assertEqual(3, len(packet.items))
        self.assertEqual(1, len(packet.omissions))
        omission = packet.omissions[0]
        self.assertEqual(ContextSourceKind.MEMORY, omission.source_kind)
        self.assertEqual(ContextOmissionReason.BYTE_LIMIT, omission.reason)
        self.assertEqual(1, omission.omitted_item_count)
        self.assertEqual(2, omission.first_omitted_position)
        self.assertEqual(THIRD_MEMORY_ID, omission.first_omitted_source_id)

    def test_partial_memory_recovery_recomputes_final_reasons(self) -> None:
        memories = (
            _memory_revision(
                self.root,
                memory_id=TASK_MEMORY_ID,
                revision_created_at="2026-08-03T00:00:03.000000Z",
            ),
            _memory_revision(
                self.root,
                memory_id=PROJECT_MEMORY_ID,
                revision_created_at="2026-08-03T00:00:02.000000Z",
            ),
            _memory_revision(
                self.root,
                memory_id=THIRD_MEMORY_ID,
                revision_created_at="2026-08-03T00:00:01.000000Z",
            ),
        )
        selection = ExactMemorySelection(
            tuple(
                MemoryRevisionReference(
                    memory.memory_id,
                    memory.version,
                    memory.revision.revision_sha256,
                )
                for memory in memories
            )
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        events = list(_event(sequence) for sequence in range(1, 256))
        for index in (253, 254):
            original = events[index]
            events[index] = HarnessEvent(
                event_id=original.event_id,
                sequence=original.sequence,
                task_id=original.task_id,
                event_type=original.event_type,
                actor=original.actor,
                trace_id=original.trace_id,
                parent_event_id=original.parent_event_id,
                payload_json=canonicalize_context_json(
                    {"blob": "x" * 10_000}
                ),
                occurred_at=original.occurred_at,
                schema_version=original.schema_version,
            )
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 255, 255, tuple(events)),
            memories,
            None,
        )
        repository = _MemoryContextRepository(snapshot)

        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            10_000_000,
        ):
            complete = ContextService(repository).build_context_with_memory(request)
            event_items = complete.items[1:]
            candidate = ContextPacket.create_memory_context(
                task_id=TASK_ID,
                task_version=0,
                event_watermark=255,
                items=(
                    complete.items[0],
                    *event_items[:253],
                    _memory_item(memories[0]),
                    _memory_item(memories[1]),
                ),
                omissions=(
                    ContextOmission(
                        ContextSourceKind.EVENT,
                        ContextOmissionReason.BYTE_LIMIT,
                        2,
                        events[253].event_id,
                        events[253].sequence,
                        253,
                    ),
                    ContextOmission(
                        ContextSourceKind.MEMORY,
                        ContextOmissionReason.ITEM_LIMIT,
                        1,
                        memories[2].memory_id,
                        memories[2].version,
                        2,
                    ),
                ),
            )
        candidate_size = len(candidate.canonical_json.encode("utf-8"))
        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            candidate_size,
        ):
            packet = ContextService(repository).build_context_with_memory(request)

        self.assertEqual(256, len(packet.items))
        self.assertEqual(
            [ContextSourceKind.EVENT, ContextSourceKind.MEMORY],
            [omission.source_kind for omission in packet.omissions],
        )
        self.assertEqual(
            [ContextOmissionReason.BYTE_LIMIT, ContextOmissionReason.ITEM_LIMIT],
            [omission.reason for omission in packet.omissions],
        )
        self.assertEqual(
            [253, 2],
            [omission.first_omitted_position for omission in packet.omissions],
        )

    def test_event_candidate_and_memory_omissions_coexist_in_exact_order(self) -> None:
        selection = ExactMemorySelection(
            (
                MemoryRevisionReference(
                    self.task_memory.memory_id,
                    self.task_memory.version,
                    self.task_memory.revision.revision_sha256,
                ),
            )
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        events = tuple(_event(sequence) for sequence in range(1, 1002))
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 1001, 1001, events),
            (self.task_memory,),
            None,
        )

        packet = ContextService(
            _MemoryContextRepository(snapshot)
        ).build_context_with_memory(request)

        self.assertEqual(256, len(packet.items))
        self.assertEqual(
            [
                ContextOmissionReason.ITEM_LIMIT,
                ContextOmissionReason.CANDIDATE_LIMIT,
                ContextOmissionReason.ITEM_LIMIT,
            ],
            [omission.reason for omission in packet.omissions],
        )
        self.assertEqual(
            [ContextSourceKind.EVENT, ContextSourceKind.EVENT, ContextSourceKind.MEMORY],
            [omission.source_kind for omission in packet.omissions],
        )
        self.assertEqual(
            [255, 1000, 0],
            [omission.first_omitted_position for omission in packet.omissions],
        )

    def test_unrepresentable_mandatory_memory_metadata_is_structured_error(self) -> None:
        selection = ExactMemorySelection(
            (
                MemoryRevisionReference(
                    self.task_memory.memory_id,
                    self.task_memory.version,
                    self.task_memory.revision.revision_sha256,
                ),
            )
        )
        request = MemoryContextBuildRequest(self.operation, selection)
        snapshot = MemoryContextSnapshot(
            self.operation,
            selection,
            ContextSnapshot(_task(self.root), 0, 0, ()),
            (self.task_memory,),
            None,
        )
        with patch(
            "harness_gateway.core.contracts.MAX_CONTEXT_PACKET_BYTES",
            1,
        ):
            with self.assertRaises(ContextPacketTooLargeError):
                ContextService(
                    _MemoryContextRepository(snapshot)
                ).build_context_with_memory(request)

    def test_direct_schema2_rejects_memory_before_event_and_duplicate_identity(self) -> None:
        memory_item = _memory_item(self.task_memory)
        event = _event(1)
        event_item = _item(
            ContextSourceKind.EVENT,
            event.event_id,
            event.sequence,
            {
                "actor": event.actor,
                "event_id": event.event_id,
                "event_type": event.event_type,
                "occurred_at": event.occurred_at,
                "parent_event_id": event.parent_event_id,
                "payload": event.payload,
                "schema_version": event.schema_version,
                "sequence": event.sequence,
                "task_id": event.task_id,
                "trace_id": event.trace_id,
            },
        )
        with self.assertRaises(ValidationError):
            ContextPacket.create_memory_context(
                task_id=TASK_ID,
                task_version=0,
                event_watermark=1,
                items=(_task_item(self.root), memory_item, event_item),
                omissions=(),
            )
        with self.assertRaises(ValidationError):
            ContextPacket.create_memory_context(
                task_id=TASK_ID,
                task_version=0,
                event_watermark=0,
                items=(_task_item(self.root), memory_item, memory_item),
                omissions=(),
            )


if __name__ == "__main__":
    unittest.main()
