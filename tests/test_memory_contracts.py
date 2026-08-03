from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError, fields
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core import (
    CreateMemoryRequest,
    ExactMemorySelection,
    LexicalMemorySelection,
    MemoryAccessError,
    MemoryAccessFailure,
    MemoryCapabilityError,
    MemoryCapabilityFailure,
    MemoryContextBuildRequest,
    MemoryCorruptionError,
    MemoryCorruptionFailure,
    MemoryLookupRequest,
    MemoryNoChangeError,
    MemoryNotFoundError,
    MemoryOperationContext,
    MemoryOptimisticConflictError,
    MemoryProvenance,
    MemoryRecord,
    MemoryRevision,
    MemoryRevisionLookupRequest,
    MemoryRevisionNotFoundError,
    MemoryRevisionReference,
    MemoryScope,
    MemoryScopeError,
    MemorySearchHit,
    MemorySearchRequest,
    MemorySearchResult,
    MemorySearchStateError,
    MemorySearchStateFailure,
    MemorySizeLimitError,
    MemoryValidationCode,
    MemoryValidationError,
    UpdateMemoryRequest,
    ValidationError,
    canonicalize_memory_content,
    memory_content_sha256,
    memory_revision_sha256,
    normalize_memory_query,
    normalize_memory_tags,
)
from harness_gateway.core.contracts import (
    CONTEXT_PACKET_SCHEMA_VERSION,
    INITIAL_MEMORY_REVISION_VERSION,
    LATEST_CONTEXT_PACKET_SCHEMA_VERSION,
    MAX_EXACT_MEMORY_SELECTIONS,
    MAX_MEMORY_BODY_BYTES,
    MAX_MEMORY_QUERY_BYTES,
    MAX_MEMORY_SEARCH_CANDIDATES,
    MAX_MEMORY_SEARCH_RESULTS,
    MAX_MEMORY_TAG_BYTES,
    MAX_MEMORY_TAGS,
    MAX_MEMORY_TITLE_BYTES,
    MEMORY_CONTEXT_PACKET_SCHEMA_VERSION,
    SKILL_CONTEXT_PACKET_SCHEMA_VERSION,
    SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS,
)
from harness_gateway.memory.search import (
    derive_memory_search_tokens,
    tokenize_memory_cjk,
    tokenize_memory_general,
)


TASK_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
OTHER_TASK_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
EVENT_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
MEMORY_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
OTHER_MEMORY_ID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
CREATED_AT = "2026-08-02T01:02:03.000004Z"
UPDATED_AT = "2026-08-02T01:02:04.000005Z"


class MemoryContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name) / "workspace"
        self.operation = MemoryOperationContext(
            operation_task_id=TASK_ID,
            project_root=str(self.root),
            actor="chatgpt-web",
            trace_id="trace-memory-contract",
        )
        self.provenance = MemoryProvenance(
            origin_task_id=TASK_ID,
            origin_event_id=EVENT_ID,
            actor="chatgpt-web",
            source_label="explicit-user-memory",
            created_at=CREATED_AT,
        )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def revision(
        self,
        *,
        memory_id: str = MEMORY_ID,
        version: int = 1,
        title: str = "Memory title",
        body: str = "Memory body",
        tags: tuple[str, ...] = ("alpha", "记忆"),
        timestamp: str = UPDATED_AT,
    ) -> MemoryRevision:
        content_digest = memory_content_sha256(title, body, tags)
        return MemoryRevision(
            memory_id=memory_id,
            version=version,
            title=title,
            body=body,
            tags=tags,
            content_sha256=content_digest,
            revision_sha256=memory_revision_sha256(
                memory_id,
                version,
                content_digest,
            ),
            revision_created_at=timestamp,
        )

    def search_hit(
        self,
        *,
        memory_id: str,
        scope: MemoryScope,
        updated_at: str,
    ) -> MemorySearchHit:
        content_digest = hashlib.sha256(memory_id.encode("ascii")).hexdigest()
        return MemorySearchHit(
            memory_id=memory_id,
            scope=scope,
            scope_task_id=(TASK_ID if scope is MemoryScope.TASK else None),
            provenance=self.provenance,
            current_version=1,
            title="Search title",
            tags=("alpha",),
            content_sha256=content_digest,
            revision_sha256=memory_revision_sha256(
                memory_id,
                1,
                content_digest,
            ),
            updated_at=updated_at,
        )

    def test_frozen_slot_contracts_and_normalized_immutable_collections(self) -> None:
        request = CreateMemoryRequest(
            operation=self.operation,
            scope=MemoryScope.TASK,
            scope_task_id=TASK_ID,
            origin_event_id=EVENT_ID,
            source_label="explicit",
            title="  exact title  ",
            body="  exact body  ",
            tags=[" Beta ", "Ａｌｐｈａ", "beta"],  # type: ignore[arg-type]
        )

        self.assertEqual(("alpha", "beta"), request.tags)
        self.assertIsInstance(request.tags, tuple)
        self.assertEqual("  exact title  ", request.title)
        self.assertEqual("  exact body  ", request.body)
        self.assertFalse(hasattr(request, "__dict__"))
        self.assertFalse(hasattr(self.provenance, "creator"))
        self.assertFalse(hasattr(self.provenance, "created_by"))
        with self.assertRaises(FrozenInstanceError):
            request.title = "changed"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            self.operation.actor = "changed"  # type: ignore[misc]

    def test_uuid_and_fixed_microsecond_utc_timestamp_validation(self) -> None:
        with self.assertRaises(MemoryValidationError) as uppercase:
            MemoryOperationContext(
                operation_task_id=TASK_ID.upper(),
                project_root=str(self.root),
                actor="actor",
                trace_id="trace",
            )
        self.assertEqual(MemoryValidationCode.INVALID_UUID, uppercase.exception.code)

        invalid_timestamps = (
            "2026-08-02T01:02:03Z",
            "2026-08-02T01:02:03.000004+00:00",
            "2026-02-30T01:02:03.000004Z",
            "2026-08-02 01:02:03.000004Z",
        )
        for timestamp in invalid_timestamps:
            with self.subTest(timestamp=timestamp):
                with self.assertRaises(MemoryValidationError) as raised:
                    MemoryProvenance(
                        origin_task_id=TASK_ID,
                        origin_event_id=None,
                        actor="actor",
                        source_label="source",
                        created_at=timestamp,
                    )
                self.assertEqual(
                    MemoryValidationCode.INVALID_TIMESTAMP,
                    raised.exception.code,
                )

    def test_project_root_and_scope_combinations_are_explicit(self) -> None:
        operation = MemoryOperationContext(
            operation_task_id=TASK_ID,
            project_root=str(self.root / "child" / ".."),
            actor="actor",
            trace_id="trace",
        )
        self.assertEqual(str(self.root.resolve()), operation.project_root)

        project = CreateMemoryRequest(
            operation=operation,
            scope=MemoryScope.PROJECT,
            scope_task_id=None,
            origin_event_id=None,
            source_label="source",
            title="title",
            body="body",
            tags=(),
        )
        self.assertIsNone(project.scope_task_id)
        with self.assertRaises(MemoryScopeError):
            CreateMemoryRequest(
                operation=operation,
                scope=MemoryScope.PROJECT,
                scope_task_id=TASK_ID,
                origin_event_id=None,
                source_label="source",
                title="title",
                body="body",
                tags=(),
            )
        with self.assertRaises(MemoryAccessError) as raised:
            CreateMemoryRequest(
                operation=operation,
                scope=MemoryScope.TASK,
                scope_task_id=OTHER_TASK_ID,
                origin_event_id=None,
                source_label="source",
                title="title",
                body="body",
                tags=(),
            )
        self.assertEqual(
            MemoryAccessFailure.OPERATION_TASK_MISMATCH,
            raised.exception.reason,
        )

    def test_title_body_source_and_query_byte_boundaries(self) -> None:
        CreateMemoryRequest(
            operation=self.operation,
            scope=MemoryScope.PROJECT,
            scope_task_id=None,
            origin_event_id=None,
            source_label="s" * 128,
            title="t" * MAX_MEMORY_TITLE_BYTES,
            body="b" * MAX_MEMORY_BODY_BYTES,
            tags=(),
        )
        invalid_cases = (
            ("title", "é" * (MAX_MEMORY_TITLE_BYTES // 2 + 1)),
            ("body", "é" * (MAX_MEMORY_BODY_BYTES // 2 + 1)),
            ("title", "bad\x00title"),
            ("body", "   "),
        )
        for field_name, value in invalid_cases:
            with self.subTest(field=field_name):
                arguments = {
                    "operation": self.operation,
                    "scope": MemoryScope.PROJECT,
                    "scope_task_id": None,
                    "origin_event_id": None,
                    "source_label": "source",
                    "title": "title",
                    "body": "body",
                    "tags": (),
                }
                arguments[field_name] = value
                with self.assertRaises(MemoryValidationError):
                    CreateMemoryRequest(**arguments)  # type: ignore[arg-type]

        self.assertEqual("q" * MAX_MEMORY_QUERY_BYTES, normalize_memory_query(
            "q" * MAX_MEMORY_QUERY_BYTES
        ))
        with self.assertRaises(MemoryValidationError):
            normalize_memory_query("q" * (MAX_MEMORY_QUERY_BYTES + 1))

    def test_tag_normalization_duplicate_collapse_and_unsigned_utf8_order(self) -> None:
        tags = normalize_memory_tags(
            ("  Ａ\tB  ", "a  b", "记忆", "Ａ", "a")
        )
        self.assertEqual(("a", "a b", "记忆"), tags)
        self.assertEqual(
            tuple(sorted(tags, key=lambda value: value.encode("utf-8"))),
            tags,
        )

        invalid_tags = (
            ("x",) * (MAX_MEMORY_TAGS + 1),
            ("   ",),
            ("x\x00y",),
            ("é" * (MAX_MEMORY_TAG_BYTES // 2 + 1),),
        )
        for values in invalid_tags:
            with self.subTest(values=len(values)):
                with self.assertRaises(MemoryValidationError) as raised:
                    normalize_memory_tags(values)
                self.assertEqual(
                    MemoryValidationCode.INVALID_TAG,
                    raised.exception.code,
                )

    def test_query_normalization_and_scope_contract(self) -> None:
        self.assertEqual(
            "chatgpt 记忆",
            normalize_memory_query("  ＣｈＡｔＧＰＴ\t记忆  "),
        )
        for query in ("   ", "---", "😀"):
            with self.subTest(query=query):
                with self.assertRaises(MemoryValidationError):
                    normalize_memory_query(query)

        request = MemorySearchRequest(
            operation=self.operation,
            query="  Deploy API ",
            enabled_scopes=(MemoryScope.TASK, MemoryScope.PROJECT),
            task_scope_id=TASK_ID,
            required_tags=(" Ｐｒｏｄ ", "prod"),
            result_limit=MAX_MEMORY_SEARCH_RESULTS,
        )
        self.assertEqual("deploy api", request.query)
        self.assertEqual(("prod",), request.required_tags)
        with self.assertRaises(MemoryScopeError):
            MemorySearchRequest(
                operation=self.operation,
                query="deploy",
                enabled_scopes=(MemoryScope.PROJECT, MemoryScope.TASK),
                task_scope_id=TASK_ID,
                required_tags=(),
                result_limit=1,
            )

    def test_exact_unicode_cjk_tokenizer_goldens(self) -> None:
        cases = {
            "记忆": ("记", "记忆", "忆"),
            "长期记忆": ("长", "长期", "期", "期记", "记", "记忆", "忆"),
            "ChatGPT记忆": ("记", "记忆", "忆"),
            "テスト": ("テ", "テス", "ス", "スト", "ト"),
            "메모리": ("메", "메모", "모", "모리", "리"),
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(expected, tokenize_memory_cjk(source))
        self.assertEqual(("chatgpt",), tokenize_memory_general("ChatGPT记忆"))

    def test_token_boundaries_and_first_occurrence_deduplication(self) -> None:
        self.assertEqual(
            ("记", "记忆", "忆"),
            tokenize_memory_cjk("记忆-记忆"),
        )
        self.assertEqual(
            ("记", "忆"),
            tokenize_memory_cjk("记", "忆"),
        )
        self.assertEqual(
            ("alpha", "café", "123"),
            tokenize_memory_general("\u0301Alpha café １２３_记忆 Alpha"),
        )

    def test_search_projection_and_query_tokens_are_literal_values(self) -> None:
        projection = derive_memory_search_tokens(
            "Deploy 记忆",
            "API timeout",
            ("长期", "deploy"),
        )
        self.assertEqual("deploy", projection[0])
        self.assertEqual("api timeout", projection[1])
        self.assertEqual("deploy", projection[2])
        self.assertEqual(
            "记 记忆 忆 长 长期 期",
            projection[3],
        )
        normalized_injection = normalize_memory_query('alpha OR "beta"* 记忆')
        self.assertEqual(
            ("alpha", "or", "beta"),
            tokenize_memory_general(normalized_injection),
        )
        self.assertEqual(
            ("记", "记忆", "忆"),
            tokenize_memory_cjk(normalized_injection),
        )
        with patch(
            "harness_gateway.memory.search.MAX_MEMORY_SEARCH_TOKENS",
            1,
        ):
            with self.assertRaises(MemorySizeLimitError) as raised:
                derive_memory_search_tokens("alpha beta", "body", ())
        self.assertEqual(
            MemoryValidationCode.SEARCH_TOKENS_TOO_LARGE,
            raised.exception.code,
        )

    def test_canonical_content_and_revision_digest_goldens(self) -> None:
        canonical = canonicalize_memory_content(
            "Title",
            "Body",
            ("alpha", "记忆"),
        )
        self.assertEqual(
            '{"body":"Body","tags":["alpha","记忆"],"title":"Title"}',
            canonical,
        )
        self.assertEqual(
            canonical,
            json.dumps(
                json.loads(canonical),
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
        )
        content_digest = memory_content_sha256(
            "Title",
            "Body",
            ("alpha", "记忆"),
        )
        self.assertEqual(
            "4e9654e4b5916272cd12c5de2d586fdb53119c94cdf6c3cf7f70163bf2288fa7",
            content_digest,
        )
        self.assertEqual(
            "67e7df3d4caa8441c0e2bddd633bfe8538e009fc0b53c4dade4bfbe8f0fde352",
            memory_revision_sha256(
                "11111111-1111-4111-8111-111111111111",
                INITIAL_MEMORY_REVISION_VERSION,
                content_digest,
            ),
        )

    def test_revision_and_record_bind_all_mutable_content_digests(self) -> None:
        revision = self.revision()
        self.assertEqual(INITIAL_MEMORY_REVISION_VERSION, revision.version)
        with self.assertRaises(MemoryCorruptionError) as raised:
            MemoryRevision(
                memory_id=revision.memory_id,
                version=revision.version,
                title=revision.title,
                body=revision.body,
                tags=revision.tags,
                content_sha256="0" * 64,
                revision_sha256=revision.revision_sha256,
                revision_created_at=revision.revision_created_at,
            )
        self.assertEqual(
            MemoryCorruptionFailure.DIGEST_MISMATCH,
            raised.exception.reason,
        )

        record = MemoryRecord(
            memory_id=revision.memory_id,
            project_root=str(self.root),
            scope=MemoryScope.TASK,
            scope_task_id=TASK_ID,
            provenance=self.provenance,
            current_version=revision.version,
            current_title=revision.title,
            current_body=revision.body,
            current_tags=revision.tags,
            current_content_sha256=revision.content_sha256,
            current_revision_sha256=revision.revision_sha256,
            _updated_at=revision.revision_created_at,
        )
        self.assertEqual(CREATED_AT, record.created_at)
        self.assertEqual(UPDATED_AT, record.updated_at)
        self.assertNotIn("creator", {field.name for field in fields(record)})

    def test_public_contract_fields_and_lookup_requests_are_exact(self) -> None:
        self.assertEqual(
            {
                "memory_id",
                "project_root",
                "scope",
                "scope_task_id",
                "provenance",
                "current_version",
                "current_title",
                "current_body",
                "current_tags",
                "current_content_sha256",
                "current_revision_sha256",
            },
            {field.name for field in fields(MemoryRecord)},
        )
        current = MemoryLookupRequest(
            operation=self.operation,
            memory_id=MEMORY_ID,
        )
        historical = MemoryRevisionLookupRequest(
            operation=self.operation,
            memory_id=MEMORY_ID,
            version=2,
        )
        self.assertEqual(MEMORY_ID, current.memory_id)
        self.assertEqual(2, historical.version)

    def test_public_errors_and_invalid_utf8_do_not_retain_caller_values(self) -> None:
        sensitive = "secret" + "\ud800" + ("x" * 10_000)
        constructors = (
            lambda: CreateMemoryRequest(
                operation=self.operation,
                scope=MemoryScope.PROJECT,
                scope_task_id=None,
                origin_event_id=None,
                source_label="source",
                title=sensitive,
                body="body",
                tags=(),
            ),
            lambda: MemoryOperationContext(
                operation_task_id=TASK_ID,
                project_root=str(self.root),
                actor=sensitive,
                trace_id="trace",
            ),
            lambda: normalize_memory_query(sensitive),
        )
        for constructor in constructors:
            with self.subTest(constructor=constructor):
                with self.assertRaises((MemoryValidationError, ValidationError)) as raised:
                    constructor()
                self.assertIsNone(raised.exception.__cause__)
                self.assertIsNone(raised.exception.__context__)
                self.assertNotIn("secret", str(raised.exception))

        error_constructors = (
            lambda: MemoryNotFoundError("not-a-uuid" + ("x" * 10_000)),
            lambda: MemoryRevisionNotFoundError(MEMORY_ID, 0),
            lambda: MemoryOptimisticConflictError(MEMORY_ID, 0, 1),
            lambda: MemoryNoChangeError(MEMORY_ID, 0),
        )
        for constructor in error_constructors:
            with self.subTest(constructor=constructor):
                with self.assertRaises(MemoryValidationError):
                    constructor()

    def test_exported_tokenizers_and_canonical_content_are_bounded(self) -> None:
        with patch(
            "harness_gateway.core.contracts.MAX_MEMORY_SEARCH_TOKENS",
            1,
        ):
            with self.assertRaises(MemorySizeLimitError):
                tokenize_memory_general("alpha beta")
        with patch(
            "harness_gateway.core.contracts.MAX_MEMORY_SEARCH_TOKEN_BYTES",
            4,
        ):
            with self.assertRaises(MemorySizeLimitError):
                tokenize_memory_cjk("记忆")
        with patch(
            "harness_gateway.core.contracts.MAX_MEMORY_CANONICAL_CONTENT_BYTES",
            8,
        ):
            with self.assertRaises(MemorySizeLimitError):
                canonicalize_memory_content("title", "body", ())

    def test_impossible_search_result_and_duplicate_identity_are_rejected(self) -> None:
        with self.assertRaises(MemoryValidationError):
            MemorySearchResult(
                normalized_query="memory",
                enabled_scopes=(MemoryScope.PROJECT,),
                candidate_count=1,
                hits=(),
            )
        first = MemoryRevisionReference(
            memory_id=MEMORY_ID,
            version=1,
            revision_sha256=memory_revision_sha256(MEMORY_ID, 1, "0" * 64),
        )
        second = MemoryRevisionReference(
            memory_id=MEMORY_ID,
            version=2,
            revision_sha256=memory_revision_sha256(MEMORY_ID, 2, "0" * 64),
        )
        with self.assertRaises(MemoryValidationError):
            ExactMemorySelection(references=(first, second))

    def test_update_search_and_context_selection_contracts(self) -> None:
        update = UpdateMemoryRequest(
            operation=self.operation,
            memory_id=MEMORY_ID,
            expected_version=1,
            title="updated",
            body="updated body",
            tags=[" PROD ", "prod"],  # type: ignore[arg-type]
        )
        self.assertEqual(("prod",), update.tags)

        content_digest = "0" * 64
        reference = MemoryRevisionReference(
            memory_id=MEMORY_ID,
            version=1,
            revision_sha256=memory_revision_sha256(
                MEMORY_ID,
                1,
                content_digest,
            ),
        )
        exact = ExactMemorySelection(references=(reference,))
        request = MemoryContextBuildRequest(
            operation=self.operation,
            selection=exact,
        )
        self.assertIs(exact, request.selection)
        with self.assertRaises(MemoryValidationError):
            ExactMemorySelection(references=(reference, reference))
        with self.assertRaises(MemoryValidationError):
            ExactMemorySelection(
                references=tuple(reference for _ in range(
                    MAX_EXACT_MEMORY_SELECTIONS + 1
                ))
            )

        lexical = LexicalMemorySelection(
            query="Memory",
            enabled_scopes=(MemoryScope.TASK,),
            task_scope_id=TASK_ID,
            required_tags=(),
            result_limit=1,
        )
        MemoryContextBuildRequest(operation=self.operation, selection=lexical)
        mismatched = LexicalMemorySelection(
            query="Memory",
            enabled_scopes=(MemoryScope.TASK,),
            task_scope_id=OTHER_TASK_ID,
            required_tags=(),
            result_limit=1,
        )
        with self.assertRaises(MemoryAccessError):
            MemoryContextBuildRequest(operation=self.operation, selection=mismatched)

    def test_search_result_has_exact_candidate_count_and_stable_order(self) -> None:
        task_hit = self.search_hit(
            memory_id=OTHER_MEMORY_ID,
            scope=MemoryScope.TASK,
            updated_at=UPDATED_AT,
        )
        project_hit = self.search_hit(
            memory_id=MEMORY_ID,
            scope=MemoryScope.PROJECT,
            updated_at="2026-08-02T01:02:05.000006Z",
        )
        result = MemorySearchResult(
            normalized_query="memory",
            enabled_scopes=(MemoryScope.TASK, MemoryScope.PROJECT),
            candidate_count=2,
            hits=(task_hit, project_hit),
        )
        self.assertEqual(2, result.candidate_count)
        self.assertIsInstance(result.hits, tuple)
        self.assertFalse(hasattr(task_hit, "body"))
        with self.assertRaises(FrozenInstanceError):
            result.candidate_count = 3  # type: ignore[misc]
        with self.assertRaises(ValidationError):
            MemorySearchResult(
                normalized_query="memory",
                enabled_scopes=(MemoryScope.TASK, MemoryScope.PROJECT),
                candidate_count=2,
                hits=(project_hit, task_hit),
            )

    def test_finite_errors_and_compatibility_constants(self) -> None:
        self.assertEqual(1, CONTEXT_PACKET_SCHEMA_VERSION)
        self.assertEqual(2, MEMORY_CONTEXT_PACKET_SCHEMA_VERSION)
        self.assertEqual(3, SKILL_CONTEXT_PACKET_SCHEMA_VERSION)
        self.assertEqual((1, 2, 3), SUPPORTED_CONTEXT_PACKET_SCHEMA_VERSIONS)
        self.assertEqual(3, LATEST_CONTEXT_PACKET_SCHEMA_VERSION)
        self.assertEqual(1, INITIAL_MEMORY_REVISION_VERSION)
        self.assertEqual(1_000, MAX_MEMORY_SEARCH_CANDIDATES)
        self.assertEqual(100, MAX_MEMORY_SEARCH_RESULTS)

        capability = MemoryCapabilityError(
            MemoryCapabilityFailure.FTS5_UNAVAILABLE
        )
        state = MemorySearchStateError(
            MemorySearchStateFailure.FTS_INTEGRITY_FAILED
        )
        self.assertEqual("fts5_unavailable", capability.reason.value)
        self.assertEqual("fts_integrity_failed", state.reason.value)
        self.assertNotIn(str(self.root), str(state))
        self.assertNotIn("memory body", str(state))
        with self.assertRaises(ValueError):
            MemorySearchStateError("unknown_state")


if __name__ == "__main__":
    unittest.main()
