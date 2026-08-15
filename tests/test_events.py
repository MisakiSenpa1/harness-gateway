from __future__ import annotations

import json
import math
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.core.contracts import (
    InvalidParentEventError,
    TaskNotFoundError,
    ToolInvocationState,
    ToolTransition,
    ToolTransitionReason,
    ValidationError,
    tool_transition_sha256,
)
from harness_gateway.core.events import EventLog, MAX_PAYLOAD_BYTES
from harness_gateway.core.events import (
    SCHEMA7_RESERVED_EVENT_TYPES,
    TOOL_TRANSITION_EVENT_PAYLOAD_KEYS,
    TOOL_TRANSITION_EVENT_SOURCE_KIND,
    TOOL_TRANSITION_EVENT_TYPE,
    canonicalize_tool_transition_event_payload,
)
from harness_gateway.core.tasks import TaskStore
from harness_gateway.storage import SQLiteStorage


class EventLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.database_path = self.root / "harness.db"
        self.storage = SQLiteStorage(self.database_path)
        self.storage.initialize()
        self.tasks = TaskStore(self.storage)
        self.events = EventLog(self.storage)
        self.task_one = self.tasks.create_task(
            self.root / "one",
            "Task one",
            "First event stream.",
            actor="chatgpt-web",
            trace_id="trace-one-create",
        )
        self.task_two = self.tasks.create_task(
            self.root / "two",
            "Task two",
            "Second event stream.",
            actor="chatgpt-web",
            trace_id="trace-two-create",
        )

    def tearDown(self) -> None:
        self.storage.close()
        self.temporary_directory.cleanup()

    def test_event_ordering_parent_link_and_filters(self) -> None:
        first = self.events.append_event(
            self.task_one.task_id,
            "test.observed",
            actor="test-suite",
            trace_id="trace-shared",
            payload={"order": 1},
        )
        second = self.events.append_event(
            self.task_one.task_id,
            "test.finished",
            actor="test-suite",
            trace_id="trace-shared",
            parent_event_id=first.event_id,
            payload={"order": 2},
        )
        third = self.events.append_event(
            self.task_two.task_id,
            "test.observed",
            actor="test-suite",
            trace_id="trace-other",
            payload={"order": 3},
        )

        all_events = self.events.query_events(limit=20)
        sequences = [event.sequence for event in all_events]
        self.assertEqual(sorted(sequences), sequences)
        self.assertEqual(len(sequences), len(set(sequences)))
        self.assertEqual(first.event_id, second.parent_event_id)

        task_one_events = self.events.query_events(task_id=self.task_one.task_id)
        self.assertEqual(
            ["task.created", "test.observed", "test.finished"],
            [event.event_type for event in task_one_events],
        )
        observed = self.events.query_events(event_type="test.observed")
        self.assertEqual([first.event_id, third.event_id], [event.event_id for event in observed])
        shared = self.events.query_events(trace_id="trace-shared")
        self.assertEqual([first.event_id, second.event_id], [event.event_id for event in shared])
        after_first = self.events.query_events(
            task_id=self.task_one.task_id,
            after_sequence=first.sequence,
            limit=1,
        )
        self.assertEqual([second.event_id], [event.event_id for event in after_first])

    def test_payload_bounds_canonicalization_and_immutable_contract(self) -> None:
        payload = {"z": 1, "a": ["雪", True]}
        event = self.events.append_event(
            self.task_one.task_id,
            "payload.canonical",
            actor="test-suite",
            trace_id="trace-payload",
            payload=payload,
        )
        self.assertEqual('{"a":["雪",true],"z":1}', event.payload_json)

        payload["z"] = 99
        decoded = event.payload
        decoded["z"] = 100
        self.assertEqual(1, event.payload["z"])

        invalid_payloads = (
            {"too_large": "x" * MAX_PAYLOAD_BYTES},
            {"not_finite": math.nan},
            {1: "non-string key"},
            {"nul": "bad\x00value"},
        )
        for invalid_payload in invalid_payloads:
            with self.subTest(payload=repr(invalid_payload)[:80]):
                with self.assertRaises(ValidationError):
                    self.events.append_event(
                        self.task_one.task_id,
                        "payload.invalid",
                        actor="test-suite",
                        trace_id="trace-payload",
                        payload=invalid_payload,  # type: ignore[arg-type]
                    )

        cyclic: dict[str, object] = {}
        cyclic["self"] = cyclic
        with self.assertRaises(ValidationError):
            self.events.append_event(
                self.task_one.task_id,
                "payload.cyclic",
                actor="test-suite",
                trace_id="trace-payload",
                payload=cyclic,
            )

        stored_types = [
            stored.event_type
            for stored in self.events.query_events(task_id=self.task_one.task_id)
        ]
        self.assertNotIn("payload.invalid", stored_types)
        self.assertNotIn("payload.cyclic", stored_types)

    def test_invalid_task_and_parent_event_references(self) -> None:
        with self.assertRaises(TaskNotFoundError):
            self.events.append_event(
                str(uuid4()),
                "test.missing-task",
                actor="test-suite",
                trace_id="trace-missing",
                payload={},
            )
        with self.assertRaises(InvalidParentEventError):
            self.events.append_event(
                self.task_one.task_id,
                "test.missing-parent",
                actor="test-suite",
                trace_id="trace-missing",
                parent_event_id=str(uuid4()),
                payload={},
            )

    def test_parent_event_id_requires_canonical_lowercase_uuid(self) -> None:
        fixed_uuid = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
        with patch("harness_gateway.core.events.uuid4", return_value=fixed_uuid):
            first = self.events.append_event(
                self.task_one.task_id,
                "test.parent",
                actor="test-suite",
                trace_id="trace-parent-case",
                payload={},
            )
        accepted = self.events.append_event(
            self.task_one.task_id,
            "test.child",
            actor="test-suite",
            trace_id="trace-parent-case",
            parent_event_id=first.event_id,
            payload={},
        )
        self.assertEqual(first.event_id, accepted.parent_event_id)

        with self.assertRaises(ValidationError):
            self.events.append_event(
                self.task_one.task_id,
                "test.uppercase-parent",
                actor="test-suite",
                trace_id="trace-parent-case",
                parent_event_id=first.event_id.upper(),
                payload={},
            )

    @staticmethod
    def _prepared_tool_payload() -> dict[str, object]:
        return {
            "adapter_id": "offline_fake",
            "admission_id": "44444444-4444-4444-8444-444444444444",
            "admission_sha256": "4" * 64,
            "arguments_byte_count": 2,
            "arguments_item_count": 1,
            "arguments_sha256": "a" * 64,
            "authorization_id": "33333333-3333-4333-8333-333333333333",
            "authorization_sha256": "3" * 64,
            "claim_authority_time_version": None,
            "claim_effective_at": None,
            "claim_high_water_after": None,
            "claim_high_water_before": None,
            "claim_source_now": None,
            "complete_response_byte_count": None,
            "complete_response_item_count": None,
            "complete_response_sha256": None,
            "dispatch_proof": None,
            "effect": "read_only",
            "event_type": TOOL_TRANSITION_EVENT_TYPE,
            "failure_code": None,
            "from_state": None,
            "http_status_class": None,
            "invocation_id": "11111111-1111-4111-8111-111111111111",
            "json_rpc_id_sha256": None,
            "operation_task_id": "22222222-2222-4222-8222-222222222222",
            "ordinal": 0,
            "outcome_digest_kind": None,
            "outcome_schema_version": None,
            "outcome_sha256": None,
            "payload_schema_version": 1,
            "protocol_code": None,
            "reason": "invocation_prepared",
            "request_sha256": "b" * 64,
            "required_grants_count": 1,
            "required_grants_sha256": "d" * 64,
            "result_schema_version": None,
            "source_kind": TOOL_TRANSITION_EVENT_SOURCE_KIND,
            "to_state": "prepared",
            "tool_binding_sha256": "c" * 64,
            "tool_name": "offline.echo",
            "transition_sha256": "1" * 64,
            "unknown_reason": None,
            "untrusted_fragment_byte_count": None,
            "untrusted_fragment_sha256": None,
            "upstream_session_id_sha256": None,
        }

    def test_schema7_tool_payload_keys_and_nullability_are_exact(self) -> None:
        prepared = self._prepared_tool_payload()
        prepared_json = canonicalize_tool_transition_event_payload(prepared)
        self.assertEqual(45, len(TOOL_TRANSITION_EVENT_PAYLOAD_KEYS))
        self.assertEqual(TOOL_TRANSITION_EVENT_PAYLOAD_KEYS, frozenset(prepared))
        self.assertEqual(
            prepared,
            json.loads(prepared_json),
        )

        dispatching = dict(prepared)
        dispatching.update(
            {
                "from_state": "prepared",
                "ordinal": 1,
                "reason": "dispatch_claimed",
                "to_state": "dispatching",
                "transition_sha256": "2" * 64,
            }
        )
        rejected = dict(dispatching)
        rejected.update(
            {
                "admission_id": None,
                "admission_sha256": None,
                "authorization_id": None,
                "authorization_sha256": None,
                "dispatch_proof": "not_sent",
                "failure_code": "invalid_tool",
                "outcome_digest_kind": "none",
                "outcome_schema_version": 1,
                "outcome_sha256": "5" * 64,
                "reason": "predispatch_rejected",
                "to_state": "rejected",
                "transition_sha256": "5" * 64,
            }
        )
        succeeded = dict(dispatching)
        succeeded.update(
            {
                "admission_id": None,
                "admission_sha256": None,
                "authorization_id": None,
                "authorization_sha256": None,
                "claim_authority_time_version": 3,
                "claim_effective_at": "2026-08-16T00:00:02.000000Z",
                "claim_high_water_after": "2026-08-16T00:00:02.000000Z",
                "claim_high_water_before": "2026-08-16T00:00:01.000000Z",
                "claim_source_now": "2026-08-16T00:00:02.000000Z",
                "complete_response_byte_count": 64,
                "complete_response_item_count": 1,
                "complete_response_sha256": "6" * 64,
                "dispatch_proof": "complete_result",
                "from_state": "dispatching",
                "ordinal": 2,
                "outcome_digest_kind": "normalized_result",
                "outcome_schema_version": 1,
                "outcome_sha256": "7" * 64,
                "reason": "result_succeeded",
                "result_schema_version": 1,
                "to_state": "succeeded",
                "transition_sha256": "8" * 64,
            }
        )

        expected_null_keys = (
            {
                "claim_authority_time_version",
                "claim_effective_at",
                "claim_high_water_after",
                "claim_high_water_before",
                "claim_source_now",
                "complete_response_byte_count",
                "complete_response_item_count",
                "complete_response_sha256",
                "dispatch_proof",
                "failure_code",
                "from_state",
                "http_status_class",
                "json_rpc_id_sha256",
                "outcome_digest_kind",
                "outcome_schema_version",
                "outcome_sha256",
                "protocol_code",
                "result_schema_version",
                "unknown_reason",
                "untrusted_fragment_byte_count",
                "untrusted_fragment_sha256",
                "upstream_session_id_sha256",
            },
            {
                "claim_authority_time_version",
                "claim_effective_at",
                "claim_high_water_after",
                "claim_high_water_before",
                "claim_source_now",
                "complete_response_byte_count",
                "complete_response_item_count",
                "complete_response_sha256",
                "dispatch_proof",
                "failure_code",
                "http_status_class",
                "json_rpc_id_sha256",
                "outcome_digest_kind",
                "outcome_schema_version",
                "outcome_sha256",
                "protocol_code",
                "result_schema_version",
                "unknown_reason",
                "untrusted_fragment_byte_count",
                "untrusted_fragment_sha256",
                "upstream_session_id_sha256",
            },
            {
                "admission_id",
                "admission_sha256",
                "authorization_id",
                "authorization_sha256",
                "claim_authority_time_version",
                "claim_effective_at",
                "claim_high_water_after",
                "claim_high_water_before",
                "claim_source_now",
                "complete_response_byte_count",
                "complete_response_item_count",
                "complete_response_sha256",
                "http_status_class",
                "json_rpc_id_sha256",
                "protocol_code",
                "result_schema_version",
                "unknown_reason",
                "untrusted_fragment_byte_count",
                "untrusted_fragment_sha256",
                "upstream_session_id_sha256",
            },
            {
                "admission_id",
                "admission_sha256",
                "authorization_id",
                "authorization_sha256",
                "failure_code",
                "http_status_class",
                "json_rpc_id_sha256",
                "protocol_code",
                "unknown_reason",
                "untrusted_fragment_byte_count",
                "untrusted_fragment_sha256",
                "upstream_session_id_sha256",
            },
        )
        for payload, null_keys in zip(
            (prepared, dispatching, rejected, succeeded), expected_null_keys
        ):
            with self.subTest(to_state=payload["to_state"]):
                canonicalize_tool_transition_event_payload(payload)
                self.assertEqual(
                    null_keys,
                    {key for key, value in payload.items() if value is None},
                )

    def test_schema7_tool_payload_rejects_noncanonical_matrix_variants(self) -> None:
        base = self._prepared_tool_payload()
        variants: list[dict[str, object]] = []

        missing_key = dict(base)
        missing_key.pop("transition_sha256")
        variants.append(missing_key)
        extra_key = dict(base)
        extra_key["catalog_sha256"] = "9" * 64
        variants.append(extra_key)
        half_authorization = dict(base)
        half_authorization["authorization_sha256"] = None
        variants.append(half_authorization)
        nonterminal_outcome = dict(base)
        nonterminal_outcome["outcome_sha256"] = "9" * 64
        variants.append(nonterminal_outcome)
        crossed_result_proof = dict(base)
        crossed_result_proof.update(
            {
                "admission_id": None,
                "admission_sha256": None,
                "authorization_id": None,
                "authorization_sha256": None,
                "claim_authority_time_version": 2,
                "claim_effective_at": "2026-08-16T00:00:02.000000Z",
                "claim_high_water_after": "2026-08-16T00:00:02.000000Z",
                "claim_high_water_before": "2026-08-16T00:00:01.000000Z",
                "claim_source_now": "2026-08-16T00:00:02.000000Z",
                "complete_response_byte_count": 8,
                "complete_response_item_count": 1,
                "complete_response_sha256": "8" * 64,
                "dispatch_proof": "complete_session_terminal",
                "from_state": "dispatching",
                "ordinal": 2,
                "outcome_digest_kind": "normalized_result",
                "outcome_schema_version": 1,
                "outcome_sha256": "9" * 64,
                "reason": "result_succeeded",
                "result_schema_version": 1,
                "to_state": "succeeded",
            }
        )
        variants.append(crossed_result_proof)
        incomplete_claim_time = dict(crossed_result_proof)
        incomplete_claim_time["dispatch_proof"] = "complete_result"
        incomplete_claim_time["claim_source_now"] = None
        variants.append(incomplete_claim_time)

        for index, payload in enumerate(variants):
            with self.subTest(index=index):
                with self.assertRaises(ValidationError):
                    canonicalize_tool_transition_event_payload(payload)

    def test_tool_transition_event_parent_chain_is_exact(self) -> None:
        invocation_id = "11111111-1111-4111-8111-111111111111"
        task_id = "22222222-2222-4222-8222-222222222222"
        prepared_event_id = "33333333-3333-4333-8333-333333333333"
        dispatch_event_id = "44444444-4444-4444-8444-444444444444"
        prepared_values = {
            "transition_id": "55555555-5555-4555-8555-555555555555",
            "invocation_id": invocation_id,
            "operation_task_id": task_id,
            "ordinal": 0,
            "from_state": None,
            "to_state": ToolInvocationState.PREPARED,
            "reason": ToolTransitionReason.INVOCATION_PREPARED,
            "dispatch_proof": None,
            "authorization_id": "66666666-6666-4666-8666-666666666666",
            "authorization_sha256": "6" * 64,
            "admission_id": "77777777-7777-4777-8777-777777777777",
            "admission_sha256": "7" * 64,
            "occurred_at": "2026-08-16T00:00:00.000000Z",
            "claim_source_now": None,
            "claim_high_water_before": None,
            "claim_effective_at": None,
            "claim_high_water_after": None,
            "claim_authority_time_version": None,
            "actor": "test-suite",
            "trace_id": "trace-tool-parent-chain",
            "previous_transition_sha256": None,
            "outcome_sha256": None,
        }
        prepared = ToolTransition(
            transition_schema_version=1,
            **prepared_values,
            harness_event_id=prepared_event_id,
            parent_event_id=None,
            transition_sha256=tool_transition_sha256(**prepared_values),
        )
        dispatch_values = {
            **prepared_values,
            "transition_id": "88888888-8888-4888-8888-888888888888",
            "ordinal": 1,
            "from_state": ToolInvocationState.PREPARED,
            "to_state": ToolInvocationState.DISPATCHING,
            "reason": ToolTransitionReason.DISPATCH_CLAIMED,
            "authorization_id": "99999999-9999-4999-8999-999999999999",
            "authorization_sha256": "9" * 64,
            "admission_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "admission_sha256": "a" * 64,
            "occurred_at": "2026-08-16T00:00:01.000000Z",
            "previous_transition_sha256": prepared.transition_sha256,
        }
        dispatch = ToolTransition(
            transition_schema_version=1,
            **dispatch_values,
            harness_event_id=dispatch_event_id,
            parent_event_id=prepared.harness_event_id,
            transition_sha256=tool_transition_sha256(**dispatch_values),
        )
        self.assertIsNone(prepared.parent_event_id)
        self.assertEqual(prepared.harness_event_id, dispatch.parent_event_id)

        with self.assertRaises(ValidationError):
            ToolTransition(
                transition_schema_version=1,
                **prepared_values,
                harness_event_id=prepared_event_id,
                parent_event_id=dispatch_event_id,
                transition_sha256=prepared.transition_sha256,
            )
        with self.assertRaises(ValidationError):
            ToolTransition(
                transition_schema_version=1,
                **dispatch_values,
                harness_event_id=dispatch_event_id,
                parent_event_id=None,
                transition_sha256=dispatch.transition_sha256,
            )

    def test_public_append_rejects_all_storage_owned_schema7_events(self) -> None:
        before = self.events.query_events(task_id=self.task_one.task_id, limit=100)
        for event_type in sorted(SCHEMA7_RESERVED_EVENT_TYPES):
            with self.subTest(event_type=event_type):
                with self.assertRaisesRegex(ValidationError, "storage-owned"):
                    self.events.append_event(
                        self.task_one.task_id,
                        event_type,
                        actor="test-suite",
                        trace_id="trace-forged-schema7-event",
                        payload={"forged": True},
                    )
        after = self.events.query_events(task_id=self.task_one.task_id, limit=100)
        self.assertEqual(before, after)

    def test_event_history_has_no_mutation_api_and_database_triggers_reject_it(self) -> None:
        self.assertFalse(hasattr(self.events, "update_event"))
        self.assertFalse(hasattr(self.events, "delete_event"))
        existing = self.events.query_events(task_id=self.task_one.task_id)[0]
        self.storage.close()

        with closing(sqlite3.connect(self.database_path)) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE harness_events SET actor = ? WHERE event_id = ?",
                    ("changed", existing.event_id),
                )
            connection.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "DELETE FROM harness_events WHERE event_id = ?",
                    (existing.event_id,),
                )


if __name__ == "__main__":
    unittest.main()
