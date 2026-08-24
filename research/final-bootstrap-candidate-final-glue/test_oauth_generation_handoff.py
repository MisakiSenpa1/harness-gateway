"""Regression coverage for task-generation OAuth refresh migration."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from candidate_oauth_reauth import (
    CandidateOAuthTokenGrantInvalid,
    CandidateOAuthTokenStoreUnavailable,
    CandidatePersistentDownstreamTokenStore,
)


class OAuthGenerationHandoffTests(unittest.TestCase):
    def test_refresh_rotation_keeps_prior_access_until_its_bounded_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "gateway.sqlite3"
            counter = 0
            now = 1_800_000_000

            def opaque(prefix: str) -> str:
                nonlocal counter
                counter += 1
                return prefix + ("x" * 48) + str(counter)

            def digest(value: str) -> str:
                return hashlib.sha256(value.encode("ascii")).hexdigest()

            def clock() -> float:
                return float(now)

            store = CandidatePersistentDownstreamTokenStore(
                database,
                client_id="fixed-client",
                issuer="https://harness.example",
                audience="https://harness.example/mcp",
                project_id="project-a",
                task_id="11111111-1111-4111-8111-111111111111",
                subject="chatgpt",
                opaque=opaque,
                token_digest=digest,
                clock=clock,
                access_seconds=60,
            )
            issued = store.issue(("coding.read", "harness.read"), refreshable=True)
            rotated = store.rotate(
                issued["refresh_token"], ("coding.read", "harness.read")
            )

            self.assertEqual(issued["refresh_token"], rotated["refresh_token"])
            self.assertTrue(store.introspect(issued["access_token"])["active"])
            self.assertTrue(store.introspect(rotated["access_token"])["active"])

            now += 30
            repeated = store.rotate(
                issued["refresh_token"], ("coding.read", "harness.read")
            )
            self.assertEqual(issued["refresh_token"], repeated["refresh_token"])
            self.assertTrue(store.introspect(repeated["access_token"])["active"])

            now += 31
            self.assertEqual({"active": False}, store.introspect(issued["access_token"]))

    def test_legacy_refresh_migrates_to_project_binding_across_future_tasks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "gateway.sqlite3"
            counter = 0

            def opaque(prefix: str) -> str:
                nonlocal counter
                counter += 1
                return prefix + ("x" * 48) + str(counter)

            def digest(value: str) -> str:
                return hashlib.sha256(value.encode("ascii")).hexdigest()

            common = {
                "client_id": "fixed-client",
                "issuer": "https://harness.example",
                "audience": "https://harness.example/mcp",
                "project_id": "project-a",
                "subject": "chatgpt",
                "opaque": opaque,
                "token_digest": digest,
            }
            legacy_task = "11111111-1111-4111-8111-111111111111"
            successor_task = "22222222-2222-4222-8222-222222222222"
            future_task = "33333333-3333-4333-8333-333333333333"
            seed = CandidatePersistentDownstreamTokenStore(
                database, task_id=legacy_task, **common
            )
            issued = seed.issue(("coding.read", "harness.read"), refreshable=True)
            legacy_binding = seed._legacy_binding_sha256(legacy_task)

            with sqlite3.connect(database) as connection:
                connection.row_factory = sqlite3.Row
                rows = connection.execute(
                    "SELECT * FROM gateway_candidate_final_downstream_oauth_tokens"
                ).fetchall()
                for row in rows:
                    scopes = tuple(json.loads(str(row["scopes_json"])))
                    record_sha256 = seed._record_digest(
                        token_digest=str(row["token_digest"]),
                        token_kind=str(row["token_kind"]),
                        client_id=str(row["client_id"]),
                        scopes=scopes,
                        issued_at=int(row["issued_at"]),
                        not_before=int(row["not_before"]),
                        expires_at=int(row["expires_at"]),
                        rotation_family_id=str(row["rotation_family_id"]),
                        family_expires_at=int(row["family_expires_at"]),
                        related_access_digest=(
                            None
                            if row["related_access_digest"] is None
                            else str(row["related_access_digest"])
                        ),
                        token_id=(
                            None if row["token_id"] is None else str(row["token_id"])
                        ),
                        binding_sha256=legacy_binding,
                    )
                    connection.execute(
                        "UPDATE gateway_candidate_final_downstream_oauth_tokens "
                        "SET binding_sha256 = ?, record_sha256 = ? WHERE token_digest = ?",
                        (legacy_binding, record_sha256, str(row["token_digest"])),
                    )

            successor = CandidatePersistentDownstreamTokenStore(
                database,
                task_id=successor_task,
                legacy_task_ids=(
                    "lineage-1",
                    "lineage-2",
                    "lineage-3",
                    "lineage-4",
                    "lineage-5",
                    legacy_task,
                ),
                **common,
            )
            self.assertEqual({"active": False}, successor.introspect(issued["access_token"]))
            self.assertEqual(
                ("coding.read", "harness.read"),
                successor.refresh_scopes(issued["refresh_token"]),
            )
            migrated = successor.rotate(
                issued["refresh_token"], ("coding.read", "harness.read")
            )
            self.assertNotEqual(issued["refresh_token"], migrated["refresh_token"])
            with self.assertRaises(CandidateOAuthTokenGrantInvalid):
                successor.rotate(
                    issued["refresh_token"], ("coding.read", "harness.read")
                )
            active = successor.introspect(migrated["access_token"])
            self.assertTrue(active["active"])
            self.assertEqual([successor_task], active["task_ids"])

            future = CandidatePersistentDownstreamTokenStore(
                database, task_id=future_task, **common
            )
            future_active = future.introspect(migrated["access_token"])
            self.assertTrue(future_active["active"])
            self.assertEqual([future_task], future_active["task_ids"])
            self.assertEqual(
                ("coding.read", "harness.read"),
                future.refresh_scopes(migrated["refresh_token"]),
            )
            reused = future.rotate(
                migrated["refresh_token"], ("coding.read", "harness.read")
            )
            self.assertEqual(migrated["refresh_token"], reused["refresh_token"])

            with self.assertRaises(CandidateOAuthTokenStoreUnavailable):
                CandidatePersistentDownstreamTokenStore(
                    database,
                    task_id=future_task,
                    legacy_task_ids=(
                        "lineage-1",
                        "lineage-2",
                        "lineage-3",
                        "lineage-4",
                        "lineage-5",
                        legacy_task,
                        "lineage-overflow",
                    ),
                    **common,
                )

    def test_historical_used_project_refresh_remains_usable_for_old_window(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "gateway.sqlite3"
            counter = 0

            def opaque(prefix: str) -> str:
                nonlocal counter
                counter += 1
                return prefix + ("y" * 48) + str(counter)

            def digest(value: str) -> str:
                return hashlib.sha256(value.encode("ascii")).hexdigest()

            common = {
                "client_id": "fixed-client",
                "issuer": "https://harness.example",
                "audience": "https://harness.example/mcp",
                "project_id": "project-a",
                "task_id": "44444444-4444-4444-8444-444444444444",
                "subject": "chatgpt",
                "opaque": opaque,
                "token_digest": digest,
            }
            store = CandidatePersistentDownstreamTokenStore(database, **common)
            issued = store.issue(("coding.read", "harness.read"), refreshable=True)
            refresh_digest = digest(issued["refresh_token"])
            with sqlite3.connect(database) as connection:
                connection.execute(
                    "UPDATE gateway_candidate_final_downstream_oauth_tokens "
                    "SET used_at = 1 WHERE token_digest = ? AND token_kind = 'refresh'",
                    (refresh_digest,),
                )
            self.assertEqual(
                ("coding.read", "harness.read"),
                store.refresh_scopes(issued["refresh_token"]),
            )
            recovered = store.rotate(
                issued["refresh_token"], ("coding.read", "harness.read")
            )
            self.assertEqual(issued["refresh_token"], recovered["refresh_token"])
            self.assertTrue(store.introspect(recovered["access_token"])["active"])


if __name__ == "__main__":
    unittest.main()
