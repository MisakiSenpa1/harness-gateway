"""Regression coverage for task-generation OAuth refresh migration."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from candidate_oauth_reauth import (
    CANDIDATE_REFRESH_FAMILY_SECONDS,
    CandidateOAuthTokenGrantInvalid,
    CandidateOAuthTokenStoreUnavailable,
    CandidatePersistentDownstreamTokenStore,
)


class OAuthGenerationHandoffTests(unittest.TestCase):
    def test_project_refresh_family_is_ninety_days_and_old_family_extends_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "gateway.sqlite3"
            counter = 0
            now = 1_800_000_000

            def opaque(prefix: str) -> str:
                nonlocal counter
                counter += 1
                return prefix + ("z" * 48) + str(counter)

            def digest(value: str) -> str:
                return hashlib.sha256(value.encode("ascii")).hexdigest()

            def clock() -> float:
                return float(now)

            common = {
                "client_id": "fixed-client",
                "issuer": "https://harness.example",
                "audience": "https://harness.example/mcp",
                "project_id": "project-a",
                "task_id": "10101010-1010-4010-8010-101010101010",
                "subject": "chatgpt",
                "opaque": opaque,
                "token_digest": digest,
                "clock": clock,
            }
            self.assertEqual(90 * 86_400, CANDIDATE_REFRESH_FAMILY_SECONDS)
            old_store = CandidatePersistentDownstreamTokenStore(
                database, refresh_family_seconds=14 * 86_400, **common
            )
            issued = old_store.issue(("coding.read", "harness.read"), refreshable=True)
            refresh_digest = digest(issued["refresh_token"])

            with sqlite3.connect(database) as connection:
                old_expiry = int(
                    connection.execute(
                        "SELECT family_expires_at FROM "
                        "gateway_candidate_final_downstream_oauth_tokens "
                        "WHERE token_digest = ?",
                        (refresh_digest,),
                    ).fetchone()[0]
                )
            self.assertEqual(now + 14 * 86_400, old_expiry)

            upgraded = CandidatePersistentDownstreamTokenStore(database, **common)
            now += 86_400
            rotated = upgraded.rotate(
                issued["refresh_token"], ("coding.read", "harness.read")
            )
            self.assertEqual(issued["refresh_token"], rotated["refresh_token"])
            expected_expiry = 1_800_000_000 + 90 * 86_400
            with sqlite3.connect(database) as connection:
                extended_expiry = int(
                    connection.execute(
                        "SELECT family_expires_at FROM "
                        "gateway_candidate_final_downstream_oauth_tokens "
                        "WHERE token_digest = ?",
                        (refresh_digest,),
                    ).fetchone()[0]
                )
            self.assertEqual(expected_expiry, extended_expiry)

            now += 10 * 86_400
            upgraded.rotate(issued["refresh_token"], ("coding.read", "harness.read"))
            with sqlite3.connect(database) as connection:
                repeated_expiry = int(
                    connection.execute(
                        "SELECT family_expires_at FROM "
                        "gateway_candidate_final_downstream_oauth_tokens "
                        "WHERE token_digest = ?",
                        (refresh_digest,),
                    ).fetchone()[0]
                )
            self.assertEqual(expected_expiry, repeated_expiry)

            with self.assertRaises(CandidateOAuthTokenStoreUnavailable):
                CandidatePersistentDownstreamTokenStore(
                    database, refresh_family_seconds=91 * 86_400, **common
                )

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

    def test_used_legacy_immediate_predecessor_replays_once_then_revokes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "gateway.sqlite3"
            counter = 0
            now = 1_800_000_000

            def opaque(prefix: str) -> str:
                nonlocal counter
                counter += 1
                return prefix + ("z" * 48) + str(counter)

            def digest(value: str) -> str:
                return hashlib.sha256(value.encode("ascii")).hexdigest()

            def clock() -> float:
                return float(now)

            common = {
                "client_id": "fixed-client",
                "issuer": "https://harness.example",
                "audience": "https://harness.example/mcp",
                "project_id": "project-a",
                "subject": "chatgpt",
                "opaque": opaque,
                "token_digest": digest,
                "clock": clock,
            }
            legacy_task = "legacy-window-task"
            seed = CandidatePersistentDownstreamTokenStore(
                database, task_id=legacy_task, **common
            )
            issued = seed.issue(("coding.read", "harness.read"), refreshable=True)
            prior_digest = digest(issued["refresh_token"])
            successor_refresh = "legacy-successor-refresh"
            successor_digest = digest(successor_refresh)
            legacy_binding = seed._legacy_binding_sha256(legacy_task)

            with sqlite3.connect(database) as connection:
                connection.row_factory = sqlite3.Row
                prior = connection.execute(
                    "SELECT * FROM gateway_candidate_final_downstream_oauth_tokens "
                    "WHERE token_digest = ? AND token_kind = 'refresh'",
                    (prior_digest,),
                ).fetchone()
                self.assertIsNotNone(prior)
                assert prior is not None
                scopes = tuple(json.loads(str(prior["scopes_json"])))
                used_at = int(prior["issued_at"])
                prior_record_sha256 = seed._record_digest(
                    token_digest=prior_digest,
                    token_kind="refresh",
                    client_id=str(prior["client_id"]),
                    scopes=scopes,
                    issued_at=int(prior["issued_at"]),
                    not_before=int(prior["not_before"]),
                    expires_at=int(prior["expires_at"]),
                    rotation_family_id=str(prior["rotation_family_id"]),
                    family_expires_at=int(prior["family_expires_at"]),
                    related_access_digest=(
                        None
                        if prior["related_access_digest"] is None
                        else str(prior["related_access_digest"])
                    ),
                    token_id=None,
                    binding_sha256=legacy_binding,
                )
                successor_record_sha256 = seed._record_digest(
                    token_digest=successor_digest,
                    token_kind="refresh",
                    client_id=str(prior["client_id"]),
                    scopes=scopes,
                    issued_at=used_at,
                    not_before=used_at,
                    expires_at=int(prior["expires_at"]),
                    rotation_family_id=str(prior["rotation_family_id"]),
                    family_expires_at=int(prior["family_expires_at"]),
                    related_access_digest=None,
                    token_id=None,
                    binding_sha256=legacy_binding,
                )
                connection.execute(
                    "UPDATE gateway_candidate_final_downstream_oauth_tokens "
                    "SET binding_sha256 = ?, record_sha256 = ?, used_at = ? "
                    "WHERE token_digest = ?",
                    (legacy_binding, prior_record_sha256, used_at, prior_digest),
                )
                connection.execute(
                    "INSERT INTO gateway_candidate_final_downstream_oauth_tokens "
                    "(token_schema_version, token_digest, token_kind, client_id, "
                    "scopes_json, issued_at, not_before, expires_at, "
                    "rotation_family_id, family_expires_at, related_access_digest, "
                    "used_at, revoked_at, token_id, binding_sha256, record_sha256) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        1,
                        successor_digest,
                        "refresh",
                        str(prior["client_id"]),
                        str(prior["scopes_json"]),
                        used_at,
                        used_at,
                        int(prior["expires_at"]),
                        str(prior["rotation_family_id"]),
                        int(prior["family_expires_at"]),
                        None,
                        None,
                        None,
                        None,
                        legacy_binding,
                        successor_record_sha256,
                    ),
                )

            successor = CandidatePersistentDownstreamTokenStore(
                database,
                task_id="successor-task",
                legacy_task_ids=(legacy_task,),
                **common,
            )
            self.assertEqual(
                ("coding.read", "harness.read"),
                successor.refresh_scopes(issued["refresh_token"]),
            )
            migrated = successor.rotate(
                issued["refresh_token"], ("coding.read", "harness.read")
            )
            self.assertNotEqual(issued["refresh_token"], migrated["refresh_token"])
            with sqlite3.connect(database) as connection:
                revoked_at = connection.execute(
                    "SELECT revoked_at FROM gateway_candidate_final_downstream_oauth_tokens "
                    "WHERE token_digest = ?",
                    (prior_digest,),
                ).fetchone()[0]
                successor_used_at = connection.execute(
                    "SELECT used_at FROM gateway_candidate_final_downstream_oauth_tokens "
                    "WHERE token_digest = ?",
                    (successor_digest,),
                ).fetchone()[0]
            self.assertIsNotNone(revoked_at)
            self.assertIsNone(successor_used_at)
            with self.assertRaises(CandidateOAuthTokenGrantInvalid):
                successor.rotate(
                    issued["refresh_token"], ("coding.read", "harness.read")
                )

    def test_capacity_prunes_expired_access_before_refresh_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "gateway.sqlite3"
            counter = 0
            now = 1_800_000_000

            def opaque(prefix: str) -> str:
                nonlocal counter
                counter += 1
                return prefix + f"{counter:064x}"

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
                task_id="capacity-task",
                subject="chatgpt",
                opaque=opaque,
                token_digest=digest,
                clock=clock,
                access_seconds=600,
            )
            first = None
            for _index in range(255):
                issued = store.issue(("coding.read",), refreshable=True)
                if first is None:
                    first = issued
            store.issue(("coding.read",), refreshable=False)
            store.issue(("coding.read",), refreshable=False)
            with sqlite3.connect(database) as connection:
                self.assertEqual(
                    512,
                    connection.execute(
                        "SELECT COUNT(*) FROM gateway_candidate_final_downstream_oauth_tokens"
                    ).fetchone()[0],
                )

            assert first is not None
            now += 601
            rotated = store.rotate(first["refresh_token"], ("coding.read",))
            self.assertEqual(first["refresh_token"], rotated["refresh_token"])
            with sqlite3.connect(database) as connection:
                total = connection.execute(
                    "SELECT COUNT(*) FROM gateway_candidate_final_downstream_oauth_tokens"
                ).fetchone()[0]
                expired_access = connection.execute(
                    "SELECT COUNT(*) FROM gateway_candidate_final_downstream_oauth_tokens "
                    "WHERE token_kind = 'access' AND expires_at <= ?",
                    (now,),
                ).fetchone()[0]
                refresh_count = connection.execute(
                    "SELECT COUNT(*) FROM gateway_candidate_final_downstream_oauth_tokens "
                    "WHERE token_kind = 'refresh'"
                ).fetchone()[0]
            self.assertLess(total, 512)
            self.assertEqual(0, expired_access)
            self.assertEqual(255, refresh_count)


if __name__ == "__main__":
    unittest.main()
