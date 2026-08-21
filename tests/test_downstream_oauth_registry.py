from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.ingress import (
    DOWNSTREAM_OAUTH_REGISTRY_SCHEMA_VERSION,
    DownstreamOAuthClientRegistration,
    DownstreamOAuthRegistry,
    DownstreamOAuthRegistryValidationError,
)
from harness_gateway.storage import SQLiteStorage


CLIENT_ID = "harness-gateway-chatgpt-e3"
CHATGPT_REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
LOOPBACK_REDIRECT = "http://127.0.0.1:47123/callback"
UNREGISTERED_REDIRECT = "https://chatgpt.com/not-registered"
CREATED_AT = 1_785_000_000
# The real DCR diagnostic intentionally retained only the client-name UTF-8
# length.  This non-secret placeholder preserves that observed seven-byte
# metadata shape without retaining the real client display label.
CAPTURED_DCR_CLIENT_NAME = "Display"


def _registration(
    *,
    redirects: tuple[str, ...] = (CHATGPT_REDIRECT,),
    client_name: str = "ChatGPT Developer Mode",
) -> DownstreamOAuthClientRegistration:
    return DownstreamOAuthClientRegistration(
        client_id=CLIENT_ID,
        redirect_uris=redirects,
        grant_types=("authorization_code", "refresh_token"),
        response_types=("code",),
        token_endpoint_auth_method="none",
        client_name=client_name,
        created_at=CREATED_AT,
    )


class DownstreamOAuthRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "gateway.sqlite3"

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_register_restart_and_exact_redirect_admission(self) -> None:
        with DownstreamOAuthRegistry(self.database_path) as first:
            stored = first.register(_registration())
            self.assertEqual(CLIENT_ID, stored.client_id)
            self.assertEqual((CHATGPT_REDIRECT,), stored.redirect_uris)
            self.assertTrue(first.is_registered_redirect(CLIENT_ID, CHATGPT_REDIRECT))
            self.assertFalse(
                first.is_registered_redirect(CLIENT_ID, UNREGISTERED_REDIRECT)
            )

        # A Gateway process recreation uses the same DB but has no in-memory
        # registration state.  The previously registered URI remains exact.
        with DownstreamOAuthRegistry(self.database_path) as restarted:
            restored = restarted.get(CLIENT_ID)
            self.assertIsNotNone(restored)
            assert restored is not None
            self.assertEqual(CLIENT_ID, restored.client_id)
            self.assertEqual((CHATGPT_REDIRECT,), restored.redirect_uris)
            self.assertEqual(
                ("authorization_code", "refresh_token"), restored.grant_types
            )
            self.assertEqual(("code",), restored.response_types)
            self.assertEqual("none", restored.token_endpoint_auth_method)
            self.assertEqual("ChatGPT Developer Mode", restored.client_name)
            self.assertEqual(CREATED_AT, restored.created_at)
            self.assertTrue(
                restarted.is_registered_redirect(CLIENT_ID, CHATGPT_REDIRECT)
            )
            self.assertFalse(
                restarted.is_registered_redirect(CLIENT_ID, UNREGISTERED_REDIRECT)
            )
            self.assertFalse(
                restarted.is_registered_redirect("other-client", CHATGPT_REDIRECT)
            )

    def test_captured_dcr_shape_refreshes_display_name_and_persists_restart(
        self,
    ) -> None:
        self.assertEqual(7, len(CAPTURED_DCR_CLIENT_NAME.encode("utf-8")))
        with DownstreamOAuthRegistry(self.database_path) as registry:
            registry.register(_registration())
            stored = registry.register(
                _registration(
                    redirects=(LOOPBACK_REDIRECT,),
                    client_name=CAPTURED_DCR_CLIENT_NAME,
                )
            )
            self.assertEqual(
                tuple(sorted((CHATGPT_REDIRECT, LOOPBACK_REDIRECT))),
                stored.redirect_uris,
            )
            self.assertEqual(CAPTURED_DCR_CLIENT_NAME, stored.client_name)
            self.assertEqual(CREATED_AT, stored.created_at)
            self.assertEqual(
                ("authorization_code", "refresh_token"), stored.grant_types
            )
            self.assertEqual(("code",), stored.response_types)
            self.assertEqual("none", stored.token_endpoint_auth_method)
            self.assertTrue(
                registry.is_registered_redirect(CLIENT_ID, CHATGPT_REDIRECT)
            )
            self.assertTrue(
                registry.is_registered_redirect(CLIENT_ID, LOOPBACK_REDIRECT)
            )

        with DownstreamOAuthRegistry(self.database_path) as restarted:
            restored = restarted.get(CLIENT_ID)
            self.assertIsNotNone(restored)
            assert restored is not None
            self.assertEqual(CAPTURED_DCR_CLIENT_NAME, restored.client_name)
            self.assertEqual(CREATED_AT, restored.created_at)
            self.assertEqual(
                tuple(sorted((CHATGPT_REDIRECT, LOOPBACK_REDIRECT))),
                restored.redirect_uris,
            )
            self.assertTrue(
                restarted.is_registered_redirect(CLIENT_ID, CHATGPT_REDIRECT)
            )
            self.assertFalse(
                restarted.is_registered_redirect(CLIENT_ID, UNREGISTERED_REDIRECT)
            )

    def test_repeated_valid_registrations_accumulate_beyond_one_dcr_request(
        self,
    ) -> None:
        """The durable per-client limit is independent of an eight-URI DCR request."""
        with DownstreamOAuthRegistry(self.database_path) as registry:
            registry.register(
                _registration(
                    redirects=tuple(
                        f"https://chatgpt.com/callback-{index}" for index in range(8)
                    )
                )
            )
            stored = registry.register(
                _registration(redirects=("https://chatgpt.com/callback-8",))
            )
            self.assertEqual(9, len(stored.redirect_uris))
            self.assertTrue(
                registry.is_registered_redirect(
                    CLIENT_ID, "https://chatgpt.com/callback-8"
                )
            )

    def test_invalid_registration_fails_before_a_durable_row_is_written(self) -> None:
        with self.assertRaises(DownstreamOAuthRegistryValidationError):
            _registration(redirects=("https://chatgpt.com/callback#fragment",))

        with DownstreamOAuthRegistry(self.database_path) as registry:
            self.assertIsNone(registry.get(CLIENT_ID))
            self.assertFalse(
                registry.is_registered_redirect(CLIENT_ID, CHATGPT_REDIRECT)
            )

    def test_registry_coexists_with_existing_schema9_gateway_storage(self) -> None:
        with SQLiteStorage(self.database_path) as storage:
            storage.initialize()
            self.assertEqual(9, storage.schema_version())

        with DownstreamOAuthRegistry(self.database_path) as registry:
            registry.register(_registration())

        with SQLiteStorage(self.database_path) as reopened:
            reopened.initialize()
            self.assertEqual(9, reopened.schema_version())

        with closing(sqlite3.connect(self.database_path)) as connection:
            client_row = connection.execute(
                """
                SELECT registry_schema_version, client_id, redirect_uris_json,
                       grant_types_json,
                       response_types_json, token_endpoint_auth_method,
                       client_name, created_at, registration_sha256
                FROM gateway_downstream_oauth_client_registrations
                """
            ).fetchone()
        self.assertEqual(
            (
                DOWNSTREAM_OAUTH_REGISTRY_SCHEMA_VERSION,
                CLIENT_ID,
                '["https://chatgpt.com/connector_platform_oauth_redirect"]',
                '["authorization_code","refresh_token"]',
                '["code"]',
                "none",
                "ChatGPT Developer Mode",
                CREATED_AT,
                64,
            ),
            (
                client_row[0],
                client_row[1],
                client_row[2],
                client_row[3],
                client_row[4],
                client_row[5],
                client_row[6],
                client_row[7],
                len(client_row[8]),
            ),
        )

    def test_fresh_candidate_database_accepts_registry_before_core_initialization(
        self,
    ) -> None:
        # The copied candidate runtime constructs its OAuth broker before it
        # initializes the normal Gateway storage. The additive registry table
        # must not prevent the same fresh DB from later reaching schema 9.
        with DownstreamOAuthRegistry(self.database_path) as registry:
            registry.register(_registration())

        with SQLiteStorage(self.database_path) as storage:
            storage.initialize()
            self.assertEqual(9, storage.schema_version())

        with DownstreamOAuthRegistry(self.database_path) as restarted:
            self.assertTrue(
                restarted.is_registered_redirect(CLIENT_ID, CHATGPT_REDIRECT)
            )
            self.assertFalse(
                restarted.is_registered_redirect(CLIENT_ID, UNREGISTERED_REDIRECT)
            )


if __name__ == "__main__":
    unittest.main()
