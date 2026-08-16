from __future__ import annotations

import unittest

from harness_gateway.core.contracts import (
    MAX_TOOL_ARGUMENT_BYTES,
    MAX_TOOL_ARGUMENT_DEPTH,
    MAX_TOOL_ARGUMENT_KEYS,
    MAX_TOOL_ARGUMENT_VALUES,
    ValidationError,
)
from harness_gateway.ingress.contracts import (
    INGRESS_ENVELOPE_DEPTH_ALLOWANCE,
    INGRESS_ENVELOPE_KEY_ALLOWANCE,
    INGRESS_ENVELOPE_VALUE_ALLOWANCE,
    MAX_INGRESS_AUTH_SECONDS,
    MAX_INGRESS_BODY_BYTES,
    MAX_INGRESS_ENVELOPE_BYTES,
    MAX_INGRESS_JSON_DEPTH,
    MAX_INGRESS_JSON_KEYS,
    MAX_INGRESS_JSON_VALUES,
    IngressAuthentication,
    IngressDeploymentConfig,
    IngressError,
    IngressFailureCode,
    IngressIdentity,
    IngressTokenObservation,
    build_bearer_challenge,
)


TASK_ID = "00000000-0000-4000-8000-000000000001"
LETTER_TASK_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _config(**overrides: object) -> IngressDeploymentConfig:
    values: dict[str, object] = {
        "issuer": "https://auth.example.test/issuer",
        "introspection_uri": "https://auth.example.test/oauth/introspect",
        "audience": "https://gateway.example.test/mcp",
        "client_id": "chatgpt-client",
        "project_id": "project-alpha",
    }
    values.update(overrides)
    return IngressDeploymentConfig(**values)


class IngressContractTests(unittest.TestCase):
    def test_frozen_ingress_envelope_covers_one_maximal_tool_argument(self) -> None:
        self.assertGreaterEqual(
            MAX_INGRESS_BODY_BYTES,
            MAX_TOOL_ARGUMENT_BYTES + MAX_INGRESS_ENVELOPE_BYTES,
        )
        self.assertGreaterEqual(
            MAX_INGRESS_JSON_DEPTH,
            MAX_TOOL_ARGUMENT_DEPTH + INGRESS_ENVELOPE_DEPTH_ALLOWANCE,
        )
        self.assertGreaterEqual(
            MAX_INGRESS_JSON_VALUES,
            MAX_TOOL_ARGUMENT_VALUES + INGRESS_ENVELOPE_VALUE_ALLOWANCE,
        )
        self.assertGreaterEqual(
            MAX_INGRESS_JSON_KEYS,
            MAX_TOOL_ARGUMENT_KEYS + INGRESS_ENVELOPE_KEY_ALLOWANCE,
        )

    def test_deployment_config_is_bounded_and_derives_exact_metadata(self) -> None:
        config = _config()
        self.assertEqual(
            "https://gateway.example.test/.well-known/oauth-protected-resource/mcp",
            config.resource_metadata_uri,
        )
        self.assertEqual(
            {
                "authorization_servers": ["https://auth.example.test/issuer"],
                "bearer_methods_supported": ["header"],
                "resource": "https://gateway.example.test/mcp",
                "scopes_supported": ["coding.read", "harness.read"],
            },
            config.protected_resource_metadata,
        )
        self.assertEqual(MAX_INGRESS_AUTH_SECONDS, config.auth_timeout_seconds)

        for overrides in (
            {"issuer": "http://auth.example.test/issuer"},
            {"audience": "https://gateway.example.test/"},
            {"audience": "https://gateway.example.test/mcp?tenant=a"},
            {"client_id": "x" * 257},
            {"clock_skew_seconds": 31},
            {"maximum_token_lifetime_seconds": 901},
            {"auth_timeout_seconds": 6},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValidationError):
                    _config(**overrides)

    def test_identity_contains_only_stable_non_authorizing_facts(self) -> None:
        identity = IngressIdentity(
            issuer="https://auth.example.test/issuer",
            audience="https://gateway.example.test/mcp",
            client_id="chatgpt-client",
            project_id="project-alpha",
            subject="user-123",
        )
        self.assertEqual(
            {
                "audience": "https://gateway.example.test/mcp",
                "client_id": "chatgpt-client",
                "identity_schema_version": 1,
                "issuer": "https://auth.example.test/issuer",
                "project_id": "project-alpha",
                "subject": "user-123",
            },
            identity.canonical_value,
        )
        decomposed = "e\u0301"
        self.assertEqual(
            decomposed,
            IngressIdentity(
                issuer="https://auth.example.test/issuer",
                audience="https://gateway.example.test/mcp",
                client_id="chatgpt-client",
                project_id="project-alpha",
                subject=decomposed,
            ).subject,
        )

    def test_token_observation_is_ephemeral_sorted_and_only_narrows(self) -> None:
        observation = IngressTokenObservation(
            token_id="token-secret-id",
            issued_at=1_000,
            not_before=1_000,
            expires_at=1_900,
            current_oauth_scopes=("coding.read", "harness.read"),
            current_task_scope_ids=(TASK_ID,),
        )
        self.assertNotIn("token-secret-id", repr(observation))
        self.assertTrue(
            observation.narrows_to(
                required_scopes=("coding.read",), operation_task_id=TASK_ID
            )
        )
        self.assertFalse(
            observation.narrows_to(
                required_scopes=("coding.read",),
                operation_task_id="00000000-0000-4000-8000-000000000002",
            )
        )
        with self.assertRaises(ValidationError):
            IngressTokenObservation(
                token_id="jti",
                issued_at=1_000,
                not_before=1_000,
                expires_at=1_901,
                current_oauth_scopes=("harness.read", "coding.read"),
                current_task_scope_ids=(TASK_ID,),
            )

    def test_authentication_confinement_has_finite_forbidden_failure(self) -> None:
        identity = IngressIdentity(
            issuer="https://auth.example.test/issuer",
            audience="https://gateway.example.test/mcp",
            client_id="chatgpt-client",
            project_id="project-alpha",
            subject="user-123",
        )
        observation = IngressTokenObservation(
            token_id="jti",
            issued_at=1_000,
            not_before=1_000,
            expires_at=1_900,
            current_oauth_scopes=("harness.read",),
            current_task_scope_ids=(TASK_ID,),
        )
        authentication = IngressAuthentication(identity, observation)
        with self.assertRaises(IngressError) as caught:
            authentication.require_confinement(
                required_scopes=("coding.read",), operation_task_id=TASK_ID
            )
        self.assertIs(IngressFailureCode.FORBIDDEN, caught.exception.code)
        self.assertEqual(403, caught.exception.http_status)

    def test_challenges_are_deterministic_and_secret_free(self) -> None:
        config = _config()
        metadata = (
            "https://gateway.example.test/"
            ".well-known/oauth-protected-resource/mcp"
        )
        self.assertEqual(
            f'Bearer resource_metadata="{metadata}", scope="coding.read"',
            build_bearer_challenge(config, ("coding.read",)),
        )
        self.assertEqual(
            f'Bearer resource_metadata="{metadata}", '
            'error="insufficient_scope", scope="harness.read"',
            build_bearer_challenge(
                config, ("harness.read",), insufficient_scope=True
            ),
        )


if __name__ == "__main__":
    unittest.main()
