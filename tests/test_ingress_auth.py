from __future__ import annotations

import json
import unittest

from harness_gateway.ingress import (
    IngressDeploymentConfig,
    IngressError,
    IngressFailureCode,
    RFC7662TokenVerifier,
)


TASK_ID = "00000000-0000-4000-8000-000000000001"
OTHER_TASK_ID = "00000000-0000-4000-8000-000000000002"
LETTER_TASK_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
NOW = 10_000


def _config() -> IngressDeploymentConfig:
    return IngressDeploymentConfig(
        issuer="https://auth.example.test/issuer",
        introspection_uri="https://auth.example.test/oauth/introspect",
        audience="https://gateway.example.test/mcp",
        client_id="chatgpt-client",
        project_id="project-alpha",
    )


def _claims(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "active": True,
        "iss": "https://auth.example.test/issuer",
        "aud": "https://gateway.example.test/mcp",
        "client_id": "chatgpt-client",
        "azp": "chatgpt-client",
        "project_id": "project-alpha",
        "sub": "user-123",
        "jti": "token-id-1",
        "iat": NOW - 300,
        "nbf": NOW - 300,
        "exp": NOW + 300,
        "scope": "harness.read coding.read",
        "task_ids": [TASK_ID],
    }
    values.update(overrides)
    return values


class _Introspector:
    def __init__(self, value: object) -> None:
        self.value = value
        self.calls: list[tuple[bytes, str, int]] = []

    def introspect(
        self,
        bearer_token: bytes,
        *,
        introspection_uri: str,
        timeout_seconds: int,
    ):
        self.calls.append((bearer_token, introspection_uri, timeout_seconds))
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


class RFC7662TokenVerifierTests(unittest.TestCase):
    def verifier(self, value: object) -> tuple[RFC7662TokenVerifier, _Introspector]:
        introspector = _Introspector(value)
        return (
            RFC7662TokenVerifier(
                config=_config(), introspector=introspector, clock=lambda: NOW
            ),
            introspector,
        )

    def test_bearer_is_opaque_and_every_call_is_freshly_introspected(self) -> None:
        verifier, introspector = self.verifier(_claims())
        bearer = b"header.claims.signature"
        first = verifier.verify(bearer)
        second = verifier.verify(bearer)

        self.assertEqual(
            [
                (bearer, "https://auth.example.test/oauth/introspect", 5),
                (bearer, "https://auth.example.test/oauth/introspect", 5),
            ],
            introspector.calls,
        )
        self.assertEqual(first.identity, second.identity)
        self.assertEqual("user-123", first.identity.subject)
        self.assertEqual(
            ("coding.read", "harness.read"),
            first.token_observation.current_oauth_scopes,
        )
        self.assertEqual((TASK_ID,), first.token_observation.current_task_scope_ids)

    def test_verify_and_confine_requires_scope_and_exact_task(self) -> None:
        verifier, introspector = self.verifier(_claims())
        result = verifier.verify_and_confine(
            b"opaque",
            required_scopes=("coding.read",),
            operation_task_id=TASK_ID,
        )
        self.assertEqual("project-alpha", result.identity.project_id)
        self.assertEqual(1, len(introspector.calls))

        with self.assertRaises(IngressError) as task_denied:
            verifier.verify_and_confine(
                b"opaque",
                required_scopes=("coding.read",),
                operation_task_id=OTHER_TASK_ID,
            )
        self.assertIs(IngressFailureCode.FORBIDDEN, task_denied.exception.code)
        self.assertEqual(2, len(introspector.calls))

        missing_scope, _ = self.verifier(_claims(scope="harness.read"))
        with self.assertRaises(IngressError) as scope_denied:
            missing_scope.verify_and_confine(
                b"opaque",
                required_scopes=("coding.read",),
                operation_task_id=TASK_ID,
            )
        self.assertIs(IngressFailureCode.FORBIDDEN, scope_denied.exception.code)

    def test_exact_identity_claims_fail_closed(self) -> None:
        cases = (
            {"active": False},
            {"iss": "https://other.example.test/issuer"},
            {"aud": "https://other.example.test/mcp"},
            {"aud": ["https://gateway.example.test/mcp", "https://other.example.test/mcp"]},
            {"client_id": "other-client"},
            {"azp": "other-client"},
            {"sub": ""},
            {"jti": ""},
            {"task_ids": [LETTER_TASK_ID.upper()]},
            {"task_ids": [TASK_ID, TASK_ID]},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                verifier, _ = self.verifier(_claims(**overrides))
                with self.assertRaises(IngressError) as caught:
                    verifier.verify(b"opaque")
                self.assertIs(IngressFailureCode.UNAUTHENTICATED, caught.exception.code)

        wrong_project, _ = self.verifier(_claims(project_id="other-project"))
        with self.assertRaises(IngressError) as project_denied:
            wrong_project.verify(b"opaque")
        self.assertIs(IngressFailureCode.FORBIDDEN, project_denied.exception.code)

    def test_numeric_dates_are_required_integers_with_exact_skew_rules(self) -> None:
        invalid = (
            {"iat": True},
            {"nbf": float(NOW)},
            {"exp": str(NOW + 1)},
            {"iat": NOW + 31},
            {"nbf": NOW + 31},
            {"exp": NOW - 30},
            {"iat": NOW, "exp": NOW},
            {"iat": NOW - 901, "exp": NOW},
            {"nbf": NOW + 10, "exp": NOW},
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                verifier, _ = self.verifier(_claims(**overrides))
                with self.assertRaises(IngressError) as caught:
                    verifier.verify(b"opaque")
                self.assertIs(IngressFailureCode.UNAUTHENTICATED, caught.exception.code)

        old_issue, _ = self.verifier(
            _claims(iat=NOW - 899, nbf=NOW - 899, exp=NOW + 1)
        )
        old_issue.verify(b"opaque")

    def test_scope_parser_rejects_duplicates_controls_and_empty_segments(self) -> None:
        for scope in (
            "coding.read coding.read",
            "coding.read  harness.read",
            " coding.read",
            "coding.read ",
            "coding.read\n",
            "c\u00f8ding.read",
        ):
            with self.subTest(scope=scope):
                verifier, _ = self.verifier(_claims(scope=scope))
                with self.assertRaises(IngressError):
                    verifier.verify(b"opaque")

    def test_strict_json_rejects_duplicate_keys_nonfinite_and_overshape(self) -> None:
        duplicate = b'{"active":true,"active":true}'
        nonfinite = b'{"active":true,"value":NaN}'
        deep: object = True
        for _ in range(17):
            deep = [deep]
        for value in (
            duplicate,
            nonfinite,
            json.dumps(deep).encode("utf-8"),
            _claims(unknown="x" * 65_536),
        ):
            with self.subTest(value=repr(value)[:30]):
                verifier, _ = self.verifier(value)
                with self.assertRaises(IngressError) as caught:
                    verifier.verify(b"opaque")
                self.assertIs(IngressFailureCode.AUTH_UNAVAILABLE, caught.exception.code)

    def test_transport_failure_is_503_and_never_reuses_prior_success(self) -> None:
        introspector = _Introspector(_claims())
        verifier = RFC7662TokenVerifier(
            config=_config(), introspector=introspector, clock=lambda: NOW
        )
        verifier.verify(b"opaque")
        introspector.value = TimeoutError("secret endpoint detail")
        with self.assertRaises(IngressError) as caught:
            verifier.verify(b"opaque")
        self.assertIs(IngressFailureCode.AUTH_UNAVAILABLE, caught.exception.code)
        self.assertEqual(503, caught.exception.http_status)
        self.assertEqual("ingress_auth_unavailable", str(caught.exception))
        self.assertEqual(2, len(introspector.calls))

    def test_transport_cannot_forge_an_authentication_or_scope_failure(self) -> None:
        for forged in (
            IngressError(IngressFailureCode.UNAUTHENTICATED),
            IngressError(IngressFailureCode.FORBIDDEN),
        ):
            with self.subTest(code=forged.code.value):
                verifier, _ = self.verifier(forged)
                with self.assertRaises(IngressError) as caught:
                    verifier.verify(b"opaque")
                self.assertIs(
                    IngressFailureCode.AUTH_UNAVAILABLE,
                    caught.exception.code,
                )

    def test_invalid_bearer_never_calls_introspection(self) -> None:
        verifier, introspector = self.verifier(_claims())
        for bearer in (
            b"",
            b"bad\x00token",
            b"bad token",
            b"bad\x7ftoken",
            b"bad\x80token",
            "text-token",
        ):
            with self.subTest(bearer=bearer):
                with self.assertRaises(IngressError) as caught:
                    verifier.verify(bearer)  # type: ignore[arg-type]
                self.assertIs(IngressFailureCode.UNAUTHENTICATED, caught.exception.code)
        self.assertEqual([], introspector.calls)


if __name__ == "__main__":
    unittest.main()
