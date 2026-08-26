"""Deterministic, credential-free regression coverage for Candidate-Final OAuth scopes."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "research" / "final-bootstrap-candidate-final-glue" / "gateway_runtime.py"


_STUB_RUNTIME = r'''
import hashlib
import threading
import time
from types import SimpleNamespace

SUPPORTED_SCOPES = ()
DOWNSTREAM_CLIENT_ID = "fixed-downstream-client"
EXPECTED_CATALOG_LOCK_SHA256 = ""
UPSTREAM_AUTHORIZE_ENDPOINT = "https://upstream.example/oauth/authorize"
UPSTREAM_REGISTER_ENDPOINT = "https://upstream.example/oauth/register"
UPSTREAM_TOKEN_ENDPOINT = "https://upstream.example/oauth/token"
UPSTREAM_ISSUER = "https://upstream.example"
UPSTREAM_FLOW_SECONDS = 300
AUTHORIZATION_CODE_SECONDS = 60
MAX_OAUTH_STATE_ENTRIES = 128

class OAuthError(Exception):
    def __init__(self, code, status):
        self.code = code
        self.status = status
        super().__init__(code)

def _single(values, name, required=True):
    value = values.get(name)
    if value is None:
        if required:
            raise OAuthError("invalid_request", 400)
        return ""
    if len(value) != 1 or not isinstance(value[0], str):
        raise OAuthError("invalid_request", 400)
    return value[0]

_opaque_counter = 0
def _token_digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()
def _opaque(prefix):
    global _opaque_counter
    _opaque_counter += 1
    return prefix + str(_opaque_counter)
def _pkce_challenge(value):
    return "challenge-" + value

def _scope_tuple(value):
    scopes = tuple(sorted(value.split()))
    if scopes != SUPPORTED_SCOPES or len(set(scopes)) != len(scopes):
        raise OAuthError("invalid_scope", 400)
    return scopes

class DownstreamTokenStore:
    def __init__(self, config):
        self._config = config
        self._lock = threading.RLock()
        self._access = {}
        self._refresh = {}
        self._counter = 0
    def _prune(self, now):
        return None
    def issue(self, scopes):
        self._counter += 1
        access = "access-" + str(self._counter)
        refresh = "refresh-" + str(self._counter)
        self._access[access] = SimpleNamespace(scopes=scopes)
        self._refresh[refresh] = SimpleNamespace(scopes=scopes, access_digest=access)
        return {
            "access_token": access,
            "expires_in": 60,
            "refresh_token": refresh,
            "scope": " ".join(scopes),
            "token_type": "Bearer",
        }
    def rotate(self, refresh, scopes):
        with self._lock:
            record = self._refresh.pop(_token_digest(refresh), None)
            if record is None or scopes != record.scopes:
                raise OAuthError("invalid_grant", 400)
            self._access.pop(record.access_digest, None)
        return self.issue(scopes)

class OAuthBroker:
    def __init__(self, config, outbound_bearer, downstream_tokens):
        self._config = config
        self._outbound_bearer = outbound_bearer
        self._downstream_tokens = downstream_tokens
        self._lock = threading.RLock()
        self._registered_redirects = set()
        self._pending = {}
        self._codes = {}
        self._upstream_client_id = None
        self._upstream_network_lock = threading.Lock()
    def _prune_locked(self):
        return None
    def _valid_redirect_uri(self, value):
        return value
    def _ensure_upstream_fresh(self):
        return None
    def begin_authorization(self, values):
        if _single(values, "client_id") != DOWNSTREAM_CLIENT_ID:
            raise OAuthError("unauthorized_client", 400)
        if _single(values, "response_type") != "code":
            raise OAuthError("unsupported_response_type", 400)
        redirect_uri = _single(values, "redirect_uri")
        if redirect_uri not in self._registered_redirects:
            raise OAuthError("invalid_request", 400)
        raw_scope = _single(values, "scope", required=False) or " ".join(SUPPORTED_SCOPES)
        self.issued_authorization_scopes = _scope_tuple(raw_scope)
        return "https://upstream.example/authorize"
    def token(self, values):
        if _single(values, "client_id") != DOWNSTREAM_CLIENT_ID:
            raise OAuthError("invalid_client", 401)
        if _single(values, "grant_type") != "refresh_token":
            raise OAuthError("unsupported_grant_type", 400)
        refresh = _single(values, "refresh_token")
        raw_scope = _single(values, "scope", required=False) or " ".join(SUPPORTED_SCOPES)
        return self._downstream_tokens.rotate(refresh, _scope_tuple(raw_scope))

class CodingToolsAdapter:
    def __init__(self, *args, **kwargs):
        pass

class RuntimeConfig:
    @classmethod
    def from_env(cls):
        return cls()

class Runtime:
    health = property(lambda self: {})

class RootASGI:
    async def __call__(self, scope, receive, send):
        return None

def create_gateway_app(**kwargs):
    return kwargs

def _desired_grants(*args, **kwargs):
    return ()

app = object()
def get_runtime():
    return None
def main():
    return 0
'''


def _load_candidate() -> object:
    source_paths = (
        ROOT / "src",
        ROOT / "research" / "final-bootstrap-candidate-route",
        ROOT / "research" / "final-bootstrap-handoff-provisioner",
    )
    with tempfile.TemporaryDirectory() as temporary:
        e5_root = Path(temporary) / "e5"
        candidate_root = e5_root / "candidate-final-test"
        candidate_root.mkdir(parents=True)
        (candidate_root / "gateway_runtime.py").write_text(
            SOURCE.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (e5_root / "gateway_runtime.py").write_text(_STUB_RUNTIME, encoding="utf-8")
        for path in reversed(source_paths):
            sys.path.insert(0, str(path))
        try:
            spec = importlib.util.spec_from_file_location(
                "candidate_final_scope_semantics", candidate_root / "gateway_runtime.py"
            )
            if spec is None or spec.loader is None:
                raise RuntimeError("candidate scope module is unavailable")
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            try:
                spec.loader.exec_module(module)
                return module
            except BaseException:
                sys.modules.pop(spec.name, None)
                raise
        finally:
            for _path in source_paths:
                sys.path.pop(0)


class _Registry:
    @staticmethod
    def is_registered_redirect(_client_id: str, _redirect_uri: str) -> bool:
        return True


class CandidateOAuthScopeSemanticsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = _load_candidate()
        cls.expected = (
            "coding.mutate",
            "coding.read",
            "coding.session",
            "harness.read",
            "harness.task.create",
            "harness.write",
        )

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.config = SimpleNamespace(
            audience="https://harness.example/mcp",
            database_path=Path(temporary.name) / "oauth.sqlite3",
            oauth_subject="chatgpt-developer-mode",
            project_id="project",
            public_origin="https://harness.example",
            task_id="task",
            upstream_callback_uri="https://harness.example/oauth/upstream/callback",
        )
        self.tokens = self.module._CandidateDownstreamTokenStore(self.config)

    def _assert_oauth_error(self, callable_: object, code: str) -> None:
        with self.assertRaises(self.module._RUNTIME.OAuthError) as captured:
            callable_()
        self.assertEqual(code, captured.exception.code)

    def test_real_chatgpt_business_scope_set_and_ingress_are_exact_six_scope_contract(self) -> None:
        self.assertEqual(self.expected, self.module._RUNTIME.SUPPORTED_SCOPES)
        scopes, refreshable = self.module._candidate_scope_request(
            "coding.session coding.read harness.task.create coding.mutate "
            "harness.read harness.write"
        )
        self.assertEqual(self.expected, scopes)
        self.assertFalse(refreshable)
        issued = self.tokens.issue(scopes)
        self.assertEqual(" ".join(self.expected), issued["scope"])
        self.module._candidate_create_gateway_app()
        self.assertEqual(frozenset(self.expected), self.module._MCP_SDK._PUBLIC_INGRESS_SCOPES)
        self.assertEqual(self.expected + ("offline_access",), self.module._CANDIDATE_OAUTH_SCOPES)

    def test_scope_parser_accepts_subsets_offline_marker_and_canonicalizes_order(self) -> None:
        scopes, refreshable = self.module._candidate_scope_request(
            "harness.read offline_access coding.read"
        )
        self.assertEqual(("coding.read", "harness.read"), scopes)
        self.assertTrue(refreshable)

    def test_scope_parser_rejects_empty_duplicate_unknown_and_marker_only(self) -> None:
        for scope in (
            "",
            "coding.read coding.read",
            "coding.read unknown.scope",
            "offline_access",
        ):
            with self.subTest(scope=scope):
                self._assert_oauth_error(
                    lambda scope=scope: self.module._candidate_scope_request(scope),
                    "invalid_scope",
                )

    def test_tokens_keep_exact_granted_scopes(self) -> None:
        issued = self.tokens.issue(("coding.read", "harness.read"))
        self.assertEqual("coding.read harness.read", issued["scope"])
        prior_access = issued["access_token"]
        retained = self.tokens.rotate(
            issued["refresh_token"], ("coding.read", "harness.read")
        )
        self.assertEqual("coding.read harness.read", retained["scope"])
        self.assertEqual(issued["refresh_token"], retained["refresh_token"])
        self.assertTrue(self.tokens.introspect(prior_access)["active"])
        self.assertTrue(self.tokens.introspect(retained["access_token"])["active"])
        repeated = self.tokens.rotate(
            issued["refresh_token"], ("coding.read", "harness.read")
        )
        self.assertEqual(issued["refresh_token"], repeated["refresh_token"])
        self.assertTrue(self.tokens.introspect(repeated["access_token"])["active"])

    def test_refresh_accepts_same_set_in_any_order_but_not_narrower_or_broader(self) -> None:
        granted = ("coding.read", "harness.read")
        same = self.tokens.issue(granted)
        parsed, _refreshable = self.module._candidate_scope_request(
            "harness.read coding.read"
        )
        refreshed = self.tokens.rotate(same["refresh_token"], parsed)
        self.assertEqual("coding.read harness.read", refreshed["scope"])

        narrower = self.tokens.issue(granted)
        self._assert_oauth_error(
            lambda: self.tokens.rotate(
                narrower["refresh_token"], ("coding.read",)
            ),
            "downstream_refresh_invalid",
        )

        broader = self.tokens.issue(granted)
        self._assert_oauth_error(
            lambda: self.tokens.rotate(
                broader["refresh_token"],
                ("coding.mutate", "coding.read", "harness.read"),
            ),
            "downstream_refresh_invalid",
        )

    def test_refresh_rejects_explicit_empty_duplicate_and_unknown_scope(self) -> None:
        for scope in ("", "coding.read coding.read", "unknown.scope"):
            with self.subTest(scope=scope):
                self._assert_oauth_error(
                    lambda scope=scope: self.module._candidate_scope_request(scope),
                    "invalid_scope",
                )

    def test_token_attempt_audit_records_grant_type_without_refresh_secret(self) -> None:
        issued = self.tokens.issue(("coding.read", "harness.read"))
        refresh = issued["refresh_token"]
        broker = self.module._CandidateOAuthBroker(self.config, object(), self.tokens)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            rotated = broker.token(
                {
                    "client_id": [self.module._RUNTIME.DOWNSTREAM_CLIENT_ID],
                    "grant_type": ["refresh_token"],
                    "refresh_token": [refresh],
                }
            )
        audit = captured.getvalue()
        self.assertIn('"event":"token_attempt"', audit)
        self.assertIn('"grant_type":"refresh_token"', audit)
        self.assertIn('"event":"token_success"', audit)
        self.assertIn('"refresh_mode":"stable_project"', audit)
        self.assertNotIn(refresh, audit)
        self.assertEqual("coding.read harness.read", rotated["scope"])
        self.assertEqual(refresh, rotated["refresh_token"])

    def test_refresh_endpoint_treats_explicit_empty_scope_as_omitted(self) -> None:
        issued = self.tokens.issue(("coding.read", "harness.read"))
        refresh = issued["refresh_token"]
        broker = self.module._CandidateOAuthBroker(self.config, object(), self.tokens)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            rotated = broker.token(
                {
                    "client_id": [self.module._RUNTIME.DOWNSTREAM_CLIENT_ID],
                    "grant_type": ["refresh_token"],
                    "refresh_token": [refresh],
                    "scope": [""],
                }
            )
        audit = captured.getvalue()
        self.assertIn('"event":"refresh_scope"', audit)
        self.assertIn('"mode":"empty_as_omitted"', audit)
        self.assertNotIn(refresh, audit)
        self.assertEqual("coding.read harness.read", rotated["scope"])
        self.assertEqual(refresh, rotated["refresh_token"])

    def test_refresh_scope_parse_failure_audit_exposes_shape_not_value(self) -> None:
        issued = self.tokens.issue(("coding.read", "harness.read"))
        refresh = issued["refresh_token"]
        broker = self.module._CandidateOAuthBroker(self.config, object(), self.tokens)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            self._assert_oauth_error(
                lambda: broker.token(
                    {
                        "client_id": [self.module._RUNTIME.DOWNSTREAM_CLIENT_ID],
                        "grant_type": ["refresh_token"],
                        "refresh_token": [refresh],
                        "scope": ["private-unknown-scope"],
                    }
                ),
                "invalid_scope",
            )
        audit = captured.getvalue()
        self.assertIn('"stage":"scope_parse"', audit)
        self.assertIn('"reason":"invalid_scope"', audit)
        self.assertIn('"recognized_count":0', audit)
        self.assertIn('"token_count":1', audit)
        self.assertNotIn("private-unknown-scope", audit)
        self.assertNotIn(refresh, audit)

    def test_upstream_dcr_ambiguous_result_retries_once_without_changing_contract(self) -> None:
        broker = self.module._CandidateOAuthBroker(self.config, object(), self.tokens)
        first = self.module.CandidateOAuthTransportError(
            "upstream_oauth_result_unknown",
            request_sent=True,
            retryable=False,
        )
        with mock.patch.object(
            self.module._CANDIDATE_UPSTREAM_TRANSPORT,
            "post_json",
            side_effect=(first, {"client_id": "replacement-client"}),
        ) as post_json:
            client_id = broker._upstream_client()
        self.assertEqual("replacement-client", client_id)
        self.assertEqual(2, post_json.call_count)
        self.assertEqual("replacement-client", broker._upstream_client_id)

    def test_ambiguous_token_result_starts_new_pkce_flow_without_replaying_code(self) -> None:
        broker = self.module._CandidateOAuthBroker(self.config, object(), self.tokens)
        broker._upstream_client_id = "upstream-client"
        pending = self.module._CandidatePendingFederation(
            redirect_uri="https://chatgpt.example/callback",
            downstream_state="downstream-state",
            downstream_code_challenge="downstream-challenge",
            scopes=("coding.read", "harness.read"),
            upstream_code_verifier="old-verifier",
            expires_at=self.module.time.monotonic() + 300,
            refreshable=True,
        )
        broker._pending["old-upstream-state"] = pending
        ambiguous = self.module.CandidateOAuthTransportError(
            "upstream_oauth_result_unknown",
            request_sent=True,
            retryable=False,
        )
        with mock.patch.object(
            self.module._CANDIDATE_UPSTREAM_TRANSPORT,
            "post_form",
            side_effect=ambiguous,
        ) as post_form:
            location = broker.finish_upstream(
                {"state": ["old-upstream-state"], "code": ["old-code"]}
            )
        self.assertEqual(1, post_form.call_count)
        self.assertEqual("old-code", post_form.call_args.args[1]["code"])
        self.assertTrue(
            location.startswith(self.module._RUNTIME.UPSTREAM_AUTHORIZE_ENDPOINT + "?")
        )
        self.assertNotIn("old-upstream-state", broker._pending)
        self.assertEqual(1, len(broker._pending))
        new_state, restarted = next(iter(broker._pending.items()))
        self.assertNotEqual("old-upstream-state", new_state)
        self.assertEqual(1, restarted.upstream_restart_count)
        self.assertIsNotNone(restarted.upstream_code_verifier)
        self.assertNotEqual("old-verifier", restarted.upstream_code_verifier)
        self.assertEqual(0, broker._candidate_code_reservations)

    def test_second_ambiguous_token_result_fails_closed_without_replaying_code(self) -> None:
        broker = self.module._CandidateOAuthBroker(self.config, object(), self.tokens)
        broker._upstream_client_id = "upstream-client"
        pending = self.module._CandidatePendingFederation(
            redirect_uri="https://chatgpt.example/callback",
            downstream_state="downstream-state",
            downstream_code_challenge="downstream-challenge",
            scopes=("coding.read", "harness.read"),
            upstream_code_verifier="retry-verifier",
            expires_at=self.module.time.monotonic() + 300,
            refreshable=True,
            upstream_restart_count=1,
        )
        broker._pending["retry-upstream-state"] = pending
        ambiguous = self.module.CandidateOAuthTransportError(
            "upstream_oauth_result_unknown",
            request_sent=True,
            retryable=False,
        )
        with mock.patch.object(
            self.module._CANDIDATE_UPSTREAM_TRANSPORT,
            "post_form",
            side_effect=ambiguous,
        ) as post_form:
            self._assert_oauth_error(
                lambda: broker.finish_upstream(
                    {"state": ["retry-upstream-state"], "code": ["retry-code"]}
                ),
                "upstream_oauth_result_unknown",
            )
        self.assertEqual(1, post_form.call_count)
        self.assertEqual("retry-code", post_form.call_args.args[1]["code"])
        self.assertEqual("unknown", pending.phase)

    def test_temporary_diagnostic_is_absent(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertNotIn("OAUTH_INVALID_SCOPE_DIAGNOSTIC", source)
        self.assertNotIn("_emit_invalid_scope_diagnostic", source)


if __name__ == "__main__":
    unittest.main()
