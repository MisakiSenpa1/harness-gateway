"""Deterministic, credential-free regression coverage for Candidate-Final OAuth scopes."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "research" / "final-bootstrap-candidate-final-glue" / "gateway_runtime.py"


_STUB_RUNTIME = r'''
import threading
import time
from types import SimpleNamespace

SUPPORTED_SCOPES = ()
DOWNSTREAM_CLIENT_ID = "fixed-downstream-client"
EXPECTED_CATALOG_LOCK_SHA256 = ""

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

def _token_digest(value):
    return value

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
            spec.loader.exec_module(module)
            return module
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
        self.config = SimpleNamespace(audience="https://harness.example/mcp")
        self.tokens = self.module._CandidateDownstreamTokenStore(self.config)
        self.broker = object.__new__(self.module._CandidateOAuthBroker)
        self.broker._config = self.config
        self.broker._downstream_tokens = self.tokens
        self.broker._lock = threading.RLock()
        self.broker._registered_redirects = set()
        self.broker._registrations = _Registry()

    def _authorization(self, scope: str | None) -> dict[str, list[str]]:
        values = {
            "client_id": ["fixed-downstream-client"],
            "code_challenge": ["A" * 43],
            "code_challenge_method": ["S256"],
            "redirect_uri": ["http://127.0.0.1:38461/candidate-final"],
            "response_type": ["code"],
            "state": ["state"],
        }
        if scope is not None:
            values["scope"] = [scope]
        return values

    def _refresh(self, refresh: str, scope: str | None) -> dict[str, list[str]]:
        values = {
            "client_id": ["fixed-downstream-client"],
            "grant_type": ["refresh_token"],
            "refresh_token": [refresh],
        }
        if scope is not None:
            values["scope"] = [scope]
        return values

    def _assert_oauth_error(self, callable_: object, code: str) -> None:
        with self.assertRaises(self.module._RUNTIME.OAuthError) as captured:
            callable_()
        self.assertEqual(code, captured.exception.code)

    def test_real_chatgpt_scope_set_and_metadata_are_exact_six_scope_contract(self) -> None:
        self.assertEqual(self.expected, self.module._RUNTIME.SUPPORTED_SCOPES)
        self.broker.begin_authorization(
            self._authorization(
                "coding.session coding.read harness.task.create coding.mutate "
                "harness.read harness.write"
            )
        )
        self.assertEqual(self.expected, self.broker.issued_authorization_scopes)
        issued = self.tokens.issue(self.broker.issued_authorization_scopes)
        self.assertEqual(" ".join(self.expected), issued["scope"])
        self.module._candidate_create_gateway_app()
        self.assertEqual(frozenset(self.expected), self.module._MCP_SDK._PUBLIC_INGRESS_SCOPES)

    def test_authorization_accepts_supported_subsets_and_canonicalizes_order(self) -> None:
        self.broker.begin_authorization(self._authorization("harness.read coding.read"))
        self.assertEqual(("coding.read", "harness.read"), self.broker.issued_authorization_scopes)
        self.broker.begin_authorization(self._authorization(None))
        self.assertEqual(self.expected, self.broker.issued_authorization_scopes)

    def test_authorization_rejects_empty_duplicate_and_unknown_scope(self) -> None:
        for scope in ("", "coding.read coding.read", "coding.read unknown.scope"):
            with self.subTest(scope=scope):
                self._assert_oauth_error(
                    lambda scope=scope: self.broker.begin_authorization(
                        self._authorization(scope)
                    ),
                    "invalid_scope",
                )

    def test_tokens_keep_exact_granted_scopes(self) -> None:
        issued = self.tokens.issue(("coding.read", "harness.read"))
        self.assertEqual("coding.read harness.read", issued["scope"])
        retained = self.broker.token(self._refresh(issued["refresh_token"], None))
        self.assertEqual("coding.read harness.read", retained["scope"])

    def test_refresh_accepts_same_set_in_any_order_but_not_narrower_or_broader(self) -> None:
        granted = ("coding.read", "harness.read")
        same = self.tokens.issue(granted)
        refreshed = self.broker.token(
            self._refresh(same["refresh_token"], "harness.read coding.read")
        )
        self.assertEqual("coding.read harness.read", refreshed["scope"])

        narrower = self.tokens.issue(granted)
        self._assert_oauth_error(
            lambda: self.broker.token(self._refresh(narrower["refresh_token"], "coding.read")),
            "invalid_grant",
        )

        broader = self.tokens.issue(granted)
        self._assert_oauth_error(
            lambda: self.broker.token(
                self._refresh(broader["refresh_token"], "coding.mutate coding.read harness.read")
            ),
            "invalid_grant",
        )

    def test_refresh_rejects_explicit_empty_duplicate_and_unknown_scope(self) -> None:
        for scope in ("", "coding.read coding.read", "unknown.scope"):
            with self.subTest(scope=scope):
                issued = self.tokens.issue(("coding.read", "harness.read"))
                self._assert_oauth_error(
                    lambda scope=scope, issued=issued: self.broker.token(
                        self._refresh(issued["refresh_token"], scope)
                    ),
                    "invalid_scope",
                )

    def test_temporary_diagnostic_is_absent(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertNotIn("OAUTH_INVALID_SCOPE_DIAGNOSTIC", source)
        self.assertNotIn("_emit_invalid_scope_diagnostic", source)


if __name__ == "__main__":
    unittest.main()
