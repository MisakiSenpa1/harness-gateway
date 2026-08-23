"""Verify pre-diagnostic invalid_scope behavior on an artifact-local source copy."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import sys
import tempfile
import threading
from pathlib import Path


BASE = "70b0047adad4e2a0726e773c37c6de25905687d7"
RELATIVE_SOURCE = "research/final-bootstrap-candidate-final-glue/gateway_runtime.py"
ROOT = Path(__file__).resolve().parents[2]

_STUB_RUNTIME = r'''
import threading

class OAuthError(Exception):
    def __init__(self, code, status):
        self.code = code
        self.status = status


def _single(values, name, required=True):
    value = values.get(name)
    if value is None:
        if required:
            raise OAuthError("invalid_request", 400)
        return ""
    if len(value) != 1:
        raise OAuthError("invalid_request", 400)
    return value[0]

class OAuthBroker:
    def __init__(self, *args, **kwargs):
        self._lock = threading.RLock()
        self._registered_redirects = set()
    def _valid_redirect_uri(self, value):
        return value
    def begin_authorization(self, values):
        raise OAuthError(values.get("__test_error", ["invalid_scope"])[0], 400)
    def token(self, values):
        raise OAuthError(values.get("__test_error", ["invalid_scope"])[0], 400)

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
    return object()

def _desired_grants(*args, **kwargs):
    return ()

SUPPORTED_SCOPES = ()
DOWNSTREAM_CLIENT_ID = "fixed-downstream-client"
EXPECTED_CATALOG_LOCK_SHA256 = ""
app = object()
def get_runtime():
    return None
def main():
    return 0
'''


def _source_text() -> str:
    target = Path(__file__).with_name("ROLLBACK_TARGET.py")
    return target.read_text(encoding="utf-8")


def _load(source: str) -> object:
    with tempfile.TemporaryDirectory() as temporary:
        e5_root = Path(temporary) / "e5"
        candidate_root = e5_root / "candidate-final-test"
        candidate_root.mkdir(parents=True)
        (candidate_root / "gateway_runtime.py").write_text(source, encoding="utf-8")
        (e5_root / "gateway_runtime.py").write_text(_STUB_RUNTIME, encoding="utf-8")
        paths = (
            ROOT / "src",
            ROOT / "research" / "final-bootstrap-candidate-route",
            ROOT / "research" / "final-bootstrap-handoff-provisioner",
        )
        for path in paths:
            sys.path.insert(0, str(path))
        try:
            spec = importlib.util.spec_from_file_location(
                "baseline_candidate_scope_runtime", candidate_root / "gateway_runtime.py"
            )
            if spec is None or spec.loader is None:
                raise RuntimeError("baseline candidate module is unavailable")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        finally:
            for _path in paths:
                sys.path.pop(0)


class _Registry:
    @staticmethod
    def is_registered_redirect(_client_id: str, _redirect_uri: str) -> bool:
        return True


def main() -> None:
    module = _load(_source_text())
    broker = object.__new__(module._CandidateOAuthBroker)
    broker._lock = threading.RLock()
    broker._registered_redirects = set()
    broker._registrations = _Registry()
    values = {
        "client_id": ["fixed-downstream-client"],
        "code_challenge": ["sentinel-code-challenge"],
        "redirect_uri": ["http://127.0.0.1:38461/candidate-final"],
        "scope": ["coding.session coding.read"],
        "state": ["sentinel-state"],
    }
    captured = io.StringIO()
    with contextlib.redirect_stderr(captured):
        try:
            broker.begin_authorization(values)
        except module._RUNTIME.OAuthError as exc:
            if exc.code != "invalid_scope":
                raise
        else:
            raise RuntimeError("baseline scope rejection did not occur")
    if captured.getvalue():
        raise RuntimeError("baseline unexpectedly emitted a scope diagnostic")
    print("BASELINE_OAUTH_ERROR=invalid_scope")
    print("BASELINE_DIAGNOSTIC_EMITTED=false")


if __name__ == "__main__":
    main()
