"""Exercise the exact pre-fix Candidate-Final scope behavior without credentials."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import sys
import tempfile
import threading
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = Path(__file__).resolve().parent

_STUB_RUNTIME = r'''
import threading

SUPPORTED_SCOPES = ()
DOWNSTREAM_CLIENT_ID = "fixed-downstream-client"
EXPECTED_CATALOG_LOCK_SHA256 = ""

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
    if len(value) != 1 or not isinstance(value[0], str):
        raise OAuthError("invalid_request", 400)
    return value[0]

class OAuthBroker:
    def __init__(self, *args, **kwargs):
        self._lock = threading.RLock()
        self._registered_redirects = set()
    def _valid_redirect_uri(self, value):
        return value
    def begin_authorization(self, values):
        scopes = tuple(sorted(_single(values, "scope", required=False).split()))
        if scopes != SUPPORTED_SCOPES or len(set(scopes)) != len(scopes):
            raise OAuthError("invalid_scope", 400)
        return "https://upstream.example/authorize"
    def token(self, values):
        raise OAuthError("invalid_scope", 400)

class CodingToolsAdapter:
    def __init__(self, *args, **kwargs):
        pass

class RuntimeConfig:
    @classmethod
    def from_env(cls):
        return cls()

class Runtime:
    health = property(lambda self: {})

class DownstreamTokenStore:
    pass

def create_gateway_app(**kwargs):
    return object()

def _desired_grants(*args, **kwargs):
    return ()

app = object()
def get_runtime():
    return None
def main():
    return 0
'''


class _Registry:
    @staticmethod
    def is_registered_redirect(_client_id: str, _redirect_uri: str) -> bool:
        return True


def _load(source: Path) -> object:
    source_paths = (
        ROOT / "src",
        ROOT / "research" / "final-bootstrap-candidate-route",
        ROOT / "research" / "final-bootstrap-handoff-provisioner",
    )
    with tempfile.TemporaryDirectory() as temporary:
        e5_root = Path(temporary) / "e5"
        candidate_root = e5_root / "candidate-final-test"
        candidate_root.mkdir(parents=True)
        (candidate_root / "gateway_runtime.py").write_bytes(source.read_bytes())
        (e5_root / "gateway_runtime.py").write_text(_STUB_RUNTIME, encoding="utf-8")
        for path in reversed(source_paths):
            sys.path.insert(0, str(path))
        try:
            spec = importlib.util.spec_from_file_location(
                "candidate_final_scope_baseline", candidate_root / "gateway_runtime.py"
            )
            if spec is None or spec.loader is None:
                raise RuntimeError("baseline candidate module is unavailable")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        finally:
            for _path in source_paths:
                sys.path.pop(0)


def main() -> None:
    source = Path(sys.argv[1]) if len(sys.argv) == 2 else ARTIFACT / "BASELINE_FILE"
    module = _load(source)
    broker = object.__new__(module._CandidateOAuthBroker)
    broker._lock = threading.RLock()
    broker._registered_redirects = set()
    broker._registrations = _Registry()
    values = {
        "client_id": ["fixed-downstream-client"],
        "redirect_uri": ["http://127.0.0.1:38461/candidate-final"],
        "scope": [
            "coding.session coding.read harness.task.create coding.mutate "
            "harness.read harness.write"
        ],
    }
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            broker.begin_authorization(values)
        except module._RUNTIME.OAuthError as exc:
            if exc.code != "invalid_scope":
                raise
        else:
            raise RuntimeError("baseline accepted the real six-scope request")
    print("BASELINE_OAUTH_ERROR=invalid_scope")
    print("BASELINE_SUPPORTED_SCOPES=4")


if __name__ == "__main__":
    main()
