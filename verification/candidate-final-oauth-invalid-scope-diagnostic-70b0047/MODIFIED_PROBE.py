"""Exercise the temporary Candidate-Final invalid_scope diagnostic without credentials."""

from __future__ import annotations

import contextlib
import io
import json
import threading
from pathlib import Path

from BASELINE_PROBE import _Registry, _load


ROOT = Path(__file__).resolve().parents[2]


def _broker(module: object) -> object:
    broker = object.__new__(module._CandidateOAuthBroker)
    broker._lock = threading.RLock()
    broker._registered_redirects = set()
    broker._registrations = _Registry()
    return broker


def _capture(callable_: object, module: object) -> dict[str, object]:
    captured = io.StringIO()
    with contextlib.redirect_stderr(captured):
        try:
            callable_()
        except module._RUNTIME.OAuthError as exc:
            if exc.code != "invalid_scope":
                raise
        else:
            raise RuntimeError("modified scope rejection did not occur")
    line = captured.getvalue().strip()
    prefix = "OAUTH_INVALID_SCOPE_DIAGNOSTIC "
    if not line.startswith(prefix) or "\n" in line:
        raise RuntimeError("modified diagnostic line differs")
    return json.loads(line[len(prefix) :])


def _capture_no_diagnostic(callable_: object, module: object) -> None:
    captured = io.StringIO()
    with contextlib.redirect_stderr(captured):
        try:
            callable_()
        except module._RUNTIME.OAuthError as exc:
            if exc.code != "invalid_request":
                raise
        else:
            raise RuntimeError("non-scope rejection did not occur")
    if captured.getvalue():
        raise RuntimeError("non-scope rejection emitted a diagnostic")


def _assert_payload(payload: dict[str, object], endpoint_kind: str) -> None:
    if payload != {
        "canonical_requested_scopes": ["coding.read", "coding.session"],
        "endpoint_kind": endpoint_kind,
        "requested_scope_count": 3,
        "requested_scope_names": ["coding.session", "coding.read", "coding.session"],
        "requested_scope_names_truncated": False,
        "supported_scope_names": [
            "coding.mutate",
            "coding.read",
            "coding.session",
            "harness.read",
        ],
    }:
        raise RuntimeError("modified diagnostic payload differs")


def main() -> None:
    module = _load(Path(__file__).with_name("MODIFIED_FILE").read_text(encoding="utf-8"))
    values = {
        "client_id": ["fixed-downstream-client"],
        "code_challenge": ["sentinel-code-challenge"],
        "redirect_uri": ["http://127.0.0.1:38461/candidate-final"],
        "scope": ["coding.session coding.read coding.session"],
        "state": ["sentinel-state"],
        "client_secret": ["sentinel-client-secret"],
        "refresh_token": ["sentinel-refresh-token"],
    }
    authorization = _capture(
        lambda: _broker(module).begin_authorization(values), module
    )
    refresh = _capture(lambda: _broker(module).token(values), module)
    _assert_payload(authorization, "authorize")
    _assert_payload(refresh, "token-refresh")
    non_scope_values = dict(values)
    non_scope_values["__test_error"] = ["invalid_request"]
    _capture_no_diagnostic(
        lambda: _broker(module).begin_authorization(non_scope_values), module
    )
    long_name = "x" * (module._MAX_DIAGNOSTIC_SCOPE_NAME_BYTES + 20)
    bounded = module._diagnostic_scope_payload(
        endpoint_kind="authorize", values={"scope": [long_name]}
    )
    bounded_name = bounded["requested_scope_names"][0]
    if (
        not bounded["requested_scope_names_truncated"]
        or len(bounded_name.encode("ascii")) > module._MAX_DIAGNOSTIC_SCOPE_NAME_BYTES
    ):
        raise RuntimeError("diagnostic scope-name byte bound differs")
    rendered = json.dumps({"authorize": authorization, "refresh": refresh})
    for forbidden in (
        "sentinel-code-challenge",
        "sentinel-state",
        "sentinel-client-secret",
        "sentinel-refresh-token",
    ):
        if forbidden in rendered:
            raise RuntimeError("diagnostic exposed unrelated OAuth material")
    print("MODIFIED_OAUTH_ERROR=invalid_scope")
    print("MODIFIED_DIAGNOSTIC_AUTHORIZE=credential-free")
    print("MODIFIED_DIAGNOSTIC_TOKEN_REFRESH=credential-free")
    print("MODIFIED_DIAGNOSTIC_SCOPE_NAME_BOUND=128")


if __name__ == "__main__":
    main()
