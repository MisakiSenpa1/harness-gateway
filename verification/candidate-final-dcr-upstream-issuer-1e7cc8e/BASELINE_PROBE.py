"""Run the 1e7cc8e verifier against the actual bounded upstream hop."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest import mock


TARGET = Path(__file__).with_name("ROLLBACK_TARGET.py")
spec = importlib.util.spec_from_file_location("rollback_candidate_control", TARGET)
if spec is None or spec.loader is None:
    raise RuntimeError("rollback target is unavailable")
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
with (
    mock.patch.object(control, "_gateway_port", return_value=control.CANARY_GATEWAY_PORT),
    mock.patch.object(control, "health", return_value={}),
    mock.patch.object(control, "_assert_final_health"),
    mock.patch.object(
        control,
        "_json_request",
        return_value=(201, {}, {"client_id": "fixed-downstream-client"}),
    ),
    mock.patch.object(control, "stop"),
    mock.patch.object(control, "start", return_value={}),
    mock.patch.object(
        control,
        "_authorization_response",
        return_value=(
            302,
            {"location": "https://mcp.oceanode.space/oauth/authorize?bounded"},
            b"",
        ),
    ),
):
    try:
        control.oauth_restart()
    except RuntimeError as exc:
        if str(exc) != "candidate final registered DCR redirect did not persist":
            raise
        print("BASELINE_ASSERTION_RESULT=candidate final registered DCR redirect did not persist")
    else:
        raise RuntimeError("baseline assertion unexpectedly accepted the actual upstream continuation")