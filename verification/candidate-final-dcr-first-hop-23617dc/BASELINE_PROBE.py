"""Verify the restored target delegates authorization observation to urllib."""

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
with mock.patch.object(control, "_request", return_value=(200, {}, b"")) as request:
    status, headers, body = control._authorization_response(
        gateway_port=control.CANARY_GATEWAY_PORT,
        client_id="fixed-downstream-client",
        redirect_uri="http://127.0.0.1:38461/candidate-final-dcr",
    )
if (status, headers, body) != (200, {}, b""):
    raise RuntimeError("rollback target no longer delegates to redirect-following helper")
request.assert_called_once()
print("BASELINE_FOLLOWING_HELPER=restored")