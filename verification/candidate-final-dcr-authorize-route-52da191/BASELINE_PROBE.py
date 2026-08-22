"""Verify the restored target uses the obsolete downstream authorize path."""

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
response = mock.Mock(status=302, headers={"Location": "https://mcp.oceanode.space/oauth/authorize?bounded"})
response.read.return_value = b""
connection = mock.Mock()
connection.getresponse.return_value = response
with mock.patch.object(control.http.client, "HTTPConnection", return_value=connection):
    control._authorization_response(
        gateway_port=control.CANARY_GATEWAY_PORT,
        client_id="fixed-downstream-client",
        redirect_uri="http://127.0.0.1:38461/candidate-final-dcr",
    )
if not connection.request.call_args.args[1].startswith("/authorize?"):
    raise RuntimeError("rollback target no longer uses obsolete authorize path")
print("BASELINE_AUTHORIZE_PATH=/authorize")