from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import urllib.parse
from pathlib import Path
from unittest import mock


BASE = "4c307241df7ce1bcbac5c806f22f8c0a44b0aa60"
RELATIVE_SOURCE = "research/final-bootstrap-candidate-final-glue/candidate_control.py"
ROOT = Path(__file__).resolve().parents[2]


def _load_baseline() -> object:
    rollback_target = Path(__file__).with_name("ROLLBACK_TARGET.py")
    source = (
        rollback_target.read_text(encoding="utf-8")
        if rollback_target.is_file()
        else subprocess.check_output(
            ["git", "-C", str(ROOT), "show", f"{BASE}:{RELATIVE_SOURCE}"],
            text=True,
        )
    )
    with tempfile.TemporaryDirectory() as temporary:
        target = Path(temporary) / "candidate_control.py"
        target.write_text(source, encoding="utf-8")
        spec = importlib.util.spec_from_file_location("baseline_candidate_control", target)
        if spec is None or spec.loader is None:
            raise RuntimeError("baseline module is unavailable")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


class _Response:
    status = 302
    headers = {"Location": "https://mcp.oceanode.space/oauth/authorize?bounded"}

    @staticmethod
    def read(_limit: int) -> bytes:
        return b""


def main() -> None:
    control = _load_baseline()
    connection = mock.Mock()
    connection.getresponse.return_value = _Response()
    with mock.patch.object(control.http.client, "HTTPConnection", return_value=connection):
        status, _headers, _body = control._authorization_response(
            gateway_port=28667,
            client_id="fixed-downstream-client",
            redirect_uri="http://127.0.0.1:38461/candidate-final-dcr",
        )
    request_path = connection.request.call_args.args[1]
    scope = urllib.parse.parse_qs(urllib.parse.urlsplit(request_path).query)["scope"][0]
    print(f"BASELINE_AUTHORIZATION_STATUS={status}")
    print(f"BASELINE_REQUEST_SCOPE={scope}")


if __name__ == "__main__":
    main()
