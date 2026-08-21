from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from harness_gateway.ingress.downstream_oauth_diagnostic import (
    format_dcr_rejection_diagnostic,
)


class DownstreamOAuthDiagnosticTests(unittest.TestCase):
    def _record(self, value: object, reason: str) -> tuple[str, dict[str, object]]:
        line = format_dcr_rejection_diagnostic(value, reason)
        prefix = "DCR_REJECT_REASON=" + reason + " DCR_REJECT_METADATA="
        self.assertTrue(line.startswith(prefix))
        return line, json.loads(line.removeprefix(prefix))

    def test_projects_only_allowlisted_dcr_shape(self) -> None:
        line, record = self._record(
            {
                "client_id": "must-not-appear",
                "client_name": "name-must-not-appear",
                "grant_types": ["authorization_code", "refresh_token"],
                "redirect_uris": [
                    "https://chatgpt.com/callback/private-path?not=logged#fragment"
                ],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "unknown_metadata": "must-not-appear",
            },
            "redirect_uri_policy_rejected",
        )

        self.assertEqual(
            [
                "client_id",
                "client_name",
                "grant_types",
                "redirect_uris",
                "response_types",
                "token_endpoint_auth_method",
                "unknown_metadata",
            ],
            record["top_level_field_names"],
        )
        self.assertEqual(
            {
                "client_name": "string",
                "grant_types": "array",
                "redirect_uris": "array",
                "response_types": "array",
                "token_endpoint_auth_method": "string",
            },
            record["field_types"],
        )
        self.assertEqual(1, record["redirect_uri_count"])
        self.assertEqual(
            [{"hostname": "chatgpt.com", "scheme": "https"}],
            record["redirect_uri_origins"],
        )
        self.assertEqual(["authorization_code", "refresh_token"], record["grant_types"])
        self.assertEqual(["code"], record["response_types"])
        self.assertEqual("none", record["token_endpoint_auth_method"])
        self.assertEqual(len("name-must-not-appear".encode("utf-8")), record["client_name_utf8_bytes"])
        for forbidden in (
            "must-not-appear",
            "name-must-not-appear",
            "private-path",
            "not=logged",
            "fragment",
        ):
            self.assertNotIn(forbidden, line)

    def test_malformed_shape_is_bounded_and_never_raises(self) -> None:
        line, record = self._record(
            {
                "client_name": None,
                "grant_types": "not-an-array",
                "redirect_uris": [None, "https://[bad"],
                "response_types": {"unexpected": "object"},
                "token_endpoint_auth_method": 7,
            },
            "grant_types_not_list",
        )

        self.assertEqual(None, record["client_name_utf8_bytes"])
        self.assertEqual(2, record["redirect_uri_count"])
        self.assertEqual(
            [{"json_type": "null"}, {"parse": "invalid"}],
            record["redirect_uri_origins"],
        )
        self.assertEqual(["not-an-array"], record["grant_types"])
        self.assertEqual([{"json_type": "object"}], record["response_types"])
        self.assertEqual({"json_type": "number"}, record["token_endpoint_auth_method"])
        self.assertNotIn("unexpected", line)

    def test_unknown_reason_is_never_emitted_verbatim(self) -> None:
        line = format_dcr_rejection_diagnostic(
            {}, "arbitrary exception text must not be logged"
        )
        self.assertTrue(
            line.startswith(
                "DCR_REJECT_REASON=retained_dcr_parser_rejected DCR_REJECT_METADATA="
            )
        )
        self.assertNotIn("arbitrary exception text", line)


if __name__ == "__main__":
    unittest.main()
