from __future__ import annotations

import asyncio
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from harness_gateway.tools import coding_tools_client as client

import candidate_loopback_backend as candidate



class _Handler(BaseHTTPRequestHandler):
    received_headers: list[dict[str, str]] = []
    received_requests: list[dict[str, object]] = []
    redirect_next_tool_call = False

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        length = int(self.headers["Content-Length"])
        request = json.loads(self.rfile.read(length).decode("utf-8"))
        type(self).received_headers.append(
            {key.lower(): value for key, value in self.headers.items()}
        )
        type(self).received_requests.append(request)
        if request["method"] == "initialize":
            result = {
                "capabilities": {"tools": {}},
                "protocolVersion": "2025-11-25",
                "serverInfo": {"name": "coding-tools-mcp", "version": "0.2.2"},
            }
            self._reply(request["id"], result)
            return
        if request["method"] == "tools/list":
            self._reply(
                request["id"],
                {
                    "tools": [
                        {
                            "name": "git_status",
                            "description": "status",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"path": {"type": "string"}},
                            },
                        }
                    ]
                },
            )
            return
        if request["method"] == "tools/call":
            params = request.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                self.send_response(400)
                self.end_headers()
                return
            if type(self).redirect_next_tool_call:
                type(self).redirect_next_tool_call = False
                self.send_response(302)
                self.send_header("Location", candidate.LOOPBACK_ENDPOINT)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if params["name"] == "git_status":
                result = {
                    "content": [{"text": "status", "type": "text"}],
                    "isError": False,
                    "structuredContent": {"clean": True},
                }
            else:
                self.send_response(400)
                self.end_headers()
                return
            self._reply(request["id"], result)
            return
        self.send_response(204)
        self.end_headers()

    def _reply(self, request_id: object, result: object) -> None:
        body = json.dumps(
            {"jsonrpc": "2.0", "id": request_id, "result": result},
            separators=(",", ":"),
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _PermissiveCatalogGate:
    """Exercise the adapter-facing client gate seam without a real catalog."""

    def __init__(self) -> None:
        self.list_pages = 0
        self.tool_calls = 0

    def invalidate_list_changed(self) -> None:
        return

    def validate_discovery(self, result: object) -> object:
        return result

    def validate_tool_list(self, result: object) -> object:
        self.list_pages += 1
        return result

    def validate_tool_call_preflight(self, _binding: object) -> float:
        return time.monotonic() + 5.0

    def validate_tool_call(self, result: object, **_kwargs: object) -> object:
        self.tool_calls += 1
        return result


class CandidateLoopbackRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(
            (candidate.LOOPBACK_HOST, candidate.LOOPBACK_PORT), _Handler
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self) -> None:
        _Handler.received_headers.clear()
        _Handler.received_requests.clear()
        _Handler.redirect_next_tool_call = False
        self.restore = candidate.install_candidate_loopback_route()

    def tearDown(self) -> None:
        self.restore()

    def test_endpoint_and_dns_are_literal_only(self) -> None:
        self.assertEqual(
            (candidate.LOOPBACK_HOST, candidate.LOOPBACK_PORT, candidate.LOOPBACK_PATH),
            candidate.candidate_validated_endpoint(candidate.LOOPBACK_ENDPOINT),
        )
        self.assertEqual(
            (candidate.LOOPBACK_HOST,),
            candidate.candidate_validated_addresses((candidate.LOOPBACK_HOST,)),
        )
        with self.assertRaises(client.CodingToolsClientError):
            candidate.candidate_validated_endpoint("http://127.0.0.1:28669/mcp")
        with self.assertRaises(client.CodingToolsClientError):
            candidate.candidate_validated_addresses(("::1",))

    def test_client_uses_loopback_and_never_forwards_authorization(self) -> None:
        async def exercise() -> None:
            transport = candidate.candidate_client_factory(client.LEGACY_MODE)
            async with transport:
                metadata = transport.connection_metadata
                self.assertIsNotNone(metadata)
                self.assertEqual("2025-11-25", metadata.protocol_version)
                listed = await transport.list_tools()
                self.assertEqual(("git_status",), tuple(tool.name for tool in listed.tools))

        # A numeric-address ``HTTPConnection`` normally still calls
        # ``getaddrinfo``.  The candidate backend uses a direct AF_INET socket
        # instead, so a lookup is both unnecessary and forbidden.
        with mock.patch.object(
            candidate.socket,
            "getaddrinfo",
            side_effect=AssertionError("candidate route attempted name lookup"),
        ):
            asyncio.run(exercise())
        self.assertGreaterEqual(len(_Handler.received_headers), 2)
        for headers in _Handler.received_headers:
            self.assertNotIn("authorization", headers)
            self.assertEqual(candidate.LOOPBACK_HOST, headers.get("host"))

    def test_manifest_client_rejects_mutable_cwd_and_maps_only_zero_arg_status(self) -> None:
        async def exercise() -> None:
            transport = candidate.candidate_manifest_client_factory(client.LEGACY_MODE)
            async with transport:
                listed = await transport.list_tools()
                self.assertEqual(("git_status",), tuple(tool.name for tool in listed.tools))
                for arguments in (None, {"path": "."}):
                    with self.assertRaises(client.CodingToolsClientError) as caught:
                        await transport.call_tool("git_status", arguments)
                    self.assertEqual(client.CodingToolsClientFailure.INVALID_REQUEST, caught.exception.code)
                with self.assertRaises(client.CodingToolsClientError) as caught:
                    await transport.call_tool("set_default_cwd", {"path": "."})
                self.assertEqual(client.CodingToolsClientFailure.INVALID_REQUEST, caught.exception.code)
                result = await transport.call_tool("git_status", {})
                self.assertIs(result.is_error, False)

        asyncio.run(exercise())
        calls = [
            request
            for request in _Handler.received_requests
            if request.get("method") == "tools/call"
        ]
        self.assertEqual(1, len(calls))
        self.assertEqual("git_status", calls[0]["params"]["name"])
        self.assertEqual({"path": "."}, calls[0]["params"]["arguments"])
        self.assertNotIn(
            "set_default_cwd", [request["params"]["name"] for request in calls]
        )

    def test_manifest_client_preserves_adapter_catalog_gate_seam(self) -> None:
        async def exercise() -> _PermissiveCatalogGate:
            transport = candidate.candidate_manifest_client_factory(client.LEGACY_MODE)
            gate = _PermissiveCatalogGate()
            async with transport:
                transport.install_catalog_gate(gate)
                await transport.list_tools()
                await transport.call_tool("git_status", {})
            return gate

        gate = asyncio.run(exercise())
        self.assertEqual(1, gate.list_pages)
        self.assertEqual(1, gate.tool_calls)
        calls = [
            request
            for request in _Handler.received_requests
            if request.get("method") == "tools/call"
        ]
        self.assertEqual({"path": "."}, calls[0]["params"]["arguments"])

    def test_redirect_is_observed_once_and_never_followed(self) -> None:
        async def exercise() -> client.CodingToolsClientError:
            transport = candidate.candidate_client_factory(client.LEGACY_MODE)
            async with transport:
                await transport.list_tools()
                _Handler.redirect_next_tool_call = True
                with self.assertRaises(client.CodingToolsClientError) as caught:
                    await transport.call_tool("git_status", {"path": "."})
                return caught.exception

        caught = asyncio.run(exercise())
        self.assertEqual(client.CodingToolsClientFailure.REDIRECT_REJECTED, caught.code)
        calls = [
            request
            for request in _Handler.received_requests
            if request.get("method") == "tools/call"
        ]
        self.assertEqual(1, len(calls))

    def test_backend_rejects_any_nonliteral_request_before_network(self) -> None:
        request = client.ValidatedPostRequest(
            method="POST",
            endpoint="https://mcp.oceanode.space/mcp",
            connect_ip=candidate.LOOPBACK_HOST,
            expected_peer_ips=(candidate.LOOPBACK_HOST,),
            host_header=candidate.LOOPBACK_HOST,
            server_hostname=candidate.LOOPBACK_HOST,
            headers=(("Host", candidate.LOOPBACK_HOST),),
            body=b"{}",
            deadline_monotonic=time.monotonic() + 10,
        )
        with self.assertRaises(client.CodingToolsClientError) as caught:
            asyncio.run(candidate.CandidateLoopbackPostBackend().post(request))
        self.assertEqual(
            client.CodingToolsClientFailure.INVALID_CONFIGURATION, caught.exception.code
        )


if __name__ == "__main__":
    unittest.main()
