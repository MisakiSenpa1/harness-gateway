from __future__ import annotations

import ssl
import unittest
from unittest.mock import patch

import anyio

from harness_gateway.ingress import (
    HTTPXIntrospectionPostBackend,
    InMemoryMTLSClientIdentityProvider,
    IngressError,
    IngressFailureCode,
    IntrospectionDNSResolution,
    IntrospectionPostRequest,
    IntrospectionPostResponse,
    IntrospectionTransportError,
    MTLSClientIdentitySnapshot,
    RFC7662MTLSIntrospector,
)
from harness_gateway.ingress.contracts import MAX_INTROSPECTION_RESPONSE_BYTES
from harness_gateway.ingress import introspection as transport_module


ENDPOINT = "https://auth.example.test/oauth2/introspect?tenant=fixed"
GLOBAL_IP = "93.184.216.34"


def _context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def _snapshot(
    *,
    generation: int = 1,
    expires_at: float = 200.0,
    context: ssl.SSLContext | None = None,
) -> MTLSClientIdentitySnapshot:
    return MTLSClientIdentitySnapshot(
        ssl_context=context or _context(),
        generation=generation,
        certificate_sha256=f"{generation:064x}",
        expires_at_monotonic=expires_at,
    )


class _Resolver:
    def __init__(self, resolution: IntrospectionDNSResolution) -> None:
        self.resolution = resolution
        self.calls: list[tuple[str, int]] = []

    async def resolve(self, hostname: str, port: int) -> IntrospectionDNSResolution:
        self.calls.append((hostname, port))
        return self.resolution


class _Backend:
    def __init__(self, response: IntrospectionPostResponse | None = None) -> None:
        self.response = response or IntrospectionPostResponse(
            status_code=200,
            headers=(
                ("content-type", "application/json; charset=utf-8"),
                ("content-length", "16"),
            ),
            body=b'{"active":false}',
            peer_ip=GLOBAL_IP,
        )
        self.requests: list[IntrospectionPostRequest] = []

    async def post(self, request: IntrospectionPostRequest) -> IntrospectionPostResponse:
        self.requests.append(request)
        return self.response


def _transport(
    *,
    provider: InMemoryMTLSClientIdentityProvider | None = None,
    resolver: _Resolver | None = None,
    backend: _Backend | None = None,
    clock=lambda: 100.0,
) -> tuple[RFC7662MTLSIntrospector, _Resolver, _Backend]:
    actual_resolver = resolver or _Resolver(
        IntrospectionDNSResolution((GLOBAL_IP,), 200.0, 1)
    )
    actual_backend = backend or _Backend()
    return (
        RFC7662MTLSIntrospector(
            introspection_uri=ENDPOINT,
            credential_provider=provider
            or InMemoryMTLSClientIdentityProvider(_snapshot()),
            resolver=actual_resolver,
            backend=actual_backend,
            clock=clock,
        ),
        actual_resolver,
        actual_backend,
    )


class RFC7662MTLSIntrospectorTests(unittest.TestCase):
    def test_fixed_uri_mismatch_stops_before_dns_or_network(self) -> None:
        transport, resolver, backend = _transport()
        with self.assertRaises(IngressError) as captured:
            transport.introspect(
                b"opaque",
                introspection_uri="https://auth.example.test/other",
                timeout_seconds=5,
            )
        self.assertEqual(IngressFailureCode.AUTH_UNAVAILABLE, captured.exception.code)
        self.assertEqual([], resolver.calls)
        self.assertEqual([], backend.requests)

    def test_request_is_form_encoded_and_binds_dns_sni_mtls_and_deadline(self) -> None:
        context = _context()
        provider = InMemoryMTLSClientIdentityProvider(
            _snapshot(context=context)
        )
        transport, resolver, backend = _transport(provider=provider)

        body = transport.introspect(
            b"a+b/c?d=1",
            introspection_uri=ENDPOINT,
            timeout_seconds=5,
        )

        self.assertEqual(b'{"active":false}', body)
        self.assertEqual([("auth.example.test", 443)], resolver.calls)
        self.assertEqual(1, len(backend.requests))
        request = backend.requests[0]
        self.assertEqual(b"token=a%2Bb%2Fc%3Fd%3D1", request.body)
        self.assertNotIn("a+b/c?d=1", repr(request))
        self.assertEqual(GLOBAL_IP, request.connect_ip)
        self.assertEqual((GLOBAL_IP,), request.expected_peer_ips)
        self.assertEqual("auth.example.test", request.host_header)
        self.assertEqual("auth.example.test", request.server_hostname)
        self.assertIs(context, request.ssl_context)
        self.assertEqual(1, request.credential_generation)
        self.assertEqual(1, request.dns_generation)
        self.assertFalse(request.trust_env)
        self.assertFalse(request.follow_redirects)
        for timeout in (
            request.connect_timeout_seconds,
            request.write_timeout_seconds,
            request.read_timeout_seconds,
            request.whole_operation_timeout_seconds,
        ):
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 5)

    def test_identity_rotation_is_observed_on_the_next_request(self) -> None:
        first_context = _context()
        second_context = _context()
        provider = InMemoryMTLSClientIdentityProvider(
            _snapshot(context=first_context)
        )
        transport, _resolver, backend = _transport(provider=provider)
        transport.introspect(
            b"one", introspection_uri=ENDPOINT, timeout_seconds=5
        )
        provider.replace(
            _snapshot(generation=2, context=second_context)
        )
        transport.introspect(
            b"two", introspection_uri=ENDPOINT, timeout_seconds=5
        )
        self.assertEqual([1, 2], [item.credential_generation for item in backend.requests])
        self.assertIs(first_context, backend.requests[0].ssl_context)
        self.assertIs(second_context, backend.requests[1].ssl_context)

    def test_expired_identity_stops_before_dns_or_network(self) -> None:
        provider = InMemoryMTLSClientIdentityProvider(
            _snapshot(expires_at=100.0)
        )
        transport, resolver, backend = _transport(provider=provider)
        with self.assertRaises(IngressError):
            transport.introspect(
                b"opaque", introspection_uri=ENDPOINT, timeout_seconds=5
            )
        self.assertEqual([], resolver.calls)
        self.assertEqual([], backend.requests)

    def test_complete_dns_answer_set_must_be_global_and_bounded(self) -> None:
        cases = (
            (),
            (GLOBAL_IP, "127.0.0.1"),
            tuple(f"8.8.8.{index}" for index in range(1, 18)),
        )
        for addresses in cases:
            with self.subTest(addresses=addresses):
                resolver = _Resolver(
                    IntrospectionDNSResolution(addresses, 200.0, 1)
                )
                backend = _Backend()
                transport, _resolver, _backend = _transport(
                    resolver=resolver, backend=backend
                )
                with self.assertRaises(IngressError):
                    transport.introspect(
                        b"opaque", introspection_uri=ENDPOINT, timeout_seconds=5
                    )
                self.assertEqual([], backend.requests)

    def test_response_status_headers_peer_and_body_fail_closed(self) -> None:
        valid_headers = (("content-type", "application/json"),)
        cases = (
            IntrospectionPostResponse(302, valid_headers, b"{}", GLOBAL_IP),
            IntrospectionPostResponse(
                200,
                valid_headers + (("location", "https://other.example/"),),
                b"{}",
                GLOBAL_IP,
            ),
            IntrospectionPostResponse(
                200,
                valid_headers + (("content-encoding", "gzip"),),
                b"{}",
                GLOBAL_IP,
            ),
            IntrospectionPostResponse(
                200, (("content-type", "text/plain"),), b"{}", GLOBAL_IP
            ),
            IntrospectionPostResponse(
                200,
                (("content-type", "application/json"),) * 2,
                b"{}",
                GLOBAL_IP,
            ),
            IntrospectionPostResponse(200, valid_headers, b"{}", "8.8.8.8"),
            IntrospectionPostResponse(
                200,
                valid_headers,
                b"x" * (MAX_INTROSPECTION_RESPONSE_BYTES + 1),
                GLOBAL_IP,
            ),
            IntrospectionPostResponse(
                200,
                valid_headers + (("content-length", "3"),),
                b"{}",
                GLOBAL_IP,
            ),
        )
        for response in cases:
            with self.subTest(response=repr(response)):
                transport, _resolver, _backend = _transport(
                    backend=_Backend(response)
                )
                with self.assertRaises(IngressError) as captured:
                    transport.introspect(
                        b"opaque", introspection_uri=ENDPOINT, timeout_seconds=5
                    )
                self.assertEqual(
                    IngressFailureCode.AUTH_UNAVAILABLE,
                    captured.exception.code,
                )

    def test_header_count_limit_is_enforced_after_network(self) -> None:
        headers = (("content-type", "application/json"),) + tuple(
            (f"x-{index}", "v") for index in range(64)
        )
        transport, _resolver, _backend = _transport(
            backend=_Backend(
                IntrospectionPostResponse(200, headers, b"{}", GLOBAL_IP)
            )
        )
        with self.assertRaises(IngressError):
            transport.introspect(
                b"opaque", introspection_uri=ENDPOINT, timeout_seconds=5
            )


class HTTPXIntrospectionPostBackendTests(unittest.TestCase):
    def request(self) -> IntrospectionPostRequest:
        return IntrospectionPostRequest(
            endpoint=ENDPOINT,
            connect_ip=GLOBAL_IP,
            expected_peer_ips=(GLOBAL_IP,),
            host_header="auth.example.test",
            server_hostname="auth.example.test",
            port=443,
            headers=(
                ("Host", "auth.example.test"),
                ("Accept", "application/json"),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Cache-Control", "no-store"),
            ),
            body=b"token=opaque",
            ssl_context=_context(),
            dns_generation=1,
            credential_generation=1,
            deadline_monotonic=105.0,
            connect_timeout_seconds=5.0,
            write_timeout_seconds=5.0,
            read_timeout_seconds=5.0,
            whole_operation_timeout_seconds=5.0,
        )

    def test_backend_streams_with_custom_mtls_context_and_closes_pool(self) -> None:
        captured: dict[str, object] = {}

        class _Response:
            status_code = 200
            headers = httpx_headers = type(
                "Headers",
                (),
                {"multi_items": lambda self: [("content-type", "application/json")]},
            )()

            async def aiter_raw(self):
                yield b"{"
                yield b"}"

            async def aclose(self) -> None:
                captured["response_closed"] = True

        class _Transport:
            def __init__(self, *, network_backend, ssl_context) -> None:
                captured["context"] = ssl_context
                self.network_backend = network_backend

            async def handle_async_request(self, request):
                captured["request"] = request
                self.network_backend.peer_ip = GLOBAL_IP
                return _Response()

            async def aclose(self) -> None:
                captured["transport_closed"] = True

        request = self.request()
        with patch.object(transport_module, "_PinnedHTTPTransport", _Transport):
            response = anyio.run(HTTPXIntrospectionPostBackend().post, request)
        self.assertEqual(b"{}", response.body)
        self.assertIs(request.ssl_context, captured["context"])
        self.assertTrue(captured["response_closed"])
        self.assertTrue(captured["transport_closed"])
        self.assertEqual("identity", captured["request"].headers["accept-encoding"])

    def test_backend_aborts_oversize_stream_and_closes_pool(self) -> None:
        captured: dict[str, object] = {}

        class _Response:
            status_code = 200
            headers = type("Headers", (), {"multi_items": lambda self: []})()

            async def aiter_raw(self):
                yield b"x" * (MAX_INTROSPECTION_RESPONSE_BYTES + 1)

            async def aclose(self) -> None:
                captured["response_closed"] = True

        class _Transport:
            def __init__(self, *, network_backend, ssl_context) -> None:
                del ssl_context
                self.network_backend = network_backend

            async def handle_async_request(self, _request):
                self.network_backend.peer_ip = GLOBAL_IP
                return _Response()

            async def aclose(self) -> None:
                captured["transport_closed"] = True

        with patch.object(transport_module, "_PinnedHTTPTransport", _Transport):
            with self.assertRaises(IntrospectionTransportError):
                anyio.run(HTTPXIntrospectionPostBackend().post, self.request())
        self.assertTrue(captured["response_closed"])
        self.assertTrue(captured["transport_closed"])


if __name__ == "__main__":
    unittest.main()
