"""Candidate-B-only sealed route for an isolated Coding Tools backend.

This is a deployment-glue reference module.  It deliberately does *not*
relax the normal Gateway fixed-public-endpoint client.  A Candidate-B process
installs this module once, uses the exact IPv4 loopback endpoint below, and
never forwards an outbound OAuth bearer to that loopback listener.

The module is kept separate from the ordinary ``harness_gateway`` import
surface so normal Gateway compositions retain their existing public endpoint,
DNS, TLS, and peer-address requirements unchanged.
"""

from __future__ import annotations

import asyncio
import http.client
import math
import socket
import time
from collections.abc import Callable, Sequence
from typing import Any

from harness_gateway.tools import coding_tools_client as _client


LOOPBACK_ENDPOINT = "http://127.0.0.1:28668/mcp"
LOOPBACK_HOST = "127.0.0.1"
LOOPBACK_PORT = 28668
LOOPBACK_PATH = "/mcp"
_NON_SECRET_PLACEHOLDER_BEARER = "candidate-loopback-transport-placeholder"


def _failure(code: _client.CodingToolsClientFailure) -> _client.CodingToolsClientError:
    return _client.CodingToolsClientError(code)


def candidate_validated_endpoint(value: object) -> tuple[str, int, str]:
    """Accept exactly the literal candidate listener and nothing caller-shaped."""

    if value != LOOPBACK_ENDPOINT:
        raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
    return LOOPBACK_HOST, LOOPBACK_PORT, LOOPBACK_PATH


def candidate_validated_addresses(values: Sequence[str]) -> tuple[str, ...]:
    """Accept the sole literal peer yielded by ``CandidateLoopbackResolver``."""

    if tuple(values) != (LOOPBACK_HOST,):
        raise _failure(_client.CodingToolsClientFailure.DNS_REJECTED)
    return (LOOPBACK_HOST,)


class CandidateLoopbackResolver:
    """No-DNS resolver for the one literal candidate backend listener."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        ttl_seconds: float = 60.0,
    ) -> None:
        if (
            not callable(clock)
            or type(ttl_seconds) not in {int, float}
            or isinstance(ttl_seconds, bool)
            or not math.isfinite(float(ttl_seconds))
            or not 0 < float(ttl_seconds) <= 300.0
        ):
            raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
        self._clock = clock
        self._ttl_seconds = float(ttl_seconds)

    async def resolve(self, hostname: str, port: int) -> _client.DNSResolution:
        if hostname != LOOPBACK_HOST or port != LOOPBACK_PORT:
            raise _failure(_client.CodingToolsClientFailure.DNS_REJECTED)
        now = self._clock()
        if (
            type(now) not in {int, float}
            or isinstance(now, bool)
            or not math.isfinite(float(now))
        ):
            raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
        return _client.DNSResolution(
            addresses=(LOOPBACK_HOST,),
            generation=1,
            expires_at_monotonic=float(now) + self._ttl_seconds,
        )


class _LiteralLoopbackHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection that opens an AF_INET socket without name lookup."""

    def connect(self) -> None:
        # ``HTTPConnection.connect`` normally delegates to
        # ``socket.create_connection``, which may invoke ``getaddrinfo`` even
        # for a numeric address.  The sealed route must not perform a name
        # lookup, so open exactly one IPv4 socket to the literal peer instead.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect((LOOPBACK_HOST, LOOPBACK_PORT))
        except BaseException:
            sock.close()
            raise
        self.sock = sock


class CandidateLoopbackPostBackend:
    """One bounded literal-IPv4 HTTP POST with bearer stripping.

    The public Coding Tools bearer remains an external credential domain.  The
    source transport may construct an Authorization header as part of its
    generic MCP lifecycle, but this backend discards it before bytes leave the
    Candidate-B process.  No proxy lookup, DNS lookup, redirect handling, or
    TLS negotiation exists on this sealed loopback path.
    """

    @staticmethod
    def _validate(request: object) -> _client.ValidatedPostRequest:
        if not isinstance(request, _client.ValidatedPostRequest):
            raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
        if (
            request.method != "POST"
            or request.endpoint != LOOPBACK_ENDPOINT
            or request.connect_ip != LOOPBACK_HOST
            or request.expected_peer_ips != (LOOPBACK_HOST,)
            or request.host_header != LOOPBACK_HOST
            or request.server_hostname != LOOPBACK_HOST
            or request.trust_env
            or request.follow_redirects
            or type(request.dns_generation) is not int
            or request.dns_generation != 1
            or type(request.credential_generation) is not int
            or request.credential_generation <= 0
            or type(request.deadline_monotonic) not in {int, float}
            or isinstance(request.deadline_monotonic, bool)
            or not math.isfinite(float(request.deadline_monotonic))
            or type(request.connect_timeout_seconds) not in {int, float}
            or type(request.write_timeout_seconds) not in {int, float}
            or type(request.read_timeout_seconds) not in {int, float}
            or type(request.whole_operation_timeout_seconds) not in {int, float}
            or not 0 < request.connect_timeout_seconds <= _client.CONNECT_TIMEOUT_SECONDS
            or not 0 < request.write_timeout_seconds <= _client.WRITE_TIMEOUT_SECONDS
            or not 0 < request.read_timeout_seconds <= _client.READ_TIMEOUT_SECONDS
            or not 0 < request.whole_operation_timeout_seconds <= _client.WHOLE_OPERATION_TIMEOUT_SECONDS
            or request.connect_timeout_seconds > request.whole_operation_timeout_seconds
            or request.write_timeout_seconds > request.whole_operation_timeout_seconds
            or request.read_timeout_seconds > request.whole_operation_timeout_seconds
            or type(request.body) is not bytes
            or len(request.body) > _client.MAX_REQUEST_BYTES
        ):
            raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
        return request

    @staticmethod
    def _wire_headers(headers: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
        allowed = {
            "accept",
            "authorization",
            "content-type",
            "host",
            "mcp-method",
            "mcp-name",
            "mcp-protocol-version",
            "mcp-session-id",
        }
        result: list[tuple[str, str]] = []
        seen: set[str] = set()
        for name, value in headers:
            if not isinstance(name, str) or not isinstance(value, str):
                raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
            lower = name.lower()
            if lower in seen or lower not in allowed:
                raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
            seen.add(lower)
            # Deliberately do not inspect, retain, or forward a bearer value.
            if lower != "authorization":
                result.append((name, value))
        if "host" not in seen or not any(
            name.lower() == "host" and value == LOOPBACK_HOST for name, value in result
        ):
            raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
        return tuple(result)

    @staticmethod
    def _post_sync(request: _client.ValidatedPostRequest) -> _client.ValidatedPostResponse:
        validated = CandidateLoopbackPostBackend._validate(request)
        remaining = float(validated.deadline_monotonic) - time.monotonic()
        timeout = min(
            float(validated.connect_timeout_seconds),
            float(validated.write_timeout_seconds),
            float(validated.read_timeout_seconds),
            float(validated.whole_operation_timeout_seconds),
            remaining,
        )
        if timeout <= 0:
            raise _failure(_client.CodingToolsClientFailure.TIMEOUT)
        connection = _LiteralLoopbackHTTPConnection(
            LOOPBACK_HOST, LOOPBACK_PORT, timeout=timeout
        )
        response: http.client.HTTPResponse | None = None
        try:
            # Capture the connected peer before ``HTTPResponse`` may release a
            # close-delimited socket.  The target is still a literal IPv4
            # address: no hostname resolution or proxy discovery occurs.
            connection.connect()
            sock = connection.sock
            if sock is None or sock.getpeername()[0] != LOOPBACK_HOST:
                raise _failure(_client.CodingToolsClientFailure.PEER_IP_MISMATCH)
            connection.putrequest(
                "POST", LOOPBACK_PATH, skip_host=True, skip_accept_encoding=True
            )
            for name, value in CandidateLoopbackPostBackend._wire_headers(validated.headers):
                connection.putheader(name, value)
            connection.putheader("Content-Length", str(len(validated.body)))
            connection.endheaders(validated.body)
            response = connection.getresponse()
            body = response.read(_client.MAX_RESPONSE_BYTES + 1)
            if len(body) > _client.MAX_RESPONSE_BYTES:
                raise _failure(_client.CodingToolsClientFailure.RESPONSE_TOO_LARGE)
            return _client.ValidatedPostResponse(
                status_code=response.status,
                headers=tuple(response.getheaders()),
                body=body,
                peer_ip=LOOPBACK_HOST,
            )
        except _client.CodingToolsClientError:
            raise
        except socket.timeout as exc:
            raise _failure(_client.CodingToolsClientFailure.TIMEOUT) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise _failure(_client.CodingToolsClientFailure.CONNECT_FAILED) from exc
        finally:
            if response is not None:
                response.close()
            connection.close()

    async def post(self, request: _client.ValidatedPostRequest) -> _client.ValidatedPostResponse:
        return await asyncio.to_thread(self._post_sync, request)


class CandidateLoopbackCodingToolsClient(_client.CodingToolsMCPClient):
    """The ordinary client facade constrained to the installed literal route."""

    def __init__(
        self,
        *,
        mode: str,
        resolver: object,
        backend: object,
        bearer_provider: _client.BearerProvider,
        endpoint: str = _client.CODING_TOOLS_MCP_ENDPOINT,
        catalog_gate: _client.CatalogGate | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # The retained Runtime factory still supplies its public default.  The
        # subclass permits only that literal at this composition seam, then
        # replaces it with the independently pinned candidate endpoint.
        if (
            endpoint != _client.CODING_TOOLS_MCP_ENDPOINT
            or not isinstance(resolver, CandidateLoopbackResolver)
            or not isinstance(backend, CandidateLoopbackPostBackend)
        ):
            raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
        super().__init__(
            mode=mode,
            resolver=resolver,
            backend=backend,
            bearer_provider=bearer_provider,
            endpoint=LOOPBACK_ENDPOINT,
            catalog_gate=catalog_gate,
            clock=clock,
        )


def candidate_client_factory(mode: str) -> CandidateLoopbackCodingToolsClient:
    """Return a client with a non-secret lifecycle placeholder.

    The placeholder only satisfies the retained client correlation contract;
    ``CandidateLoopbackPostBackend`` removes the resulting Authorization header
    before it is transmitted.  It is not a real credential and grants nothing.
    """

    return CandidateLoopbackCodingToolsClient(
        mode=mode,
        resolver=CandidateLoopbackResolver(),
        backend=CandidateLoopbackPostBackend(),
        bearer_provider=_client.InMemoryBearerProvider(
            _NON_SECRET_PLACEHOLDER_BEARER, granted_scopes=()
        ),
    )


def install_candidate_loopback_route() -> Callable[[], None]:
    """Install the sealed candidate validators and return an exact restorer.

    Candidate B invokes this once during process composition and never calls the
    restorer.  Tests invoke the returned function in ``finally`` so normal
    fixed-public client tests share no global state.
    """

    prior_endpoint = _client._validated_endpoint
    prior_addresses = _client._validated_addresses
    _client._validated_endpoint = candidate_validated_endpoint
    _client._validated_addresses = candidate_validated_addresses

    def restore() -> None:
        _client._validated_endpoint = prior_endpoint
        _client._validated_addresses = prior_addresses

    return restore


class CandidateManifestBoundCodingToolsClient:
    """Preserve the public fixed git-status schema on a sealed backend root.

    The isolated Coding Tools Backend Mode process is launched with its own
    immutable workspace root equal to the handoff worktree.  This wrapper never
    calls ``set_default_cwd`` and therefore cannot change any runtime-wide or
    cross-task state.  It only translates the stable zero-argument public
    ``coding_git_status`` wrapper to the backend's explicit ``path='.'``.
    """

    def __init__(self, client: CandidateLoopbackCodingToolsClient) -> None:
        if not isinstance(client, CandidateLoopbackCodingToolsClient):
            raise _failure(_client.CodingToolsClientFailure.INVALID_CONFIGURATION)
        self._client = client

    def __getattr__(self, name: str) -> object:
        return getattr(self._client, name)

    async def __aenter__(self) -> "CandidateManifestBoundCodingToolsClient":
        await self._client.__aenter__()
        return self

    async def call_tool(self, name: str, arguments: object) -> object:
        if name == "set_default_cwd":
            # This candidate route binds CTM at process launch.  Mutable
            # backend-CWD control is never part of its Gateway transport.
            raise _failure(_client.CodingToolsClientFailure.INVALID_REQUEST)
        if name == "git_status":
            if not isinstance(arguments, dict) or arguments:
                raise _failure(_client.CodingToolsClientFailure.INVALID_REQUEST)
            return await self._client.call_tool("git_status", {"path": "."})
        return await self._client.call_tool(name, arguments)

    async def __aexit__(
        self, exc_type: object, exc_value: object, traceback: object
    ) -> object:
        return await self._client.__aexit__(exc_type, exc_value, traceback)


def candidate_manifest_client_factory(mode: str) -> CandidateManifestBoundCodingToolsClient:
    """Create a client for a CTM listener rooted at the manifest worktree."""

    return CandidateManifestBoundCodingToolsClient(candidate_client_factory(mode))
