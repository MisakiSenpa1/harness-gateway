"""Fixed-endpoint Coding Tools MCP client with a POST-only transport.

This module is the only Harness Gateway import surface for the MCP SDK and its
runtime dependencies.  The HTTP backend is injected because a production
backend must connect to a prevalidated IP while preserving the original Host
header, TLS SNI, and peer-address verification.
"""

from __future__ import annotations

import asyncio
import hmac
import hashlib
import ipaddress
import json
import math
import re
import secrets
import socket
import ssl
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from decimal import Decimal, DecimalException
from enum import Enum
from typing import Any, Callable, Mapping, Protocol, Sequence, cast
from urllib.parse import urlsplit

import anyio
import httpcore2
import httpx2
import mcp
from mcp import types as mcp_types
from mcp.shared.message import ClientMessageMetadata, SessionMessage

from .coding_tools_catalog import (
    CatalogGateError,
    CatalogSessionBinding,
    LEGACY_PROFILE_ID,
    MODERN_PROFILE_ID,
)


CODING_TOOLS_MCP_ENDPOINT = "https://mcp.oceanode.space/mcp"
CODING_TOOLS_RESOURCE_AUDIENCE = CODING_TOOLS_MCP_ENDPOINT
LEGACY_MODE = "legacy"
LEGACY_PROTOCOL_VERSION = "2025-11-25"
MODERN_MODE = "2026-07-28"

MAX_BEARER_BYTES = 8_192
MAX_DNS_ADDRESSES = 16
MAX_DNS_TTL_SECONDS = 300.0
MAX_CREDENTIAL_LIFETIME_SECONDS = 3_600.0
MAX_REQUEST_BYTES = 1_114_112
MAX_RESPONSE_BYTES = 8_388_608
MAX_JSON_DEPTH = 40
MAX_JSON_VALUES = 16_512
MAX_JSON_KEYS = 8_256
MAX_RESPONSE_HEADERS = 128
MAX_RESPONSE_HEADER_BYTES = 65_536
MAX_SSE_EVENTS = 4_096
MAX_SSE_LINE_BYTES = 1_048_576
MAX_SSE_EVENT_BYTES = 1_048_576
CONNECT_TIMEOUT_SECONDS = 10.0
WRITE_TIMEOUT_SECONDS = 30.0
READ_TIMEOUT_SECONDS = 300.0
WHOLE_OPERATION_TIMEOUT_SECONDS = 600.0

_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_HEADER_VALUE_RE = re.compile(r"[\x20-\x7e]*")


class CodingToolsClientFailure(str, Enum):
    INVALID_CONFIGURATION = "invalid_configuration"
    INVALID_REQUEST = "invalid_request"
    DISCOVERY_REQUIRED = "discovery_required"
    DISCOVERY_REJECTED = "discovery_rejected"
    DNS_REJECTED = "dns_rejected"
    CONNECT_FAILED = "connect_failed"
    TLS_FAILED = "tls_failed"
    TIMEOUT = "timeout"
    PEER_IP_MISMATCH = "peer_ip_mismatch"
    HTTP_STATUS_REJECTED = "http_status_rejected"
    REDIRECT_REJECTED = "redirect_rejected"
    TRANSPORT_REJECTED = "transport_rejected"
    RESPONSE_TOO_LARGE = "response_too_large"
    RESPONSE_MALFORMED = "response_malformed"
    RESPONSE_ID_MISMATCH = "response_id_mismatch"


class CodingToolsClientError(Exception):
    """Finite, redacted client failure."""

    def __init__(
        self,
        code: CodingToolsClientFailure | str,
        *,
        observation: "CodingToolsWireObservation | None" = None,
    ) -> None:
        self.code = CodingToolsClientFailure(code)
        self.observation = observation
        super().__init__(self.code.value)


def _monotonic_now(clock: Callable[[], float]) -> float:
    try:
        value = clock()
    except Exception as exc:
        raise CodingToolsClientError(
            CodingToolsClientFailure.INVALID_CONFIGURATION
        ) from exc
    if (
        type(value) not in {int, float}
        or isinstance(value, bool)
        or not math.isfinite(float(value))
    ):
        raise CodingToolsClientError(
            CodingToolsClientFailure.INVALID_CONFIGURATION
        )
    return float(value)


class IPAddressClass(str, Enum):
    GLOBAL = "global"
    LOOPBACK = "loopback"
    PRIVATE = "private"
    LINK_LOCAL = "link_local"
    MULTICAST = "multicast"
    UNSPECIFIED = "unspecified"
    RESERVED = "reserved"
    NON_GLOBAL = "non_global"


def _canonical_ip_address(value: object) -> str:
    if not isinstance(value, str):
        raise CodingToolsClientError(CodingToolsClientFailure.DNS_REJECTED)
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise CodingToolsClientError(CodingToolsClientFailure.DNS_REJECTED) from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def classify_ip_address(value: str) -> IPAddressClass:
    """Classify one literal address without performing DNS."""

    address = ipaddress.ip_address(_canonical_ip_address(value))
    if address.is_unspecified:
        return IPAddressClass.UNSPECIFIED
    if address.is_loopback:
        return IPAddressClass.LOOPBACK
    if address.is_link_local:
        return IPAddressClass.LINK_LOCAL
    if address.is_multicast:
        return IPAddressClass.MULTICAST
    if address.is_private:
        return IPAddressClass.PRIVATE
    if address.is_reserved:
        return IPAddressClass.RESERVED
    if not address.is_global:
        return IPAddressClass.NON_GLOBAL
    return IPAddressClass.GLOBAL


class DNSResolver(Protocol):
    async def resolve(
        self, hostname: str, port: int
    ) -> "DNSResolution | tuple[str, ...]": ...


@dataclass(frozen=True, slots=True)
class DNSResolution:
    addresses: tuple[str, ...]
    generation: int
    expires_at_monotonic: float


class SystemDNSResolver:
    """System resolver adapter; filtering remains in the transport."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        ttl_seconds: float = MAX_DNS_TTL_SECONDS,
    ) -> None:
        if (
            not callable(clock)
            or type(ttl_seconds) not in {int, float}
            or isinstance(ttl_seconds, bool)
            or not math.isfinite(float(ttl_seconds))
            or not 0 < float(ttl_seconds) <= MAX_DNS_TTL_SECONDS
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        self._clock = clock
        self._ttl_seconds = float(ttl_seconds)
        self._generation = 0

    async def resolve(self, hostname: str, port: int) -> DNSResolution:
        loop = asyncio.get_running_loop()
        try:
            records = await loop.getaddrinfo(
                hostname,
                port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )
        except OSError as exc:
            raise CodingToolsClientError(CodingToolsClientFailure.DNS_REJECTED) from exc
        self._generation += 1
        return DNSResolution(
            addresses=tuple(record[4][0] for record in records),
            generation=self._generation,
            expires_at_monotonic=_monotonic_now(self._clock) + self._ttl_seconds,
        )


class BearerProvider(Protocol):
    def get_snapshot(self) -> "OutboundCredentialSnapshot": ...


@dataclass(frozen=True, slots=True, repr=False)
class OutboundCredentialSnapshot:
    bearer: str = field(repr=False)
    resource_audience: str
    generation: int
    principal_hmac_sha256: str
    granted_scopes: tuple[str, ...]
    expires_at_monotonic: float

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<redacted>)"


class InMemoryBearerProvider:
    """Mutable in-memory bearer holder with redacted representation."""

    __slots__ = (
        "_audience",
        "_clock",
        "_expires_at_monotonic",
        "_generation",
        "_granted_scopes",
        "_identity_key",
        "_lifetime_seconds",
        "_secret",
    )

    def __init__(
        self,
        bearer: str,
        *,
        resource_audience: str = CODING_TOOLS_RESOURCE_AUDIENCE,
        granted_scopes: Sequence[str] = (),
        lifetime_seconds: float = WHOLE_OPERATION_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            not callable(clock)
            or type(lifetime_seconds) not in {int, float}
            or isinstance(lifetime_seconds, bool)
            or not math.isfinite(float(lifetime_seconds))
            or not 0 < float(lifetime_seconds) <= MAX_CREDENTIAL_LIFETIME_SECONDS
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        self._secret = bytearray()
        self._identity_key = secrets.token_bytes(32)
        self._generation = 0
        self._clock = clock
        self._lifetime_seconds = float(lifetime_seconds)
        self._audience = self._validated_audience(resource_audience)
        self._granted_scopes = self._validated_scopes(granted_scopes)
        self._expires_at_monotonic = 0.0
        self.replace(bearer)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<redacted>)"

    @staticmethod
    def _validated_bytes(value: object) -> bytes:
        if not isinstance(value, str):
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_CONFIGURATION)
        try:
            encoded = value.encode("ascii")
        except UnicodeEncodeError as exc:
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            ) from exc
        if (
            not encoded
            or len(encoded) > MAX_BEARER_BYTES
            or any(byte <= 0x20 or byte == 0x7F for byte in encoded)
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_CONFIGURATION)
        return encoded

    @staticmethod
    def _validated_audience(value: object) -> str:
        if value != CODING_TOOLS_RESOURCE_AUDIENCE:
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        return cast(str, value)

    @staticmethod
    def _validated_scopes(values: Sequence[str]) -> tuple[str, ...]:
        if isinstance(values, (str, bytes)):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        try:
            normalized = tuple(sorted(set(values)))
        except TypeError as exc:
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            ) from exc
        if (
            len(normalized) > 64
            or any(
                not isinstance(scope, str)
                or not scope
                or "\x00" in scope
                or len(scope.encode("utf-8")) > 256
                for scope in normalized
            )
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        return normalized

    def replace(
        self,
        bearer: str,
        *,
        resource_audience: str | None = None,
        granted_scopes: Sequence[str] | None = None,
        lifetime_seconds: float | None = None,
    ) -> None:
        encoded = self._validated_bytes(bearer)
        if resource_audience is not None:
            self._audience = self._validated_audience(resource_audience)
        if granted_scopes is not None:
            self._granted_scopes = self._validated_scopes(granted_scopes)
        selected_lifetime = (
            self._lifetime_seconds if lifetime_seconds is None else lifetime_seconds
        )
        if (
            type(selected_lifetime) not in {int, float}
            or isinstance(selected_lifetime, bool)
            or not math.isfinite(float(selected_lifetime))
            or not 0 < float(selected_lifetime) <= MAX_CREDENTIAL_LIFETIME_SECONDS
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        for index in range(len(self._secret)):
            self._secret[index] = 0
        self._secret = bytearray(encoded)
        self._generation += 1
        self._expires_at_monotonic = _monotonic_now(self._clock) + float(
            selected_lifetime
        )

    def get_bearer(self) -> str:
        return bytes(self._secret).decode("ascii")

    def get_snapshot(self) -> OutboundCredentialSnapshot:
        bearer = self.get_bearer()
        bearer_bytes = self._validated_bytes(bearer)
        return OutboundCredentialSnapshot(
            bearer=bearer,
            resource_audience=self._audience,
            generation=self._generation,
            principal_hmac_sha256=hmac.new(
                self._identity_key,
                bearer_bytes,
                hashlib.sha256,
            ).hexdigest(),
            granted_scopes=self._granted_scopes,
            expires_at_monotonic=self._expires_at_monotonic,
        )


def _validated_credential_snapshot(value: object) -> OutboundCredentialSnapshot:
    if not isinstance(value, OutboundCredentialSnapshot):
        raise CodingToolsClientError(CodingToolsClientFailure.INVALID_CONFIGURATION)
    bearer_bytes = InMemoryBearerProvider._validated_bytes(value.bearer)
    del bearer_bytes
    try:
        CatalogSessionBinding(
            profile_id=LEGACY_PROFILE_ID,
            resource_audience=value.resource_audience,
            credential_generation=value.generation,
            outbound_principal_hmac_sha256=value.principal_hmac_sha256,
            granted_scopes=value.granted_scopes,
            credential_expires_at_monotonic=value.expires_at_monotonic,
            session_generation=1,
            list_changed_generation=0,
        )
    except ValueError as exc:
        raise CodingToolsClientError(
            CodingToolsClientFailure.INVALID_CONFIGURATION
        ) from exc
    return value


def _same_credential_snapshot(
    left: OutboundCredentialSnapshot,
    right: OutboundCredentialSnapshot,
) -> bool:
    return (
        left.resource_audience == right.resource_audience
        and left.generation == right.generation
        and hmac.compare_digest(
            left.principal_hmac_sha256,
            right.principal_hmac_sha256,
        )
        and left.granted_scopes == right.granted_scopes
        and left.expires_at_monotonic == right.expires_at_monotonic
        and hmac.compare_digest(left.bearer, right.bearer)
    )


@dataclass(frozen=True, slots=True, repr=False)
class ValidatedPostRequest:
    method: str
    endpoint: str
    connect_ip: str
    expected_peer_ips: tuple[str, ...]
    host_header: str
    server_hostname: str
    headers: tuple[tuple[str, str], ...]
    body: bytes = field(repr=False)
    dns_generation: int = 1
    credential_generation: int = 1
    catalog_sha256: str | None = None
    deadline_monotonic: float | None = None
    connect_timeout_seconds: float = CONNECT_TIMEOUT_SECONDS
    write_timeout_seconds: float = WRITE_TIMEOUT_SECONDS
    read_timeout_seconds: float = READ_TIMEOUT_SECONDS
    whole_operation_timeout_seconds: float = WHOLE_OPERATION_TIMEOUT_SECONDS
    trust_env: bool = False
    follow_redirects: bool = False

    def __repr__(self) -> str:
        return f"{type(self).__name__}(method={self.method!r}, <redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class ValidatedPostResponse:
    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes = field(repr=False)
    peer_ip: str

    def __repr__(self) -> str:
        return f"{type(self).__name__}(status_code={self.status_code!r}, <redacted>)"


class ValidatedIPPostBackend(Protocol):
    """Backend that connects to connect_ip using host_header and TLS SNI."""

    async def post(self, request: ValidatedPostRequest) -> ValidatedPostResponse: ...


class _PinnedNetworkBackend(httpcore2.AsyncNetworkBackend):
    """Connect an origin host to one prevalidated literal address."""

    def __init__(
        self,
        *,
        origin_host: str,
        connect_ip: str,
        expected_peer_ips: tuple[str, ...],
    ) -> None:
        self._origin_host = origin_host
        self._connect_ip = connect_ip
        self._expected_peer_ips = frozenset(expected_peer_ips)
        self._backend = httpcore2.AnyIOBackend()
        self.peer_ip: str | None = None

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        if host != self._origin_host or port != 443:
            raise CodingToolsClientError(
                CodingToolsClientFailure.TRANSPORT_REJECTED
            )
        stream = await self._backend.connect_tcp(
            self._connect_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=cast(Any, socket_options),
        )
        server_address = stream.get_extra_info("server_addr")
        try:
            raw_peer = server_address[0]
            peer = _canonical_ip_address(raw_peer)
        except (CodingToolsClientError, IndexError, TypeError) as exc:
            await stream.aclose()
            raise CodingToolsClientError(
                CodingToolsClientFailure.PEER_IP_MISMATCH
            ) from exc
        if peer != self._connect_ip or peer not in self._expected_peer_ips:
            await stream.aclose()
            raise CodingToolsClientError(
                CodingToolsClientFailure.PEER_IP_MISMATCH
            )
        self.peer_ip = peer
        return stream

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: object | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        del path, timeout, socket_options
        raise CodingToolsClientError(CodingToolsClientFailure.TRANSPORT_REJECTED)

    async def sleep(self, seconds: float) -> None:
        await anyio.sleep(seconds)


class _CoreResponseStream(httpx2.AsyncByteStream):
    def __init__(self, stream: object) -> None:
        self._stream = stream

    async def __aiter__(self):
        async for part in cast(Any, self._stream):
            yield part

    async def aclose(self) -> None:
        close = getattr(self._stream, "aclose", None)
        if callable(close):
            await close()


class _PinnedHTTPTransport(httpx2.AsyncBaseTransport):
    def __init__(
        self,
        *,
        network_backend: _PinnedNetworkBackend,
    ) -> None:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        self._network_backend = network_backend
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=context,
            max_connections=1,
            max_keepalive_connections=0,
            keepalive_expiry=0.0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=network_backend,
        )

    async def handle_async_request(
        self, request: httpx2.Request
    ) -> httpx2.Response:
        core_request = httpcore2.Request(
            method=request.method,
            url=httpcore2.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        response = await self._pool.handle_async_request(core_request)
        return httpx2.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_CoreResponseStream(response.stream),
            extensions=response.extensions,
            request=request,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


class HTTPXValidatedIPPostBackend:
    """One-request httpx2/httpcore2 backend with DNS pinning and no retry."""

    async def post(self, request: ValidatedPostRequest) -> ValidatedPostResponse:
        try:
            expected_peer_ips = _validated_addresses(request.expected_peer_ips)
            connect_ip = _canonical_ip_address(request.connect_ip)
        except (AttributeError, CodingToolsClientError) as exc:
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            ) from exc
        if (
            not isinstance(request, ValidatedPostRequest)
            or request.method != "POST"
            or request.endpoint != CODING_TOOLS_MCP_ENDPOINT
            or request.host_header != "mcp.oceanode.space"
            or request.server_hostname != "mcp.oceanode.space"
            or connect_ip != request.connect_ip
            or expected_peer_ips != request.expected_peer_ips
            or connect_ip not in expected_peer_ips
            or request.trust_env
            or request.follow_redirects
            or type(request.dns_generation) is not int
            or request.dns_generation <= 0
            or type(request.credential_generation) is not int
            or request.credential_generation <= 0
            or (
                request.catalog_sha256 is not None
                and re.fullmatch(r"[0-9a-f]{64}", request.catalog_sha256) is None
            )
            or type(request.deadline_monotonic) not in {int, float}
            or isinstance(request.deadline_monotonic, bool)
            or not math.isfinite(float(request.deadline_monotonic))
            or type(request.connect_timeout_seconds) not in {int, float}
            or not 0 < request.connect_timeout_seconds <= CONNECT_TIMEOUT_SECONDS
            or type(request.write_timeout_seconds) not in {int, float}
            or not 0 < request.write_timeout_seconds <= WRITE_TIMEOUT_SECONDS
            or type(request.read_timeout_seconds) not in {int, float}
            or not 0 < request.read_timeout_seconds <= READ_TIMEOUT_SECONDS
            or type(request.whole_operation_timeout_seconds) not in {int, float}
            or not 0
            < request.whole_operation_timeout_seconds
            <= WHOLE_OPERATION_TIMEOUT_SECONDS
            or request.connect_timeout_seconds
            > request.whole_operation_timeout_seconds
            or request.write_timeout_seconds > request.whole_operation_timeout_seconds
            or request.read_timeout_seconds > request.whole_operation_timeout_seconds
            or len(request.body) > MAX_REQUEST_BYTES
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        backend = _PinnedNetworkBackend(
            origin_host=request.server_hostname,
            connect_ip=request.connect_ip,
            expected_peer_ips=request.expected_peer_ips,
        )
        transport = _PinnedHTTPTransport(network_backend=backend)
        headers = dict(request.headers)
        headers["Accept-Encoding"] = "identity"
        headers["Content-Length"] = str(len(request.body))
        http_request = httpx2.Request(
            "POST",
            request.endpoint,
            headers=headers,
            content=request.body,
            extensions={
                "timeout": {
                    "connect": request.connect_timeout_seconds,
                    "write": request.write_timeout_seconds,
                    "read": request.read_timeout_seconds,
                    "pool": request.connect_timeout_seconds,
                }
            },
        )
        response: httpx2.Response | None = None
        body = bytearray()
        try:
            with anyio.fail_after(request.whole_operation_timeout_seconds):
                response = await transport.handle_async_request(http_request)
                async for chunk in response.aiter_raw():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise CodingToolsClientError(
                            CodingToolsClientFailure.RESPONSE_TOO_LARGE
                        )
        except CodingToolsClientError:
            raise
        except (
            TimeoutError,
            httpcore2.ConnectTimeout,
            httpcore2.ReadTimeout,
            httpcore2.WriteTimeout,
            httpx2.TimeoutException,
        ) as exc:
            raise CodingToolsClientError(
                CodingToolsClientFailure.TIMEOUT
            ) from exc
        except (httpcore2.ConnectError, httpx2.ConnectError) as exc:
            cause: BaseException | None = exc
            tls_failure = False
            while cause is not None:
                if isinstance(cause, ssl.SSLError):
                    tls_failure = True
                    break
                cause = cause.__cause__
            raise CodingToolsClientError(
                CodingToolsClientFailure.TLS_FAILED
                if tls_failure
                else CodingToolsClientFailure.CONNECT_FAILED
            ) from exc
        except Exception as exc:
            raise CodingToolsClientError(
                CodingToolsClientFailure.TRANSPORT_REJECTED
            ) from exc
        finally:
            if response is not None:
                await response.aclose()
            await transport.aclose()
        peer_ip = backend.peer_ip
        if peer_ip is None or response is None:
            raise CodingToolsClientError(CodingToolsClientFailure.PEER_IP_MISMATCH)
        return ValidatedPostResponse(
            status_code=response.status_code,
            headers=tuple(response.headers.multi_items()),
            body=bytes(body),
            peer_ip=peer_ip,
        )


class CatalogGate(Protocol):
    def validate_discovery(
        self, result: "CodingToolsDiscoveryResult"
    ) -> "CodingToolsDiscoveryResult": ...

    def validate_tool_list(
        self, result: "CodingToolsToolListResult"
    ) -> "CodingToolsToolListResult": ...

    def validate_tool_call_preflight(
        self, session_binding: CatalogSessionBinding
    ) -> float: ...

    def validate_tool_call(
        self,
        result: "CodingToolsToolCallResult",
        *,
        session_binding: CatalogSessionBinding | None = None,
    ) -> "CodingToolsToolCallResult": ...

    def invalidate_list_changed(self) -> None: ...


@dataclass(frozen=True, slots=True)
class CodingToolsDiscoveryResult:
    protocol_version: str
    supported_versions: tuple[str, ...]
    ttl_ms: int
    cache_scope: str
    canonical_json: str = field(repr=False)
    sha256: str


@dataclass(frozen=True, slots=True)
class CodingToolsConnectionMetadata:
    mode: str
    protocol_version: str
    canonical_json: str = field(repr=False)
    sha256: str


@dataclass(frozen=True, slots=True)
class CodingToolsToolDescriptor:
    name: str
    canonical_json: str = field(repr=False)
    sha256: str


@dataclass(frozen=True, slots=True)
class CodingToolsToolListResult:
    tools: tuple[CodingToolsToolDescriptor, ...]
    next_cursor: str | None
    ttl_ms: int
    cache_scope: str
    canonical_json: str = field(repr=False)
    sha256: str


@dataclass(frozen=True, slots=True)
class CodingToolsToolCallResult:
    kind: str
    is_error: bool | None
    canonical_json: str = field(repr=False)
    sha256: str
    byte_count: int
    http_status_class: int
    upstream_session_id_sha256: str | None
    json_rpc_id_sha256: str


@dataclass(frozen=True, slots=True)
class CodingToolsWireObservation:
    method: str
    http_status: int | None
    http_status_class: int | None
    response_sha256: str | None
    response_byte_count: int | None
    protocol_code: int | None
    upstream_session_id_sha256: str | None
    json_rpc_id_sha256: str | None
    transport_failed: bool


def _reject_json_constant(_token: str) -> None:
    raise ValueError("non-finite JSON constant")


def _finite_decimal(token: str) -> Decimal:
    try:
        value = Decimal(token)
    except DecimalException as exc:
        raise ValueError("invalid JSON number") from exc
    if not value.is_finite():
        raise ValueError("non-finite JSON number")
    return value


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _validate_json_shape(value: object) -> None:
    values = 0
    keys = 0
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        values += 1
        if values > MAX_JSON_VALUES or depth > MAX_JSON_DEPTH:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        if current is None or type(current) in {bool, int, str}:
            continue
        if isinstance(current, Decimal):
            if not current.is_finite():
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            continue
        if type(current) is float:
            if not math.isfinite(cast(float, current)):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            continue
        if isinstance(current, dict):
            keys += len(current)
            if keys > MAX_JSON_KEYS:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            for key, child in current.items():
                if not isinstance(key, str) or "\x00" in key:
                    raise CodingToolsClientError(
                        CodingToolsClientFailure.RESPONSE_MALFORMED
                    )
                stack.append((child, depth + 1))
            continue
        if isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)
            continue
        raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)


def _parse_json_bytes(data: bytes, *, maximum_bytes: int) -> object:
    if not isinstance(data, bytes) or len(data) > maximum_bytes:
        raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_TOO_LARGE)
    try:
        text = data.decode("utf-8", errors="strict")
        parsed = json.loads(
            text,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_decimal,
        )
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise CodingToolsClientError(
            CodingToolsClientFailure.RESPONSE_MALFORMED
        ) from exc
    _validate_json_shape(parsed)
    return parsed


def _canonical_json(value: object, *, maximum_bytes: int) -> str:
    _validate_json_shape(value)

    def decimal_text(number: Decimal) -> str:
        if not number.is_finite():
            raise ValueError("non-finite JSON number")
        if number.is_zero():
            return "0"
        parts = number.as_tuple()
        digits = list(parts.digits)
        exponent = parts.exponent
        if not isinstance(exponent, int):
            raise ValueError("invalid JSON number exponent")
        while len(digits) > 1 and digits[-1] == 0:
            digits.pop()
            exponent += 1
        coefficient = "".join(str(digit) for digit in digits)
        scientific_exponent = len(coefficient) + exponent - 1
        if -6 <= scientific_exponent < 21:
            decimal_point = len(coefficient) + exponent
            if decimal_point <= 0:
                text = "0." + ("0" * -decimal_point) + coefficient
            elif decimal_point >= len(coefficient):
                text = coefficient + ("0" * (decimal_point - len(coefficient)))
            else:
                text = (
                    coefficient[:decimal_point]
                    + "."
                    + coefficient[decimal_point:]
                )
        else:
            mantissa = coefficient[0]
            if len(coefficient) > 1:
                mantissa += "." + coefficient[1:]
            text = f"{mantissa}e{scientific_exponent}"
        return "-" + text if parts.sign else text

    def encode(current: object) -> str:
        if current is None:
            return "null"
        if type(current) is bool:
            return "true" if current else "false"
        if type(current) is int:
            return str(current)
        if isinstance(current, Decimal):
            return decimal_text(current)
        if type(current) is float:
            if not math.isfinite(current):
                raise ValueError("non-finite JSON number")
            return decimal_text(Decimal(repr(current)))
        if isinstance(current, str):
            return json.dumps(current, ensure_ascii=False)
        if isinstance(current, list):
            return "[" + ",".join(encode(item) for item in current) + "]"
        if isinstance(current, dict):
            return "{" + ",".join(
                f"{json.dumps(key, ensure_ascii=False)}:{encode(current[key])}"
                for key in sorted(current)
            ) + "}"
        raise TypeError("unsupported JSON value")

    try:
        result = encode(value)
        encoded = result.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST) from exc
    if len(encoded) > maximum_bytes:
        raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
    return result


def _parse_canonical_json(value: str) -> object:
    try:
        return json.loads(
            value,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_decimal,
        )
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise CodingToolsClientError(
            CodingToolsClientFailure.RESPONSE_MALFORMED
        ) from exc


def _reject_unsupported_tools_list_changed(canonical_json: str) -> None:
    value = _parse_canonical_json(canonical_json)
    capabilities = value.get("capabilities") if isinstance(value, dict) else None
    tools = capabilities.get("tools") if isinstance(capabilities, dict) else None
    list_changed = tools.get("listChanged", False) if isinstance(tools, dict) else False
    if type(list_changed) is not bool:
        raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
    if list_changed:
        raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REJECTED)


def _validated_endpoint(value: object) -> tuple[str, int, str]:
    if value != CODING_TOOLS_MCP_ENDPOINT:
        raise CodingToolsClientError(CodingToolsClientFailure.INVALID_CONFIGURATION)
    parsed = urlsplit(cast(str, value))
    if (
        parsed.scheme != "https"
        or parsed.hostname != "mcp.oceanode.space"
        or parsed.port is not None
        or parsed.path != "/mcp"
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise CodingToolsClientError(CodingToolsClientFailure.INVALID_CONFIGURATION)
    return parsed.hostname, 443, parsed.path


def _validated_addresses(values: Sequence[str]) -> tuple[str, ...]:
    if not values or len(values) > MAX_DNS_ADDRESSES:
        raise CodingToolsClientError(CodingToolsClientFailure.DNS_REJECTED)
    addresses: dict[tuple[int, bytes], str] = {}
    for raw in values:
        address = ipaddress.ip_address(_canonical_ip_address(raw))
        canonical = str(address)
        if classify_ip_address(canonical) is not IPAddressClass.GLOBAL:
            raise CodingToolsClientError(CodingToolsClientFailure.DNS_REJECTED)
        addresses[(address.version, address.packed)] = canonical
    return tuple(addresses[key] for key in sorted(addresses))


def _validated_headers(
    headers: Sequence[tuple[str, str]],
) -> dict[str, str]:
    if len(headers) > MAX_RESPONSE_HEADERS:
        raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
    total = 0
    result: dict[str, str] = {}
    for name, value in headers:
        if (
            not isinstance(name, str)
            or not isinstance(value, str)
            or _TOKEN_RE.fullmatch(name) is None
            or _HEADER_VALUE_RE.fullmatch(value) is None
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        lower = name.lower()
        if lower in result:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        total += len(name.encode("ascii")) + len(value.encode("ascii")) + 4
        if total > MAX_RESPONSE_HEADER_BYTES:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        result[lower] = value
    return result


def _message_from_json(value: object) -> object:
    try:
        return mcp_types.jsonrpc_message_adapter.validate_python(value)
    except Exception as exc:
        raise CodingToolsClientError(
            CodingToolsClientFailure.RESPONSE_MALFORMED
        ) from exc


def _sse_json_values(data: bytes) -> tuple[object, ...]:
    if len(data) > MAX_RESPONSE_BYTES:
        raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_TOO_LARGE)
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CodingToolsClientError(
            CodingToolsClientFailure.RESPONSE_MALFORMED
        ) from exc
    if "\x00" in text:
        raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n\n"):
        raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
    events: list[object] = []
    data_lines: list[str] = []
    event_name = "message"

    def finish_event() -> None:
        nonlocal data_lines, event_name
        if not data_lines:
            event_name = "message"
            return
        if event_name != "message":
            raise CodingToolsClientError(
                CodingToolsClientFailure.RESPONSE_MALFORMED
            )
        raw = "\n".join(data_lines).encode("utf-8")
        if len(raw) > MAX_SSE_EVENT_BYTES:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_TOO_LARGE)
        events.append(_parse_json_bytes(raw, maximum_bytes=MAX_RESPONSE_BYTES))
        if len(events) > MAX_SSE_EVENTS:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        data_lines = []
        event_name = "message"

    for line in text.split("\n"):
        if len(line.encode("utf-8")) > MAX_SSE_LINE_BYTES:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_TOO_LARGE)
        if not line:
            finish_event()
            continue
        if line.startswith(":"):
            continue
        field_name, separator, field_value = line.partition(":")
        if separator and field_value.startswith(" "):
            field_value = field_value[1:]
        if field_name == "data":
            data_lines.append(field_value)
        elif field_name == "event":
            event_name = field_value or "message"
        elif field_name in {"id", "retry"}:
            raise CodingToolsClientError(CodingToolsClientFailure.TRANSPORT_REJECTED)
        else:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
    finish_event()
    if not events:
        raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
    return tuple(events)


def _sse_messages(data: bytes) -> tuple[object, ...]:
    return tuple(_message_from_json(value) for value in _sse_json_values(data))


class PostOnlyMCPTransport:
    """MCP Transport implementation issuing exactly one POST per message."""

    def __init__(
        self,
        *,
        mode: str = LEGACY_MODE,
        resolver: DNSResolver,
        backend: ValidatedIPPostBackend,
        bearer_provider: BearerProvider,
        credential_snapshot: OutboundCredentialSnapshot,
        session_binding: CatalogSessionBinding,
        clock: Callable[[], float] = time.monotonic,
        endpoint: str = CODING_TOOLS_MCP_ENDPOINT,
    ) -> None:
        self._hostname, self._port, _path = _validated_endpoint(endpoint)
        if mode not in {LEGACY_MODE, MODERN_MODE}:
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        self._mode = mode
        self._endpoint = endpoint
        self._resolver = resolver
        self._backend = backend
        self._bearer_provider = bearer_provider
        self._credential_snapshot = _validated_credential_snapshot(
            credential_snapshot
        )
        if not isinstance(session_binding, CatalogSessionBinding) or not callable(clock):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        if (
            session_binding.resource_audience
            != self._credential_snapshot.resource_audience
            or session_binding.credential_generation
            != self._credential_snapshot.generation
            or not hmac.compare_digest(
                session_binding.outbound_principal_hmac_sha256,
                self._credential_snapshot.principal_hmac_sha256,
            )
            or session_binding.granted_scopes
            != self._credential_snapshot.granted_scopes
            or session_binding.credential_expires_at_monotonic
            != self._credential_snapshot.expires_at_monotonic
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        self._session_binding = session_binding
        self._clock = clock
        self._dns_generation = 0
        self._stack: AsyncExitStack | None = None
        self._task_group: anyio.abc.TaskGroup | None = None
        self._session_id: str | None = None
        self._last_observation: CodingToolsWireObservation | None = None
        self._last_error: CodingToolsClientError | None = None
        self._last_raw_result_json: str | None = None
        self._raw_results_by_method: dict[str, str] = {}
        self._pending_tool_call_arguments: (
            tuple[str, str | None, CatalogGate | None, CatalogSessionBinding | None]
            | None
        ) = None

    @property
    def last_observation(self) -> CodingToolsWireObservation | None:
        return self._last_observation

    @property
    def last_error(self) -> CodingToolsClientError | None:
        return self._last_error

    @property
    def last_raw_result_json(self) -> str | None:
        return self._last_raw_result_json

    def raw_result_json(self, method: str) -> str | None:
        return self._raw_results_by_method.get(method)

    def install_tool_call_arguments(
        self,
        name: str,
        canonical_arguments: str | None,
        *,
        catalog_gate: CatalogGate | None = None,
        session_binding: CatalogSessionBinding | None = None,
    ) -> None:
        """Bind one exact arguments object to the next tools/call request."""

        if (
            self._pending_tool_call_arguments is not None
            or not isinstance(name, str)
            or not name
            or len(name.encode("utf-8")) > 128
            or "\x00" in name
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
        if canonical_arguments is not None:
            try:
                parsed = _parse_canonical_json(canonical_arguments)
                if not isinstance(parsed, dict) or _canonical_json(
                    parsed, maximum_bytes=MAX_REQUEST_BYTES
                ) != canonical_arguments:
                    raise ValueError("tool arguments are not canonical")
            except (CodingToolsClientError, TypeError, ValueError) as exc:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.INVALID_REQUEST
                ) from exc
        if (catalog_gate is None) != (session_binding is None):
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
        self._pending_tool_call_arguments = (
            name,
            canonical_arguments,
            catalog_gate,
            session_binding,
        )

    def clear_tool_call_arguments(self) -> None:
        self._pending_tool_call_arguments = None

    def _current_credential_snapshot(self) -> OutboundCredentialSnapshot:
        getter = getattr(self._bearer_provider, "get_snapshot", None)
        if not callable(getter):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        current = _validated_credential_snapshot(getter())
        if (
            not _same_credential_snapshot(current, self._credential_snapshot)
            or _monotonic_now(self._clock) >= current.expires_at_monotonic
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.DISCOVERY_REQUIRED
            )
        return current

    def _resolved_dns(
        self, value: DNSResolution | tuple[str, ...]
    ) -> DNSResolution:
        now = _monotonic_now(self._clock)
        if isinstance(value, DNSResolution):
            resolution = value
        else:
            try:
                addresses = tuple(value)
            except TypeError as exc:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.DNS_REJECTED
                ) from exc
            self._dns_generation += 1
            resolution = DNSResolution(
                addresses=addresses,
                generation=self._dns_generation,
                expires_at_monotonic=now + MAX_DNS_TTL_SECONDS,
            )
        if (
            type(resolution.generation) is not int
            or resolution.generation <= 0
            or type(resolution.expires_at_monotonic) not in {int, float}
            or isinstance(resolution.expires_at_monotonic, bool)
            or not math.isfinite(float(resolution.expires_at_monotonic))
            or not now < float(resolution.expires_at_monotonic)
            or float(resolution.expires_at_monotonic)
            > now + MAX_DNS_TTL_SECONDS
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.DNS_REJECTED)
        return DNSResolution(
            addresses=_validated_addresses(resolution.addresses),
            generation=resolution.generation,
            expires_at_monotonic=float(resolution.expires_at_monotonic),
        )

    @staticmethod
    def _catalog_deadline(
        catalog_gate: CatalogGate,
        catalog_binding: CatalogSessionBinding,
    ) -> float:
        try:
            deadline = catalog_gate.validate_tool_call_preflight(catalog_binding)
        except CatalogGateError as exc:
            raise CodingToolsClientError(
                CodingToolsClientFailure.DISCOVERY_REQUIRED
            ) from exc
        if (
            type(deadline) not in {int, float}
            or isinstance(deadline, bool)
            or not math.isfinite(float(deadline))
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.DISCOVERY_REQUIRED
            )
        return float(deadline)

    async def __aenter__(self):
        if self._stack is not None:
            raise RuntimeError("transport cannot be reentered")
        stack = AsyncExitStack()
        read_writer, read_stream = anyio.create_memory_object_stream[
            SessionMessage | Exception
        ](0)
        write_stream, write_reader = anyio.create_memory_object_stream[SessionMessage](0)
        await stack.enter_async_context(read_writer)
        await stack.enter_async_context(read_stream)
        await stack.enter_async_context(write_stream)
        await stack.enter_async_context(write_reader)
        task_group = await stack.enter_async_context(anyio.create_task_group())
        task_group.start_soon(self._writer, write_reader, read_writer)
        self._stack = stack
        self._task_group = task_group
        return read_stream, write_stream

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        stack = self._stack
        task_group = self._task_group
        self._stack = None
        self._task_group = None
        if task_group is not None:
            task_group.cancel_scope.cancel()
        if stack is not None:
            await stack.__aexit__(exc_type, exc_value, traceback)

    async def _writer(self, write_reader, read_writer) -> None:
        async with write_reader, read_writer:
            async for session_message in write_reader:
                try:
                    await self._post_message(session_message, read_writer)
                except anyio.get_cancelled_exc_class():
                    raise
                except Exception as exc:
                    error = (
                        exc
                        if isinstance(exc, CodingToolsClientError)
                        else CodingToolsClientError(
                            CodingToolsClientFailure.TRANSPORT_REJECTED
                        )
                    )
                    self._last_error = error
                    message = session_message.message
                    method = getattr(message, "method", "unknown")
                    if not isinstance(method, str):
                        method = "unknown"
                    if self._last_observation is None or (
                        self._last_observation.method != method
                    ):
                        self._last_observation = CodingToolsWireObservation(
                            method=method,
                            http_status=None,
                            http_status_class=None,
                            response_sha256=None,
                            response_byte_count=None,
                            protocol_code=None,
                            upstream_session_id_sha256=(
                                None
                                if self._session_id is None
                                else hashlib.sha256(
                                    self._session_id.encode("ascii")
                                ).hexdigest()
                            ),
                            json_rpc_id_sha256=None,
                            transport_failed=True,
                        )
                    if isinstance(message, mcp_types.JSONRPCRequest):
                        await read_writer.send(
                            SessionMessage(
                                mcp_types.JSONRPCError(
                                    jsonrpc="2.0",
                                    id=message.id,
                                    error=mcp_types.ErrorData(
                                        code=-32603,
                                        message=error.code.value,
                                    ),
                                )
                            )
                        )
                    else:
                        await read_writer.send(error)

    async def _post_message(self, session_message: SessionMessage, read_writer) -> None:
        self._last_error = None
        self._last_observation = None
        self._last_raw_result_json = None
        metadata = (
            session_message.metadata
            if isinstance(session_message.metadata, ClientMessageMetadata)
            else None
        )
        if metadata is not None and metadata.resumption_token is not None:
            raise CodingToolsClientError(CodingToolsClientFailure.TRANSPORT_REJECTED)
        metadata_headers = {} if metadata is None or metadata.headers is None else metadata.headers
        permitted_headers: dict[str, str] = {}
        for name, value in metadata_headers.items():
            lower = name.lower()
            if lower == "last-event-id" or lower not in {
                "mcp-protocol-version",
                "mcp-method",
                "mcp-name",
            }:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.TRANSPORT_REJECTED
                )
            if _HEADER_VALUE_RE.fullmatch(value) is None:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.TRANSPORT_REJECTED
                )
            permitted_headers[name] = value

        message = session_message.message
        try:
            payload = message.model_dump(
                by_alias=True,
                mode="json",
                exclude_unset=True,
            )
        except Exception as exc:
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST) from exc
        method_name = getattr(message, "method", None)
        catalog_gate: CatalogGate | None = None
        catalog_binding: CatalogSessionBinding | None = None
        if method_name == "tools/call":
            pending = self._pending_tool_call_arguments
            self._pending_tool_call_arguments = None
            params = payload.get("params")
            body_name = params.get("name") if isinstance(params, dict) else None
            if pending is None or body_name != pending[0]:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.TRANSPORT_REJECTED
                )
            if pending[1] is not None:
                parsed_arguments = _parse_canonical_json(pending[1])
                if not isinstance(parsed_arguments, dict):
                    raise CodingToolsClientError(
                        CodingToolsClientFailure.TRANSPORT_REJECTED
                    )
                params["arguments"] = parsed_arguments
            catalog_gate = pending[2]
            catalog_binding = pending[3]
        stamped_name = next(
            (
                value
                for name, value in permitted_headers.items()
                if name.lower() == "mcp-name"
            ),
            None,
        )
        if stamped_name is not None:
            params = payload.get("params")
            body_name = params.get("name") if isinstance(params, dict) else None
            if not isinstance(body_name, str) or stamped_name != body_name:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.TRANSPORT_REJECTED
                )
        body_text = _canonical_json(payload, maximum_bytes=MAX_REQUEST_BYTES)
        body = body_text.encode("utf-8")
        _parse_json_bytes(body, maximum_bytes=MAX_REQUEST_BYTES)

        operation_started = _monotonic_now(self._clock)
        credential = self._current_credential_snapshot()
        catalog_deadline: float | None = None
        if catalog_gate is not None and catalog_binding is not None:
            catalog_deadline = self._catalog_deadline(
                catalog_gate,
                catalog_binding,
            )
        pre_dns_deadline = min(
            operation_started + WHOLE_OPERATION_TIMEOUT_SECONDS,
            credential.expires_at_monotonic,
            *(() if catalog_deadline is None else (catalog_deadline,)),
        )
        dns_budget = min(
            CONNECT_TIMEOUT_SECONDS,
            pre_dns_deadline - _monotonic_now(self._clock),
        )
        if dns_budget <= 0:
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REQUIRED)
        try:
            with anyio.fail_after(dns_budget):
                raw_resolution = await self._resolver.resolve(
                    self._hostname, self._port
                )
        except TimeoutError as exc:
            raise CodingToolsClientError(
                CodingToolsClientFailure.DNS_REJECTED
            ) from exc
        resolution = self._resolved_dns(raw_resolution)
        addresses = resolution.addresses
        credential = self._current_credential_snapshot()
        if catalog_gate is not None and catalog_binding is not None:
            catalog_deadline = self._catalog_deadline(
                catalog_gate,
                catalog_binding,
            )
        deadline = min(
            operation_started + WHOLE_OPERATION_TIMEOUT_SECONDS,
            credential.expires_at_monotonic,
            resolution.expires_at_monotonic,
            *(() if catalog_deadline is None else (catalog_deadline,)),
        )
        remaining = deadline - _monotonic_now(self._clock)
        if remaining <= 0:
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REQUIRED)
        bearer_bytes = InMemoryBearerProvider._validated_bytes(credential.bearer)
        headers = {
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {bearer_bytes.decode('ascii')}",
            "Content-Type": "application/json",
            "Host": self._hostname,
            **permitted_headers,
        }
        if self._mode == LEGACY_MODE and self._session_id is not None:
            headers["Mcp-Session-Id"] = self._session_id
        request = ValidatedPostRequest(
            method="POST",
            endpoint=self._endpoint,
            connect_ip=addresses[0],
            expected_peer_ips=addresses,
            host_header=self._hostname,
            server_hostname=self._hostname,
            headers=tuple(sorted(headers.items(), key=lambda item: item[0].lower())),
            body=body,
            dns_generation=resolution.generation,
            credential_generation=credential.generation,
            catalog_sha256=(
                None
                if catalog_gate is None
                or getattr(catalog_gate, "observation", None) is None
                else catalog_gate.observation.catalog_sha256
            ),
            deadline_monotonic=deadline,
            connect_timeout_seconds=min(CONNECT_TIMEOUT_SECONDS, remaining),
            write_timeout_seconds=min(WRITE_TIMEOUT_SECONDS, remaining),
            read_timeout_seconds=min(READ_TIMEOUT_SECONDS, remaining),
            whole_operation_timeout_seconds=min(
                WHOLE_OPERATION_TIMEOUT_SECONDS, remaining
            ),
        )
        method_name = getattr(message, "method", "unknown")
        if not isinstance(method_name, str):
            method_name = "unknown"
        try:
            with anyio.fail_after(request.whole_operation_timeout_seconds):
                response = await self._backend.post(request)
        except Exception as exc:
            self._last_observation = CodingToolsWireObservation(
                method=method_name,
                http_status=None,
                http_status_class=None,
                response_sha256=None,
                response_byte_count=None,
                protocol_code=None,
                upstream_session_id_sha256=(
                    None
                    if self._session_id is None
                    else hashlib.sha256(self._session_id.encode("ascii")).hexdigest()
                ),
                json_rpc_id_sha256=None,
                transport_failed=True,
            )
            if isinstance(exc, TimeoutError):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.TIMEOUT,
                    observation=self._last_observation,
                ) from exc
            raise
        self._current_credential_snapshot()
        if _monotonic_now(self._clock) >= deadline:
            raise CodingToolsClientError(CodingToolsClientFailure.TIMEOUT)
        if catalog_gate is not None and catalog_binding is not None:
            self._catalog_deadline(catalog_gate, catalog_binding)
        if not isinstance(response, ValidatedPostResponse):
            raise CodingToolsClientError(CodingToolsClientFailure.TRANSPORT_REJECTED)
        try:
            peer = str(ipaddress.ip_address(response.peer_ip))
        except ValueError as exc:
            raise CodingToolsClientError(
                CodingToolsClientFailure.PEER_IP_MISMATCH
            ) from exc
        if peer != request.connect_ip or peer not in request.expected_peer_ips:
            raise CodingToolsClientError(CodingToolsClientFailure.PEER_IP_MISMATCH)
        if len(response.body) > MAX_RESPONSE_BYTES:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_TOO_LARGE)
        response_headers = _validated_headers(response.headers)
        status_class = response.status_code // 100
        if status_class not in {1, 2, 3, 4, 5}:
            raise CodingToolsClientError(
                CodingToolsClientFailure.RESPONSE_MALFORMED
            )
        response_sha256 = hashlib.sha256(response.body).hexdigest()
        session_digest = (
            None
            if self._session_id is None
            else hashlib.sha256(self._session_id.encode("ascii")).hexdigest()
        )
        self._last_observation = CodingToolsWireObservation(
            method=method_name,
            http_status=response.status_code,
            http_status_class=status_class,
            response_sha256=response_sha256,
            response_byte_count=len(response.body),
            protocol_code=None,
            upstream_session_id_sha256=session_digest,
            json_rpc_id_sha256=None,
            transport_failed=False,
        )
        if 300 <= response.status_code <= 399 or "location" in response_headers:
            raise CodingToolsClientError(CodingToolsClientFailure.REDIRECT_REJECTED)
        if "content-encoding" in response_headers:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        if "last-event-id" in response_headers:
            raise CodingToolsClientError(CodingToolsClientFailure.TRANSPORT_REJECTED)

        response_session_id = response_headers.get("mcp-session-id")
        if response_session_id is not None:
            try:
                encoded_session = response_session_id.encode("ascii")
            except UnicodeEncodeError as exc:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                ) from exc
            if (
                not encoded_session
                or len(encoded_session) > 4_096
                or any(byte < 0x21 or byte == 0x7F for byte in encoded_session)
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            is_legacy_initialize = (
                self._mode == LEGACY_MODE
                and isinstance(message, mcp_types.JSONRPCRequest)
                and message.method == "initialize"
            )
            if is_legacy_initialize:
                self._session_id = response_session_id
            elif self._mode != LEGACY_MODE or not hmac.compare_digest(
                self._session_id or "", response_session_id
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            session_digest = hashlib.sha256(encoded_session).hexdigest()

        is_request = isinstance(message, mcp_types.JSONRPCRequest)
        if not is_request:
            if response.status_code not in {200, 202, 204} or response.body:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            return
        if not response.body:
            if response.status_code != 200:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.HTTP_STATUS_REJECTED,
                    observation=self._last_observation,
                )
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)

        content_type = response_headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type == "application/json":
            raw_messages = (
                _parse_json_bytes(response.body, maximum_bytes=MAX_RESPONSE_BYTES),
            )
        elif content_type == "text/event-stream":
            raw_messages = _sse_json_values(response.body)
        else:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        request_id = payload.get("id") if isinstance(payload, dict) else None
        for raw_incoming in raw_messages:
            if not isinstance(raw_incoming, dict) or not (
                "result" in raw_incoming or "error" in raw_incoming
            ):
                continue
            has_result = "result" in raw_incoming
            has_error = "error" in raw_incoming
            if has_result == has_error:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            expected_keys = (
                {"jsonrpc", "id", "result"}
                if has_result
                else {"jsonrpc", "id", "error"}
            )
            if set(raw_incoming) != expected_keys:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            raw_response_id = raw_incoming.get("id")
            if (
                type(raw_response_id) is not type(request_id)
                or _canonical_json(raw_response_id, maximum_bytes=4_096)
                != _canonical_json(request_id, maximum_bytes=4_096)
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_ID_MISMATCH
                )
        messages = tuple(_message_from_json(value) for value in raw_messages)

        terminal_count = 0
        protocol_code: int | None = None
        json_rpc_id_sha256: str | None = None
        for raw_incoming, incoming in zip(raw_messages, messages, strict=True):
            if isinstance(incoming, (mcp_types.JSONRPCResponse, mcp_types.JSONRPCError)):
                if not isinstance(raw_incoming, dict):
                    raise CodingToolsClientError(
                        CodingToolsClientFailure.RESPONSE_MALFORMED
                    )
                expected_keys = (
                    {"jsonrpc", "id", "result"}
                    if isinstance(incoming, mcp_types.JSONRPCResponse)
                    else {"jsonrpc", "id", "error"}
                )
                if set(raw_incoming) != expected_keys:
                    raise CodingToolsClientError(
                        CodingToolsClientFailure.RESPONSE_MALFORMED
                    )
                raw_response_id = raw_incoming.get("id")
                if (
                    type(raw_response_id) is not type(request_id)
                    or _canonical_json(raw_response_id, maximum_bytes=4_096)
                    != _canonical_json(request_id, maximum_bytes=4_096)
                    or incoming.id != message.id
                ):
                    raise CodingToolsClientError(
                        CodingToolsClientFailure.RESPONSE_ID_MISMATCH
                    )
                terminal_count += 1
                id_json = _canonical_json(raw_response_id, maximum_bytes=4_096)
                json_rpc_id_sha256 = hashlib.sha256(
                    id_json.encode("utf-8")
                ).hexdigest()
                if isinstance(incoming, mcp_types.JSONRPCError):
                    protocol_code = incoming.error.code
                else:
                    self._last_raw_result_json = _canonical_json(
                        raw_incoming["result"],
                        maximum_bytes=MAX_RESPONSE_BYTES,
                    )
                    self._raw_results_by_method[method_name] = (
                        self._last_raw_result_json
                    )
        if terminal_count != 1:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        self._last_observation = CodingToolsWireObservation(
            method=method_name,
            http_status=response.status_code,
            http_status_class=status_class,
            response_sha256=response_sha256,
            response_byte_count=len(response.body),
            protocol_code=protocol_code,
            upstream_session_id_sha256=session_digest,
            json_rpc_id_sha256=json_rpc_id_sha256,
            transport_failed=False,
        )
        if response.status_code != 200:
            raise CodingToolsClientError(
                CodingToolsClientFailure.HTTP_STATUS_REJECTED,
                observation=self._last_observation,
            )
        for incoming in messages:
            await read_writer.send(SessionMessage(cast(Any, incoming)))


class CodingToolsMCPClient:
    """Explicit-profile high-level client returning SDK-free result objects."""

    def __init__(
        self,
        *,
        mode: str,
        resolver: DNSResolver,
        backend: ValidatedIPPostBackend,
        bearer_provider: BearerProvider,
        endpoint: str = CODING_TOOLS_MCP_ENDPOINT,
        catalog_gate: CatalogGate | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        _validated_endpoint(endpoint)
        if mode not in {LEGACY_MODE, MODERN_MODE}:
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_CONFIGURATION)
        if not callable(clock):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        if catalog_gate is not None and any(
            not callable(getattr(catalog_gate, method, None))
            for method in (
                "invalidate_list_changed",
                "validate_discovery",
                "validate_tool_call",
                "validate_tool_call_preflight",
                "validate_tool_list",
            )
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        self._mode = mode
        self._resolver = resolver
        self._backend = backend
        self._bearer_provider = bearer_provider
        self._endpoint = endpoint
        self._clock = clock
        self._catalog_gate = catalog_gate
        self._prior_discover: object | None = None
        self._discovery_result: CodingToolsDiscoveryResult | None = None
        self._connection_metadata: CodingToolsConnectionMetadata | None = None
        self._active_client: mcp.Client | None = None
        self._last_transport: PostOnlyMCPTransport | None = None
        self._catalog_started = False
        self._catalog_complete = False
        self._catalog_expected_cursor: str | None = None
        self._catalog_seen_cursors: set[str] = set()
        self._catalog_tool_names: set[str] = set()
        self._active_credential_snapshot: OutboundCredentialSnapshot | None = None
        self._discovery_credential_snapshot: OutboundCredentialSnapshot | None = None
        self._catalog_session_binding: CatalogSessionBinding | None = None
        self._session_generation = 0
        self._list_changed_generation = 0

    @property
    def mode(self) -> str:
        return self._mode

    def _credential_snapshot(self) -> OutboundCredentialSnapshot:
        getter = getattr(self._bearer_provider, "get_snapshot", None)
        if not callable(getter):
            raise CodingToolsClientError(
                CodingToolsClientFailure.INVALID_CONFIGURATION
            )
        snapshot = _validated_credential_snapshot(getter())
        if _monotonic_now(self._clock) >= snapshot.expires_at_monotonic:
            raise CodingToolsClientError(
                CodingToolsClientFailure.DISCOVERY_REQUIRED
            )
        return snapshot

    def _session_binding_for(
        self,
        snapshot: OutboundCredentialSnapshot,
        *,
        session_generation: int | None = None,
    ) -> CatalogSessionBinding:
        return CatalogSessionBinding(
            profile_id=(
                LEGACY_PROFILE_ID
                if self._mode == LEGACY_MODE
                else MODERN_PROFILE_ID
            ),
            resource_audience=snapshot.resource_audience,
            credential_generation=snapshot.generation,
            outbound_principal_hmac_sha256=snapshot.principal_hmac_sha256,
            granted_scopes=snapshot.granted_scopes,
            credential_expires_at_monotonic=snapshot.expires_at_monotonic,
            session_generation=(
                self._session_generation
                if session_generation is None
                else session_generation
            ),
            list_changed_generation=self._list_changed_generation,
        )

    def _current_catalog_session_binding(self) -> CatalogSessionBinding:
        bound = self._active_credential_snapshot
        expected = self._catalog_session_binding
        if bound is None or expected is None:
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REQUIRED)
        current = self._credential_snapshot()
        if not _same_credential_snapshot(current, bound):
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REQUIRED)
        return self._session_binding_for(current)

    async def _handle_server_message(self, message: object) -> None:
        if isinstance(message, mcp_types.ToolListChangedNotification):
            self._list_changed_generation += 1
            gate = self._catalog_gate
            invalidator = None if gate is None else getattr(
                gate, "invalidate_list_changed", None
            )
            if callable(invalidator):
                invalidator()

    def _transport(
        self,
        *,
        credential_snapshot: OutboundCredentialSnapshot | None = None,
        session_binding: CatalogSessionBinding | None = None,
    ) -> PostOnlyMCPTransport:
        snapshot = (
            self._active_credential_snapshot
            if credential_snapshot is None
            else credential_snapshot
        )
        binding = self._catalog_session_binding if session_binding is None else (
            session_binding
        )
        if snapshot is None or binding is None:
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REQUIRED)
        transport = PostOnlyMCPTransport(
            mode=self._mode,
            resolver=self._resolver,
            backend=self._backend,
            bearer_provider=self._bearer_provider,
            credential_snapshot=snapshot,
            session_binding=binding,
            clock=self._clock,
            endpoint=self._endpoint,
        )
        self._last_transport = transport
        return transport

    @property
    def last_wire_observation(self) -> CodingToolsWireObservation | None:
        transport = self._last_transport
        return None if transport is None else transport.last_observation

    @property
    def last_raw_result_json(self) -> str | None:
        transport = self._last_transport
        return None if transport is None else transport.last_raw_result_json

    def _raw_result_json(self, method: str) -> str | None:
        transport = self._last_transport
        return None if transport is None else transport.raw_result_json(method)

    @property
    def connection_metadata(self) -> CodingToolsConnectionMetadata | None:
        return self._connection_metadata

    @property
    def catalog_session_binding(self) -> CatalogSessionBinding | None:
        return self._catalog_session_binding

    def install_catalog_gate(self, gate: CatalogGate) -> None:
        """Install one live-metadata catalog gate before listing begins."""

        if (
            self._active_client is None
            or self._catalog_gate is not None
            or self._catalog_started
            or self._catalog_complete
            or not callable(getattr(gate, "validate_tool_list", None))
            or not callable(getattr(gate, "validate_tool_call_preflight", None))
            or not callable(getattr(gate, "validate_tool_call", None))
            or not callable(getattr(gate, "invalidate_list_changed", None))
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
        self._catalog_gate = gate

    def _last_client_error(
        self, fallback: CodingToolsClientFailure
    ) -> CodingToolsClientError:
        transport = self._last_transport
        error = None if transport is None else transport.last_error
        if error is None:
            return CodingToolsClientError(
                fallback,
                observation=self.last_wire_observation,
            )
        return CodingToolsClientError(
            error.code,
            observation=error.observation or self.last_wire_observation,
        )

    def _require_complete_wire_observation(
        self, method: str
    ) -> CodingToolsWireObservation:
        observation = self.last_wire_observation
        if (
            observation is None
            or observation.method != method
            or observation.transport_failed
            or observation.http_status_class != 2
            or observation.response_sha256 is None
            or observation.response_byte_count is None
            or observation.json_rpc_id_sha256 is None
        ):
            raise CodingToolsClientError(
                CodingToolsClientFailure.TRANSPORT_REJECTED,
                observation=observation,
            )
        return observation

    def _sdk_client(self) -> mcp.Client:
        if self._mode == MODERN_MODE and self._prior_discover is None:
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REQUIRED)
        return mcp.Client(
            self._transport(),
            mode=self._mode,
            prior_discover=(
                cast(Any, self._prior_discover)
                if self._mode == MODERN_MODE
                else None
            ),
            cache=None,
            raise_exceptions=False,
            read_timeout_seconds=READ_TIMEOUT_SECONDS,
            message_handler=self._handle_server_message,
        )

    def _validate_connected_protocol(self, client: mcp.Client) -> None:
        expected = (
            LEGACY_PROTOCOL_VERSION if self._mode == LEGACY_MODE else MODERN_MODE
        )
        if client.protocol_version != expected:
            raise CodingToolsClientError(
                CodingToolsClientFailure.DISCOVERY_REJECTED,
                observation=self.last_wire_observation,
            )

    async def __aenter__(self) -> "CodingToolsMCPClient":
        if self._active_client is not None:
            raise RuntimeError("CodingToolsMCPClient cannot be reentered")
        snapshot = self._credential_snapshot()
        if self._mode == MODERN_MODE:
            discovered_snapshot = self._discovery_credential_snapshot
            if discovered_snapshot is None or not _same_credential_snapshot(
                snapshot, discovered_snapshot
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.DISCOVERY_REQUIRED
                )
        self._session_generation += 1
        self._active_credential_snapshot = snapshot
        self._catalog_session_binding = self._session_binding_for(snapshot)
        client = self._sdk_client()
        try:
            await client.__aenter__()
            self._validate_connected_protocol(client)
        except BaseException as exc:
            await client.__aexit__(None, None, None)
            self._active_credential_snapshot = None
            self._catalog_session_binding = None
            if isinstance(exc, CodingToolsClientError):
                raise
            transport_error = self._last_client_error(
                CodingToolsClientFailure.TRANSPORT_REJECTED
            )
            if self._last_transport is not None and self._last_transport.last_error is not None:
                raise transport_error from exc
            raise
        self._active_client = client
        if self._mode == LEGACY_MODE:
            connection_json = self._raw_result_json("initialize")
        else:
            discovery = self._discovery_result
            connection_json = None if discovery is None else discovery.canonical_json
        if connection_json is None:
            await client.__aexit__(None, None, None)
            self._active_client = None
            self._active_credential_snapshot = None
            self._catalog_session_binding = None
            raise CodingToolsClientError(
                CodingToolsClientFailure.DISCOVERY_REJECTED
            )
        try:
            _reject_unsupported_tools_list_changed(connection_json)
        except CodingToolsClientError:
            await client.__aexit__(None, None, None)
            self._active_client = None
            self._active_credential_snapshot = None
            self._catalog_session_binding = None
            raise
        self._connection_metadata = CodingToolsConnectionMetadata(
            mode=self._mode,
            protocol_version=client.protocol_version,
            canonical_json=connection_json,
            sha256=hashlib.sha256(connection_json.encode("utf-8")).hexdigest(),
        )
        self._catalog_started = False
        self._catalog_complete = False
        self._catalog_expected_cursor = None
        self._catalog_seen_cursors.clear()
        self._catalog_tool_names.clear()
        return self

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        del exc_type, exc_value, traceback
        client = self._active_client
        self._active_client = None
        self._catalog_started = False
        self._catalog_complete = False
        self._catalog_expected_cursor = None
        self._catalog_seen_cursors.clear()
        self._catalog_tool_names.clear()
        self._catalog_session_binding = None
        self._active_credential_snapshot = None
        if client is not None:
            await client.__aexit__(None, None, None)

    async def discover(self) -> CodingToolsDiscoveryResult:
        if self._mode != MODERN_MODE:
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
        if self._active_client is not None:
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
        if self._discovery_result is not None:
            current = self._credential_snapshot()
            discovered = self._discovery_credential_snapshot
            if discovered is None or not _same_credential_snapshot(
                current, discovered
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.DISCOVERY_REQUIRED
                )
            return self._discovery_result
        snapshot = self._credential_snapshot()
        probe_binding = self._session_binding_for(
            snapshot,
            session_generation=self._session_generation + 1,
        )
        probe = mcp.Client(
            self._transport(
                credential_snapshot=snapshot,
                session_binding=probe_binding,
            ),
            mode=MODERN_MODE,
            cache=None,
            raise_exceptions=False,
            read_timeout_seconds=READ_TIMEOUT_SECONDS,
            message_handler=self._handle_server_message,
        )
        try:
            async with probe:
                raw = await probe.session.send_discover(MODERN_MODE)
            parsed = mcp_types.DiscoverResult.model_validate(raw)
        except CodingToolsClientError:
            raise
        except Exception as exc:
            raise self._last_client_error(
                CodingToolsClientFailure.DISCOVERY_REJECTED
            ) from exc
        self._require_complete_wire_observation("server/discover")
        supported = tuple(parsed.supported_versions)
        if (
            MODERN_MODE not in supported
            or len(set(supported)) != len(supported)
            or not supported
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REJECTED)
        canonical = self._raw_result_json("server/discover")
        if canonical is None:
            raise CodingToolsClientError(
                CodingToolsClientFailure.RESPONSE_MALFORMED
            )
        raw_result = _parse_canonical_json(canonical)
        _reject_unsupported_tools_list_changed(canonical)
        if not isinstance(raw_result, dict):
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        raw_supported = raw_result.get("supportedVersions")
        raw_ttl = raw_result.get("ttlMs")
        raw_scope = raw_result.get("cacheScope")
        if (
            not isinstance(raw_supported, list)
            or not raw_supported
            or any(
                not isinstance(value, str)
                or not value
                or len(value.encode("ascii", errors="ignore")) != len(value)
                or len(value) > 64
                for value in raw_supported
            )
            or type(raw_ttl) is not int
            or raw_ttl < 0
            or raw_scope not in {"public", "private"}
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        supported = tuple(raw_supported)
        if (
            MODERN_MODE not in supported
            or len(set(supported)) != len(supported)
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REJECTED)
        result = CodingToolsDiscoveryResult(
            protocol_version=MODERN_MODE,
            supported_versions=supported,
            ttl_ms=raw_ttl,
            cache_scope=raw_scope,
            canonical_json=canonical,
            sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        )
        gate = self._catalog_gate
        if gate is not None:
            result = gate.validate_discovery(result)
            if not isinstance(result, CodingToolsDiscoveryResult):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.DISCOVERY_REJECTED
                )
        if self._list_changed_generation != probe_binding.list_changed_generation:
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REJECTED)
        self._prior_discover = parsed
        self._discovery_result = result
        self._discovery_credential_snapshot = snapshot
        return result

    async def list_tools(self, *, cursor: str | None = None) -> CodingToolsToolListResult:
        if cursor is not None:
            if not isinstance(cursor, str) or not cursor or len(cursor.encode("utf-8")) > 4_096:
                raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
            params = mcp_types.PaginatedRequestParams(cursor=cursor)
        else:
            params = None
        if self._active_client is not None:
            if cursor is None:
                self._catalog_started = True
                self._catalog_complete = False
                self._catalog_expected_cursor = None
                self._catalog_seen_cursors.clear()
                self._catalog_tool_names.clear()
            elif (
                not self._catalog_started
                or self._catalog_complete
                or cursor != self._catalog_expected_cursor
                or cursor in self._catalog_seen_cursors
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
        try:
            client = self._active_client
            if client is None:
                async with self:
                    active_client = self._active_client
                    if active_client is None:
                        raise CodingToolsClientError(
                            CodingToolsClientFailure.TRANSPORT_REJECTED
                        )
                    sdk_result = await active_client.session.list_tools(params=params)
            else:
                sdk_result = await client.session.list_tools(params=params)
        except CodingToolsClientError:
            raise
        except Exception as exc:
            raise self._last_client_error(
                CodingToolsClientFailure.TRANSPORT_REJECTED
            ) from exc
        self._require_complete_wire_observation("tools/list")
        canonical = self._raw_result_json("tools/list")
        if canonical is None:
            raise CodingToolsClientError(
                CodingToolsClientFailure.RESPONSE_MALFORMED
            )
        raw_result = _parse_canonical_json(canonical)
        raw_tools = raw_result.get("tools") if isinstance(raw_result, dict) else None
        if not isinstance(raw_tools, list):
            raise CodingToolsClientError(
                CodingToolsClientFailure.RESPONSE_MALFORMED
            )
        descriptors: list[CodingToolsToolDescriptor] = []
        for raw_tool in raw_tools:
            if not isinstance(raw_tool, dict) or not isinstance(raw_tool.get("name"), str):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            tool_json = _canonical_json(raw_tool, maximum_bytes=MAX_RESPONSE_BYTES)
            descriptors.append(
                CodingToolsToolDescriptor(
                    name=raw_tool["name"],
                    canonical_json=tool_json,
                    sha256=hashlib.sha256(tool_json.encode("utf-8")).hexdigest(),
                )
            )
        tools = tuple(descriptors)
        raw_next_cursor = raw_result.get("nextCursor")
        if raw_next_cursor is not None and (
            not isinstance(raw_next_cursor, str)
            or not raw_next_cursor
            or len(raw_next_cursor.encode("utf-8")) > 4_096
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        raw_ttl = raw_result.get("ttlMs")
        raw_scope = raw_result.get("cacheScope")
        if raw_ttl is not None and (type(raw_ttl) is not int or raw_ttl < 0):
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        if raw_scope is not None and raw_scope not in {"public", "private"}:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        if self._mode == MODERN_MODE and (
            raw_ttl is None or raw_scope is None
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        result = CodingToolsToolListResult(
            tools=tools,
            next_cursor=raw_next_cursor,
            ttl_ms=0 if self._mode == LEGACY_MODE else raw_ttl,
            cache_scope="private" if self._mode == LEGACY_MODE else raw_scope,
            canonical_json=canonical,
            sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        )
        gate = self._catalog_gate
        if gate is not None:
            result = gate.validate_tool_list(result)
            if not isinstance(result, CodingToolsToolListResult):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
        if self._active_client is not None:
            page_names = tuple(tool.name for tool in result.tools)
            if len(set(page_names)) != len(page_names) or any(
                name in self._catalog_tool_names for name in page_names
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            self._catalog_tool_names.update(page_names)
            if cursor is not None:
                self._catalog_seen_cursors.add(cursor)
            next_cursor = result.next_cursor
            if next_cursor is not None and (
                next_cursor in self._catalog_seen_cursors or next_cursor == cursor
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            self._catalog_expected_cursor = next_cursor
            self._catalog_complete = next_cursor is None
        return result

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, object] | None,
    ) -> CodingToolsToolCallResult:
        if self._active_client is None or not self._catalog_complete:
            raise CodingToolsClientError(CodingToolsClientFailure.DISCOVERY_REQUIRED)
        if (
            not isinstance(name, str)
            or not name
            or len(name.encode("utf-8")) > 128
            or "\x00" in name
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
        if name not in self._catalog_tool_names:
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
        argument_value: dict[str, object] | None
        canonical_arguments: str | None = None
        if arguments is None:
            argument_value = None
        elif isinstance(arguments, Mapping):
            canonical_arguments = _canonical_json(
                dict(arguments), maximum_bytes=MAX_REQUEST_BYTES
            )
            parsed_arguments = _parse_canonical_json(canonical_arguments)
            if not isinstance(parsed_arguments, dict):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.INVALID_REQUEST
                )
            argument_value = cast(dict[str, object], parsed_arguments)
        else:
            raise CodingToolsClientError(CodingToolsClientFailure.INVALID_REQUEST)
        gate = self._catalog_gate
        session_binding: CatalogSessionBinding | None = None
        if gate is not None:
            session_binding = self._current_catalog_session_binding()
            try:
                preflight_deadline = gate.validate_tool_call_preflight(
                    session_binding
                )
            except CatalogGateError as exc:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.DISCOVERY_REQUIRED
                ) from exc
            if (
                type(preflight_deadline) not in {int, float}
                or isinstance(preflight_deadline, bool)
                or not math.isfinite(float(preflight_deadline))
                or _monotonic_now(self._clock) >= float(preflight_deadline)
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.DISCOVERY_REQUIRED
                )
        try:
            client = self._active_client
            if client is None:  # guarded above, retained for type narrowing
                raise CodingToolsClientError(
                    CodingToolsClientFailure.DISCOVERY_REQUIRED
                )
            transport = self._last_transport
            if transport is None:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.TRANSPORT_REJECTED
                )
            transport.install_tool_call_arguments(
                name,
                canonical_arguments,
                catalog_gate=gate,
                session_binding=session_binding,
            )
            try:
                sdk_result = await client.session.call_tool(
                    name,
                    argument_value,
                    allow_input_required=True,
                )
            finally:
                transport.clear_tool_call_arguments()
        except CodingToolsClientError:
            raise
        except Exception as exc:
            raise self._last_client_error(
                CodingToolsClientFailure.TRANSPORT_REJECTED
            ) from exc
        self._require_complete_wire_observation("tools/call")
        canonical = self._raw_result_json("tools/call")
        if canonical is None:
            raise CodingToolsClientError(
                CodingToolsClientFailure.RESPONSE_MALFORMED
            )
        raw_result = _parse_canonical_json(canonical)
        if not isinstance(raw_result, dict):
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        raw_result_type = raw_result.get("resultType", "complete")
        if not isinstance(raw_result_type, str) or raw_result_type not in {
            "complete",
            "input_required",
        }:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        if "isError" in raw_result and type(raw_result["isError"]) is not bool:
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        if raw_result_type == "input_required":
            input_requests = raw_result.get("inputRequests")
            request_state = raw_result.get("requestState")
            if (
                self._mode != MODERN_MODE
                or (input_requests is None and request_state is None)
                or (input_requests is not None and not isinstance(input_requests, dict))
                or (request_state is not None and not isinstance(request_state, str))
                or not isinstance(sdk_result, mcp_types.InputRequiredResult)
            ):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
            kind = "input_required"
            is_error = None
        elif (
            not isinstance(raw_result.get("content"), list)
            or not isinstance(sdk_result, mcp_types.CallToolResult)
        ):
            raise CodingToolsClientError(CodingToolsClientFailure.RESPONSE_MALFORMED)
        else:
            kind = "tool_result"
            is_error = raw_result.get("isError", False)
        result = CodingToolsToolCallResult(
            kind=kind,
            is_error=is_error,
            canonical_json=canonical,
            sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            byte_count=len(canonical.encode("utf-8")),
            http_status_class=(
                observation.http_status_class
                if (
                    (observation := self.last_wire_observation) is not None
                    and observation.http_status_class is not None
                )
                else 0
            ),
            upstream_session_id_sha256=(
                None if observation is None else observation.upstream_session_id_sha256
            ),
            json_rpc_id_sha256=(
                ""
                if observation is None or observation.json_rpc_id_sha256 is None
                else observation.json_rpc_id_sha256
            ),
        )
        if result.http_status_class not in {1, 2, 3, 4, 5} or len(
            result.json_rpc_id_sha256
        ) != 64:
            raise CodingToolsClientError(
                CodingToolsClientFailure.RESPONSE_MALFORMED,
                observation=observation,
            )
        if gate is not None:
            try:
                current_binding = self._current_catalog_session_binding()
                result = gate.validate_tool_call(
                    result,
                    session_binding=current_binding,
                )
            except CatalogGateError as exc:
                raise CodingToolsClientError(
                    CodingToolsClientFailure.DISCOVERY_REQUIRED,
                    observation=observation,
                ) from exc
            if not isinstance(result, CodingToolsToolCallResult):
                raise CodingToolsClientError(
                    CodingToolsClientFailure.RESPONSE_MALFORMED
                )
        return result


__all__ = [
    "CODING_TOOLS_MCP_ENDPOINT",
    "CODING_TOOLS_RESOURCE_AUDIENCE",
    "LEGACY_MODE",
    "LEGACY_PROTOCOL_VERSION",
    "MODERN_MODE",
    "BearerProvider",
    "CatalogGate",
    "CodingToolsClientError",
    "CodingToolsClientFailure",
    "CodingToolsConnectionMetadata",
    "CodingToolsDiscoveryResult",
    "CodingToolsMCPClient",
    "CodingToolsToolCallResult",
    "CodingToolsToolDescriptor",
    "CodingToolsToolListResult",
    "CodingToolsWireObservation",
    "DNSResolver",
    "DNSResolution",
    "IPAddressClass",
    "InMemoryBearerProvider",
    "OutboundCredentialSnapshot",
    "HTTPXValidatedIPPostBackend",
    "PostOnlyMCPTransport",
    "SystemDNSResolver",
    "ValidatedIPPostBackend",
    "ValidatedPostRequest",
    "ValidatedPostResponse",
    "classify_ip_address",
]
