"""Fixed RFC 7662 mTLS transport with DNS and peer-address pinning."""

from __future__ import annotations

import asyncio
import ipaddress
import math
import re
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, cast
from urllib.parse import quote_from_bytes, urlsplit

import anyio
import httpcore2
import httpx2

from harness_gateway.core.contracts import ValidationError

from .contracts import (
    MAX_BEARER_TOKEN_BYTES,
    MAX_INGRESS_AUTH_SECONDS,
    MAX_INGRESS_HEADER_BYTES,
    MAX_INGRESS_HEADER_COUNT,
    MAX_INTROSPECTION_RESPONSE_BYTES,
    IngressError,
    IngressFailureCode,
    canonical_https_uri,
)


MAX_INTROSPECTION_DNS_ADDRESSES = 16
MAX_INTROSPECTION_DNS_TTL_SECONDS = 300.0
MAX_INTROSPECTION_REQUEST_BYTES = 3 * MAX_BEARER_TOKEN_BYTES + 16

_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_HEADER_VALUE_RE = re.compile(r"[\x20-\x7e]*")
_LOWER_SHA256 = re.compile(r"[0-9a-f]{64}")


class IntrospectionTransportFailure(str, Enum):
    """Finite internal failures that always become ingress-auth unavailable."""

    INVALID_CONFIGURATION = "invalid_configuration"
    DNS_REJECTED = "dns_rejected"
    CREDENTIAL_REJECTED = "credential_rejected"
    CONNECT_FAILED = "connect_failed"
    TLS_FAILED = "tls_failed"
    TIMEOUT = "timeout"
    PEER_IP_MISMATCH = "peer_ip_mismatch"
    RESPONSE_REJECTED = "response_rejected"


class IntrospectionTransportError(Exception):
    """One bounded transport failure without credential or endpoint detail."""

    def __init__(self, code: IntrospectionTransportFailure | str) -> None:
        self.code = IntrospectionTransportFailure(code)
        super().__init__(self.code.value)


def _monotonic_now(clock: Callable[[], float]) -> float:
    try:
        value = clock()
    except Exception as exc:
        raise IntrospectionTransportError(
            IntrospectionTransportFailure.INVALID_CONFIGURATION
        ) from exc
    if (
        type(value) not in {int, float}
        or isinstance(value, bool)
        or not math.isfinite(float(value))
    ):
        raise IntrospectionTransportError(
            IntrospectionTransportFailure.INVALID_CONFIGURATION
        )
    return float(value)


def _canonical_global_ip(value: object) -> str:
    if not isinstance(value, str) or not value or "%" in value:
        raise IntrospectionTransportError(
            IntrospectionTransportFailure.DNS_REJECTED
        )
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise IntrospectionTransportError(
            IntrospectionTransportFailure.DNS_REJECTED
        ) from exc
    if not address.is_global:
        raise IntrospectionTransportError(
            IntrospectionTransportFailure.DNS_REJECTED
        )
    return str(address)


def _validated_addresses(values: Sequence[str]) -> tuple[str, ...]:
    if not values or len(values) > MAX_INTROSPECTION_DNS_ADDRESSES:
        raise IntrospectionTransportError(
            IntrospectionTransportFailure.DNS_REJECTED
        )
    addresses: dict[tuple[int, bytes], str] = {}
    for value in values:
        canonical = _canonical_global_ip(value)
        address = ipaddress.ip_address(canonical)
        addresses[(address.version, address.packed)] = canonical
    return tuple(addresses[key] for key in sorted(addresses))


@dataclass(frozen=True, slots=True, repr=False)
class MTLSClientIdentitySnapshot:
    """One in-memory mTLS identity generation supplied by deployment code."""

    ssl_context: ssl.SSLContext = field(repr=False)
    generation: int
    certificate_sha256: str
    expires_at_monotonic: float

    def __post_init__(self) -> None:
        if (
            not isinstance(self.ssl_context, ssl.SSLContext)
            or not self.ssl_context.check_hostname
            or self.ssl_context.verify_mode != ssl.CERT_REQUIRED
            or isinstance(self.generation, bool)
            or not isinstance(self.generation, int)
            or self.generation <= 0
            or not isinstance(self.certificate_sha256, str)
            or _LOWER_SHA256.fullmatch(self.certificate_sha256) is None
            or type(self.expires_at_monotonic) not in {int, float}
            or isinstance(self.expires_at_monotonic, bool)
            or not math.isfinite(float(self.expires_at_monotonic))
            or float(self.expires_at_monotonic) <= 0
        ):
            raise ValidationError(
                "mtls_identity", "must be one bounded verified identity snapshot"
            )

    def __repr__(self) -> str:
        return f"{type(self).__name__}(generation={self.generation!r}, <redacted>)"


class MTLSClientIdentityProvider(Protocol):
    def get_snapshot(self) -> MTLSClientIdentitySnapshot: ...


class InMemoryMTLSClientIdentityProvider:
    """Thread-safe rotating holder whose representation contains no key material."""

    def __init__(self, snapshot: MTLSClientIdentitySnapshot) -> None:
        if not isinstance(snapshot, MTLSClientIdentitySnapshot):
            raise ValidationError("snapshot", "must be MTLSClientIdentitySnapshot")
        self._lock = threading.RLock()
        self._snapshot = snapshot

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<redacted>)"

    def get_snapshot(self) -> MTLSClientIdentitySnapshot:
        with self._lock:
            return self._snapshot

    def replace(self, snapshot: MTLSClientIdentitySnapshot) -> None:
        if not isinstance(snapshot, MTLSClientIdentitySnapshot):
            raise ValidationError("snapshot", "must be MTLSClientIdentitySnapshot")
        with self._lock:
            if snapshot.generation <= self._snapshot.generation:
                raise ValidationError(
                    "generation", "must advance for each mTLS identity rotation"
                )
            self._snapshot = snapshot


@dataclass(frozen=True, slots=True)
class IntrospectionDNSResolution:
    addresses: tuple[str, ...]
    expires_at_monotonic: float
    generation: int


class IntrospectionDNSResolver(Protocol):
    async def resolve(self, hostname: str, port: int) -> IntrospectionDNSResolution: ...


class SystemIntrospectionDNSResolver:
    """Fresh system resolution with a bounded synthetic cache lifetime fact."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        ttl_seconds: float = MAX_INTROSPECTION_DNS_TTL_SECONDS,
    ) -> None:
        if (
            not callable(clock)
            or type(ttl_seconds) not in {int, float}
            or isinstance(ttl_seconds, bool)
            or not 0 < float(ttl_seconds) <= MAX_INTROSPECTION_DNS_TTL_SECONDS
        ):
            raise ValidationError("resolver", "contains invalid bounded settings")
        self._clock = clock
        self._ttl_seconds = float(ttl_seconds)
        self._lock = threading.Lock()
        self._generation = 0

    async def resolve(self, hostname: str, port: int) -> IntrospectionDNSResolution:
        try:
            rows = await asyncio.get_running_loop().getaddrinfo(
                hostname,
                port,
                type=0,
                proto=0,
            )
            addresses = _validated_addresses(
                tuple(str(row[4][0]) for row in rows)
            )
            now = _monotonic_now(self._clock)
        except IntrospectionTransportError:
            raise
        except Exception as exc:
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.DNS_REJECTED
            ) from exc
        with self._lock:
            self._generation += 1
            generation = self._generation
        return IntrospectionDNSResolution(
            addresses=addresses,
            expires_at_monotonic=now + self._ttl_seconds,
            generation=generation,
        )


@dataclass(frozen=True, slots=True, repr=False)
class IntrospectionPostRequest:
    endpoint: str
    connect_ip: str
    expected_peer_ips: tuple[str, ...]
    host_header: str
    server_hostname: str
    port: int
    headers: tuple[tuple[str, str], ...]
    body: bytes = field(repr=False)
    ssl_context: ssl.SSLContext = field(repr=False)
    dns_generation: int
    credential_generation: int
    deadline_monotonic: float
    connect_timeout_seconds: float
    write_timeout_seconds: float
    read_timeout_seconds: float
    whole_operation_timeout_seconds: float
    trust_env: bool = False
    follow_redirects: bool = False

    def __repr__(self) -> str:
        return f"{type(self).__name__}(endpoint=<fixed>, <redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class IntrospectionPostResponse:
    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes = field(repr=False)
    peer_ip: str

    def __repr__(self) -> str:
        return f"{type(self).__name__}(status_code={self.status_code!r}, <redacted>)"


class IntrospectionPostBackend(Protocol):
    async def post(self, request: IntrospectionPostRequest) -> IntrospectionPostResponse: ...


class _PinnedNetworkBackend(httpcore2.AsyncNetworkBackend):
    def __init__(
        self,
        *,
        origin_host: str,
        origin_port: int,
        connect_ip: str,
        expected_peer_ips: tuple[str, ...],
    ) -> None:
        self._origin_host = origin_host
        self._origin_port = origin_port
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
        if host != self._origin_host or port != self._origin_port:
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.CONNECT_FAILED
            )
        stream = await self._backend.connect_tcp(
            self._connect_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=cast(Any, socket_options),
        )
        try:
            peer = _canonical_global_ip(stream.get_extra_info("server_addr")[0])
        except (IntrospectionTransportError, IndexError, TypeError) as exc:
            await stream.aclose()
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.PEER_IP_MISMATCH
            ) from exc
        if peer != self._connect_ip or peer not in self._expected_peer_ips:
            await stream.aclose()
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.PEER_IP_MISMATCH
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
        raise IntrospectionTransportError(
            IntrospectionTransportFailure.CONNECT_FAILED
        )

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
        ssl_context: ssl.SSLContext,
    ) -> None:
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=1,
            max_keepalive_connections=0,
            keepalive_expiry=0.0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=network_backend,
        )

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        response = await self._pool.handle_async_request(
            httpcore2.Request(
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
        )
        return httpx2.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_CoreResponseStream(response.stream),
            extensions=response.extensions,
            request=request,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


class HTTPXIntrospectionPostBackend:
    """Single-use direct backend with injected mTLS context and zero retry."""

    async def post(self, request: IntrospectionPostRequest) -> IntrospectionPostResponse:
        try:
            parsed = urlsplit(request.endpoint)
            addresses = _validated_addresses(request.expected_peer_ips)
            connect_ip = _canonical_global_ip(request.connect_ip)
            port = parsed.port or 443
            request_headers = _validated_response_headers(request.headers)
            canonical_endpoint = canonical_https_uri(
                request.endpoint, "introspection_uri", allow_query=True
            )
        except (
            AttributeError,
            ValueError,
            ValidationError,
            IntrospectionTransportError,
        ) as exc:
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.INVALID_CONFIGURATION
            ) from exc
        numeric = (
            request.connect_timeout_seconds,
            request.write_timeout_seconds,
            request.read_timeout_seconds,
            request.whole_operation_timeout_seconds,
            request.deadline_monotonic,
        )
        if (
            not isinstance(request, IntrospectionPostRequest)
            or canonical_endpoint != request.endpoint
            or parsed.scheme != "https"
            or parsed.hostname != request.server_hostname
            or port != request.port
            or request.host_header
            != (request.server_hostname if port == 443 else f"{request.server_hostname}:{port}")
            or connect_ip != request.connect_ip
            or addresses != request.expected_peer_ips
            or connect_ip not in addresses
            or not isinstance(request.ssl_context, ssl.SSLContext)
            or not request.ssl_context.check_hostname
            or request.ssl_context.verify_mode != ssl.CERT_REQUIRED
            or request.trust_env
            or request.follow_redirects
            or isinstance(request.dns_generation, bool)
            or not isinstance(request.dns_generation, int)
            or request.dns_generation <= 0
            or isinstance(request.credential_generation, bool)
            or not isinstance(request.credential_generation, int)
            or request.credential_generation <= 0
            or any(
                type(value) not in {int, float}
                or isinstance(value, bool)
                or not math.isfinite(float(value))
                or float(value) <= 0
                for value in numeric
            )
            or any(float(value) > MAX_INGRESS_AUTH_SECONDS for value in numeric[:4])
            or len(request.body) > MAX_INTROSPECTION_REQUEST_BYTES
            or request_headers.get("host") != request.host_header
            or request_headers.get("accept") != "application/json"
            or request_headers.get("content-type")
            != "application/x-www-form-urlencoded"
            or request_headers.get("cache-control") != "no-store"
            or "authorization" in request_headers
        ):
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.INVALID_CONFIGURATION
            )
        network = _PinnedNetworkBackend(
            origin_host=request.server_hostname,
            origin_port=request.port,
            connect_ip=request.connect_ip,
            expected_peer_ips=request.expected_peer_ips,
        )
        transport = _PinnedHTTPTransport(
            network_backend=network,
            ssl_context=request.ssl_context,
        )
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
                    if len(body) > MAX_INTROSPECTION_RESPONSE_BYTES:
                        raise IntrospectionTransportError(
                            IntrospectionTransportFailure.RESPONSE_REJECTED
                        )
        except IntrospectionTransportError:
            raise
        except (
            TimeoutError,
            httpcore2.ConnectTimeout,
            httpcore2.ReadTimeout,
            httpcore2.WriteTimeout,
            httpx2.TimeoutException,
        ) as exc:
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.TIMEOUT
            ) from exc
        except (httpcore2.ConnectError, httpx2.ConnectError) as exc:
            cause: BaseException | None = exc
            while cause is not None and not isinstance(cause, ssl.SSLError):
                cause = cause.__cause__
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.TLS_FAILED
                if cause is not None
                else IntrospectionTransportFailure.CONNECT_FAILED
            ) from exc
        except Exception as exc:
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.RESPONSE_REJECTED
            ) from exc
        finally:
            if response is not None:
                await response.aclose()
            await transport.aclose()
        if response is None or network.peer_ip is None:
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.PEER_IP_MISMATCH
            )
        return IntrospectionPostResponse(
            status_code=response.status_code,
            headers=tuple(response.headers.multi_items()),
            body=bytes(body),
            peer_ip=network.peer_ip,
        )


def _validated_response_headers(
    headers: Sequence[tuple[str, str]],
) -> dict[str, str]:
    if len(headers) > MAX_INGRESS_HEADER_COUNT:
        raise IntrospectionTransportError(
            IntrospectionTransportFailure.RESPONSE_REJECTED
        )
    total = 0
    result: dict[str, str] = {}
    for name, value in headers:
        if (
            not isinstance(name, str)
            or not isinstance(value, str)
            or _TOKEN_RE.fullmatch(name) is None
            or _HEADER_VALUE_RE.fullmatch(value) is None
        ):
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.RESPONSE_REJECTED
            )
        lower = name.lower()
        if lower in result:
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.RESPONSE_REJECTED
            )
        total += len(name.encode("ascii")) + len(value.encode("ascii")) + 4
        if total > MAX_INGRESS_HEADER_BYTES:
            raise IntrospectionTransportError(
                IntrospectionTransportFailure.RESPONSE_REJECTED
            )
        result[lower] = value
    return result


class RFC7662MTLSIntrospector:
    """POST an opaque bearer only to one construction-bound introspection URI."""

    def __init__(
        self,
        *,
        introspection_uri: str,
        credential_provider: MTLSClientIdentityProvider,
        resolver: IntrospectionDNSResolver | None = None,
        backend: IntrospectionPostBackend | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        endpoint = canonical_https_uri(
            introspection_uri, "introspection_uri", allow_query=True
        )
        parsed = urlsplit(endpoint)
        hostname = parsed.hostname
        if hostname is None:
            raise ValidationError("introspection_uri", "must contain a hostname")
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            pass
        else:
            raise ValidationError(
                "introspection_uri", "must use a reviewed DNS hostname"
            )
        getter = getattr(credential_provider, "get_snapshot", None)
        if not callable(getter) or not callable(clock):
            raise ValidationError(
                "introspection_transport", "requires fixed deployment providers"
            )
        self._endpoint = endpoint
        self._hostname = hostname
        self._port = parsed.port or 443
        self._host_header = (
            hostname if self._port == 443 else f"{hostname}:{self._port}"
        )
        self._credential_provider = credential_provider
        self._resolver = resolver or SystemIntrospectionDNSResolver(clock=clock)
        self._backend = backend or HTTPXIntrospectionPostBackend()
        self._clock = clock

    def __repr__(self) -> str:
        return f"{type(self).__name__}(endpoint=<fixed>, <redacted>)"

    def introspect(
        self,
        bearer_token: bytes,
        *,
        introspection_uri: str,
        timeout_seconds: int,
    ) -> bytes:
        if (
            introspection_uri != self._endpoint
            or not isinstance(bearer_token, bytes)
            or not bearer_token
            or len(bearer_token) > MAX_BEARER_TOKEN_BYTES
            or isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, int)
            or not 0 < timeout_seconds <= MAX_INGRESS_AUTH_SECONDS
        ):
            raise IngressError(IngressFailureCode.AUTH_UNAVAILABLE)
        try:
            return anyio.run(
                self._introspect_async,
                bearer_token,
                float(timeout_seconds),
            )
        except IngressError:
            raise
        except BaseException:
            raise IngressError(IngressFailureCode.AUTH_UNAVAILABLE) from None

    async def _introspect_async(
        self,
        bearer_token: bytes,
        timeout_seconds: float,
    ) -> bytes:
        started = _monotonic_now(self._clock)
        hard_deadline = started + timeout_seconds
        try:
            snapshot = self._credential_provider.get_snapshot()
            if not isinstance(snapshot, MTLSClientIdentitySnapshot):
                raise IntrospectionTransportError(
                    IntrospectionTransportFailure.CREDENTIAL_REJECTED
                )
            deadline = min(hard_deadline, float(snapshot.expires_at_monotonic))
            remaining = deadline - _monotonic_now(self._clock)
            if remaining <= 0:
                raise IntrospectionTransportError(
                    IntrospectionTransportFailure.CREDENTIAL_REJECTED
                )
            with anyio.fail_after(remaining):
                resolution = await self._resolver.resolve(self._hostname, self._port)
            if not isinstance(resolution, IntrospectionDNSResolution):
                raise IntrospectionTransportError(
                    IntrospectionTransportFailure.DNS_REJECTED
                )
            addresses = _validated_addresses(resolution.addresses)
            if (
                addresses != resolution.addresses
                or isinstance(resolution.generation, bool)
                or not isinstance(resolution.generation, int)
                or resolution.generation <= 0
                or type(resolution.expires_at_monotonic) not in {int, float}
                or isinstance(resolution.expires_at_monotonic, bool)
                or not math.isfinite(float(resolution.expires_at_monotonic))
            ):
                raise IntrospectionTransportError(
                    IntrospectionTransportFailure.DNS_REJECTED
                )
            deadline = min(
                deadline,
                float(resolution.expires_at_monotonic),
            )
            remaining = deadline - _monotonic_now(self._clock)
            if remaining <= 0:
                raise IntrospectionTransportError(
                    IntrospectionTransportFailure.TIMEOUT
                )
            body = (
                "token=" + quote_from_bytes(bearer_token, safe="")
            ).encode("ascii")
            request = IntrospectionPostRequest(
                endpoint=self._endpoint,
                connect_ip=addresses[0],
                expected_peer_ips=addresses,
                host_header=self._host_header,
                server_hostname=self._hostname,
                port=self._port,
                headers=(
                    ("Host", self._host_header),
                    ("Accept", "application/json"),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                    ("Cache-Control", "no-store"),
                ),
                body=body,
                ssl_context=snapshot.ssl_context,
                dns_generation=resolution.generation,
                credential_generation=snapshot.generation,
                deadline_monotonic=deadline,
                connect_timeout_seconds=min(timeout_seconds, remaining),
                write_timeout_seconds=min(timeout_seconds, remaining),
                read_timeout_seconds=min(timeout_seconds, remaining),
                whole_operation_timeout_seconds=min(timeout_seconds, remaining),
            )
            with anyio.fail_after(remaining):
                response = await self._backend.post(request)
            if not isinstance(response, IntrospectionPostResponse):
                raise IntrospectionTransportError(
                    IntrospectionTransportFailure.RESPONSE_REJECTED
                )
            peer = _canonical_global_ip(response.peer_ip)
            if peer != request.connect_ip or peer not in request.expected_peer_ips:
                raise IntrospectionTransportError(
                    IntrospectionTransportFailure.PEER_IP_MISMATCH
                )
            headers = _validated_response_headers(response.headers)
            media_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
            content_length = headers.get("content-length")
            if (
                response.status_code != 200
                or media_type != "application/json"
                or "content-encoding" in headers
                or "location" in headers
                or not isinstance(response.body, bytes)
                or not response.body
                or len(response.body) > MAX_INTROSPECTION_RESPONSE_BYTES
            ):
                raise IntrospectionTransportError(
                    IntrospectionTransportFailure.RESPONSE_REJECTED
                )
            if content_length is not None:
                if (
                    not content_length.isascii()
                    or not content_length.isdecimal()
                    or int(content_length) != len(response.body)
                ):
                    raise IntrospectionTransportError(
                        IntrospectionTransportFailure.RESPONSE_REJECTED
                    )
            return response.body
        except IngressError:
            raise
        except BaseException:
            raise IngressError(IngressFailureCode.AUTH_UNAVAILABLE) from None


__all__ = [
    "HTTPXIntrospectionPostBackend",
    "InMemoryMTLSClientIdentityProvider",
    "IntrospectionDNSResolution",
    "IntrospectionDNSResolver",
    "IntrospectionPostBackend",
    "IntrospectionPostRequest",
    "IntrospectionPostResponse",
    "IntrospectionTransportError",
    "IntrospectionTransportFailure",
    "MTLSClientIdentityProvider",
    "MTLSClientIdentitySnapshot",
    "MAX_INTROSPECTION_DNS_ADDRESSES",
    "MAX_INTROSPECTION_DNS_TTL_SECONDS",
    "RFC7662MTLSIntrospector",
    "SystemIntrospectionDNSResolver",
]
