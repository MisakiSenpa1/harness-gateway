"""Pinned MCP/ASGI facade isolated from Core, storage, and business services."""

from __future__ import annotations

import asyncio
import contextvars
import json
import math
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, cast
from urllib.parse import urlsplit

from mcp import types
from mcp.server import Server, ServerRequestContext
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from pydantic import Field

from harness_gateway.core.contracts import (
    ToolAudioContent,
    ToolBrokerError,
    ToolEmbeddedBlobResourceContent,
    ToolEmbeddedTextResourceContent,
    ToolImageContent,
    ToolResourceLinkContent,
    ToolResult,
    ToolTextContent,
    ValidationError,
    canonicalize_tool_json,
)

from .auth import RFC7662TokenVerifier
from .contracts import (
    MAX_INGRESS_BODY_BYTES,
    MAX_INGRESS_BODY_SECONDS,
    MAX_INGRESS_CONNECTIONS,
    MAX_INGRESS_HEADER_BYTES,
    MAX_INGRESS_HEADER_COUNT,
    MAX_INGRESS_JSON_DEPTH,
    MAX_INGRESS_JSON_KEYS,
    MAX_INGRESS_JSON_VALUES,
    MAX_INGRESS_SSE_EVENTS,
    MAX_INGRESS_SSE_SECONDS,
    MAX_INGRESS_UNAUTHENTICATED_IN_FLIGHT,
    MAX_INGRESS_UNAUTHENTICATED_REQUESTS_PER_MINUTE_PER_IP,
    IngressAuthentication,
    IngressDeploymentConfig,
    IngressError,
    IngressFailureCode,
    build_bearer_challenge,
)
from .service import GatewayService
from .wrappers import GatewayToolDescriptor


MODERN_INBOUND_PROTOCOL_VERSION = "2026-07-28"
_CORS_ALLOWED_REQUEST_HEADERS = frozenset(
    {
        "authorization",
        "content-type",
        "last-event-id",
        "mcp-method",
        "mcp-name",
        "mcp-protocol-version",
        "mcp-session-id",
    }
)
_CORS_ALLOW_HEADERS = (
    b"Authorization, Content-Type, Last-Event-ID, MCP-Method, MCP-Name, "
    b"MCP-Protocol-Version, MCP-Session-Id"
)
_AUTHENTICATION = contextvars.ContextVar[IngressAuthentication | None](
    "harness_gateway_ingress_authentication", default=None
)
_PUBLIC_INGRESS_SCOPES = frozenset(
    {"coding.mutate", "coding.read", "coding.session", "harness.read"}
)


class _IngressBoundExceeded(ValueError):
    pass


class _GatewayMCPTool(types.Tool):
    security_schemes: list[dict[str, object]] = Field(alias="securitySchemes")


class _GatewayListToolsResult(types.ListToolsResult):
    tools: list[_GatewayMCPTool]


class _ModernOnlyMiddleware:
    async def __call__(self, ctx: object, call_next: Callable[[object], Any]):
        if (
            getattr(ctx, "protocol_version", None)
            != MODERN_INBOUND_PROTOCOL_VERSION
        ):
            raise MCPError(
                code=types.UNSUPPORTED_PROTOCOL_VERSION,
                message="Unsupported protocol version",
                data={"supported": [MODERN_INBOUND_PROTOCOL_VERSION]},
            )
        return await call_next(ctx)


@dataclass(frozen=True, slots=True)
class IngressHTTPConfig:
    """Exact public Host/Origin profile for one deployed Gateway endpoint."""

    allowed_origins: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.allowed_origins:
            raise ValidationError("allowed_origins", "must not be empty")
        for origin in self.allowed_origins:
            parsed = urlsplit(origin)
            if (
                not isinstance(origin, str)
                or parsed.scheme != "https"
                or not parsed.hostname
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
                or parsed.username is not None
                or parsed.password is not None
                or origin != origin.rstrip("/")
            ):
                raise ValidationError(
                    "allowed_origins", "must contain canonical HTTPS origins"
                )
        if tuple(sorted(self.allowed_origins)) != self.allowed_origins or len(
            set(self.allowed_origins)
        ) != len(self.allowed_origins):
            raise ValidationError(
                "allowed_origins", "must be sorted and unique"
            )


def _canonical_payload(data: object) -> tuple[str, dict[str, object]]:
    payload = {"data": data, "result_schema_version": 1}
    canonical = canonicalize_tool_json(payload, maximum_bytes=1_048_576)
    return canonical, cast(dict[str, object], json.loads(canonical))


def _error_result(
    code: str,
    *,
    challenge: str | None = None,
) -> types.CallToolResult:
    canonical, structured = _canonical_payload({"error": code})
    meta = None if challenge is None else {"mcp/www_authenticate": [challenge]}
    return types.CallToolResult(
        content=[types.TextContent(text=canonical)],
        structuredContent=structured,
        isError=True,
        _meta=meta,
    )


def _mcp_content(item: object):
    if isinstance(item, ToolTextContent):
        return types.TextContent(text=item.text)
    if isinstance(item, ToolImageContent):
        return types.ImageContent(data=item.data_base64, mimeType=item.mime_type)
    if isinstance(item, ToolAudioContent):
        return types.AudioContent(data=item.data_base64, mimeType=item.mime_type)
    if isinstance(item, ToolResourceLinkContent):
        return types.ResourceLink(
            uri=item.uri,
            name=item.name,
            title=item.title,
            description=item.description,
            mimeType=item.mime_type,
            size=item.size,
        )
    if isinstance(item, ToolEmbeddedTextResourceContent):
        return types.EmbeddedResource(
            resource=types.TextResourceContents(
                uri=item.uri,
                text=item.text,
                mimeType=item.mime_type,
            )
        )
    if isinstance(item, ToolEmbeddedBlobResourceContent):
        return types.EmbeddedResource(
            resource=types.BlobResourceContents(
                uri=item.uri,
                blob=item.blob_base64,
                mimeType=item.mime_type,
            )
        )
    raise ValidationError("content", "uses an unsupported MCP result item")


def _mcp_result(result: ToolResult) -> types.CallToolResult:
    structured = (
        None
        if result.structured_content_json is None
        else json.loads(result.structured_content_json)
    )
    return types.CallToolResult(
        content=[_mcp_content(item) for item in result.content],
        structuredContent=structured,
        isError=result.is_error,
    )


def _tool(descriptor: GatewayToolDescriptor) -> _GatewayMCPTool:
    annotations = descriptor.annotations
    return _GatewayMCPTool(
        name=descriptor.name,
        title=descriptor.title,
        description=descriptor.description,
        inputSchema=descriptor.input_schema,
        outputSchema=descriptor.output_schema,
        annotations=types.ToolAnnotations(
            readOnlyHint=annotations["readOnlyHint"],
            destructiveHint=annotations["destructiveHint"],
            openWorldHint=annotations["openWorldHint"],
        ),
        securitySchemes=descriptor.security_schemes,
        _meta={"securitySchemes": descriptor.security_schemes},
    )


class GatewayMCPFacade:
    """Expose one modern-profile MCP Server backed by ``GatewayService``."""

    def __init__(
        self,
        *,
        service: GatewayService,
        verifier: RFC7662TokenVerifier,
    ) -> None:
        if not isinstance(service, GatewayService):
            raise ValidationError("service", "must be GatewayService")
        if not isinstance(verifier, RFC7662TokenVerifier):
            raise ValidationError("verifier", "must be RFC7662TokenVerifier")
        self.service = service
        self.verifier = verifier
        self._required_scopes = tuple(
            sorted(
                {
                    scope
                    for descriptor in service.registry.descriptors
                    for scope in descriptor.required_scopes
                    if scope in _PUBLIC_INGRESS_SCOPES
                }
            )
        )
        if not self._required_scopes:
            raise ValidationError("service", "must expose at least one required scope")
        self.server = Server(
            "harness-gateway",
            version="0.1.0",
            title="Harness Gateway",
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
        )
        self.server.middleware.insert(0, _ModernOnlyMiddleware())

    @contextmanager
    def bind_authentication(self, authentication: IngressAuthentication):
        if not isinstance(authentication, IngressAuthentication):
            raise ValidationError(
                "authentication", "must be IngressAuthentication"
            )
        token = _AUTHENTICATION.set(authentication)
        try:
            yield
        finally:
            _AUTHENTICATION.reset(token)

    async def _list_tools(
        self,
        _ctx: ServerRequestContext[object],
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        if _AUTHENTICATION.get() is None:
            raise MCPError(code=-32001, message="Authentication required")
        return _GatewayListToolsResult(
            tools=[_tool(item) for item in self.service.registry.descriptors],
            ttlMs=0,
            cacheScope="private",
        )

    async def _call_tool(
        self,
        _ctx: ServerRequestContext[object],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        authentication = _AUTHENTICATION.get()
        if authentication is None:
            challenge = build_bearer_challenge(
                self.verifier.config, self._required_scopes
            )
            return _error_result(
                IngressFailureCode.UNAUTHENTICATED.value,
                challenge=challenge,
            )
        try:
            return _mcp_result(
                await self.service.call(
                    authentication,
                    params.name,
                    {} if params.arguments is None else params.arguments,
                )
            )
        except IngressError as exc:
            challenge = None
            if exc.code is IngressFailureCode.FORBIDDEN:
                try:
                    required = self.service.registry.descriptor(
                        params.name
                    ).required_scopes
                except IngressError:
                    required = self._required_scopes
                challenge = build_bearer_challenge(
                    self.verifier.config,
                    required,
                    insufficient_scope=True,
                )
            return _error_result(exc.code.value, challenge=challenge)
        except ToolBrokerError as exc:
            return _error_result(exc.code.value)
        except (TypeError, ValueError, ValidationError):
            return _error_result(IngressFailureCode.INVALID_ARGUMENTS.value)

    def asgi_app(self, http: IngressHTTPConfig):
        resource = urlsplit(self.verifier.config.audience)
        host = cast(str, resource.hostname)
        transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[resource.netloc],
            allowed_origins=list(http.allowed_origins),
        )
        auth = AuthSettings(
            issuer_url=self.verifier.config.issuer,
            resource_server_url=self.verifier.config.audience,
            required_scopes=list(self._required_scopes),
        )
        app = self.server.streamable_http_app(
            streamable_http_path=resource.path,
            json_response=False,
            stateless_http=False,
            max_request_body_size=MAX_INGRESS_BODY_BYTES,
            transport_security=transport_security,
            host=host,
            auth=auth,
        )
        return BoundedAuthenticatedASGI(
            app,
            verifier=self.verifier,
            mcp_path=resource.path,
            allowed_origins=http.allowed_origins,
            required_scopes=self._required_scopes,
        )


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, child in pairs:
        if key in value:
            raise ValueError("duplicate JSON key")
        value[key] = child
    return value


def _finite_decimal(token: str) -> Decimal:
    try:
        value = Decimal(token)
    except InvalidOperation as exc:
        raise ValueError("invalid JSON number") from exc
    if not value.is_finite():
        raise ValueError("non-finite JSON number")
    return value


def _validate_json_body(body: bytes) -> None:
    if not body:
        raise ValueError("empty JSON body")
    value = json.loads(
        body.decode("utf-8", errors="strict"),
        object_pairs_hook=_unique_object,
        parse_float=_finite_decimal,
        parse_constant=lambda _token: (_ for _ in ()).throw(
            ValueError("non-finite JSON constant")
        ),
    )
    values = 0
    keys = 0
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        values += 1
        if values > MAX_INGRESS_JSON_VALUES or depth > MAX_INGRESS_JSON_DEPTH:
            raise _IngressBoundExceeded("JSON structural bound exceeded")
        if isinstance(item, dict):
            keys += len(item)
            if keys > MAX_INGRESS_JSON_KEYS:
                raise _IngressBoundExceeded("JSON key bound exceeded")
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)


@dataclass(eq=False, slots=True)
class _IngressAdmission:
    client_ip: str
    issued_at: float
    preauth: bool = True
    active: bool = True


class _IngressLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = asyncio.Lock()
        self._active = 0
        self._preauth = 0
        self._per_ip: dict[str, deque[_IngressAdmission]] = defaultdict(deque)

    async def enter(self, client_ip: str) -> _IngressAdmission | None:
        async with self._lock:
            now = self._clock()
            bucket = self._per_ip[client_ip]
            while bucket and bucket[0].issued_at <= now - 60.0:
                bucket.popleft()
            if (
                self._active >= MAX_INGRESS_CONNECTIONS
                or self._preauth >= MAX_INGRESS_UNAUTHENTICATED_IN_FLIGHT
                or len(bucket)
                >= MAX_INGRESS_UNAUTHENTICATED_REQUESTS_PER_MINUTE_PER_IP
            ):
                return None
            admission = _IngressAdmission(client_ip=client_ip, issued_at=now)
            self._active += 1
            self._preauth += 1
            bucket.append(admission)
            return admission

    async def authenticated(self, admission: _IngressAdmission) -> None:
        async with self._lock:
            if not admission.active or not admission.preauth:
                raise RuntimeError("invalid ingress authentication admission")
            bucket = self._per_ip.get(admission.client_ip)
            if bucket is not None:
                for index, marker in enumerate(bucket):
                    if marker is admission:
                        del bucket[index]
                        break
                if not bucket:
                    self._per_ip.pop(admission.client_ip, None)
            self._preauth -= 1
            admission.preauth = False

    async def leave(self, admission: _IngressAdmission) -> None:
        async with self._lock:
            if not admission.active:
                raise RuntimeError("invalid ingress leave admission")
            self._active -= 1
            admission.active = False
            if admission.preauth:
                self._preauth -= 1
                admission.preauth = False


class BoundedAuthenticatedASGI:
    """Recount bounds and authenticate before the pinned SDK sees a request."""

    def __init__(
        self,
        app: Callable[..., Any],
        *,
        verifier: RFC7662TokenVerifier,
        mcp_path: str,
        allowed_origins: tuple[str, ...] = (),
        required_scopes: tuple[str, ...] = ("coding.read", "harness.read"),
    ) -> None:
        self._app = app
        self._verifier = verifier
        self._mcp_path = mcp_path
        self._allowed_origins = frozenset(
            origin.encode("utf-8") for origin in allowed_origins
        )
        if not required_scopes or tuple(sorted(set(required_scopes))) != required_scopes:
            raise ValidationError("required_scopes", "must be sorted and unique")
        self._required_scopes = required_scopes
        self._limiter = _IngressLimiter()

    async def __call__(self, scope: Mapping[str, object], receive, send) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return
        headers = cast(list[tuple[bytes, bytes]], scope.get("headers", []))
        header_bytes = sum(len(name) + len(value) + 4 for name, value in headers)
        if len(headers) > MAX_INGRESS_HEADER_COUNT or header_bytes > MAX_INGRESS_HEADER_BYTES:
            await self._reject(send, 431, IngressFailureCode.BOUND_EXCEEDED.value)
            return
        lowered = [(name.lower(), value) for name, value in headers]
        path = scope.get("path")
        method = cast(str, scope.get("method", ""))
        preflight_origin = (
            self._preflight_origin(lowered)
            if method == "OPTIONS" and path == self._mcp_path
            else None
        )
        cors_origin = (
            preflight_origin
            if method == "OPTIONS" and path == self._mcp_path
            else self._cors_origin(path, lowered)
        )
        if cors_origin is not None:
            response_send = send

            async def send(message: dict[str, object]) -> None:
                if message.get("type") == "http.response.start":
                    response_headers = cast(
                        list[tuple[bytes, bytes]], message.get("headers", [])
                    )
                    message = dict(message)
                    message["headers"] = self._with_cors_headers(
                        response_headers, cors_origin
                    )
                await response_send(message)

        if any(name == b"content-encoding" for name, _value in lowered):
            await self._reject(send, 415, IngressFailureCode.INVALID_REQUEST.value)
            return
        client = scope.get("client")
        client_ip = (
            client[0]
            if isinstance(client, tuple) and client and isinstance(client[0], str)
            else "unknown"
        )
        admission = await self._limiter.enter(client_ip)
        if admission is None:
            await self._reject(send, 429, IngressFailureCode.QUOTA_EXCEEDED.value)
            return
        try:
            if method == "OPTIONS" and path == self._mcp_path:
                if preflight_origin is None:
                    await self._reject(
                        send, 403, IngressFailureCode.INVALID_REQUEST.value
                    )
                else:
                    await self._preflight(send, preflight_origin)
                return
            try:
                body = await asyncio.wait_for(
                    self._read_body(receive), timeout=MAX_INGRESS_BODY_SECONDS
                )
            except _IngressBoundExceeded:
                await self._reject(
                    send, 413, IngressFailureCode.BOUND_EXCEEDED.value
                )
                return
            except (TimeoutError, ValueError, UnicodeDecodeError):
                await self._reject(
                    send, 400, IngressFailureCode.INVALID_REQUEST.value
                )
                return
            if method == "POST":
                try:
                    _validate_json_body(body)
                except _IngressBoundExceeded:
                    await self._reject(
                        send, 413, IngressFailureCode.BOUND_EXCEEDED.value
                    )
                    return
                except (TypeError, ValueError, UnicodeDecodeError, RecursionError):
                    await self._reject(
                        send, 400, IngressFailureCode.INVALID_REQUEST.value
                    )
                    return
            authentication: IngressAuthentication | None = None
            if path == self._mcp_path:
                authorization = [
                    value for name, value in lowered if name == b"authorization"
                ]
                if len(authorization) != 1 or not authorization[0].lower().startswith(
                    b"bearer "
                ):
                    await self._reject(
                        send,
                        401,
                        IngressFailureCode.UNAUTHENTICATED.value,
                        challenge=build_bearer_challenge(
                            self._verifier.config,
                            self._required_scopes,
                        ),
                    )
                    return
                try:
                    authentication = await asyncio.wait_for(
                        asyncio.to_thread(
                            self._verifier.verify, authorization[0][7:]
                        ),
                        timeout=self._verifier.config.auth_timeout_seconds,
                    )
                except TimeoutError:
                    await self._reject(
                        send, 503, IngressFailureCode.AUTH_UNAVAILABLE.value
                    )
                    return
                except IngressError as exc:
                    if exc.code is IngressFailureCode.AUTH_UNAVAILABLE:
                        await self._reject(send, 503, exc.code.value)
                    else:
                        await self._reject(
                            send,
                            401,
                            IngressFailureCode.UNAUTHENTICATED.value,
                            challenge=build_bearer_challenge(
                                self._verifier.config,
                                self._required_scopes,
                            ),
                        )
                    return
                await self._limiter.authenticated(admission)

            sent_sse_events = 0
            is_sse = False

            async def bounded_send(message: dict[str, object]) -> None:
                nonlocal sent_sse_events, is_sse
                if message.get("type") == "http.response.start":
                    response_headers = cast(
                        list[tuple[bytes, bytes]], message.get("headers", [])
                    )
                    is_sse = any(
                        name.lower() == b"content-type"
                        and value.lower().startswith(b"text/event-stream")
                        for name, value in response_headers
                    )
                elif is_sse and message.get("type") == "http.response.body":
                    chunk = cast(bytes, message.get("body", b""))
                    sent_sse_events += chunk.count(b"event:")
                    if sent_sse_events > MAX_INGRESS_SSE_EVENTS:
                        raise RuntimeError("SSE event bound exceeded")
                await send(message)

            replayed = False

            async def replay_receive() -> dict[str, object]:
                nonlocal replayed
                if replayed:
                    return await receive()
                replayed = True
                return {
                    "type": "http.request",
                    "body": body,
                    "more_body": False,
                }

            token = None
            if authentication is not None:
                token = _AUTHENTICATION.set(authentication)
            try:
                async with asyncio.timeout(MAX_INGRESS_SSE_SECONDS):
                    await self._app(scope, replay_receive, bounded_send)
            finally:
                if token is not None:
                    _AUTHENTICATION.reset(token)
        finally:
            await self._limiter.leave(admission)

    def _cors_origin(
        self, path: object, headers: list[tuple[bytes, bytes]]
    ) -> bytes | None:
        if path != self._mcp_path:
            return None
        origins = [value for name, value in headers if name == b"origin"]
        if len(origins) != 1 or origins[0] not in self._allowed_origins:
            return None
        return origins[0]

    def _preflight_origin(self, headers: list[tuple[bytes, bytes]]) -> bytes | None:
        origins = [value for name, value in headers if name == b"origin"]
        methods = [
            value
            for name, value in headers
            if name == b"access-control-request-method"
        ]
        requested_headers = [
            value
            for name, value in headers
            if name == b"access-control-request-headers"
        ]
        if (
            len(origins) != 1
            or origins[0] not in self._allowed_origins
            or methods != [b"POST"]
            or len(requested_headers) > 1
        ):
            return None
        if not requested_headers:
            return origins[0]
        try:
            values = [
                value.strip().lower()
                for value in requested_headers[0].decode("ascii").split(",")
            ]
        except UnicodeDecodeError:
            return None
        if not values or any(
            not value or value not in _CORS_ALLOWED_REQUEST_HEADERS
            for value in values
        ):
            return None
        return origins[0]

    @staticmethod
    def _with_cors_headers(
        headers: list[tuple[bytes, bytes]], origin: bytes
    ) -> list[tuple[bytes, bytes]]:
        result = [
            (name, value)
            for name, value in headers
            if name.lower() != b"access-control-allow-origin"
        ]
        result.extend(
            [
                (b"access-control-allow-origin", origin),
                (b"vary", b"Origin"),
            ]
        )
        return result

    @staticmethod
    async def _preflight(send, origin: bytes) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 204,
                "headers": [
                    (b"access-control-allow-origin", origin),
                    (b"access-control-allow-methods", b"POST"),
                    (b"access-control-allow-headers", _CORS_ALLOW_HEADERS),
                    (b"access-control-max-age", b"600"),
                    (
                        b"vary",
                        b"Origin, Access-Control-Request-Method, "
                        b"Access-Control-Request-Headers",
                    ),
                    (b"content-length", b"0"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b""})

    @staticmethod
    async def _read_body(receive) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                raise ValueError("client disconnected")
            if message.get("type") != "http.request":
                continue
            chunk = cast(bytes, message.get("body", b""))
            total += len(chunk)
            if total > MAX_INGRESS_BODY_BYTES:
                raise _IngressBoundExceeded("body bound exceeded")
            chunks.append(chunk)
            if not message.get("more_body", False):
                return b"".join(chunks)

    @staticmethod
    async def _reject(
        send,
        status: int,
        code: str,
        *,
        challenge: str | None = None,
    ) -> None:
        body = json.dumps(
            {"error": code}, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        if challenge is not None:
            headers.append((b"www-authenticate", challenge.encode("ascii")))
        await send(
            {"type": "http.response.start", "status": status, "headers": headers}
        )
        await send({"type": "http.response.body", "body": body})


__all__ = [
    "BoundedAuthenticatedASGI",
    "GatewayMCPFacade",
    "IngressHTTPConfig",
    "MODERN_INBOUND_PROTOCOL_VERSION",
]
