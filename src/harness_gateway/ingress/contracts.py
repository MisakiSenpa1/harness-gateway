"""Finite, transport-independent contracts for authenticated MCP ingress."""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from harness_gateway.core.contracts import HarnessGatewayError, ValidationError


INGRESS_IDENTITY_SCHEMA_VERSION = 1
INGRESS_TOKEN_OBSERVATION_SCHEMA_VERSION = 1
INGRESS_DEPLOYMENT_CONFIG_SCHEMA_VERSION = 1

MAX_INGRESS_HEADER_COUNT = 64
MAX_INGRESS_HEADER_BYTES = 32_768
MAX_INGRESS_BODY_BYTES = 1_114_112
MAX_INGRESS_ENVELOPE_BYTES = 65_536
MAX_INGRESS_JSON_DEPTH = 40
MAX_INGRESS_JSON_VALUES = 16_512
MAX_INGRESS_JSON_KEYS = 8_256
INGRESS_ENVELOPE_DEPTH_ALLOWANCE = 8
INGRESS_ENVELOPE_VALUE_ALLOWANCE = 128
INGRESS_ENVELOPE_KEY_ALLOWANCE = 64
MAX_INGRESS_CONNECTIONS = 64
MAX_INGRESS_UNAUTHENTICATED_IN_FLIGHT = 8
MAX_INGRESS_UNAUTHENTICATED_REQUESTS_PER_MINUTE_PER_IP = 30
MAX_INGRESS_AUTH_SECONDS = 5
MAX_INGRESS_HEADER_SECONDS = 5
MAX_INGRESS_BODY_SECONDS = 30
MAX_INGRESS_IDLE_SECONDS = 30
MAX_INGRESS_SSE_SECONDS = 600
MAX_INGRESS_SSE_EVENTS = 4_096

MAX_PRINCIPAL_BINDING_BYTES = 8_192
MAX_PRINCIPAL_URI_BYTES = 2_048
MAX_PRINCIPAL_SUBJECT_BYTES = 512
MAX_PRINCIPAL_CLIENT_ID_BYTES = 256
MAX_PRINCIPAL_PROJECT_ID_BYTES = 256
MAX_TOKEN_ID_BYTES = 512
MAX_TOKEN_SCOPE_BYTES = 128
MAX_TOKEN_SCOPES = 32
MAX_TOKEN_SCOPE_STRING_BYTES = (
    MAX_TOKEN_SCOPES * MAX_TOKEN_SCOPE_BYTES + MAX_TOKEN_SCOPES - 1
)
MAX_TOKEN_TASK_SCOPE_IDS = 256
MAX_TOKEN_TASK_SCOPE_JSON_BYTES = 10_240
MAX_REQUIRED_SCOPES = 8
MAX_REQUIRED_SCOPES_JSON_BYTES = 1_024
MAX_TOKEN_LIFETIME_SECONDS = 900
MAX_TOKEN_CLOCK_SKEW_SECONDS = 30
MAX_BEARER_TOKEN_BYTES = 8_192
MAX_INTROSPECTION_RESPONSE_BYTES = 65_536
MAX_INTROSPECTION_JSON_DEPTH = 16
MAX_INTROSPECTION_JSON_VALUES = 1_024
MAX_INTROSPECTION_JSON_KEYS = 512

_SCOPE_TOKEN = re.compile(r"[!#-\[\]-~]+")


class IngressFailureCode(str, Enum):
    """Closed error vocabulary shared by the ingress business boundary."""

    INVALID_CONFIGURATION = "ingress_configuration_invalid"
    INVALID_REQUEST = "invalid_request"
    BOUND_EXCEEDED = "ingress_bound_exceeded"
    UNAUTHENTICATED = "ingress_unauthenticated"
    FORBIDDEN = "ingress_forbidden"
    AUTH_UNAVAILABLE = "ingress_auth_unavailable"
    QUOTA_EXCEEDED = "quota_exceeded"
    INVALID_TOOL = "invalid_tool"
    INVALID_ARGUMENTS = "invalid_arguments"


_INGRESS_HTTP_STATUS = {
    IngressFailureCode.INVALID_CONFIGURATION: 500,
    IngressFailureCode.INVALID_REQUEST: 400,
    IngressFailureCode.BOUND_EXCEEDED: 413,
    IngressFailureCode.UNAUTHENTICATED: 401,
    IngressFailureCode.FORBIDDEN: 403,
    IngressFailureCode.AUTH_UNAVAILABLE: 503,
    IngressFailureCode.QUOTA_EXCEEDED: 429,
    IngressFailureCode.INVALID_TOOL: 404,
    IngressFailureCode.INVALID_ARGUMENTS: 400,
}


class IngressError(HarnessGatewayError):
    """One bounded failure that reveals no token or upstream detail."""

    def __init__(self, code: IngressFailureCode | str) -> None:
        try:
            self.code = IngressFailureCode(code)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported ingress failure code") from exc
        self.http_status = _INGRESS_HTTP_STATUS[self.code]
        super().__init__(self.code.value)


def _bounded_text(
    value: object,
    field_name: str,
    maximum_bytes: int,
    *,
    ascii_only: bool = False,
    require_nfc: bool = True,
) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValidationError(field_name, "must be nonempty NUL-free text")
    if require_nfc and unicodedata.normalize("NFC", value) != value:
        raise ValidationError(field_name, "must use NFC-normalized text")
    try:
        encoded = value.encode("ascii" if ascii_only else "utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(field_name, "must use bounded text") from exc
    if len(encoded) > maximum_bytes:
        raise ValidationError(field_name, f"must be at most {maximum_bytes} bytes")
    return value


def canonical_uuid(value: object, field_name: str) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise ValidationError(field_name, "must be a canonical UUID")
    try:
        canonical = str(UUID(value))
    except (AttributeError, ValueError) as exc:
        raise ValidationError(field_name, "must be a canonical UUID") from exc
    if value != canonical:
        raise ValidationError(field_name, "must use canonical lowercase UUID text")
    return canonical


def canonical_https_uri(value: object, field_name: str, *, allow_query: bool) -> str:
    text = _bounded_text(value, field_name, MAX_PRINCIPAL_URI_BYTES, ascii_only=True)
    parsed = urlsplit(text)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or (parsed.query and not allow_query)
    ):
        raise ValidationError(field_name, "must be an absolute reviewed HTTPS URI")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError(field_name, "contains an invalid port") from exc
    host = parsed.hostname
    if (
        host is None
        or parsed.netloc != parsed.netloc.lower()
        or parsed.scheme != parsed.scheme.lower()
    ):
        raise ValidationError(field_name, "must use canonical lowercase scheme and host")
    if port == 443:
        raise ValidationError(field_name, "must omit the default HTTPS port")
    if parsed.path and not parsed.path.startswith("/"):
        raise ValidationError(field_name, "must use an absolute path")
    if parsed.path in {"", "/"} and field_name in {"audience", "resource_uri"}:
        raise ValidationError(field_name, "must identify the protected resource path")
    canonical = urlunsplit(parsed)
    if canonical != text:
        raise ValidationError(field_name, "must use canonical URI text")
    return text


def canonical_scope_tuple(
    values: object,
    field_name: str = "scopes",
    *,
    maximum_count: int = MAX_REQUIRED_SCOPES,
) -> tuple[str, ...]:
    if type(values) not in {tuple, list}:
        raise ValidationError(field_name, "must be a finite scope sequence")
    scopes = tuple(values)
    if len(scopes) > maximum_count:
        raise ValidationError(field_name, "exceeds the scope count bound")
    for scope in scopes:
        _bounded_text(scope, field_name, MAX_TOKEN_SCOPE_BYTES, ascii_only=True)
        if _SCOPE_TOKEN.fullmatch(scope) is None:
            raise ValidationError(field_name, "contains an invalid OAuth scope token")
    canonical = tuple(sorted(scopes))
    if scopes != canonical or len(set(scopes)) != len(scopes):
        raise ValidationError(field_name, "must use sorted unique scope tokens")
    encoded = json.dumps(
        scopes, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    if len(encoded) > MAX_REQUIRED_SCOPES_JSON_BYTES:
        raise ValidationError(field_name, "canonical scope JSON exceeds its byte bound")
    return scopes


def _canonical_task_scope_tuple(values: object) -> tuple[str, ...]:
    if type(values) not in {tuple, list}:
        raise ValidationError("current_task_scope_ids", "must be a finite UUID sequence")
    task_ids = tuple(
        canonical_uuid(value, "current_task_scope_ids") for value in values
    )
    if len(task_ids) > MAX_TOKEN_TASK_SCOPE_IDS:
        raise ValidationError("current_task_scope_ids", "exceeds the task scope bound")
    if task_ids != tuple(sorted(task_ids)) or len(set(task_ids)) != len(task_ids):
        raise ValidationError(
            "current_task_scope_ids", "must use sorted unique canonical UUIDs"
        )
    canonical = json.dumps(task_ids, separators=(",", ":"))
    if len(canonical.encode("ascii")) > MAX_TOKEN_TASK_SCOPE_JSON_BYTES:
        raise ValidationError(
            "current_task_scope_ids", "canonical task-scope JSON exceeds its bound"
        )
    return task_ids


def protected_resource_metadata_uri(resource_uri: str) -> str:
    resource = canonical_https_uri(resource_uri, "resource_uri", allow_query=False)
    parsed = urlsplit(resource)
    path = "/.well-known/oauth-protected-resource" + parsed.path
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


@dataclass(frozen=True, slots=True)
class IngressDeploymentConfig:
    """Reviewed, secret-free identity of one deployed protected resource."""

    issuer: str
    introspection_uri: str
    audience: str
    client_id: str
    project_id: str
    clock_skew_seconds: int = MAX_TOKEN_CLOCK_SKEW_SECONDS
    maximum_token_lifetime_seconds: int = MAX_TOKEN_LIFETIME_SECONDS
    auth_timeout_seconds: int = MAX_INGRESS_AUTH_SECONDS
    config_schema_version: int = INGRESS_DEPLOYMENT_CONFIG_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.config_schema_version != INGRESS_DEPLOYMENT_CONFIG_SCHEMA_VERSION:
            raise ValidationError("config_schema_version", "must be 1")
        canonical_https_uri(self.issuer, "issuer", allow_query=False)
        canonical_https_uri(
            self.introspection_uri, "introspection_uri", allow_query=True
        )
        canonical_https_uri(self.audience, "audience", allow_query=False)
        _bounded_text(
            self.client_id,
            "client_id",
            MAX_PRINCIPAL_CLIENT_ID_BYTES,
        )
        _bounded_text(
            self.project_id,
            "project_id",
            MAX_PRINCIPAL_PROJECT_ID_BYTES,
        )
        for name, value, maximum in (
            ("clock_skew_seconds", self.clock_skew_seconds, MAX_TOKEN_CLOCK_SKEW_SECONDS),
            (
                "maximum_token_lifetime_seconds",
                self.maximum_token_lifetime_seconds,
                MAX_TOKEN_LIFETIME_SECONDS,
            ),
            ("auth_timeout_seconds", self.auth_timeout_seconds, MAX_INGRESS_AUTH_SECONDS),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValidationError(name, "must be a positive integer")
            if value > maximum:
                raise ValidationError(name, "may lower but may not raise the frozen bound")

    @property
    def resource_metadata_uri(self) -> str:
        return protected_resource_metadata_uri(self.audience)

    @property
    def protected_resource_metadata(self) -> dict[str, object]:
        return {
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "resource": self.audience,
            "scopes_supported": ["coding.read", "harness.read"],
        }


@dataclass(frozen=True, slots=True)
class IngressIdentity:
    """Stable authenticated caller identity; it carries no positive authority."""

    issuer: str
    audience: str
    client_id: str
    project_id: str
    subject: str
    identity_schema_version: int = INGRESS_IDENTITY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.identity_schema_version != INGRESS_IDENTITY_SCHEMA_VERSION:
            raise ValidationError("identity_schema_version", "must be 1")
        canonical_https_uri(self.issuer, "issuer", allow_query=False)
        canonical_https_uri(self.audience, "audience", allow_query=False)
        _bounded_text(self.client_id, "client_id", MAX_PRINCIPAL_CLIENT_ID_BYTES)
        _bounded_text(self.project_id, "project_id", MAX_PRINCIPAL_PROJECT_ID_BYTES)
        _bounded_text(
            self.subject,
            "subject",
            MAX_PRINCIPAL_SUBJECT_BYTES,
            require_nfc=False,
        )

    @property
    def canonical_value(self) -> dict[str, object]:
        return {
            "audience": self.audience,
            "client_id": self.client_id,
            "identity_schema_version": self.identity_schema_version,
            "issuer": self.issuer,
            "project_id": self.project_id,
            "subject": self.subject,
        }

@dataclass(frozen=True, slots=True, repr=False)
class IngressTokenObservation:
    """Ephemeral current-token facts that must never be persisted or logged."""

    token_id: str = field(repr=False)
    issued_at: int = field(repr=False)
    not_before: int = field(repr=False)
    expires_at: int = field(repr=False)
    current_oauth_scopes: tuple[str, ...] = field(repr=False)
    current_task_scope_ids: tuple[str, ...] = field(repr=False)
    observation_schema_version: int = field(
        default=INGRESS_TOKEN_OBSERVATION_SCHEMA_VERSION, repr=False
    )

    def __post_init__(self) -> None:
        if self.observation_schema_version != INGRESS_TOKEN_OBSERVATION_SCHEMA_VERSION:
            raise ValidationError("observation_schema_version", "must be 1")
        _bounded_text(
            self.token_id,
            "token_id",
            MAX_TOKEN_ID_BYTES,
            require_nfc=False,
        )
        for name, value in (
            ("issued_at", self.issued_at),
            ("not_before", self.not_before),
            ("expires_at", self.expires_at),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(name, "must be an integer NumericDate")
        if (
            self.issued_at >= self.expires_at
            or self.not_before > self.expires_at
            or self.expires_at - self.issued_at <= 0
            or self.expires_at - self.issued_at > MAX_TOKEN_LIFETIME_SECONDS
        ):
            raise ValidationError("expires_at", "violates the token lifetime bounds")
        canonical_scope_tuple(
            self.current_oauth_scopes,
            "current_oauth_scopes",
            maximum_count=MAX_TOKEN_SCOPES,
        )
        _canonical_task_scope_tuple(self.current_task_scope_ids)

    def narrows_to(
        self,
        *,
        required_scopes: tuple[str, ...],
        operation_task_id: str | None,
    ) -> bool:
        """Return only negative-confinement coverage, never an authority grant."""

        required = canonical_scope_tuple(required_scopes, "required_scopes")
        if not set(required).issubset(self.current_oauth_scopes):
            return False
        if operation_task_id is None:
            return True
        task_id = canonical_uuid(operation_task_id, "operation_task_id")
        return task_id in self.current_task_scope_ids


@dataclass(frozen=True, slots=True, repr=False)
class IngressAuthentication:
    """One fresh authentication result for one request."""

    identity: IngressIdentity
    token_observation: IngressTokenObservation = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.identity, IngressIdentity):
            raise ValidationError("identity", "must be IngressIdentity")
        if not isinstance(self.token_observation, IngressTokenObservation):
            raise ValidationError(
                "token_observation", "must be IngressTokenObservation"
            )

    def require_confinement(
        self,
        *,
        required_scopes: tuple[str, ...],
        operation_task_id: str | None,
    ) -> None:
        if not self.token_observation.narrows_to(
            required_scopes=required_scopes,
            operation_task_id=operation_task_id,
        ):
            raise IngressError(IngressFailureCode.FORBIDDEN)


def build_bearer_challenge(
    config: IngressDeploymentConfig,
    required_scopes: tuple[str, ...],
    *,
    insufficient_scope: bool = False,
) -> str:
    if not isinstance(config, IngressDeploymentConfig):
        raise ValidationError("config", "must be IngressDeploymentConfig")
    scopes = canonical_scope_tuple(required_scopes, "required_scopes")
    scope_text = " ".join(scopes)
    members = [f'resource_metadata="{config.resource_metadata_uri}"']
    if insufficient_scope:
        members.append('error="insufficient_scope"')
    members.append(f'scope="{scope_text}"')
    return "Bearer " + ", ".join(members)
