"""Fresh RFC 7662 authentication without JWT parsing or positive caching."""

from __future__ import annotations

import json
import math
import time
from collections.abc import Callable, Mapping
from decimal import Decimal, InvalidOperation
from typing import Protocol, cast

from harness_gateway.core.contracts import ValidationError

from .contracts import (
    MAX_BEARER_TOKEN_BYTES,
    MAX_INTROSPECTION_JSON_DEPTH,
    MAX_INTROSPECTION_JSON_KEYS,
    MAX_INTROSPECTION_JSON_VALUES,
    MAX_INTROSPECTION_RESPONSE_BYTES,
    MAX_PRINCIPAL_SUBJECT_BYTES,
    MAX_TOKEN_ID_BYTES,
    MAX_TOKEN_SCOPES,
    MAX_TOKEN_SCOPE_BYTES,
    MAX_TOKEN_SCOPE_STRING_BYTES,
    MAX_TOKEN_TASK_SCOPE_IDS,
    MAX_TOKEN_TASK_SCOPE_JSON_BYTES,
    IngressAuthentication,
    IngressDeploymentConfig,
    IngressError,
    IngressFailureCode,
    IngressIdentity,
    IngressTokenObservation,
    _SCOPE_TOKEN,
    _bounded_text,
    canonical_uuid,
)


class TokenIntrospector(Protocol):
    """Injected fixed-endpoint transport; implementations own mTLS and DNS/TLS."""

    def introspect(
        self,
        bearer_token: bytes,
        *,
        introspection_uri: str,
        timeout_seconds: int,
    ) -> bytes | Mapping[str, object]: ...


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _finite_decimal(token: str) -> Decimal:
    try:
        value = Decimal(token)
    except InvalidOperation as exc:
        raise ValueError("invalid JSON number") from exc
    if not value.is_finite():
        raise ValueError("non-finite JSON number")
    return value


def _reject_constant(_token: str) -> object:
    raise ValueError("non-finite JSON constant")


def _copy_json(value: object) -> object:
    if value is None or type(value) in {bool, int, str}:
        return value
    if type(value) is float:
        if not math.isfinite(cast(float, value)):
            raise ValueError("non-finite JSON number")
        return value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("non-finite JSON number")
        return value
    if isinstance(value, Mapping):
        result: dict[str, object] = {}
        for key, child in value.items():
            if not isinstance(key, str) or key in result:
                raise ValueError("invalid JSON member")
            result[key] = _copy_json(child)
        return result
    if type(value) in {list, tuple}:
        return [_copy_json(child) for child in value]
    raise ValueError("non-JSON introspection value")


def _validate_shape(value: object) -> None:
    values = 0
    keys = 0
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        values += 1
        if values > MAX_INTROSPECTION_JSON_VALUES:
            raise ValueError("introspection value bound exceeded")
        if depth > MAX_INTROSPECTION_JSON_DEPTH:
            raise ValueError("introspection depth bound exceeded")
        if isinstance(current, dict):
            keys += len(current)
            if keys > MAX_INTROSPECTION_JSON_KEYS:
                raise ValueError("introspection key bound exceeded")
            stack.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)


def _encode_json(value: object) -> str:
    if value is None:
        return "null"
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return str(value)
    if type(value) is float:
        return json.dumps(value, allow_nan=False)
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_encode_json(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(
            json.dumps(key, ensure_ascii=False) + ":" + _encode_json(value[key])
            for key in sorted(value)
        ) + "}"
    raise ValueError("non-JSON introspection value")


def _parse_introspection(value: object) -> dict[str, object]:
    try:
        if isinstance(value, bytes):
            if not value or len(value) > MAX_INTROSPECTION_RESPONSE_BYTES:
                raise ValueError("introspection response byte bound exceeded")
            decoded = value.decode("utf-8", errors="strict")
            parsed = json.loads(
                decoded,
                object_pairs_hook=_unique_object,
                parse_float=_finite_decimal,
                parse_constant=_reject_constant,
            )
        else:
            parsed = _copy_json(value)
            if (
                len(_encode_json(parsed).encode("utf-8"))
                > MAX_INTROSPECTION_RESPONSE_BYTES
            ):
                raise ValueError("introspection response byte bound exceeded")
        _validate_shape(parsed)
        if not isinstance(parsed, dict):
            raise ValueError("introspection response must be an object")
        return parsed
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        raise IngressError(IngressFailureCode.AUTH_UNAVAILABLE) from None


def _numeric_date(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(field_name, "must be an integer NumericDate")
    return value


def _scope_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, str) or not value:
        raise ValidationError("scope", "must be one nonempty scope string")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValidationError("scope", "must use ASCII scope tokens") from exc
    if len(encoded) > MAX_TOKEN_SCOPE_STRING_BYTES:
        raise ValidationError("scope", "exceeds the aggregate scope byte bound")
    scopes = tuple(value.split(" "))
    if (
        len(scopes) > MAX_TOKEN_SCOPES
        or any(
            not scope
            or len(scope.encode("ascii")) > MAX_TOKEN_SCOPE_BYTES
            or _SCOPE_TOKEN.fullmatch(scope) is None
            for scope in scopes
        )
        or len(set(scopes)) != len(scopes)
    ):
        raise ValidationError("scope", "contains invalid or duplicate scope tokens")
    return tuple(sorted(scopes))


def _task_scope_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_TOKEN_TASK_SCOPE_IDS:
        raise ValidationError("task_ids", "must be a bounded JSON array")
    task_ids = tuple(canonical_uuid(item, "task_ids") for item in value)
    if len(set(task_ids)) != len(task_ids):
        raise ValidationError("task_ids", "must not contain duplicate UUIDs")
    canonical = tuple(sorted(task_ids))
    encoded = json.dumps(canonical, separators=(",", ":")).encode("ascii")
    if len(encoded) > MAX_TOKEN_TASK_SCOPE_JSON_BYTES:
        raise ValidationError("task_ids", "canonical JSON exceeds its byte bound")
    return canonical


def _exact_audience(value: object, configured: str) -> str:
    if value == configured:
        return configured
    if isinstance(value, list) and value == [configured]:
        return configured
    raise ValidationError("aud", "must contain only the configured resource audience")


class RFC7662TokenVerifier:
    """Validate one fresh opaque-token introspection result per invocation."""

    def __init__(
        self,
        *,
        config: IngressDeploymentConfig,
        introspector: TokenIntrospector | Callable[..., bytes | Mapping[str, object]],
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(config, IngressDeploymentConfig):
            raise ValidationError("config", "must be IngressDeploymentConfig")
        method = getattr(introspector, "introspect", None)
        if not callable(method) and not callable(introspector):
            raise ValidationError("introspector", "must be callable")
        if not callable(clock):
            raise ValidationError("clock", "must be callable")
        self._config = config
        self._introspector = introspector
        self._clock = clock

    @property
    def config(self) -> IngressDeploymentConfig:
        return self._config

    def _observe(self, bearer_token: bytes) -> object:
        try:
            method = getattr(self._introspector, "introspect", None)
            if callable(method):
                return method(
                    bearer_token,
                    introspection_uri=self._config.introspection_uri,
                    timeout_seconds=self._config.auth_timeout_seconds,
                )
            return cast(
                Callable[..., bytes | Mapping[str, object]], self._introspector
            )(
                bearer_token,
                introspection_uri=self._config.introspection_uri,
                timeout_seconds=self._config.auth_timeout_seconds,
            )
        except Exception:
            raise IngressError(IngressFailureCode.AUTH_UNAVAILABLE) from None

    def verify(self, bearer_token: bytes) -> IngressAuthentication:
        if (
            not isinstance(bearer_token, bytes)
            or not bearer_token
            or len(bearer_token) > MAX_BEARER_TOKEN_BYTES
            or any(byte <= 0x20 or byte >= 0x7F for byte in bearer_token)
        ):
            raise IngressError(IngressFailureCode.UNAUTHENTICATED)

        response = _parse_introspection(self._observe(bearer_token))
        try:
            if response.get("active") is not True:
                raise ValidationError("active", "must be true")
            if response.get("iss") != self._config.issuer:
                raise ValidationError("iss", "does not match the configured issuer")
            audience = _exact_audience(response.get("aud"), self._config.audience)
            if response.get("client_id") != self._config.client_id:
                raise ValidationError("client_id", "does not match the configured client")
            if "azp" in response and response["azp"] != self._config.client_id:
                raise ValidationError("azp", "does not match the configured client")
            if response.get("project_id") != self._config.project_id:
                raise IngressError(IngressFailureCode.FORBIDDEN)

            subject = _bounded_text(
                response.get("sub"),
                "sub",
                MAX_PRINCIPAL_SUBJECT_BYTES,
                require_nfc=False,
            )
            token_id = _bounded_text(
                response.get("jti"),
                "jti",
                MAX_TOKEN_ID_BYTES,
                require_nfc=False,
            )
            issued_at = _numeric_date(response.get("iat"), "iat")
            not_before = _numeric_date(response.get("nbf"), "nbf")
            expires_at = _numeric_date(response.get("exp"), "exp")
            scopes = _scope_tuple(response.get("scope"))
            task_ids = _task_scope_tuple(response.get("task_ids"))

            now = self._clock()
            if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
                raise IngressError(IngressFailureCode.AUTH_UNAVAILABLE)
            skew = self._config.clock_skew_seconds
            if (
                issued_at > now + skew
                or not_before > now + skew
                or expires_at <= now - skew
                or issued_at >= expires_at
                or not_before > expires_at
                or expires_at - issued_at <= 0
                or expires_at - issued_at
                > self._config.maximum_token_lifetime_seconds
            ):
                raise ValidationError("token_time", "violates the configured time window")

            identity = IngressIdentity(
                issuer=self._config.issuer,
                audience=audience,
                client_id=self._config.client_id,
                project_id=self._config.project_id,
                subject=subject,
            )
            observation = IngressTokenObservation(
                token_id=token_id,
                issued_at=issued_at,
                not_before=not_before,
                expires_at=expires_at,
                current_oauth_scopes=scopes,
                current_task_scope_ids=task_ids,
            )
            return IngressAuthentication(identity, observation)
        except IngressError:
            raise
        except (KeyError, TypeError, ValueError, ValidationError):
            raise IngressError(IngressFailureCode.UNAUTHENTICATED) from None

    def verify_and_confine(
        self,
        bearer_token: bytes,
        *,
        required_scopes: tuple[str, ...],
        operation_task_id: str | None,
    ) -> IngressAuthentication:
        authentication = self.verify(bearer_token)
        authentication.require_confinement(
            required_scopes=required_scopes,
            operation_task_id=operation_task_id,
        )
        return authentication


__all__ = ["RFC7662TokenVerifier", "TokenIntrospector"]
