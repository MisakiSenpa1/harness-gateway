"""Restart-stable, non-secret downstream OAuth registration storage.

The public OAuth broker owns redirect-host policy and protocol responses. This
module owns the bounded ``(client_id, redirect_uri)`` registration facts needed
after a Gateway process restart. Authorization codes, tokens, PKCE values,
client secrets, and upstream credentials never enter this table.

The registry is intentionally additive to the existing schema-9 Gateway SQLite
database. It has its own explicit schema marker instead of changing an
accepted immutable Harness migration.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterator
from urllib.parse import urlsplit


DOWNSTREAM_OAUTH_REGISTRY_SCHEMA_VERSION = 1
DOWNSTREAM_OAUTH_REGISTRY_BUSY_TIMEOUT_MS = 5_000
MAX_DOWNSTREAM_OAUTH_CLIENTS = 32
MAX_DOWNSTREAM_OAUTH_REDIRECT_URIS_PER_CLIENT = 128
# The public DCR endpoint keeps its per-request eight-URI bound.  A durable
# client record can accumulate exact redirects across repeated registrations,
# up to the distinct per-client capacity below.
MAX_DOWNSTREAM_OAUTH_REDIRECT_URIS_PER_REGISTRATION = (
    MAX_DOWNSTREAM_OAUTH_REDIRECT_URIS_PER_CLIENT
)
MAX_DOWNSTREAM_OAUTH_CLIENT_ID_BYTES = 256
MAX_DOWNSTREAM_OAUTH_CLIENT_NAME_BYTES = 256
MAX_DOWNSTREAM_OAUTH_REDIRECT_URI_BYTES = 4_096

_TABLE = "gateway_downstream_oauth_client_registrations"
_SUPPORTED_GRANT_TYPES = ("authorization_code", "refresh_token")
_SUPPORTED_RESPONSE_TYPES = ("code",)
_SUPPORTED_TOKEN_ENDPOINT_AUTH_METHODS = ("none",)
_CREATE_TABLE_SQL = f"""
CREATE TABLE IF NOT EXISTS {_TABLE} (
    registry_schema_version INTEGER NOT NULL
        CHECK (registry_schema_version = {DOWNSTREAM_OAUTH_REGISTRY_SCHEMA_VERSION}),
    client_id TEXT NOT NULL PRIMARY KEY,
    redirect_uris_json TEXT NOT NULL,
    grant_types_json TEXT NOT NULL,
    response_types_json TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL,
    client_name TEXT NOT NULL,
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    registration_sha256 TEXT NOT NULL CHECK (length(registration_sha256) = 64)
)
"""
_TABLE_COLUMNS = (
    "registry_schema_version",
    "client_id",
    "redirect_uris_json",
    "grant_types_json",
    "response_types_json",
    "token_endpoint_auth_method",
    "client_name",
    "created_at",
    "registration_sha256",
)


class DownstreamOAuthRegistryError(RuntimeError):
    """A bounded durable registration operation did not complete."""


class DownstreamOAuthRegistryValidationError(DownstreamOAuthRegistryError):
    """Registration metadata falls outside the closed downstream profile."""


class DownstreamOAuthRegistryStorageError(DownstreamOAuthRegistryError):
    """SQLite availability or persisted-registry integrity failed closed."""


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _bounded_text(value: object, field: str, maximum_bytes: int) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise DownstreamOAuthRegistryValidationError(f"{field} is invalid")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise DownstreamOAuthRegistryValidationError(f"{field} is invalid") from exc
    if len(encoded) > maximum_bytes:
        raise DownstreamOAuthRegistryValidationError(f"{field} exceeds its bound")
    return value


def _client_id(value: object) -> str:
    result = _bounded_text(value, "client_id", MAX_DOWNSTREAM_OAUTH_CLIENT_ID_BYTES)
    try:
        result.encode("ascii", errors="strict")
    except UnicodeEncodeError as exc:
        raise DownstreamOAuthRegistryValidationError("client_id is not ASCII") from exc
    return result


def _redirect_uri(value: object) -> str:
    result = _bounded_text(
        value, "redirect_uri", MAX_DOWNSTREAM_OAUTH_REDIRECT_URI_BYTES
    )
    try:
        result.encode("ascii", errors="strict")
    except UnicodeEncodeError as exc:
        raise DownstreamOAuthRegistryValidationError(
            "redirect_uri is not ASCII"
        ) from exc
    parsed = urlsplit(result)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise DownstreamOAuthRegistryValidationError("redirect_uri is invalid")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise DownstreamOAuthRegistryValidationError("redirect_uri is invalid") from exc
    return result


def _closed_tuple(
    value: object, field: str, expected: tuple[str, ...]
) -> tuple[str, ...]:
    if not isinstance(value, tuple) or value != expected:
        raise DownstreamOAuthRegistryValidationError(f"{field} is unsupported")
    return value


@dataclass(frozen=True, slots=True)
class DownstreamOAuthClientRegistration:
    """All durable non-secret facts for one configured public OAuth client."""

    client_id: str
    redirect_uris: tuple[str, ...]
    grant_types: tuple[str, ...]
    response_types: tuple[str, ...]
    token_endpoint_auth_method: str
    client_name: str
    created_at: int

    def __post_init__(self) -> None:
        if not isinstance(self.redirect_uris, tuple) or not (
            1
            <= len(self.redirect_uris)
            <= MAX_DOWNSTREAM_OAUTH_REDIRECT_URIS_PER_REGISTRATION
        ):
            raise DownstreamOAuthRegistryValidationError("redirect_uris is invalid")
        redirects = tuple(sorted(_redirect_uri(item) for item in self.redirect_uris))
        if len(set(redirects)) != len(redirects):
            raise DownstreamOAuthRegistryValidationError("redirect_uris must be unique")
        method = _bounded_text(
            self.token_endpoint_auth_method, "token_endpoint_auth_method", 64
        )
        if method not in _SUPPORTED_TOKEN_ENDPOINT_AUTH_METHODS:
            raise DownstreamOAuthRegistryValidationError(
                "token_endpoint_auth_method is unsupported"
            )
        if type(self.created_at) is not int or not 0 <= self.created_at <= 2**63 - 1:
            raise DownstreamOAuthRegistryValidationError("created_at is invalid")
        object.__setattr__(self, "client_id", _client_id(self.client_id))
        object.__setattr__(self, "redirect_uris", redirects)
        object.__setattr__(
            self,
            "grant_types",
            _closed_tuple(self.grant_types, "grant_types", _SUPPORTED_GRANT_TYPES),
        )
        object.__setattr__(
            self,
            "response_types",
            _closed_tuple(
                self.response_types, "response_types", _SUPPORTED_RESPONSE_TYPES
            ),
        )
        object.__setattr__(self, "token_endpoint_auth_method", method)
        object.__setattr__(
            self,
            "client_name",
            _bounded_text(
                self.client_name, "client_name", MAX_DOWNSTREAM_OAUTH_CLIENT_NAME_BYTES
            ),
        )

    @property
    def sha256(self) -> str:
        return hashlib.sha256(
            _canonical_json(
                {
                    "client_id": self.client_id,
                    "client_name": self.client_name,
                    "created_at": self.created_at,
                    "grant_types": list(self.grant_types),
                    "redirect_uris": list(self.redirect_uris),
                    "registry_schema_version": DOWNSTREAM_OAUTH_REGISTRY_SCHEMA_VERSION,
                    "response_types": list(self.response_types),
                    "token_endpoint_auth_method": self.token_endpoint_auth_method,
                }
            ).encode("ascii")
        ).hexdigest()


class DownstreamOAuthRegistry:
    """A process-safe durable registry in the Gateway's existing SQLite DB."""

    def __init__(self, database_path: str | Path) -> None:
        try:
            self._database_path = Path(database_path).expanduser().resolve()
        except (OSError, TypeError, ValueError) as exc:
            raise DownstreamOAuthRegistryValidationError(
                "database_path is invalid"
            ) from exc
        if len(str(self._database_path).encode("utf-8")) > 4_096:
            raise DownstreamOAuthRegistryValidationError(
                "database_path exceeds its bound"
            )
        self._lock = threading.RLock()
        self._connection: sqlite3.Connection | None = None
        try:
            self._database_path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(
                str(self._database_path),
                timeout=DOWNSTREAM_OAUTH_REGISTRY_BUSY_TIMEOUT_MS / 1000,
                isolation_level=None,
                check_same_thread=False,
            )
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(
                f"PRAGMA busy_timeout = {DOWNSTREAM_OAUTH_REGISTRY_BUSY_TIMEOUT_MS}"
            )
            self._connection = connection
            self._ensure_schema()
        except (OSError, sqlite3.Error) as exc:
            self.close()
            raise DownstreamOAuthRegistryStorageError(
                "downstream OAuth registry is unavailable"
            ) from exc
        except BaseException:
            self.close()
            raise

    @property
    def database_path(self) -> str:
        return str(self._database_path)

    def close(self) -> None:
        with self._lock:
            connection = self._connection
            self._connection = None
            if connection is not None:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass

    def __enter__(self) -> "DownstreamOAuthRegistry":
        self._connection_or_error()
        return self

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        self.close()

    def _connection_or_error(self) -> sqlite3.Connection:
        if self._connection is None:
            raise DownstreamOAuthRegistryStorageError(
                "downstream OAuth registry is closed"
            )
        return self._connection

    @contextmanager
    def _write_transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connection_or_error()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except sqlite3.Error as exc:
            if connection.in_transaction:
                connection.rollback()
            raise DownstreamOAuthRegistryStorageError(
                "downstream OAuth registry write failed"
            ) from exc
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise

    def _ensure_schema(self) -> None:
        with self._lock:
            with self._write_transaction() as connection:
                connection.execute(_CREATE_TABLE_SQL)
                try:
                    table = connection.execute(
                        "SELECT type FROM sqlite_schema WHERE name = ?", (_TABLE,)
                    ).fetchone()
                    columns = connection.execute(
                        f"PRAGMA table_info({_TABLE})"
                    ).fetchall()
                except sqlite3.Error as exc:
                    raise DownstreamOAuthRegistryStorageError(
                        "downstream OAuth registry schema inspection failed"
                    ) from exc
                if (
                    table is None
                    or table["type"] != "table"
                    or tuple(str(row["name"]) for row in columns) != _TABLE_COLUMNS
                    or [
                        str(row["name"])
                        for row in columns
                        if int(row["pk"]) == 1
                    ]
                    != ["client_id"]
                ):
                    raise DownstreamOAuthRegistryStorageError(
                        "downstream OAuth registry schema is invalid"
                    )

    @staticmethod
    def _from_row(row: sqlite3.Row) -> DownstreamOAuthClientRegistration:
        try:
            if (
                int(row["registry_schema_version"])
                != DOWNSTREAM_OAUTH_REGISTRY_SCHEMA_VERSION
            ):
                raise ValueError("schema marker")
            redirects = json.loads(str(row["redirect_uris_json"]))
            grants = json.loads(str(row["grant_types_json"]))
            responses = json.loads(str(row["response_types_json"]))
            if not all(
                isinstance(value, list) for value in (redirects, grants, responses)
            ):
                raise ValueError("metadata JSON")
            registration = DownstreamOAuthClientRegistration(
                client_id=str(row["client_id"]),
                redirect_uris=tuple(redirects),
                grant_types=tuple(grants),
                response_types=tuple(responses),
                token_endpoint_auth_method=str(row["token_endpoint_auth_method"]),
                client_name=str(row["client_name"]),
                created_at=int(row["created_at"]),
            )
        except (
            DownstreamOAuthRegistryValidationError,
            TypeError,
            ValueError,
            json.JSONDecodeError,
        ) as exc:
            raise DownstreamOAuthRegistryStorageError(
                "downstream OAuth registry data is invalid"
            ) from exc
        if str(row["registration_sha256"]) != registration.sha256:
            raise DownstreamOAuthRegistryStorageError(
                "downstream OAuth registry metadata digest differs"
            )
        return registration

    @classmethod
    def _load(
        cls, connection: sqlite3.Connection, client_id: str
    ) -> DownstreamOAuthClientRegistration | None:
        try:
            row = connection.execute(
                f"SELECT * FROM {_TABLE} WHERE client_id = ?", (client_id,)
            ).fetchone()
        except sqlite3.Error as exc:
            raise DownstreamOAuthRegistryStorageError(
                "downstream OAuth registry read failed"
            ) from exc
        return None if row is None else cls._from_row(row)

    @staticmethod
    def _same_authorization_profile(
        first: DownstreamOAuthClientRegistration,
        second: DownstreamOAuthClientRegistration,
    ) -> bool:
        """Compare only metadata that constrains the fixed client profile.

        ``client_name`` is bounded display metadata accepted by the retained
        DCR parser.  It has no effect on redirect admission, grants, response
        types, or token authentication, so a later legal registration may
        refresh it for the fixed client identifier.
        """
        return (
            first.grant_types == second.grant_types
            and first.response_types == second.response_types
            and first.token_endpoint_auth_method == second.token_endpoint_auth_method
        )

    @staticmethod
    def _write(
        connection: sqlite3.Connection, registration: DownstreamOAuthClientRegistration
    ) -> None:
        connection.execute(
            f"""
            INSERT INTO {_TABLE} (
                registry_schema_version, client_id, redirect_uris_json,
                grant_types_json, response_types_json, token_endpoint_auth_method,
                client_name, created_at, registration_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(client_id) DO UPDATE SET
                redirect_uris_json = excluded.redirect_uris_json,
                client_name = excluded.client_name,
                registration_sha256 = excluded.registration_sha256
            """,
            (
                DOWNSTREAM_OAUTH_REGISTRY_SCHEMA_VERSION,
                registration.client_id,
                _canonical_json(list(registration.redirect_uris)),
                _canonical_json(list(registration.grant_types)),
                _canonical_json(list(registration.response_types)),
                registration.token_endpoint_auth_method,
                registration.client_name,
                registration.created_at,
                registration.sha256,
            ),
        )

    def register(
        self, registration: DownstreamOAuthClientRegistration
    ) -> DownstreamOAuthClientRegistration:
        if not isinstance(registration, DownstreamOAuthClientRegistration):
            raise DownstreamOAuthRegistryValidationError("registration is invalid")
        with self._lock:
            with self._write_transaction() as connection:
                current = self._load(connection, registration.client_id)
                if current is None:
                    count = int(
                        connection.execute(
                            f"SELECT COUNT(*) FROM {_TABLE}"
                        ).fetchone()[0]
                    )
                    if count >= MAX_DOWNSTREAM_OAUTH_CLIENTS:
                        raise DownstreamOAuthRegistryStorageError(
                            "downstream OAuth client capacity is exhausted"
                        )
                    stored = registration
                else:
                    if not self._same_authorization_profile(current, registration):
                        raise DownstreamOAuthRegistryValidationError(
                            "client registration metadata conflicts"
                        )
                    redirects = tuple(
                        sorted(
                            set(current.redirect_uris).union(
                                registration.redirect_uris
                            )
                        )
                    )
                    if len(redirects) > MAX_DOWNSTREAM_OAUTH_REDIRECT_URIS_PER_CLIENT:
                        raise DownstreamOAuthRegistryStorageError(
                            "downstream OAuth redirect capacity is exhausted"
                        )
                    stored = replace(
                        current,
                        redirect_uris=redirects,
                        client_name=registration.client_name,
                    )
                self._write(connection, stored)
                return stored

    def get(self, client_id: str) -> DownstreamOAuthClientRegistration | None:
        try:
            validated = _client_id(client_id)
        except DownstreamOAuthRegistryValidationError:
            return None
        with self._lock:
            return self._load(self._connection_or_error(), validated)

    def is_registered_redirect(self, client_id: str, redirect_uri: str) -> bool:
        """Return whether the exact durable pair exists; malformed input is absent."""

        try:
            registration = self.get(client_id)
            return (
                registration is not None
                and _redirect_uri(redirect_uri) in registration.redirect_uris
            )
        except DownstreamOAuthRegistryValidationError:
            return False
