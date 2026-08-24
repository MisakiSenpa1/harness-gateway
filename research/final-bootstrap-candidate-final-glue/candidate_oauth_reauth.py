"""Candidate-Final OAuth reauthentication primitives.

This deployment-only module keeps upstream OAuth traffic separate from ordinary
MCP traffic and stores only digest-only downstream token facts. It is imported
by the Candidate-Final overlay, never by the sealed source archive.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import queue
import socket
import sqlite3
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

UPSTREAM_OAUTH_HOST = "mcp.oceanode.space"
UPSTREAM_OAUTH_PORT = 443
UPSTREAM_REGISTER_ENDPOINT = "https://mcp.oceanode.space/oauth/register"
UPSTREAM_TOKEN_ENDPOINT = "https://mcp.oceanode.space/oauth/token"
UPSTREAM_REGISTER_PATH = "/oauth/register"
UPSTREAM_TOKEN_PATH = "/oauth/token"

OAUTH_DNS_TIMEOUT_SECONDS = 0.75
OAUTH_CONNECT_TIMEOUT_SECONDS = 2.0
OAUTH_WHOLE_OPERATION_TIMEOUT_SECONDS = 4.5
OAUTH_HAPPY_EYEBALLS_DELAY_SECONDS = 0.15
OAUTH_MAX_ADDRESSES_PER_FAMILY = 4
OAUTH_MAX_DNS_RESULTS = OAUTH_MAX_ADDRESSES_PER_FAMILY * 4
OAUTH_MAX_BODY_BYTES = 65_536

CANDIDATE_OAUTH_TOKEN_SCHEMA_VERSION = 1
CANDIDATE_OAUTH_BINDING_VERSION = 2
CANDIDATE_OAUTH_TOKEN_BUSY_TIMEOUT_MS = 5_000
CANDIDATE_OAUTH_TOKEN_MAX_RECORDS = 512
CANDIDATE_ACCESS_TOKEN_SECONDS = 600
CANDIDATE_REFRESH_FAMILY_SECONDS = 90 * 24 * 60 * 60

_MIGRATION_TABLE = "gateway_candidate_final_oauth_migrations"
_TOKEN_TABLE = "gateway_candidate_final_downstream_oauth_tokens"
_MIGRATION_ID = "candidate-final-downstream-oauth-tokens-0001"
_DNS_GATE = threading.BoundedSemaphore(1)


class CandidateOAuthTransportError(RuntimeError):
    """Bounded, non-secret upstream failure classification."""

    def __init__(
        self,
        safe_reason: str,
        *,
        request_sent: bool,
        retryable: bool,
        status_class: int = 0,
    ) -> None:
        self.safe_reason = safe_reason
        self.request_sent = request_sent
        self.retryable = retryable
        self.status_class = status_class
        super().__init__(safe_reason)


class CandidateOAuthTokenStoreError(RuntimeError):
    """Base class for candidate-local OAuth persistence failures."""


class CandidateOAuthTokenStoreUnavailable(CandidateOAuthTokenStoreError):
    """SQLite/schema integrity failure; callers fail closed."""


class CandidateOAuthTokenGrantInvalid(CandidateOAuthTokenStoreError):
    """Missing, expired, terminal, or mismatched refresh token."""


def _canonical_json(value: object) -> str:
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    )


def _safe_close(value: object) -> None:
    close = getattr(value, "close", None)
    if callable(close):
        try:
            close()
        except OSError:
            pass


def _default_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
    return socket.getaddrinfo(
        host,
        port,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
    )


def _default_connector(
    family: int, sockaddr: tuple[Any, ...], timeout: float
) -> socket.socket:
    result = socket.socket(family, socket.SOCK_STREAM)
    try:
        result.settimeout(timeout)
        result.connect(sockaddr)
        return result
    except BaseException:
        result.close()
        raise


@dataclass(frozen=True, slots=True)
class _ResolvedAddress:
    family: int
    sockaddr: tuple[Any, ...]


class CandidateOAuthUpstreamTransport:
    """No-proxy, no-redirect direct HTTPS transport for fixed upstream OAuth.

    The dual-stack TCP race completes before TLS and before any HTTP request
    body is written, so an authorization code can never be sent twice.
    """

    def __init__(
        self,
        *,
        resolver: Callable[[str, int], list[tuple[Any, ...]]] = _default_resolver,
        connector: Callable[[int, tuple[Any, ...], float], object] = _default_connector,
        ssl_context_factory: Callable[[], ssl.SSLContext] = ssl.create_default_context,
        clock: Callable[[], float] = time.monotonic,
        request_executor: Callable[
            [object, str, str, Mapping[str, str], bytes, float], tuple[int, bytes]
        ] | None = None,
    ) -> None:
        self._resolver = resolver
        self._connector = connector
        self._ssl_context_factory = ssl_context_factory
        self._clock = clock
        self._request_executor = request_executor or self._request_on_socket

    @staticmethod
    def _path_for(url: str, kind: str) -> str:
        expected = (
            UPSTREAM_REGISTER_ENDPOINT if kind == "register" else UPSTREAM_TOKEN_ENDPOINT
        )
        expected_path = (
            UPSTREAM_REGISTER_PATH if kind == "register" else UPSTREAM_TOKEN_PATH
        )
        if url != expected:
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_rejected", request_sent=False, retryable=False
            )
        parsed = urlsplit(url)
        try:
            port = parsed.port
        except ValueError as exc:
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_rejected", request_sent=False, retryable=False
            ) from exc
        if (
            parsed.scheme != "https"
            or parsed.hostname != UPSTREAM_OAUTH_HOST
            or port not in {None, UPSTREAM_OAUTH_PORT}
            or parsed.path != expected_path
            or parsed.query
            or parsed.fragment
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_rejected", request_sent=False, retryable=False
            )
        return expected_path

    def post_json(self, url: str, value: Mapping[str, object]) -> dict[str, object]:
        try:
            body = _canonical_json(dict(value)).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_rejected", request_sent=False, retryable=False
            ) from exc
        return self._post(url, "register", "application/json", body)

    def post_form(self, url: str, value: Mapping[str, str]) -> dict[str, object]:
        try:
            body = urlencode(dict(value)).encode("ascii")
        except (TypeError, UnicodeEncodeError, ValueError) as exc:
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_rejected", request_sent=False, retryable=False
            ) from exc
        return self._post(url, "token", "application/x-www-form-urlencoded", body)

    def _post(
        self, url: str, kind: str, content_type: str, body: bytes
    ) -> dict[str, object]:
        path = self._path_for(url, kind)
        if not body or len(body) > OAUTH_MAX_BODY_BYTES:
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_rejected", request_sent=False, retryable=False
            )
        deadline = self._clock() + OAUTH_WHOLE_OPERATION_TIMEOUT_SECONDS
        sock = self._connect(deadline)
        try:
            status, response_body = self._request_executor(
                sock,
                UPSTREAM_OAUTH_HOST,
                path,
                {
                    "Accept": "application/json",
                    "Content-Type": content_type,
                    "Host": UPSTREAM_OAUTH_HOST,
                    "User-Agent": "Harness-Gateway-Candidate-Final/1.0",
                },
                body,
                deadline,
            )
        except CandidateOAuthTransportError:
            raise
        except (OSError, TimeoutError, ssl.SSLError) as exc:
            raise CandidateOAuthTransportError(
                "upstream_oauth_result_unknown", request_sent=True, retryable=False
            ) from exc
        finally:
            _safe_close(sock)
        expected_status = 201 if kind == "register" else 200
        if status != expected_status:
            raise CandidateOAuthTransportError(
                "upstream_oauth_registration_rejected"
                if kind == "register"
                else "upstream_oauth_token_rejected",
                request_sent=True,
                retryable=False,
                status_class=max(0, min(9, int(status) // 100)),
            )
        if len(response_body) > OAUTH_MAX_BODY_BYTES:
            raise CandidateOAuthTransportError(
                "upstream_oauth_result_unknown", request_sent=True, retryable=False
            )
        try:
            parsed = json.loads(response_body.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, TypeError, ValueError) as exc:
            raise CandidateOAuthTransportError(
                "upstream_oauth_result_unknown", request_sent=True, retryable=False
            ) from exc
        if not isinstance(parsed, dict):
            raise CandidateOAuthTransportError(
                "upstream_oauth_result_unknown", request_sent=True, retryable=False
            )
        return parsed

    def _resolve(self, deadline: float) -> tuple[_ResolvedAddress, ...]:
        remaining = deadline - self._clock()
        if remaining <= 0 or not _DNS_GATE.acquire(
            timeout=min(OAUTH_DNS_TIMEOUT_SECONDS, remaining)
        ):
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_timeout", request_sent=False, retryable=True
            )
        output: list[tuple[Any, ...]] = []
        done = threading.Event()

        def resolve() -> None:
            try:
                resolved = self._resolver(UPSTREAM_OAUTH_HOST, UPSTREAM_OAUTH_PORT)
                if isinstance(resolved, (list, tuple)):
                    output.extend(resolved[:OAUTH_MAX_DNS_RESULTS])
            except (OSError, socket.gaierror):
                pass
            finally:
                _DNS_GATE.release()
                done.set()

        threading.Thread(target=resolve, daemon=True, name="candidate-oauth-dns").start()
        remaining = deadline - self._clock()
        if remaining <= 0 or not done.wait(min(OAUTH_DNS_TIMEOUT_SECONDS, remaining)):
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_timeout", request_sent=False, retryable=True
            )
        accepted: dict[int, list[_ResolvedAddress]] = {
            socket.AF_INET6: [],
            socket.AF_INET: [],
        }
        seen: set[tuple[int, str]] = set()
        for item in output:
            if not isinstance(item, tuple) or len(item) < 5:
                continue
            family, kind, _protocol, _canonical_name, sockaddr = item[:5]
            if (
                family not in accepted
                or kind != socket.SOCK_STREAM
                or not isinstance(sockaddr, tuple)
                or len(sockaddr) < 2
                or not isinstance(sockaddr[0], str)
                or sockaddr[1] != UPSTREAM_OAUTH_PORT
            ):
                continue
            try:
                address = ipaddress.ip_address(sockaddr[0])
            except ValueError:
                continue
            if not address.is_global:
                continue
            key = (family, address.compressed)
            if key in seen or len(accepted[family]) >= OAUTH_MAX_ADDRESSES_PER_FAMILY:
                continue
            seen.add(key)
            accepted[family].append(_ResolvedAddress(family, sockaddr))
        addresses = tuple(accepted[socket.AF_INET6] + accepted[socket.AF_INET])
        if not addresses:
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_rejected", request_sent=False, retryable=False
            )
        return addresses

    def _connect(self, deadline: float) -> object:
        addresses = self._resolve(deadline)
        by_family = {
            socket.AF_INET6: tuple(
                item for item in addresses if item.family == socket.AF_INET6
            ),
            socket.AF_INET: tuple(
                item for item in addresses if item.family == socket.AF_INET
            ),
        }
        winner: queue.Queue[object] = queue.Queue(maxsize=1)
        stopped = threading.Event()
        first_ipv6_finished = threading.Event()
        all_finished = threading.Event()
        total = sum(1 for items in by_family.values() if items)
        finished = 0
        finished_lock = threading.Lock()

        def finish_worker() -> None:
            nonlocal finished
            with finished_lock:
                finished += 1
                if finished == total:
                    all_finished.set()

        def attempt(family: int, values: Iterable[_ResolvedAddress]) -> None:
            try:
                if family == socket.AF_INET and by_family[socket.AF_INET6]:
                    remaining = deadline - self._clock()
                    if remaining > 0:
                        first_ipv6_finished.wait(
                            min(OAUTH_HAPPY_EYEBALLS_DELAY_SECONDS, remaining)
                        )
                first = True
                for address in values:
                    if stopped.is_set():
                        return
                    remaining = deadline - self._clock()
                    if remaining <= 0:
                        return
                    try:
                        connected = self._connector(
                            family,
                            address.sockaddr,
                            min(OAUTH_CONNECT_TIMEOUT_SECONDS, remaining),
                        )
                    except (OSError, TimeoutError):
                        if family == socket.AF_INET6 and first:
                            first_ipv6_finished.set()
                        first = False
                        continue
                    if family == socket.AF_INET6 and first:
                        first_ipv6_finished.set()
                    first = False
                    if stopped.is_set():
                        _safe_close(connected)
                        return
                    try:
                        winner.put_nowait(connected)
                    except queue.Full:
                        _safe_close(connected)
                    return
            finally:
                if family == socket.AF_INET6:
                    first_ipv6_finished.set()
                finish_worker()

        for family in (socket.AF_INET6, socket.AF_INET):
            if by_family[family]:
                threading.Thread(
                    target=attempt,
                    args=(family, by_family[family]),
                    daemon=True,
                    name=(
                        "candidate-oauth-ipv6"
                        if family == socket.AF_INET6
                        else "candidate-oauth-ipv4"
                    ),
                ).start()
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                stopped.set()
                break
            try:
                result = winner.get(timeout=min(remaining, 0.05))
            except queue.Empty:
                if all_finished.is_set():
                    break
                continue
            stopped.set()
            return result
        raise CandidateOAuthTransportError(
            "upstream_oauth_connect_timeout", request_sent=False, retryable=True
        )

    def _request_on_socket(
        self,
        raw_socket: object,
        hostname: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        deadline: float,
    ) -> tuple[int, bytes]:
        sent_body = 0
        wrapped: object | None = None
        try:
            context = self._ssl_context_factory()
            if (
                not isinstance(context, ssl.SSLContext)
                or not context.check_hostname
                or context.verify_mode != ssl.CERT_REQUIRED
            ):
                raise CandidateOAuthTransportError(
                    "upstream_oauth_connect_rejected", request_sent=False, retryable=False
                )
            self._set_timeout(raw_socket, deadline)
            wrapped = context.wrap_socket(raw_socket, server_hostname=hostname)
            lines = (
                f"POST {path} HTTP/1.1",
                f"Host: {hostname}",
                "Accept: application/json",
                f"Content-Type: {headers['Content-Type']}",
                "User-Agent: Harness-Gateway-Candidate-Final/1.0",
                "Connection: close",
                f"Content-Length: {len(body)}",
                "",
                "",
            )
            self._send_all(wrapped, "\r\n".join(lines).encode("ascii"), deadline)
            while sent_body < len(body):
                self._set_timeout(wrapped, deadline)
                written = wrapped.send(body[sent_body:])
                if not isinstance(written, int) or written <= 0:
                    raise OSError("write failed")
                sent_body += written
            self._set_timeout(wrapped, deadline)
            response = http.client.HTTPResponse(wrapped)
            response.begin()
            return response.status, response.read(OAUTH_MAX_BODY_BYTES + 1)
        except CandidateOAuthTransportError:
            raise
        except ssl.SSLCertVerificationError as exc:
            raise CandidateOAuthTransportError(
                "upstream_oauth_connect_rejected", request_sent=False, retryable=False
            ) from exc
        except ssl.SSLError as exc:
            raise CandidateOAuthTransportError(
                "upstream_oauth_result_unknown" if sent_body else "upstream_oauth_connect_rejected",
                request_sent=bool(sent_body),
                retryable=False,
            ) from exc
        except (OSError, TimeoutError) as exc:
            raise CandidateOAuthTransportError(
                "upstream_oauth_result_unknown" if sent_body else "upstream_oauth_connect_timeout",
                request_sent=bool(sent_body),
                retryable=not bool(sent_body),
            ) from exc
        finally:
            _safe_close(wrapped if wrapped is not None else raw_socket)

    def _set_timeout(self, value: object, deadline: float) -> None:
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise TimeoutError()
        setter = getattr(value, "settimeout", None)
        if callable(setter):
            setter(min(OAUTH_CONNECT_TIMEOUT_SECONDS, remaining))

    def _send_all(self, value: object, data: bytes, deadline: float) -> None:
        offset = 0
        while offset < len(data):
            self._set_timeout(value, deadline)
            written = value.send(data[offset:])
            if not isinstance(written, int) or written <= 0:
                raise OSError("write failed")
            offset += written


_TOKEN_COLUMNS = (
    "token_schema_version",
    "token_digest",
    "token_kind",
    "client_id",
    "scopes_json",
    "issued_at",
    "not_before",
    "expires_at",
    "rotation_family_id",
    "family_expires_at",
    "related_access_digest",
    "used_at",
    "revoked_at",
    "token_id",
    "binding_sha256",
    "record_sha256",
)
_CREATE_MIGRATIONS_SQL = f"""
CREATE TABLE IF NOT EXISTS {_MIGRATION_TABLE} (
    migration_id TEXT NOT NULL PRIMARY KEY,
    migration_sha256 TEXT NOT NULL CHECK (length(migration_sha256) = 64),
    applied_at INTEGER NOT NULL CHECK (applied_at >= 0)
)
"""
_CREATE_TOKENS_SQL = f"""
CREATE TABLE IF NOT EXISTS {_TOKEN_TABLE} (
    token_schema_version INTEGER NOT NULL CHECK (token_schema_version = {CANDIDATE_OAUTH_TOKEN_SCHEMA_VERSION}),
    token_digest TEXT NOT NULL PRIMARY KEY CHECK (length(token_digest) = 64),
    token_kind TEXT NOT NULL CHECK (token_kind IN ('access', 'refresh')),
    client_id TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
    not_before INTEGER NOT NULL CHECK (not_before >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at >= issued_at),
    rotation_family_id TEXT NOT NULL,
    family_expires_at INTEGER NOT NULL CHECK (family_expires_at >= expires_at),
    related_access_digest TEXT,
    used_at INTEGER,
    revoked_at INTEGER,
    token_id TEXT,
    binding_sha256 TEXT NOT NULL CHECK (length(binding_sha256) = 64),
    record_sha256 TEXT NOT NULL CHECK (length(record_sha256) = 64),
    CHECK ((token_kind = 'access' AND token_id IS NOT NULL) OR (token_kind = 'refresh' AND token_id IS NULL))
)
"""
_MIGRATION_SHA256 = hashlib.sha256(
    (_CREATE_MIGRATIONS_SQL + "\n" + _CREATE_TOKENS_SQL).encode("utf-8")
).hexdigest()


@dataclass(frozen=True, slots=True)
class _TokenRecord:
    token_digest: str
    token_kind: str
    client_id: str
    scopes: tuple[str, ...]
    issued_at: int
    not_before: int
    expires_at: int
    rotation_family_id: str
    family_expires_at: int
    related_access_digest: str | None
    used_at: int | None
    revoked_at: int | None
    token_id: str | None
    binding_sha256: str
    record_sha256: str


class CandidatePersistentDownstreamTokenStore:
    """Restart-stable, digest-only OAuth access/refresh storage."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        client_id: str,
        issuer: str,
        audience: str,
        project_id: str,
        task_id: str,
        subject: str,
        opaque: Callable[[str], str],
        token_digest: Callable[[str], str],
        legacy_task_ids: tuple[str, ...] = (),
        clock: Callable[[], float] = time.time,
        access_seconds: int = CANDIDATE_ACCESS_TOKEN_SECONDS,
        refresh_family_seconds: int = CANDIDATE_REFRESH_FAMILY_SECONDS,
    ) -> None:
        try:
            self._path = Path(database_path).expanduser().resolve()
        except (OSError, TypeError, ValueError) as exc:
            raise CandidateOAuthTokenStoreUnavailable("token database is invalid") from exc
        self._client_id = self._text(client_id, 256)
        self._issuer = self._text(issuer, 4_096)
        self._audience = self._text(audience, 4_096)
        self._project_id = self._text(project_id, 256)
        self._task_id = self._text(task_id, 256)
        self._subject = self._text(subject, 256)
        if (
            not isinstance(legacy_task_ids, tuple)
            or len(legacy_task_ids) > 6
            or len(set(legacy_task_ids)) != len(legacy_task_ids)
        ):
            raise CandidateOAuthTokenStoreUnavailable("legacy token binding is invalid")
        self._legacy_task_ids = tuple(self._text(value, 256) for value in legacy_task_ids)
        if (
            not callable(opaque)
            or not callable(token_digest)
            or type(access_seconds) is not int
            or type(refresh_family_seconds) is not int
            or not 60 <= access_seconds <= 3_600
            or not 7 * 86_400 <= refresh_family_seconds <= 90 * 86_400
        ):
            raise CandidateOAuthTokenStoreUnavailable("token configuration is invalid")
        self._opaque = opaque
        self._token_digest = token_digest
        self._clock = clock
        self._access_seconds = access_seconds
        self._refresh_family_seconds = refresh_family_seconds
        self._lock = threading.RLock()
        self._binding_sha256 = hashlib.sha256(
            _canonical_json(
                {
                    "audience": self._audience,
                    "client_id": self._client_id,
                    "issuer": self._issuer,
                    "project_id": self._project_id,
                    "subject": self._subject,
                    "token_binding_version": CANDIDATE_OAUTH_BINDING_VERSION,
                    "token_schema_version": CANDIDATE_OAUTH_TOKEN_SCHEMA_VERSION,
                }
            ).encode("ascii")
        ).hexdigest()
        self._legacy_binding_sha256s = frozenset(
            self._legacy_binding_sha256(task_id) for task_id in self._legacy_task_ids
        )
        try:
            self._initialize()
        except (OSError, sqlite3.Error) as exc:
            raise CandidateOAuthTokenStoreUnavailable(
                "candidate OAuth token store is unavailable"
            ) from exc

    @staticmethod
    def _text(value: object, maximum: int) -> str:
        if not isinstance(value, str) or not value or "\x00" in value:
            raise CandidateOAuthTokenStoreUnavailable("token binding is invalid")
        try:
            encoded = value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise CandidateOAuthTokenStoreUnavailable("token binding is invalid") from exc
        if len(encoded) > maximum:
            raise CandidateOAuthTokenStoreUnavailable("token binding is invalid")
        return value

    def _legacy_binding_sha256(self, task_id: str) -> str:
        """Reproduce retired task-bound v1 binding for refresh migration only."""

        return hashlib.sha256(
            _canonical_json(
                {
                    "audience": self._audience,
                    "client_id": self._client_id,
                    "issuer": self._issuer,
                    "project_id": self._project_id,
                    "subject": self._subject,
                    "task_id": task_id,
                    "token_schema_version": CANDIDATE_OAUTH_TOKEN_SCHEMA_VERSION,
                }
            ).encode("ascii")
        ).hexdigest()

    def _open(self) -> sqlite3.Connection:
        try:
            connection = sqlite3.connect(
                str(self._path),
                timeout=CANDIDATE_OAUTH_TOKEN_BUSY_TIMEOUT_MS / 1000,
                isolation_level=None,
                check_same_thread=False,
            )
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(
                f"PRAGMA busy_timeout = {CANDIDATE_OAUTH_TOKEN_BUSY_TIMEOUT_MS}"
            )
            connection.execute("PRAGMA journal_mode = WAL")
            return connection
        except sqlite3.Error as exc:
            raise CandidateOAuthTokenStoreUnavailable(
                "candidate OAuth token store is unavailable"
            ) from exc

    def _initialize(self) -> None:
        with self._lock:
            connection = self._open()
            try:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(_CREATE_MIGRATIONS_SQL)
                row = connection.execute(
                    f"SELECT migration_sha256 FROM {_MIGRATION_TABLE} WHERE migration_id = ?",
                    (_MIGRATION_ID,),
                ).fetchone()
                if row is None:
                    connection.execute(_CREATE_TOKENS_SQL)
                    connection.execute(
                        f"INSERT INTO {_MIGRATION_TABLE} "
                        "(migration_id, migration_sha256, applied_at) VALUES (?, ?, ?)",
                        (_MIGRATION_ID, _MIGRATION_SHA256, self._now()),
                    )
                elif str(row["migration_sha256"]) != _MIGRATION_SHA256:
                    raise CandidateOAuthTokenStoreUnavailable(
                        "candidate OAuth migration differs"
                    )
                self._assert_schema(connection)
                connection.commit()
            except BaseException:
                if connection.in_transaction:
                    connection.rollback()
                raise
            finally:
                connection.close()

    @staticmethod
    def _assert_schema(connection: sqlite3.Connection) -> None:
        table = connection.execute(
            "SELECT type FROM sqlite_schema WHERE name = ?", (_TOKEN_TABLE,)
        ).fetchone()
        columns = connection.execute(f"PRAGMA table_info({_TOKEN_TABLE})").fetchall()
        if (
            table is None
            or str(table["type"]) != "table"
            or tuple(str(row["name"]) for row in columns) != _TOKEN_COLUMNS
            or [str(row["name"]) for row in columns if int(row["pk"]) == 1]
            != ["token_digest"]
        ):
            raise CandidateOAuthTokenStoreUnavailable(
                "candidate OAuth token schema differs"
            )

    def _now(self) -> int:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise CandidateOAuthTokenStoreUnavailable("token clock is invalid")
        value = int(raw)
        if not 0 <= value < 2**63:
            raise CandidateOAuthTokenStoreUnavailable("token clock is invalid")
        return value

    @staticmethod
    def _scopes(value: tuple[str, ...]) -> tuple[str, ...]:
        if (
            not isinstance(value, tuple)
            or not value
            or len(value) > 16
            or tuple(sorted(value)) != value
            or len(set(value)) != len(value)
        ):
            raise CandidateOAuthTokenGrantInvalid("token scopes are invalid")
        for scope in value:
            if (
                not isinstance(scope, str)
                or not scope
                or "\x00" in scope
                or " " in scope
                or len(scope.encode("ascii", errors="strict")) > 128
            ):
                raise CandidateOAuthTokenGrantInvalid("token scopes are invalid")
        return value

    def _digest(self, token: str) -> str:
        if (
            not isinstance(token, str)
            or not token
            or len(token.encode("ascii", errors="strict")) > 4_096
        ):
            raise CandidateOAuthTokenGrantInvalid("token is invalid")
        try:
            digest = self._token_digest(token)
        except Exception as exc:
            raise CandidateOAuthTokenGrantInvalid("token is invalid") from exc
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise CandidateOAuthTokenStoreUnavailable("token digest differs")
        return digest

    @staticmethod
    def _record_digest(
        *,
        token_digest: str,
        token_kind: str,
        client_id: str,
        scopes: tuple[str, ...],
        issued_at: int,
        not_before: int,
        expires_at: int,
        rotation_family_id: str,
        family_expires_at: int,
        related_access_digest: str | None,
        token_id: str | None,
        binding_sha256: str,
    ) -> str:
        return hashlib.sha256(
            _canonical_json(
                {
                    "binding_sha256": binding_sha256,
                    "client_id": client_id,
                    "expires_at": expires_at,
                    "family_expires_at": family_expires_at,
                    "issued_at": issued_at,
                    "not_before": not_before,
                    "related_access_digest": related_access_digest,
                    "rotation_family_id": rotation_family_id,
                    "scopes": list(scopes),
                    "token_digest": token_digest,
                    "token_id": token_id,
                    "token_kind": token_kind,
                    "token_schema_version": CANDIDATE_OAUTH_TOKEN_SCHEMA_VERSION,
                }
            ).encode("ascii")
        ).hexdigest()

    def _record(
        self,
        *,
        digest: str,
        kind: str,
        scopes: tuple[str, ...],
        issued_at: int,
        expires_at: int,
        family: str,
        family_expires_at: int,
        related_access_digest: str | None,
        token_id: str | None,
        used_at: int | None = None,
        revoked_at: int | None = None,
    ) -> _TokenRecord:
        if kind not in {"access", "refresh"} or (kind == "access") != isinstance(
            token_id, str
        ):
            raise CandidateOAuthTokenStoreUnavailable("token record is invalid")
        scopes = self._scopes(scopes)
        return _TokenRecord(
            token_digest=digest,
            token_kind=kind,
            client_id=self._client_id,
            scopes=scopes,
            issued_at=issued_at,
            not_before=issued_at,
            expires_at=expires_at,
            rotation_family_id=family,
            family_expires_at=family_expires_at,
            related_access_digest=related_access_digest,
            used_at=used_at,
            revoked_at=revoked_at,
            token_id=token_id,
            binding_sha256=self._binding_sha256,
            record_sha256=self._record_digest(
                token_digest=digest,
                token_kind=kind,
                client_id=self._client_id,
                scopes=scopes,
                issued_at=issued_at,
                not_before=issued_at,
                expires_at=expires_at,
                rotation_family_id=family,
                family_expires_at=family_expires_at,
                related_access_digest=related_access_digest,
                token_id=token_id,
                binding_sha256=self._binding_sha256,
            ),
        )

    def _insert(self, connection: sqlite3.Connection, record: _TokenRecord) -> None:
        connection.execute(
            f"INSERT INTO {_TOKEN_TABLE} ({', '.join(_TOKEN_COLUMNS)}) "
            f"VALUES ({', '.join('?' for _ in _TOKEN_COLUMNS)})",
            (
                CANDIDATE_OAUTH_TOKEN_SCHEMA_VERSION,
                record.token_digest,
                record.token_kind,
                record.client_id,
                _canonical_json(list(record.scopes)),
                record.issued_at,
                record.not_before,
                record.expires_at,
                record.rotation_family_id,
                record.family_expires_at,
                record.related_access_digest,
                record.used_at,
                record.revoked_at,
                record.token_id,
                record.binding_sha256,
                record.record_sha256,
            ),
        )

    def _from_row(self, row: sqlite3.Row, *, allow_legacy: bool = False) -> _TokenRecord:
        try:
            scopes_value = json.loads(str(row["scopes_json"]))
            if not isinstance(scopes_value, list):
                raise ValueError()
            record = _TokenRecord(
                token_digest=str(row["token_digest"]),
                token_kind=str(row["token_kind"]),
                client_id=str(row["client_id"]),
                scopes=self._scopes(tuple(scopes_value)),
                issued_at=int(row["issued_at"]),
                not_before=int(row["not_before"]),
                expires_at=int(row["expires_at"]),
                rotation_family_id=str(row["rotation_family_id"]),
                family_expires_at=int(row["family_expires_at"]),
                related_access_digest=(
                    None
                    if row["related_access_digest"] is None
                    else str(row["related_access_digest"])
                ),
                used_at=None if row["used_at"] is None else int(row["used_at"]),
                revoked_at=(
                    None if row["revoked_at"] is None else int(row["revoked_at"])
                ),
                token_id=None if row["token_id"] is None else str(row["token_id"]),
                binding_sha256=str(row["binding_sha256"]),
                record_sha256=str(row["record_sha256"]),
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise CandidateOAuthTokenStoreUnavailable("token record differs") from exc
        if record.client_id != self._client_id or (
            record.binding_sha256 != self._binding_sha256
            and not (
                allow_legacy
                and record.binding_sha256 in self._legacy_binding_sha256s
            )
        ):
            raise CandidateOAuthTokenGrantInvalid("refresh token is invalid")
        if (
            int(row["token_schema_version"]) != CANDIDATE_OAUTH_TOKEN_SCHEMA_VERSION
            or len(record.token_digest) != 64
            or any(character not in "0123456789abcdef" for character in record.token_digest)
            or record.token_kind not in {"access", "refresh"}
            or record.not_before != record.issued_at
            or not 0 <= record.issued_at <= record.expires_at <= record.family_expires_at
            or (record.token_kind == "access") != isinstance(record.token_id, str)
            or self._record_digest(
                token_digest=record.token_digest,
                token_kind=record.token_kind,
                client_id=record.client_id,
                scopes=record.scopes,
                issued_at=record.issued_at,
                not_before=record.not_before,
                expires_at=record.expires_at,
                rotation_family_id=record.rotation_family_id,
                family_expires_at=record.family_expires_at,
                related_access_digest=record.related_access_digest,
                token_id=record.token_id,
                binding_sha256=record.binding_sha256,
            )
            != record.record_sha256
        ):
            raise CandidateOAuthTokenStoreUnavailable("token record differs")
        return record

    @staticmethod
    def _load(connection: sqlite3.Connection, digest: str) -> sqlite3.Row | None:
        return connection.execute(
            f"SELECT * FROM {_TOKEN_TABLE} WHERE token_digest = ?", (digest,)
        ).fetchone()

    def _extend_current_project_refresh_family(
        self, connection: sqlite3.Connection, record: _TokenRecord
    ) -> _TokenRecord:
        """One-time extend an older project-bound family to the current bound.

        Historical project refresh credentials may have been issued with the
        former 14-day absolute family lifetime.  Extend only the exact current
        project-bound stable refresh record, and anchor the new bound to its
        original ``issued_at`` so repeated refreshes never create a sliding
        expiry window.
        """

        if record.token_kind != "refresh" or record.binding_sha256 != self._binding_sha256:
            return record
        if record.expires_at != record.family_expires_at:
            raise CandidateOAuthTokenStoreUnavailable("project refresh family differs")
        target_expiry = record.issued_at + self._refresh_family_seconds
        if target_expiry <= record.family_expires_at:
            return record
        extended = self._record(
            digest=record.token_digest,
            kind="refresh",
            scopes=record.scopes,
            issued_at=record.issued_at,
            expires_at=target_expiry,
            family=record.rotation_family_id,
            family_expires_at=target_expiry,
            related_access_digest=record.related_access_digest,
            token_id=None,
            used_at=record.used_at,
            revoked_at=record.revoked_at,
        )
        changed = connection.execute(
            f"UPDATE {_TOKEN_TABLE} "
            "SET expires_at = ?, family_expires_at = ?, record_sha256 = ? "
            "WHERE token_digest = ? AND expires_at = ? AND family_expires_at = ? "
            "AND record_sha256 = ? AND binding_sha256 = ?",
            (
                extended.expires_at,
                extended.family_expires_at,
                extended.record_sha256,
                record.token_digest,
                record.expires_at,
                record.family_expires_at,
                record.record_sha256,
                self._binding_sha256,
            ),
        )
        if changed.rowcount != 1:
            raise CandidateOAuthTokenStoreUnavailable("project refresh family migration failed")
        return extended

    def _legacy_immediate_predecessor_replay_eligible(
        self, connection: sqlite3.Connection, record: _TokenRecord
    ) -> bool:
        """Allow only the stale legacy RT immediately behind one live RT."""

        if record.used_at is None or record.revoked_at is not None:
            return False
        rows = connection.execute(
            f"SELECT * FROM {_TOKEN_TABLE} "
            "WHERE token_kind = 'refresh' AND client_id = ? "
            "AND binding_sha256 = ? AND rotation_family_id = ? "
            "AND scopes_json = ? AND issued_at = ? AND not_before = ? "
            "AND expires_at = ? AND family_expires_at = ? "
            "AND used_at IS NULL AND revoked_at IS NULL",
            (
                record.client_id,
                record.binding_sha256,
                record.rotation_family_id,
                _canonical_json(list(record.scopes)),
                record.used_at,
                record.used_at,
                record.expires_at,
                record.family_expires_at,
            ),
        ).fetchall()
        if len(rows) != 1:
            return False
        successor = self._from_row(rows[0], allow_legacy=True)
        return (
            successor.token_kind == "refresh"
            and successor.used_at is None
            and successor.revoked_at is None
        )

    @staticmethod
    def _prune(connection: sqlite3.Connection, now: int) -> None:
        connection.execute(
            f"DELETE FROM {_TOKEN_TABLE} "
            "WHERE (token_kind = 'access' AND (expires_at <= ? OR revoked_at IS NOT NULL)) "
            "OR (token_kind = 'refresh' AND expires_at < ?)",
            (now, now - 86_400),
        )

    @staticmethod
    def _capacity(connection: sqlite3.Connection, needed: int) -> None:
        row = connection.execute(
            f"SELECT COUNT(*) AS count FROM {_TOKEN_TABLE}"
        ).fetchone()
        if row is None or int(row["count"]) + needed > CANDIDATE_OAUTH_TOKEN_MAX_RECORDS:
            raise CandidateOAuthTokenStoreUnavailable("token capacity reached")

    def _transaction(self) -> tuple[sqlite3.Connection, int]:
        connection = self._open()
        try:
            connection.execute("BEGIN IMMEDIATE")
            self._assert_schema(connection)
            now = self._now()
            self._prune(connection, now)
            return connection, now
        except BaseException:
            connection.close()
            raise

    @staticmethod
    def _finish(connection: sqlite3.Connection, error: BaseException | None) -> None:
        try:
            if error is None:
                connection.commit()
            elif connection.in_transaction:
                connection.rollback()
        finally:
            connection.close()

    def issue(self, scopes: tuple[str, ...], *, refreshable: bool) -> dict[str, object]:
        scopes = self._scopes(scopes)
        if not isinstance(refreshable, bool):
            raise CandidateOAuthTokenGrantInvalid("refreshability is invalid")
        access = self._opaque("hg_at_")
        token_id = self._opaque("hg_jti_")
        refresh = self._opaque("hg_rt_") if refreshable else None
        access_digest = self._digest(access)
        refresh_digest = self._digest(refresh) if refresh else None
        with self._lock:
            connection: sqlite3.Connection | None = None
            error: BaseException | None = None
            try:
                connection, now = self._transaction()
                family = str(uuid4())
                family_expiry = (
                    now + self._refresh_family_seconds
                    if refreshable
                    else now + self._access_seconds
                )
                access_expiry = min(now + self._access_seconds, family_expiry)
                self._capacity(connection, 2 if refresh else 1)
                self._insert(
                    connection,
                    self._record(
                        digest=access_digest,
                        kind="access",
                        scopes=scopes,
                        issued_at=now,
                        expires_at=access_expiry,
                        family=family,
                        family_expires_at=family_expiry,
                        related_access_digest=None,
                        token_id=token_id,
                    ),
                )
                if refresh and refresh_digest:
                    self._insert(
                        connection,
                        self._record(
                            digest=refresh_digest,
                            kind="refresh",
                            scopes=scopes,
                            issued_at=now,
                            expires_at=family_expiry,
                            family=family,
                            family_expires_at=family_expiry,
                            related_access_digest=access_digest,
                            token_id=None,
                        ),
                    )
            except BaseException as exc:
                error = exc
                raise
            finally:
                if connection is not None:
                    self._finish(connection, error)
        response: dict[str, object] = {
            "access_token": access,
            "expires_in": self._access_seconds,
            "scope": " ".join(scopes),
            "token_type": "Bearer",
        }
        if refresh:
            response["refresh_token"] = refresh
        return response

    def refresh_scopes(self, refresh: str) -> tuple[str, ...]:
        try:
            digest = self._digest(refresh)
            now = self._now()
            with self._lock:
                connection = self._open()
                try:
                    self._assert_schema(connection)
                    row = self._load(connection, digest)
                    if row is None:
                        raise CandidateOAuthTokenGrantInvalid("refresh_missing")
                    record = self._from_row(row, allow_legacy=True)
                    current_binding = record.binding_sha256 == self._binding_sha256
                    legacy_replay = (
                        not current_binding
                        and record.used_at is not None
                        and self._legacy_immediate_predecessor_replay_eligible(
                            connection, record
                        )
                    )
                    if (
                        record.token_kind != "refresh"
                        or record.revoked_at is not None
                        or (
                            not current_binding
                            and record.used_at is not None
                            and not legacy_replay
                        )
                        or not record.not_before <= now < record.expires_at
                        or now >= record.family_expires_at
                    ):
                        raise CandidateOAuthTokenGrantInvalid("refresh_ineligible")
                    return record.scopes
                finally:
                    connection.close()
        except (OSError, sqlite3.Error) as exc:
            raise CandidateOAuthTokenStoreUnavailable(
                "candidate OAuth token store is unavailable"
            ) from exc

    def rotate(self, refresh: str, scopes: tuple[str, ...]) -> dict[str, object]:
        digest = self._digest(refresh)
        scopes = self._scopes(scopes)
        access = self._opaque("hg_at_")
        token_id = self._opaque("hg_jti_")
        access_digest = self._digest(access)
        returned_refresh = refresh
        with self._lock:
            connection: sqlite3.Connection | None = None
            error: BaseException | None = None
            try:
                connection, now = self._transaction()
                row = self._load(connection, digest)
                if row is None:
                    raise CandidateOAuthTokenGrantInvalid("refresh_missing")
                prior = self._from_row(row, allow_legacy=True)
                current_binding = prior.binding_sha256 == self._binding_sha256
                legacy_replay = (
                    not current_binding
                    and prior.used_at is not None
                    and self._legacy_immediate_predecessor_replay_eligible(
                        connection, prior
                    )
                )
                if (
                    prior.token_kind != "refresh"
                    or prior.revoked_at is not None
                    or (
                        not current_binding
                        and prior.used_at is not None
                        and not legacy_replay
                    )
                    or prior.scopes != scopes
                    or not prior.not_before <= now < prior.expires_at
                    or now >= prior.family_expires_at
                ):
                    raise CandidateOAuthTokenGrantInvalid("refresh_ineligible")
                if current_binding:
                    prior = self._extend_current_project_refresh_family(connection, prior)
                access_expiry = min(now + self._access_seconds, prior.family_expires_at)
                if access_expiry <= now:
                    raise CandidateOAuthTokenGrantInvalid("refresh token is invalid")
                self._capacity(connection, 1 if current_binding else 2)
                new_refresh: str | None = None
                refresh_digest: str | None = None
                if not current_binding:
                    new_refresh = self._opaque("hg_rt_")
                    refresh_digest = self._digest(new_refresh)
                    if legacy_replay:
                        consumed = connection.execute(
                            f"UPDATE {_TOKEN_TABLE} SET revoked_at = ? "
                            "WHERE token_digest = ? AND used_at = ? "
                            "AND revoked_at IS NULL",
                            (now, prior.token_digest, prior.used_at),
                        )
                    else:
                        consumed = connection.execute(
                            f"UPDATE {_TOKEN_TABLE} SET used_at = ? "
                            "WHERE token_digest = ? AND used_at IS NULL "
                            "AND revoked_at IS NULL",
                            (now, prior.token_digest),
                        )
                    if consumed.rowcount != 1:
                        raise CandidateOAuthTokenGrantInvalid("refresh_consumption_race")
                    returned_refresh = new_refresh
                # Access continuity must not depend on which ChatGPT
                # conversation refreshes first. Project-bound refresh tokens
                # are therefore stable and reusable until their bounded family
                # expiry. Only a sealed legacy task-bound token is consumed
                # once while migrating into the project binding.
                self._insert(
                    connection,
                    self._record(
                        digest=access_digest,
                        kind="access",
                        scopes=scopes,
                        issued_at=now,
                        expires_at=access_expiry,
                        family=prior.rotation_family_id,
                        family_expires_at=prior.family_expires_at,
                        related_access_digest=None,
                        token_id=token_id,
                    ),
                )
                if new_refresh is not None and refresh_digest is not None:
                    self._insert(
                        connection,
                        self._record(
                            digest=refresh_digest,
                            kind="refresh",
                            scopes=scopes,
                            issued_at=now,
                            expires_at=prior.family_expires_at,
                            family=prior.rotation_family_id,
                            family_expires_at=prior.family_expires_at,
                            related_access_digest=access_digest,
                            token_id=None,
                        ),
                    )
            except BaseException as exc:
                error = exc
                raise
            finally:
                if connection is not None:
                    self._finish(connection, error)
        return {
            "access_token": access,
            "expires_in": self._access_seconds,
            "refresh_token": returned_refresh,
            "scope": " ".join(scopes),
            "token_type": "Bearer",
        }

    def introspect(self, token: str) -> dict[str, object]:
        try:
            digest = self._digest(token)
            now = self._now()
            with self._lock:
                connection = self._open()
                try:
                    self._assert_schema(connection)
                    row = self._load(connection, digest)
                    if row is None:
                        return {"active": False}
                    record = self._from_row(row)
                finally:
                    connection.close()
            if (
                record.token_kind != "access"
                or record.used_at is not None
                or record.revoked_at is not None
                or record.token_id is None
                or not record.not_before <= now < record.expires_at
            ):
                return {"active": False}
            return {
                "active": True,
                "aud": self._audience,
                "azp": self._client_id,
                "client_id": self._client_id,
                "exp": record.expires_at,
                "iat": record.issued_at,
                "iss": self._issuer,
                "jti": record.token_id,
                "nbf": record.not_before,
                "project_id": self._project_id,
                "scope": " ".join(record.scopes),
                "sub": self._subject,
                "task_ids": [self._task_id],
            }
        except (CandidateOAuthTokenStoreError, OSError, sqlite3.Error):
            return {"active": False}
